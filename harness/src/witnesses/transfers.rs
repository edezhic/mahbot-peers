//! Transfer cases: a whole file moved over the pair's own connection.
//!
//! One bidirectional stream per attempt: offer, answer, bytes, verdict.

use std::fs;
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mahbot_peers::identity::Fingerprint;
use mahbot_peers::internals::net::{MAX_BUFFERED_BYTES, MAX_STREAM_BYTES, SERVER_NAME};
use mahbot_peers::internals::peer::refusal_step;
use mahbot_peers::internals::peer::{
    Act, Capability, Catalogue, Deliveries, Digest, Executor, Floor, Held, InboxError, Issuer,
    MAX_PUBLISHED_NAMES, MAX_RUNNING_TRANSFERS, MAX_TRANSFER_BYTES, MAX_TRANSFER_RESUMES,
    MAX_UNFINISHED_BYTES, MIN_THROTTLE_WAIT, Messages, Moment, NoFloor, Offering, Pair,
    RECOVERY_DIALS, Recovery, Refusal, Route, SILENT_OFFERS, Settled, Sink, Source, Step, Stored,
    TRANSFER_ANSWER_BUDGET, TRANSFER_CHUNK, TRANSFER_STALL, TRANSFER_START_WINDOW,
    TRANSFER_THROTTLE_CAP, TRANSFER_WAIT, Transfer, TransferError, TransferFailure, TransferLimit,
    TransferName, TransferNameError, TransferOutcome, TransferState, Transfers, UNFINISHED_DIR,
    Unfinished,
};
use mahbot_peers::internals::peer::{messages, transfer};

use crate::actions::Executions;
use crate::beacon::TestBeacon;
use crate::clock::{MockClock, block_on};
use crate::link::FaultPlan;
use crate::machine::Machine;
use crate::messages::{Collected, NOW, SimMoment, wait_for};
use crate::sim::{Sim, within};
use crate::transfers::{Generated, Received, Store, drive_transfer, drive_transfer_in};

use super::connection::{self, Managed};
use super::rights::{label, paired_machines, person};
use super::support::{
    answer_exchange, binding, counted_dial, field, io_error, keep_findable, offer_frame, pair,
    round_trip, spawn_keeper, wait_live,
};

/// How long the connection, the layers and the transfer may take, in virtual time.
const BUDGET: Duration = Duration::from_secs(120);

const FILE_NAME: &str = "a-report.pdf";

/// Four transfer chunks, so the source is read more than once and the sink is handed
/// more than one chunk.
const FILE_BYTES: u64 = 256 * 1024;

/// Eight chunks, so an interruption lands in the middle of the file.
const LONG_BYTES: u64 = 512 * 1024;

/// Scheduler turns [`advance_until`] gives the tasks before it moves the clock.
const YIELDS: usize = 16;

/// Turns a transfer must move nothing before [`drive_in`] moves the clock.
const QUIET: usize = 8;

/// What a case that waits on a timer moves the clock by.
const STEP: Duration = Duration::from_millis(1);

/// Just inside the answer budget, so the attempt is long and still answered.
const LATE_ANSWER: Duration = Duration::from_secs(29);

/// More than the longest answer either layer writes.
const ANSWER_BYTES: usize = 256;

const CHUNK: u64 = TRANSFER_CHUNK as u64;

/// Enough to be a file, and cheap enough to publish many of.
const SMALL_BYTES: u64 = 64;

/// One chunk past a stream's window, so the writes fill it and the next one parks.
const PAST_A_WINDOW: u64 = MAX_STREAM_BYTES as u64 + CHUNK;

const HUNDRED_MEBIBYTES: u64 = 100 * 1024 * 1024;

/// Twice the connection's window and sixteen times a stream's, so carrying it needs more than
/// one round.
const ONE_GO_BYTES: u64 = 128 * 1024 * 1024;

/// Enough to outlast the transfer's own bound many times over.
const REPEATS: usize = 100_000;

/// Every datagram of the link is delayed by five milliseconds.
const RTT: Duration = Duration::from_millis(10);

/// The most round trips a hundred mebibytes may take on such a link.
const ROUND_TRIPS: u64 = 30;

/// A stream whose credit is used up parks its writer for ever; how long a case waits
/// before calling it blocked.
const BLOCKED: Duration = Duration::from_millis(200);

/// How far past its own window a stream may accept before the transport has not bounded it.
const STREAM_SLACK: u64 = 256 * 1024;

/// The same for the connection window, which every stream on one connection draws on.
const CONNECTION_SLACK: u64 = 1024 * 1024;

struct AnswerFields {
    /// `0x01`: the answer's status byte.
    status: u8,
    /// `0x02`: how many bytes the receiver holds.
    offset: Option<u64>,
    /// `0x03`: how long a throttling limit asks the sender to wait, in whole seconds.
    retry_after: Option<u32>,
    /// `0x04`: which limit was reached.
    which: Option<u8>,
}

struct Files(Option<Arc<dyn Sink>>);

impl Files {
    const fn sending() -> Self {
        Self(None)
    }

    fn taking(sink: Arc<dyn Sink>) -> Self {
        Self(Some(sink))
    }
}

/// One machine's layers over its own root, with the transfer layer behind the one reader.
struct Wired {
    managed: Managed,
    transfers: Arc<Transfers>,
    messages: Arc<Messages>,
    collected: Arc<Collected>,
    executions: Arc<Executions>,
    service: tokio::task::JoinHandle<Result<(), InboxError>>,
}

impl Wired {
    fn transfers(&self) -> &Arc<Transfers> {
        &self.transfers
    }
}

impl Drop for Wired {
    fn drop(&mut self) {
        self.service.abort();
    }
}

fn wired(
    sim: &Sim,
    beacon: &TestBeacon,
    machine: &Machine,
    peer: &Machine,
    files: Files,
    floor: Arc<dyn Floor>,
) -> Result<Wired, String> {
    let runtime = sim.clock().runtime();
    let moment: Arc<dyn Moment> = Arc::new(SimMoment::new(sim.clock().clone(), NOW));
    let collected = Collected::new();
    let deliveries: Arc<dyn Deliveries> = collected.clone();
    let executions = Executions::new(Arc::clone(&runtime));
    let executor: Arc<dyn Executor> = executions.clone();
    let messages =
        Arc::new(machine.messages(Arc::clone(&floor), Arc::clone(&moment), deliveries)?);
    let actions = Arc::new(machine.actions(
        Arc::clone(&floor),
        Arc::clone(&moment),
        executor,
        Arc::new(Catalogue::new(Vec::new())),
    )?);
    let tools = machine.tools(
        Arc::clone(&floor),
        Arc::clone(&moment),
        true,
        Arc::new(Catalogue::new(Vec::new())),
    )?;
    let mut inbox = tools.inbox(
        Arc::clone(&messages),
        Arc::clone(&actions),
        Arc::clone(&runtime),
    );
    let transfers = Arc::new(machine.transfers(floor, moment, files.0)?);
    inbox = inbox.with_transfers(Arc::clone(&transfers));
    let inbox = Arc::new(inbox);
    let managed = Managed::start(sim, beacon, machine, &machine.records())?;
    let peer_id = peer.fingerprint();
    let connections = Arc::clone(&managed.connections);
    let endpoint = managed.endpoint.clone();
    let service = tokio::spawn(async move {
        inbox
            .serve(connections, endpoint, peer_id)
            .await
            .map(|never| match never {})
    });
    Ok(Wired {
        managed,
        transfers,
        messages,
        collected,
        executions,
        service,
    })
}

struct Duo {
    sender: Machine,
    receiver: Machine,
    assistant: mahbot_peers::internals::peer::Label,
    sending: Wired,
    arriving: Wired,
}

fn wired_pair(
    sim: &Sim,
    beacon: &TestBeacon,
    sending_files: Files,
    arriving_files: Files,
) -> Result<Duo, String> {
    let (sender, receiver) = paired_machines(sim)?;
    wire_pair(
        sim,
        beacon,
        sender,
        receiver,
        sending_files,
        arriving_files,
        Arc::new(NoFloor),
    )
}

fn wire_pair(
    sim: &Sim,
    beacon: &TestBeacon,
    sender: Machine,
    receiver: Machine,
    sending_files: Files,
    arriving_files: Files,
    floor: Arc<dyn Floor>,
) -> Result<Duo, String> {
    let assistant = label("first-assistant")?;
    let receiving_assistant = label("second-assistant")?;
    sender
        .rights()?
        .bind(
            &receiver.fingerprint(),
            binding("first-account", "first-instance", &receiving_assistant)?,
        )
        .map_err(|error| error.to_string())?;
    receiver
        .rights()?
        .bind(
            &sender.fingerprint(),
            binding("second-account", "second-instance", &assistant)?,
        )
        .map_err(|error| error.to_string())?;
    let sending = wired(
        sim,
        beacon,
        &sender,
        &receiver,
        sending_files,
        Arc::new(NoFloor),
    )?;
    let arriving = wired(sim, beacon, &receiver, &sender, arriving_files, floor)?;
    Ok(Duo {
        sender,
        receiver,
        assistant,
        sending,
        arriving,
    })
}

/// No address in either record, so the beacon is the only way each finds the other.
fn paired_without_addresses(sim: &Sim) -> Result<(Machine, Machine), String> {
    let sender = sim.machine().map_err(io_error)?;
    let receiver = sim.machine().map_err(io_error)?;
    for (machine, peer) in [(&sender, &receiver), (&receiver, &sender)] {
        machine
            .records()
            .record_pairing(peer.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
    }
    Ok((sender, receiver))
}

async fn connect(sim: &Sim, duo: &Duo) -> Result<(), String> {
    within(
        sim,
        BUDGET,
        crate::connect::dial(
            sim.clock(),
            &duo.sending.managed.connections,
            &duo.sending.managed.endpoint,
            &duo.receiver.fingerprint(),
        ),
    )
    .await?
    .map_err(|error| error.to_string())?;
    wait_live(
        sim,
        &duo.sending.managed.connections,
        &duo.receiver.fingerprint(),
    )
    .await?;
    wait_live(
        sim,
        &duo.arriving.managed.connections,
        &duo.sender.fingerprint(),
    )
    .await?;
    Ok(())
}

async fn duo(
    sim: &Sim,
    beacon: &TestBeacon,
    sending_files: Files,
    arriving_files: Files,
) -> Result<Duo, String> {
    let duo = wired_pair(sim, beacon, sending_files, arriving_files)?;
    connect(sim, &duo).await?;
    Ok(duo)
}

/// The receiving machine's person grants "put files on me" to the sending pair.
fn allow_files(duo: &Duo) -> Result<(), String> {
    duo.receiver
        .rights()?
        .grant(
            &pair(&duo.sender, &duo.assistant),
            Capability::PUT_FILES,
            person("the operator")?,
            None,
        )
        .map(|_| ())
        .map_err(|error| error.to_string())
}

fn offer(duo: &Duo, file: &Arc<Generated>) -> Result<Transfer, String> {
    transfer::send(
        duo.sending.transfers(),
        &duo.sending.managed.connections,
        &duo.sending.managed.endpoint,
        &duo.receiver.fingerprint(),
        file.offering(),
    )
    .map_err(|error| error.to_string())
}

/// Same keys, same records, no transfer in memory.
async fn restart_both(duo: Duo) -> Result<(Machine, Machine), String> {
    let Duo {
        mut sender,
        mut receiver,
        sending,
        arriving,
        ..
    } = duo;
    drop(sending);
    drop(arriving);
    sender
        .restart()
        .await
        .map_err(|error| format!("the sending machine: {error}"))?;
    receiver
        .restart()
        .await
        .map_err(|error| format!("the receiving machine: {error}"))?;
    Ok((sender, receiver))
}

fn ended(state: TransferState, want: TransferState) -> Result<(), String> {
    if state == want {
        Ok(())
    } else {
        Err(format!(
            "the transfer ended `{state:?}` instead of `{want:?}`"
        ))
    }
}

fn failed(state: TransferState, failure: TransferFailure) -> Result<(), String> {
    ended(state, TransferState::Failed { failure })
}

async fn advance_until(
    sim: &Sim,
    budget: Duration,
    step: Duration,
    done: impl FnMut() -> bool,
) -> Result<(), String> {
    if sim.clock().advance_until(budget, step, done).await {
        Ok(())
    } else {
        Err(format!(
            "the case's condition was not met within {budget:?} of virtual time"
        ))
    }
}

fn moved(transfer: &Transfer) -> u64 {
    match transfer.state() {
        TransferState::Running { moved, .. } => moved,
        _ => 0,
    }
}

/// Moves the clock only after the transfer has moved nothing for [`QUIET`] turns.
async fn drive_in(
    sim: &Sim,
    budget: Duration,
    step: Duration,
    transfer: &Transfer,
) -> Result<TransferState, String> {
    let mut spent = Duration::ZERO;
    let mut quiet = 0usize;
    let mut last = moved(transfer);
    loop {
        if transfer.state().is_over() {
            return Ok(transfer.state());
        }
        if spent >= budget {
            return Err(format!(
                "the transfer did not end within {budget:?} of virtual time: it reads `{:?}`",
                transfer.state()
            ));
        }
        tokio::task::yield_now().await;
        let now = moved(transfer);
        if now > last {
            last = now;
            quiet = 0;
            continue;
        }
        quiet += 1;
        if quiet >= QUIET {
            quiet = 0;
            sim.clock().advance(step).await;
            spent += step;
        }
    }
}

fn incoming_state(duo: &Duo, name: &TransferName) -> Result<Option<TransferState>, String> {
    let incoming = duo.arriving.transfers().incoming(&duo.sender.fingerprint());
    Ok(incoming
        .into_iter()
        .find(|each| &each.name == name)
        .map(|each| each.state))
}

pub(crate) fn a_file_arrives_byte_exact() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let transfer = offer(&duo, &file)?;
        let state = drive_transfer(&sim, BUDGET, &transfer).await?;
        ended(state, TransferState::Finished { bytes: FILE_BYTES })?;
        let name = file.name();
        let from = duo.sender.fingerprint();
        if !hashing.finished(&from, name) {
            return Err("the sink was never asked what it assembled".to_owned());
        }
        if hashing.held_bytes(&from, name) != FILE_BYTES {
            return Err(format!(
                "the sink holds {} bytes of a {FILE_BYTES}-byte file",
                hashing.held_bytes(&from, name)
            ));
        }
        let assembled = hashing
            .assembled(&from, name)
            .ok_or("the sink assembled nothing")?;
        if assembled != file.digest() {
            return Err(format!(
                "the sink assembled {assembled} but the source offered {}",
                file.digest()
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_transfer_is_not_a_message() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let transfer = offer(&duo, &file)?;
        let state = drive_transfer(&sim, BUDGET, &transfer).await?;
        ended(state, TransferState::Finished { bytes: FILE_BYTES })?;
        let (from, to) = (duo.sender.fingerprint(), duo.receiver.fingerprint());
        let queued = duo
            .arriving
            .messages
            .pending(&from)
            .map_err(|error| error.to_string())?;
        if !queued.is_empty() {
            return Err(format!(
                "the receiving machine's queue holds {} messages after a transfer",
                queued.len()
            ));
        }
        if !duo.arriving.collected.is_empty() {
            return Err(format!(
                "the receiving machine was handed {} messages by a transfer",
                duo.arriving.collected.len()
            ));
        }
        let sent = duo
            .sending
            .messages
            .pending(&to)
            .map_err(|error| error.to_string())?;
        if !sent.is_empty() {
            return Err(format!(
                "the sending machine's queue holds {} entries after offering a file",
                sent.len()
            ));
        }
        messages::send(&duo.sending.messages, &to, b"a word after the file")
            .map_err(|error| error.to_string())?;
        let delivered = wait_for(&sim, &duo.arriving.collected, 1, BUDGET).await?;
        let first = delivered
            .first()
            .ok_or("no message arrived after the file")?;
        if first.body != b"a word after the file" {
            return Err("the message that arrived after the file was not the one sent".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn a_transfer_resumes_after_a_reconnect() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let received = Received::open(sim.place("received"), Unfinished::Remove)?;
        let file = Generated::new(FILE_NAME, LONG_BYTES);
        file.stall_every(1);
        let duo = duo(
            &sim,
            &beacon,
            Files::sending(),
            Files::taking(received.sink()),
        )
        .await?;
        allow_files(&duo)?;
        let transfer = offer(&duo, &file)?;
        advance_until(&sim, BUDGET, Duration::from_millis(100), || {
            !received.unfinished().is_empty()
        })
        .await
        .map_err(|why| {
            format!(
                "{why}: the unfinished place holds {:?} and the transfer reads `{:?}`",
                received.unfinished(),
                transfer.state()
            )
        })?;
        sim.link().silence(duo.receiver.addr());
        if !duo
            .sending
            .managed
            .connections
            .disconnect(&duo.receiver.fingerprint())
        {
            return Err("the pair had no live connection to close".to_owned());
        }
        advance_until(&sim, BUDGET, Duration::from_millis(100), || {
            transfer.state() == TransferState::Waiting
        })
        .await
        .map_err(|why| format!("{why}: the transfer reads `{:?}`", transfer.state()))?;
        let held_at_break = unfinished_bytes(&received)?;
        sim.clock()
            .advance(TRANSFER_STALL + Duration::from_secs(10))
            .await;
        if transfer.state() != TransferState::Waiting {
            return Err(format!(
                "the transfer reads `{:?}` after {:?} with no pair, not waiting",
                transfer.state(),
                TRANSFER_STALL + Duration::from_secs(10)
            ));
        }
        sim.link().resume(duo.receiver.addr());
        file.stall_every(0);
        let state = drive_transfer_in(&sim, BUDGET, Duration::from_secs(1), &transfer).await?;
        ended(state, TransferState::Finished { bytes: LONG_BYTES })?;
        let want = file.bytes(0, usize::try_from(LONG_BYTES).expect("half a mebibyte"));
        if received.read(FILE_NAME).as_deref() != Some(want.as_slice()) {
            return Err(
                "the file the resume assembled is not the file that was offered".to_owned(),
            );
        }
        if !received.unfinished().is_empty() {
            return Err(format!(
                "the unfinished place holds {:?} after the file arrived",
                received.unfinished()
            ));
        }
        if held_at_break == 0 || held_at_break >= LONG_BYTES {
            return Err(format!(
                "the connection went away with {held_at_break} of {LONG_BYTES} bytes held: the \
                 case did not interrupt a transfer in the middle"
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_restart_forgets_the_transfer_and_the_product_offers_again() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let holding = Store::holding();
        let sink: Arc<dyn Sink> = holding.clone();
        let file = Generated::new(FILE_NAME, LONG_BYTES);
        let name = file.name().clone();
        holding.accept_burst(1);
        let duo = duo(
            &sim,
            &beacon,
            Files::sending(),
            Files::taking(Arc::clone(&sink)),
        )
        .await?;
        allow_files(&duo)?;
        let (from, to) = (duo.sender.fingerprint(), duo.receiver.fingerprint());
        let transfer = offer(&duo, &file)?;
        advance_until(&sim, BUDGET, Duration::from_millis(10), || {
            holding.held_bytes(&from, &name) > 0
        })
        .await
        .map_err(|why| {
            format!(
                "{why}: the sink holds {} bytes and the transfer reads `{:?}`",
                holding.held_bytes(&from, &name),
                transfer.state()
            )
        })?;
        drive_transfer_in(
            &sim,
            TRANSFER_STALL + Duration::from_secs(30),
            Duration::from_secs(5),
            &transfer,
        )
        .await?;
        sim.clock().advance(TRANSFER_STALL).await;
        let held_at_restart = holding.held_bytes(&from, &name);
        if held_at_restart == 0 || held_at_restart >= LONG_BYTES {
            return Err(format!(
                "the machines went down holding {held_at_restart} of {LONG_BYTES} bytes: the \
                 case did not interrupt a transfer in the middle"
            ));
        }
        let (sender, receiver) = restart_both(duo).await?;
        {
            let floor: Arc<dyn Floor> = Arc::new(NoFloor);
            let moment: Arc<dyn Moment> = Arc::new(SimMoment::new(sim.clock().clone(), NOW));
            let forgotten = receiver.transfers(floor, moment, Some(Arc::clone(&sink)))?;
            let incoming = forgotten.incoming(&from);
            if !incoming.is_empty() {
                return Err(format!(
                    "the receiving machine's fresh layer still holds {} incoming transfer(s) \
                     after the restart",
                    incoming.len()
                ));
            }
        }
        if holding.held_bytes(&from, &name) != held_at_restart {
            return Err(format!(
                "the restart changed what the sink holds: {held_at_restart} bytes before it, \
                 {} after",
                holding.held_bytes(&from, &name)
            ));
        }
        let _found = keep_findable(&sim, &beacon, &receiver).await?;
        let sending = wired(
            &sim,
            &beacon,
            &sender,
            &receiver,
            Files::sending(),
            Arc::new(NoFloor),
        )?;
        let arriving = wired(
            &sim,
            &beacon,
            &receiver,
            &sender,
            Files::taking(Arc::clone(&sink)),
            Arc::new(NoFloor),
        )?;
        within(
            &sim,
            BUDGET,
            crate::connect::dial(
                sim.clock(),
                &sending.managed.connections,
                &sending.managed.endpoint,
                &receiver.fingerprint(),
            ),
        )
        .await?
        .map_err(|error| error.to_string())?;
        wait_live(&sim, &sending.managed.connections, &to).await?;
        wait_live(&sim, &arriving.managed.connections, &from).await?;
        let writes_before = holding.writes();
        holding.accept_burst(usize::MAX);
        let again = transfer::send(
            sending.transfers(),
            &sending.managed.connections,
            &sending.managed.endpoint,
            &to,
            file.offering(),
        )
        .map_err(|error| error.to_string())?;
        let state = drive_transfer_in(&sim, BUDGET, Duration::from_secs(1), &again).await?;
        ended(state, TransferState::Finished { bytes: LONG_BYTES })?;
        let held = holding.bytes(&from, &name);
        if held != file.bytes(0, usize::try_from(LONG_BYTES).expect("half a mebibyte")) {
            return Err(format!(
                "the sink holds {} bytes of a {LONG_BYTES}-byte file, and not the file's bytes",
                held.len()
            ));
        }
        if holding.writes() <= writes_before {
            return Err(format!(
                "the sink was written {} times, which is no more than the {writes_before} it \
                 took before the second offer: the resume wrote nothing",
                holding.writes()
            ));
        }
        Ok(())
    })
}

/// The place's entries are named after the SHA-256 of the peer's name.
fn unfinished_bytes(received: &Received) -> Result<u64, String> {
    let names = received.unfinished();
    let [name] = names.as_slice() else {
        return Err(format!(
            "the unfinished place holds {} entries, not one: {names:?}",
            names.len()
        ));
    };
    let path = received.dir().join(UNFINISHED_DIR).join(name);
    fs::metadata(&path)
        .map(|metadata| metadata.len())
        .map_err(|error| format!("{}: {error}", path.display()))
}

async fn restart_with_a_partial(policy: Unfinished) -> Result<(), String> {
    let sim = Sim::new().map_err(io_error)?;
    let beacon = TestBeacon::start(&sim).map_err(io_error)?;
    let place = sim.place("received");
    let received = Received::open(place.clone(), policy)?;
    let file = Generated::new(FILE_NAME, LONG_BYTES);
    let name = file.name().clone();
    file.stall_every(1);
    let duo = duo(
        &sim,
        &beacon,
        Files::sending(),
        Files::taking(received.sink()),
    )
    .await?;
    allow_files(&duo)?;
    let (from, to) = (duo.sender.fingerprint(), duo.receiver.fingerprint());
    let transfer = offer(&duo, &file)?;
    advance_until(&sim, BUDGET, Duration::from_millis(100), || {
        !received.unfinished().is_empty()
    })
    .await
    .map_err(|why| {
        format!(
            "{why}: the unfinished place holds {:?} and the transfer reads `{:?}`",
            received.unfinished(),
            transfer.state()
        )
    })?;
    sim.link().silence(duo.receiver.addr());
    if !duo.arriving.managed.connections.disconnect(&from) {
        return Err("the pair had no live connection to close".to_owned());
    }
    advance_until(&sim, BUDGET, Duration::from_secs(1), || {
        incoming_state(&duo, &name) == Ok(Some(TransferState::Waiting))
    })
    .await
    .map_err(|why| {
        format!(
            "{why}: the receiving machine reads `{:?}`",
            incoming_state(&duo, &name)
        )
    })?;
    transfer.stop();
    advance_until(&sim, BUDGET, Duration::from_secs(1), || {
        transfer.state() == TransferState::Stopped
    })
    .await
    .map_err(|why| format!("{why}: the transfer reads `{:?}`", transfer.state()))?;
    let kept = unfinished_bytes(&received)?;
    if received.unfinished().len() != 1 || kept == 0 || kept >= LONG_BYTES {
        return Err(format!(
            "the unfinished place holds {:?} ({kept} bytes) of a {LONG_BYTES}-byte file: the \
             case did not interrupt a transfer in the middle",
            received.unfinished()
        ));
    }
    if !received.names().is_empty() {
        return Err(format!(
            "the directory holds {:?} after a transfer that never finished",
            received.names()
        ));
    }
    let (sender, receiver) = restart_both(duo).await?;
    drop(received);
    let next = Received::open(place, policy)?;
    match policy {
        Unfinished::Keep if unfinished_bytes(&next)? != kept => {
            return Err(format!(
                "the restart changed what the unfinished place holds: {kept} bytes before it, \
                 {} after",
                unfinished_bytes(&next)?
            ));
        }
        Unfinished::Remove if !next.unfinished().is_empty() => {
            return Err(format!(
                "the unfinished place holds {:?} after the product's next life opened it",
                next.unfinished()
            ));
        }
        _ => {}
    }
    let _found = keep_findable(&sim, &beacon, &receiver).await?;
    let sending = wired(
        &sim,
        &beacon,
        &sender,
        &receiver,
        Files::sending(),
        Arc::new(NoFloor),
    )?;
    let arriving = wired(
        &sim,
        &beacon,
        &receiver,
        &sender,
        Files::taking(next.sink()),
        Arc::new(NoFloor),
    )?;
    within(
        &sim,
        BUDGET,
        crate::connect::dial(
            sim.clock(),
            &sending.managed.connections,
            &sending.managed.endpoint,
            &receiver.fingerprint(),
        ),
    )
    .await?
    .map_err(|error| error.to_string())?;
    wait_live(&sim, &sending.managed.connections, &to).await?;
    wait_live(&sim, &arriving.managed.connections, &from).await?;
    file.stall_every(0);
    let again = transfer::send(
        sending.transfers(),
        &sending.managed.connections,
        &sending.managed.endpoint,
        &to,
        file.offering(),
    )
    .map_err(|error| error.to_string())?;
    let state = drive_transfer_in(&sim, BUDGET, Duration::from_secs(1), &again).await?;
    ended(state, TransferState::Finished { bytes: LONG_BYTES })?;
    let want = file.bytes(0, usize::try_from(LONG_BYTES).expect("half a mebibyte"));
    if next.read(FILE_NAME).as_deref() != Some(want.as_slice()) {
        return Err("the file offered again after the restart did not land byte-exact".to_owned());
    }
    if !next.unfinished().is_empty() {
        return Err(format!(
            "the unfinished place holds {:?} after the file arrived",
            next.unfinished()
        ));
    }
    Ok(())
}

pub(crate) fn a_kept_unfinished_file_resumes_after_a_restart() -> Result<(), String> {
    block_on(restart_with_a_partial(Unfinished::Keep))
}

pub(crate) fn a_restart_removes_what_it_left() -> Result<(), String> {
    block_on(restart_with_a_partial(Unfinished::Remove))
}

pub(crate) fn a_stalled_transfer_is_abandoned() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        stalled(&sim, &duo, "on a live connection").await
    })
}

pub(crate) fn a_stalled_transfer_over_the_tunnel_is_abandoned() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = wired_pair(&sim, &beacon, Files::sending(), Files::taking(sink))?;
        allow_files(&duo)?;
        sim.link().blocks(duo.sender.addr(), duo.receiver.addr());
        sim.link().blocks(duo.receiver.addr(), duo.sender.addr());
        let (sending_dials, receiving_dials) =
            (duo.receiver.fingerprint(), duo.sender.fingerprint());
        let (sending, arriving) = within(&sim, BUDGET, async {
            tokio::join!(
                crate::connect::dial(
                    sim.clock(),
                    &duo.sending.managed.connections,
                    &duo.sending.managed.endpoint,
                    &sending_dials
                ),
                crate::connect::dial(
                    sim.clock(),
                    &duo.arriving.managed.connections,
                    &duo.arriving.managed.endpoint,
                    &receiving_dials
                ),
            )
        })
        .await?;
        sending.map_err(|failure| format!("the sending dial answered {failure}"))?;
        arriving.map_err(|failure| format!("the receiving dial answered {failure}"))?;
        for (side, manager, peer) in [
            (
                "sending",
                &duo.sending.managed.connections,
                duo.receiver.fingerprint(),
            ),
            (
                "receiving",
                &duo.arriving.managed.connections,
                duo.sender.fingerprint(),
            ),
        ] {
            if manager.route(&peer) != Some(Route::Beacon) {
                return Err(format!(
                    "the {side} side's connection is not carried by the beacon: {:?}",
                    manager.route(&peer)
                ));
            }
        }
        stalled(&sim, &duo, "over the tunnel").await
    })
}

async fn stalled(sim: &Sim, duo: &Duo, over: &str) -> Result<(), String> {
    let file = Generated::new(FILE_NAME, FILE_BYTES);
    let name = file.name().clone();
    file.stall_reads(usize::MAX);
    let transfer = offer(duo, &file)?;
    let state = drive_transfer_in(
        sim,
        TRANSFER_STALL + Duration::from_secs(30),
        Duration::from_secs(5),
        &transfer,
    )
    .await?;
    failed(state, TransferFailure::NoProgress)?;
    let arriving = incoming_state(duo, &name)?;
    if arriving
        != Some(TransferState::Failed {
            failure: TransferFailure::NoProgress,
        })
    {
        return Err(format!(
            "the receiving machine reads `{arriving:?}` of a transfer that stopped moving \
             {over}, not `no progress`"
        ));
    }
    Ok(())
}

pub(crate) fn a_dead_receiving_transfer_stays_visible_as_failed() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let file = Generated::new(FILE_NAME, LONG_BYTES);
        let name = file.name().clone();
        file.stall_every(1);
        let transfer = offer(&duo, &file)?;
        advance_until(&sim, BUDGET, Duration::from_millis(100), || {
            moved(&transfer) > 0
                && matches!(
                    incoming_state(&duo, &name),
                    Ok(Some(TransferState::Running { moved, .. })) if moved > 0
                )
        })
        .await
        .map_err(|why| {
            format!(
                "{why}: the receiving machine reads `{:?}`",
                incoming_state(&duo, &name)
            )
        })?;
        if !duo
            .arriving
            .managed
            .connections
            .disconnect(&duo.sender.fingerprint())
        {
            return Err("the pair had no live connection to close".to_owned());
        }
        sim.link().silence(duo.receiver.addr());
        advance_until(&sim, BUDGET, Duration::from_millis(100), || {
            incoming_state(&duo, &name) == Ok(Some(TransferState::Waiting))
        })
        .await
        .map_err(|why| {
            format!(
                "{why}: the receiving machine reads `{:?}` of a transfer whose connection went \
                 away, not `waiting`",
                incoming_state(&duo, &name)
            )
        })?;
        transfer.stop();
        advance_until(
            &sim,
            TRANSFER_WAIT + Duration::from_secs(60),
            Duration::from_secs(30),
            || {
                matches!(
                    incoming_state(&duo, &name),
                    Ok(Some(TransferState::Failed { .. }))
                )
            },
        )
        .await
        .map_err(|why| {
            format!(
                "{why}: the receiving machine reads `{:?}`",
                incoming_state(&duo, &name)
            )
        })?;
        let arriving = incoming_state(&duo, &name)?;
        let dead = Some(TransferState::Failed {
            failure: TransferFailure::NoPair,
        });
        if arriving != dead {
            return Err(format!(
                "the receiving machine reads `{arriving:?}` of a transfer whose sender never \
                 came back, not `no pair`"
            ));
        }
        if duo
            .arriving
            .transfers()
            .stop_incoming(&duo.sender.fingerprint(), &name)
        {
            return Err("the receiving machine let a dead transfer be stopped".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn a_stopped_waiting_transfer_stays_stopped() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let from = duo.sender.fingerprint();
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let name = file.name().clone();
        file.stall_reads(usize::MAX);
        let transfer = offer(&duo, &file)?;
        advance_until(&sim, BUDGET, Duration::from_millis(100), || {
            matches!(
                incoming_state(&duo, &name),
                Ok(Some(TransferState::Running { .. }))
            )
        })
        .await
        .map_err(|why| {
            format!(
                "{why}: the receiving machine reads `{:?}`",
                incoming_state(&duo, &name)
            )
        })?;
        sim.link().silence(duo.receiver.addr());
        if !duo.arriving.managed.connections.disconnect(&from) {
            return Err("the pair had no live connection to close".to_owned());
        }
        advance_until(&sim, BUDGET, Duration::from_secs(5), || {
            incoming_state(&duo, &name) == Ok(Some(TransferState::Waiting))
        })
        .await
        .map_err(|why| {
            format!(
                "{why}: the receiving machine reads `{:?}` of a transfer whose connection went \
                 away, not `waiting`",
                incoming_state(&duo, &name)
            )
        })?;
        if !duo.arriving.transfers().stop_incoming(&from, &name) {
            return Err("the receiving machine let a waiting transfer be stopped".to_owned());
        }
        sim.link().resume(duo.receiver.addr());
        file.stall_reads(0);
        let state = drive_transfer_in(&sim, BUDGET * 3, Duration::from_secs(1), &transfer).await?;
        failed(state, TransferFailure::StoppedByReceiver)?;
        if hashing.held_bytes(&from, &name) != 0 {
            return Err(format!(
                "the sink holds {} bytes of a name the receiving machine stopped",
                hashing.held_bytes(&from, &name)
            ));
        }
        Ok(())
    })
}

/// The bound runs from the stop, not from the last activity.
pub(crate) fn a_stop_is_visible_from_the_stop() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let from = duo.sender.fingerprint();
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let name = file.name().clone();
        file.stall_reads(usize::MAX);
        let transfer = offer(&duo, &file)?;
        advance_until(&sim, BUDGET, Duration::from_millis(100), || {
            matches!(
                incoming_state(&duo, &name),
                Ok(Some(TransferState::Running { .. }))
            )
        })
        .await?;
        sim.link().silence(duo.receiver.addr());
        if !duo.arriving.managed.connections.disconnect(&from) {
            return Err("the pair had no live connection to close".to_owned());
        }
        sim.clock().advance(TRANSFER_WAIT / 3).await;
        if !duo.arriving.transfers().stop_incoming(&from, &name) {
            return Err("the receiving machine let a waiting transfer be stopped".to_owned());
        }
        sim.clock().advance(TRANSFER_WAIT * 4 / 5).await;
        if incoming_state(&duo, &name) != Ok(Some(TransferState::Stopped)) {
            return Err(format!(
                "the receiving machine reads `{:?}` of a transfer it stopped, not `stopped`",
                incoming_state(&duo, &name)
            ));
        }
        transfer.stop();
        Ok(())
    })
}

/// It names the pair, not a refusal.
pub(crate) fn a_transfer_without_a_pair_ends() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = wired_pair(&sim, &beacon, Files::sending(), Files::taking(sink))?;
        allow_files(&duo)?;
        sim.link().silence(duo.receiver.addr());
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let transfer = offer(&duo, &file)?;
        let state = drive_transfer_in(
            &sim,
            TRANSFER_WAIT + Duration::from_secs(60),
            Duration::from_secs(30),
            &transfer,
        )
        .await?;
        failed(state, TransferFailure::NoPair)
    })
}

pub(crate) fn an_already_complete_transfer_is_not_sent_again() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let first = offer(&duo, &file)?;
        ended(
            drive_transfer(&sim, BUDGET, &first).await?,
            TransferState::Finished { bytes: FILE_BYTES },
        )?;
        let writes = hashing.writes();
        let allowed = allowed_transfers(&duo.receiver)?;
        let again = offer(&duo, &file)?;
        ended(
            drive_transfer(&sim, BUDGET, &again).await?,
            TransferState::Finished { bytes: FILE_BYTES },
        )?;
        if hashing.writes() != writes {
            return Err(format!(
                "the sink was written {} times more for a file it already held",
                hashing.writes() - writes
            ));
        }
        let after = allowed_transfers(&duo.receiver)?;
        if after != allowed {
            return Err(format!(
                "the log holds {after} entries for an authorised transfer, and held {allowed} \
                 before one the receiving machine answered `already complete`"
            ));
        }
        Ok(())
    })
}

/// A conflict, not a resume and not a failure to store.
pub(crate) fn a_name_held_with_different_content_is_a_conflict() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let holding = Store::holding();
        let sink: Arc<dyn Sink> = holding.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let from = duo.sender.fingerprint();
        let held = Generated::new(FILE_NAME, FILE_BYTES);
        let name = held.name().clone();
        let first = offer(&duo, &held)?;
        ended(
            drive_transfer(&sim, BUDGET, &first).await?,
            TransferState::Finished { bytes: FILE_BYTES },
        )?;
        let before = holding.bytes(&from, &name);
        if before.len() != usize::try_from(FILE_BYTES).expect("four chunks") {
            return Err(format!(
                "the sink holds {} bytes after the first file arrived",
                before.len()
            ));
        }
        let other = Generated::new(FILE_NAME, FILE_BYTES + CHUNK);
        let second = offer(&duo, &other)?;
        let state = drive_transfer(&sim, BUDGET, &second).await?;
        failed(state, TransferFailure::Conflict)?;
        if holding.bytes(&from, &name) != before {
            return Err("the sink's bytes changed under a name it already held".to_owned());
        }
        Ok(())
    })
}

/// Bytes held with no digest to assemble toward is a conflict, not a store failure.
pub(crate) fn a_partial_name_with_no_digest_is_a_conflict() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let holding = Store::holding();
        let sink: Arc<dyn Sink> = holding.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let from = duo.sender.fingerprint();
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let name = file.name().clone();
        holding.accept_burst(1);
        let first = offer(&duo, &file)?;
        advance_until(&sim, BUDGET, Duration::from_millis(100), || {
            holding.held_bytes(&from, &name) > 0
        })
        .await
        .map_err(|why| format!("{why}: the sink holds no byte of the file"))?;
        holding.refuse();
        let state = drive_transfer(&sim, BUDGET, &first).await?;
        failed(state, TransferFailure::RefusedByProduct)?;
        let held = holding.held_bytes(&from, &name);
        if held == 0 || held >= FILE_BYTES {
            return Err(format!(
                "the sink holds {held} bytes of a {FILE_BYTES}-byte file, not part of it"
            ));
        }
        holding.forget_toward();
        let writes = holding.writes();
        let again = Generated::new(FILE_NAME, FILE_BYTES);
        let second = offer(&duo, &again)?;
        let state = drive_transfer(&sim, BUDGET, &second).await?;
        failed(state, TransferFailure::Conflict)?;
        if holding.writes() != writes {
            return Err(format!(
                "the sink was written {} times for a name it holds part of with no digest",
                holding.writes() - writes
            ));
        }
        if holding.held_bytes(&from, &name) != held {
            return Err(format!(
                "the sink held {held} bytes and now holds {}",
                holding.held_bytes(&from, &name)
            ));
        }
        Ok(())
    })
}

/// One stream per name: answered `running`, not refused.
pub(crate) fn a_second_offer_of_a_running_name_is_answered_running() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let name = file.name().clone();
        hashing.accept_burst(1);
        let transfer = offer(&duo, &file)?;
        let mut have = 0u64;
        advance_until(
            &sim,
            BUDGET,
            Duration::from_millis(100),
            || match incoming_state(&duo, &name) {
                Ok(Some(TransferState::Running { moved, .. })) if moved > 0 => {
                    have = moved;
                    true
                }
                _ => false,
            },
        )
        .await
        .map_err(|why| {
            format!(
                "{why}: the receiving machine reads `{:?}`",
                incoming_state(&duo, &name)
            )
        })?;
        let connection = wait_live(
            &sim,
            &duo.sending.managed.connections,
            &duo.receiver.fingerprint(),
        )
        .await?;
        let writes = hashing.writes();
        let bytes = offer_bytes(&name, FILE_BYTES, &file.digest());
        let answer = within(&sim, BUDGET, offer_frame(&connection, &bytes, ANSWER_BYTES)).await??;
        let fields = answer_fields(&answer)?;
        if fields.status != 2 {
            return Err(format!(
                "a second offer of a name already being answered was answered with status {} \
                 rather than 2",
                fields.status
            ));
        }
        if fields.offset != Some(have) {
            return Err(format!(
                "a running answer stated {:?} bytes stored, and the receiving machine holds \
                 {have}",
                fields.offset
            ));
        }
        if hashing.writes() != writes {
            return Err(format!(
                "the sink was written {} times for an offer of a name already being answered",
                hashing.writes() - writes
            ));
        }
        let incoming = duo.arriving.transfers().incoming(&duo.sender.fingerprint());
        let held = incoming.iter().filter(|each| each.name == name).count();
        if held != 1 {
            return Err(format!(
                "the receiving machine holds {held} transfers under `{name}` after a second \
                 offer of it"
            ));
        }
        hashing.accept_burst(usize::MAX);
        let state = drive_transfer(&sim, BUDGET, &transfer).await?;
        ended(state, TransferState::Finished { bytes: FILE_BYTES })
    })
}

pub(crate) fn a_digest_mismatch_is_never_complete() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let holding = Store::holding();
        let sink: Arc<dyn Sink> = holding.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let from = duo.sender.fingerprint();
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let name = file.name().clone();
        let first = offer(&duo, &file)?;
        ended(
            drive_transfer(&sim, BUDGET, &first).await?,
            TransferState::Finished { bytes: FILE_BYTES },
        )?;
        holding.corrupt(&from, &name, 3);
        let again = offer(&duo, &file)?;
        let state = drive_transfer(&sim, BUDGET, &again).await?;
        if state == (TransferState::Finished { bytes: FILE_BYTES }) {
            return Err("a damaged file was answered complete".to_owned());
        }
        failed(state, TransferFailure::DigestMismatch)?;
        holding.cannot_answer();
        let third = offer(&duo, &file)?;
        let state = drive_transfer(&sim, BUDGET, &third).await?;
        if state == (TransferState::Finished { bytes: FILE_BYTES }) {
            return Err("a file a sink could not answer for was answered complete".to_owned());
        }
        failed(state, TransferFailure::StoreFailed)
    })
}

/// The sink is told once, and a repeat tells it nothing.
pub(crate) fn a_finished_transfer_tells_the_sink_matched() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let from = duo.sender.fingerprint();
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let name = file.name().clone();
        let first = offer(&duo, &file)?;
        ended(
            drive_transfer(&sim, BUDGET, &first).await?,
            TransferState::Finished { bytes: FILE_BYTES },
        )?;
        if hashing.outcome(&from, &name) != Some(TransferOutcome::Matched) {
            return Err(format!(
                "the sink was told `{:?}` of a file that arrived whole, not `matched`",
                hashing.outcome(&from, &name)
            ));
        }
        if hashing.outcome_count(&from, &name) != 1 {
            return Err(format!(
                "the sink was told how the transfer ended {} times, not once",
                hashing.outcome_count(&from, &name)
            ));
        }
        let again = offer(&duo, &file)?;
        ended(
            drive_transfer(&sim, BUDGET, &again).await?,
            TransferState::Finished { bytes: FILE_BYTES },
        )?;
        if hashing.outcome_count(&from, &name) != 1 {
            return Err(format!(
                "the sink was told how a repeat of a file it held ended: {} times, not once",
                hashing.outcome_count(&from, &name)
            ));
        }
        let damaged = Generated::new("a-damaged-report.pdf", 2 * CHUNK);
        let damaged_name = damaged.name().clone();
        let mut offering = damaged.offering();
        let mut digest = *offering.digest.as_bytes();
        digest[0] ^= 0xff;
        offering.digest = Digest::from_slice(&digest).expect("a digest is 32 bytes");
        let wrong = transfer::send(
            duo.sending.transfers(),
            &duo.sending.managed.connections,
            &duo.sending.managed.endpoint,
            &duo.receiver.fingerprint(),
            offering,
        )
        .map_err(|error| error.to_string())?;
        failed(
            drive_transfer(&sim, BUDGET, &wrong).await?,
            TransferFailure::DigestMismatch,
        )?;
        if hashing.outcome(&from, &damaged_name) != Some(TransferOutcome::Mismatched) {
            return Err(format!(
                "the sink was told `{:?}` of a file whose digest did not match, not `mismatched`",
                hashing.outcome(&from, &damaged_name)
            ));
        }
        if hashing.outcome_count(&from, &damaged_name) != 1 {
            return Err(format!(
                "the sink was told how a mismatched transfer ended {} times, not once",
                hashing.outcome_count(&from, &damaged_name)
            ));
        }
        Ok(())
    })
}

/// Told once, whichever side ended it.
pub(crate) fn an_unfinished_transfer_tells_the_sink_unfinished() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        hashing.accept_burst(1);
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let from = duo.sender.fingerprint();
        let file = Generated::new(FILE_NAME, LONG_BYTES);
        let name = file.name().clone();
        let transfer = offer(&duo, &file)?;
        advance_until(&sim, BUDGET, Duration::from_millis(10), || {
            hashing.held_bytes(&from, &name) > 0
        })
        .await
        .map_err(|why| {
            format!(
                "{why}: the sink holds {} bytes and the transfer reads `{:?}`",
                hashing.held_bytes(&from, &name),
                transfer.state()
            )
        })?;
        if !duo.arriving.transfers().stop_incoming(&from, &name) {
            return Err("the receiving machine let a running transfer be stopped".to_owned());
        }
        if hashing.outcome(&from, &name) != Some(TransferOutcome::Unfinished) {
            return Err(format!(
                "the sink was told `{:?}` of a transfer its person stopped, not `unfinished`",
                hashing.outcome(&from, &name)
            ));
        }
        if hashing.outcome_count(&from, &name) != 1 {
            return Err(format!(
                "the sink was told how a stopped transfer ended {} times, not once",
                hashing.outcome_count(&from, &name)
            ));
        }
        let state = drive_transfer_in(&sim, BUDGET, Duration::from_secs(1), &transfer).await?;
        failed(state, TransferFailure::StoppedByReceiver)?;
        if hashing.outcome_count(&from, &name) != 1 {
            return Err(format!(
                "the sink was told again once the sender learned the stop: {} times, not once",
                hashing.outcome_count(&from, &name)
            ));
        }
        hashing.accept_burst(usize::MAX);
        let failing = Generated::new("a-failing-report.pdf", FILE_BYTES);
        let failing_name = failing.name().clone();
        failing.fail_at(FILE_BYTES / 2);
        let second = offer(&duo, &failing)?;
        failed(
            drive_transfer(&sim, BUDGET, &second).await?,
            TransferFailure::SourceUnreadable,
        )?;
        if hashing.outcome(&from, &failing_name) != Some(TransferOutcome::Unfinished) {
            return Err(format!(
                "the sink was told `{:?}` of a transfer whose source failed, not `unfinished`",
                hashing.outcome(&from, &failing_name)
            ));
        }
        if hashing.outcome_count(&from, &failing_name) != 1 {
            return Err(format!(
                "the sink was told how a failed source's transfer ended {} times, not once",
                hashing.outcome_count(&from, &failing_name)
            ));
        }
        let withdrawn = Generated::new("a-withdrawn-report.pdf", LONG_BYTES);
        let withdrawn_name = withdrawn.name().clone();
        withdrawn.stall_every(1);
        let third = offer(&duo, &withdrawn)?;
        advance_until(&sim, BUDGET, Duration::from_millis(10), || {
            hashing.held_bytes(&from, &withdrawn_name) > 0
        })
        .await
        .map_err(|why| {
            format!(
                "{why}: the sink holds {} bytes",
                hashing.held_bytes(&from, &withdrawn_name)
            )
        })?;
        third.stop();
        advance_until(&sim, BUDGET, Duration::from_millis(10), || {
            hashing.outcome_count(&from, &withdrawn_name) == 1
        })
        .await
        .map_err(|why| {
            format!(
                "{why}: the sink was told {} times",
                hashing.outcome_count(&from, &withdrawn_name)
            )
        })?;
        if hashing.outcome(&from, &withdrawn_name) != Some(TransferOutcome::Unfinished) {
            return Err(format!(
                "the sink was told `{:?}` of a transfer the sending side stopped, not `unfinished`",
                hashing.outcome(&from, &withdrawn_name)
            ));
        }
        Ok(())
    })
}

/// A file the sink could not publish is `failed`, never `finished`.
pub(crate) fn a_failed_publish_is_a_failed_transfer() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        hashing.refuse_publish();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let from = duo.sender.fingerprint();
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let name = file.name().clone();
        let transfer = offer(&duo, &file)?;
        let state = drive_transfer(&sim, BUDGET, &transfer).await?;
        failed(state, TransferFailure::StoreFailed)?;
        if hashing.outcome(&from, &name) != Some(TransferOutcome::Matched) {
            return Err(format!(
                "the sink was told `{:?}` of a file whose bytes arrived, not `matched`",
                hashing.outcome(&from, &name)
            ));
        }
        if hashing.outcome_count(&from, &name) != 1 {
            return Err(format!(
                "the sink was told how the transfer ended {} times, not once",
                hashing.outcome_count(&from, &name)
            ));
        }
        let seen = incoming_state(&duo, &name)?;
        if seen
            != Some(TransferState::Failed {
                failure: TransferFailure::StoreFailed,
            })
        {
            return Err(format!(
                "the receiving machine reads `{seen:?}` of a file its sink could not publish, not \
                 `store failed`"
            ));
        }
        Ok(())
    })
}

/// The replaced transfer tells the sink `unfinished` exactly once.
pub(crate) fn a_waiting_transfer_replaced_by_another_offer_tells_the_sink() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let from = duo.sender.fingerprint();
        let file = Generated::new(FILE_NAME, LONG_BYTES);
        let name = file.name().clone();
        file.stall_every(1);
        let transfer = offer(&duo, &file)?;
        advance_until(&sim, BUDGET, Duration::from_millis(100), || {
            hashing.held_bytes(&from, &name) > 0
        })
        .await
        .map_err(|why| {
            format!(
                "{why}: the sink holds {} bytes and the transfer reads `{:?}`",
                hashing.held_bytes(&from, &name),
                transfer.state()
            )
        })?;
        sim.link().silence(duo.receiver.addr());
        if !duo.arriving.managed.connections.disconnect(&from) {
            return Err("the pair had no live connection to close".to_owned());
        }
        advance_until(&sim, BUDGET, Duration::from_secs(1), || {
            incoming_state(&duo, &name) == Ok(Some(TransferState::Waiting))
        })
        .await
        .map_err(|why| {
            format!(
                "{why}: the receiving machine reads `{:?}`",
                incoming_state(&duo, &name)
            )
        })?;
        if hashing.outcome_count(&from, &name) != 0 {
            return Err(format!(
                "the sink was told how a transfer still waiting for its pair ended: {} times",
                hashing.outcome_count(&from, &name)
            ));
        }
        transfer.stop();
        advance_until(&sim, BUDGET, Duration::from_secs(1), || {
            transfer.state() == TransferState::Stopped
        })
        .await
        .map_err(|why| format!("{why}: the transfer reads `{:?}`", transfer.state()))?;
        sim.link().resume(duo.receiver.addr());
        let mut offering = file.offering();
        let mut digest = *offering.digest.as_bytes();
        digest[0] ^= 0xff;
        offering.digest = Digest::from_slice(&digest).expect("a digest is 32 bytes");
        let second = transfer::send(
            duo.sending.transfers(),
            &duo.sending.managed.connections,
            &duo.sending.managed.endpoint,
            &duo.receiver.fingerprint(),
            offering,
        )
        .map_err(|error| error.to_string())?;
        failed(
            drive_transfer(&sim, BUDGET, &second).await?,
            TransferFailure::Conflict,
        )?;
        if hashing.outcome(&from, &name) != Some(TransferOutcome::Unfinished) {
            return Err(format!(
                "the sink was told `{:?}` of a transfer a fresh offer replaced, not `unfinished`",
                hashing.outcome(&from, &name)
            ));
        }
        if hashing.outcome_count(&from, &name) != 1 {
            return Err(format!(
                "the sink was told how a replaced transfer ended {} times, not once",
                hashing.outcome_count(&from, &name)
            ));
        }
        Ok(())
    })
}

/// The offset is stated only after the transfer is authorised.
pub(crate) fn the_receiver_states_its_offset_only_after_the_right() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let transfer = offer(&duo, &file)?;
        let state = drive_transfer(&sim, BUDGET, &transfer).await?;
        failed(state, TransferFailure::Refused { step: Step::Right })?;
        if hashing.held_asks() != 0 {
            return Err(format!(
                "the sink was asked what it holds {} times for a transfer that was refused",
                hashing.held_asks()
            ));
        }
        if hashing.writes() != 0 {
            return Err(format!(
                "the sink was written {} times for a transfer that was refused",
                hashing.writes()
            ));
        }
        Ok(())
    })
}

/// The decision is made once, when the transfer is authorised.
pub(crate) fn a_withdrawn_right_does_not_stop_a_running_transfer() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        hashing.stop_accepting();
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let transfer = offer(&duo, &file)?;
        advance_until(&sim, BUDGET, Duration::from_millis(100), || {
            matches!(transfer.state(), TransferState::Running { .. })
        })
        .await
        .map_err(|why| format!("{why}: the transfer reads `{:?}`", transfer.state()))?;
        duo.receiver
            .rights()?
            .withdraw(
                &pair(&duo.sender, &duo.assistant),
                Capability::PUT_FILES,
                person("the operator")?,
            )
            .map_err(|error| error.to_string())?;
        hashing.start_accepting();
        let state = drive_transfer(&sim, BUDGET, &transfer).await?;
        ended(state, TransferState::Finished { bytes: FILE_BYTES })?;
        let other = Generated::new("another-report.pdf", FILE_BYTES);
        let next = offer(&duo, &other)?;
        let state = drive_transfer(&sim, BUDGET, &next).await?;
        failed(state, TransferFailure::Refused { step: Step::Right })
    })
}

pub(crate) fn a_moved_machine_refuses_the_resume() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let file = Generated::new(FILE_NAME, LONG_BYTES);
        let name = file.name().clone();
        let from = duo.sender.fingerprint();
        hashing.accept_burst(1);
        let transfer = offer(&duo, &file)?;
        advance_until(&sim, BUDGET, Duration::from_millis(10), || {
            hashing.held_bytes(&from, &name) > 0
        })
        .await
        .map_err(|why| {
            format!(
                "{why}: the sink holds {} bytes and the transfer reads `{:?}`",
                hashing.held_bytes(&from, &name),
                transfer.state()
            )
        })?;
        if !duo
            .sending
            .managed
            .connections
            .disconnect(&duo.receiver.fingerprint())
        {
            return Err("the pair had no live connection to close".to_owned());
        }
        let moved = label("another-assistant")?;
        duo.receiver
            .rights()?
            .bind(
                &duo.sender.fingerprint(),
                binding("second-account", "second-instance", &moved)?,
            )
            .map_err(|error| error.to_string())?;
        duo.receiver
            .rights()?
            .grant(
                &pair(&duo.sender, &moved),
                Capability::PUT_FILES,
                person("the operator")?,
                None,
            )
            .map_err(|error| error.to_string())?;
        hashing.accept_burst(usize::MAX);
        let state = drive_transfer_in(&sim, BUDGET, Duration::from_secs(1), &transfer).await?;
        failed(state, TransferFailure::Refused { step: Step::Right })?;
        let refused = Some(TransferState::Failed {
            failure: TransferFailure::Refused { step: Step::Right },
        });
        let arriving = incoming_state(&duo, &name)?;
        if arriving != refused {
            return Err(format!(
                "the receiving machine reads `{arriving:?}` of a resume it refused, not a \
                 refused transfer"
            ));
        }
        let again = offer(&duo, &file)?;
        let state = drive_transfer_in(&sim, BUDGET, Duration::from_secs(1), &again).await?;
        ended(state, TransferState::Finished { bytes: LONG_BYTES })?;
        if hashing.held_bytes(&from, &name) != LONG_BYTES {
            return Err(format!(
                "the sink holds {} bytes of a {LONG_BYTES}-byte file after the refused name was \
                 offered again",
                hashing.held_bytes(&from, &name)
            ));
        }
        Ok(())
    })
}

/// The answer names the trust.
pub(crate) fn a_withdrawn_trust_ends_the_transfer() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        hashing.stop_accepting();
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let transfer = offer(&duo, &file)?;
        advance_until(&sim, BUDGET, Duration::from_millis(100), || {
            matches!(transfer.state(), TransferState::Running { .. })
        })
        .await
        .map_err(|why| format!("{why}: the transfer reads `{:?}`", transfer.state()))?;
        duo.sender
            .rights()?
            .withdraw_trust(&duo.receiver.fingerprint(), person("the operator")?)
            .map_err(|error| error.to_string())?;
        duo.sending
            .managed
            .connections
            .disconnect(&duo.receiver.fingerprint());
        let state = drive_transfer(&sim, BUDGET, &transfer).await?;
        failed(state, TransferFailure::TrustWithdrawn)
    })
}

/// Each side learns an answer, not an error.
pub(crate) fn a_product_stops_its_own_transfer() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let name = file.name().clone();
        file.stall_reads(usize::MAX);
        let transfer = offer(&duo, &file)?;
        advance_until(&sim, BUDGET, Duration::from_millis(100), || {
            matches!(
                incoming_state(&duo, &name),
                Ok(Some(TransferState::Running { .. }))
            )
        })
        .await
        .map_err(|why| {
            format!(
                "{why}: the receiving machine reads `{:?}`",
                incoming_state(&duo, &name)
            )
        })?;
        transfer.stop();
        advance_until(&sim, BUDGET, Duration::from_millis(100), || {
            incoming_state(&duo, &name) == Ok(Some(TransferState::Stopped))
        })
        .await
        .map_err(|why| {
            format!(
                "{why}: the receiving machine reads `{:?}`",
                incoming_state(&duo, &name)
            )
        })?;
        if transfer.state() != TransferState::Stopped {
            return Err(format!(
                "the sending side's own handle reads `{:?}`, not stopped",
                transfer.state()
            ));
        }
        let second = Generated::new("a-second-report.pdf", FILE_BYTES);
        let second_name = second.name().clone();
        hashing.stop_accepting();
        let transfer = offer(&duo, &second)?;
        advance_until(&sim, BUDGET, Duration::from_millis(100), || {
            matches!(transfer.state(), TransferState::Running { .. })
        })
        .await
        .map_err(|why| format!("{why}: the transfer reads `{:?}`", transfer.state()))?;
        if !duo
            .arriving
            .transfers()
            .stop_incoming(&duo.sender.fingerprint(), &second_name)
        {
            return Err("the receiving machine had no running transfer to stop".to_owned());
        }
        hashing.start_accepting();
        let state = drive_transfer(&sim, BUDGET, &transfer).await?;
        failed(state, TransferFailure::StoppedByReceiver)?;
        let third = Generated::new("a-third-report.pdf", FILE_BYTES);
        let third_name = third.name().clone();
        hashing.stop_accepting();
        let transfer = offer(&duo, &third)?;
        advance_until(&sim, BUDGET, Duration::from_millis(100), || {
            matches!(transfer.state(), TransferState::Running { .. })
        })
        .await
        .map_err(|why| format!("{why}: the transfer reads `{:?}`", transfer.state()))?;
        if !duo
            .arriving
            .transfers()
            .stop_incoming(&duo.sender.fingerprint(), &third_name)
        {
            return Err("the receiving machine had no running transfer to stop".to_owned());
        }
        let state = drive_transfer(&sim, BUDGET, &transfer).await?;
        failed(state, TransferFailure::StoppedByReceiver)?;
        hashing.start_accepting();
        let again = Generated::new(FILE_NAME, FILE_BYTES);
        let transfer = offer(&duo, &again)?;
        let state = drive_transfer(&sim, BUDGET, &transfer).await?;
        ended(state, TransferState::Finished { bytes: FILE_BYTES })
    })
}

/// A stop is final, even while the transport is not taking bytes.
pub(crate) fn a_stop_during_a_stalled_write_is_stopped() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let file = Generated::new(FILE_NAME, PAST_A_WINDOW);
        hashing.stop_accepting();
        let transfer = offer(&duo, &file)?;
        advance_until(&sim, BUDGET, Duration::from_millis(100), || {
            matches!(transfer.state(), TransferState::Running { .. })
        })
        .await
        .map_err(|why| format!("{why}: the transfer reads `{:?}`", transfer.state()))?;
        transfer.stop();
        ended(transfer.state(), TransferState::Stopped)?;
        let state = drive_transfer_in(
            &sim,
            TRANSFER_STALL + Duration::from_secs(30),
            Duration::from_secs(5),
            &transfer,
        )
        .await?;
        ended(state, TransferState::Stopped)?;
        ended(transfer.state(), TransferState::Stopped)?;
        if hashing.writes() != 0 {
            return Err(format!(
                "the sink was written {} times for a transfer whose product stopped it before a \
                 byte was stored",
                hashing.writes()
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_receiver_learns_the_senders_stop_while_its_sink_says_not_now() -> Result<(), String>
{
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let file = Generated::new(FILE_NAME, LONG_BYTES);
        let name = file.name().clone();
        let from = duo.sender.fingerprint();
        hashing.accept_burst(1);
        file.stall_every(1);
        let transfer = offer(&duo, &file)?;
        advance_until(&sim, BUDGET, Duration::from_millis(100), || {
            moved(&transfer) >= 2 * CHUNK
        })
        .await
        .map_err(|why| format!("{why}: the transfer reads `{:?}`", transfer.state()))?;
        file.stall_reads(usize::MAX);
        transfer.stop();
        ended(transfer.state(), TransferState::Stopped)?;
        advance_until(
            &sim,
            TRANSFER_STALL + Duration::from_secs(30),
            Duration::from_secs(5),
            || incoming_state(&duo, &name).is_ok_and(|state| state.is_some_and(|s| s.is_over())),
        )
        .await
        .map_err(|why| {
            format!(
                "{why}: the receiving machine reads `{:?}`",
                incoming_state(&duo, &name)
            )
        })?;
        let stored = hashing.held_bytes(&from, &name);
        if stored == 0 || stored >= LONG_BYTES {
            return Err(format!(
                "the sink holds {stored} bytes of a {LONG_BYTES}-byte transfer whose sink stopped \
                 taking bytes after its first write"
            ));
        }
        let arriving = incoming_state(&duo, &name)?;
        if arriving != Some(TransferState::Stopped) {
            return Err(format!(
                "the receiving machine reads `{arriving:?}` of a transfer the sending side \
                 stopped while its sink was answering \"not now\", not `stopped`"
            ));
        }
        Ok(())
    })
}

/// Refused here, before anything reaches the wire.
pub(crate) fn a_zero_length_file_and_an_empty_name_are_refused_locally() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let empty = Generated::new(FILE_NAME, 0);
        let refused = transfer::send(
            duo.sending.transfers(),
            &duo.sending.managed.connections,
            &duo.sending.managed.endpoint,
            &duo.receiver.fingerprint(),
            empty.offering(),
        );
        match refused {
            Err(TransferError::Empty) => {}
            Err(other) => {
                return Err(format!(
                    "a zero-length file was refused as `{other}`, not as empty"
                ));
            }
            Ok(_) => return Err("a zero-length file was offered".to_owned()),
        }
        let too_long = "a".repeat(mahbot_peers::internals::peer::MAX_LABEL_BYTES + 1);
        for name in ["", too_long.as_str()] {
            if TransferName::new(name).is_ok() {
                return Err(format!(
                    "a name of {} bytes was taken for a transfer's name",
                    name.len()
                ));
            }
        }
        if hashing.held_asks() != 0 || hashing.writes() != 0 {
            return Err(format!(
                "the receiving machine's sink was asked {} times and written {} times for a \
                 transfer refused before it was offered",
                hashing.held_asks(),
                hashing.writes()
            ));
        }
        if !duo
            .arriving
            .transfers()
            .incoming(&duo.sender.fingerprint())
            .is_empty()
        {
            return Err(
                "the receiving machine remembers a transfer that was never offered".to_owned(),
            );
        }
        Ok(())
    })
}

/// The offers are written by hand: the type cannot build one.
pub(crate) fn a_malformed_offer_is_answered_malformed() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let holding = Store::holding();
        let sink: Arc<dyn Sink> = holding.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let transfer = offer(&duo, &file)?;
        let state = drive_transfer(&sim, BUDGET, &transfer).await?;
        ended(state, TransferState::Finished { bytes: FILE_BYTES })?;
        let from = duo.sender.fingerprint();
        let name = file.name().clone();
        let writes = holding.writes();
        let held = holding.held_bytes(&from, &name);
        if held != FILE_BYTES {
            return Err(format!(
                "the sink holds {held} bytes of a {FILE_BYTES}-byte file"
            ));
        }
        let connection = wait_live(
            &sim,
            &duo.sending.managed.connections,
            &duo.receiver.fingerprint(),
        )
        .await?;
        let other = Generated::new(FILE_NAME, FILE_BYTES + 4096);
        let mut truncated = offer_fields(b"a-truncated-frame", FILE_BYTES, &file.digest());
        truncated.truncate(truncated.len() - 10);
        // Status 12 is `malformed`; status 6 is `conflict`.
        let offers: [(&str, Vec<u8>, u8); 9] = [
            (
                "an offer with an empty name",
                offer_fields(b"", FILE_BYTES, &file.digest()),
                12,
            ),
            (
                "an offer of no length",
                offer_fields(name.as_str().as_bytes(), 0, &file.digest()),
                12,
            ),
            (
                "an offer shorter than what the sink holds",
                offer_fields(name.as_str().as_bytes(), FILE_BYTES - 1, &file.digest()),
                12,
            ),
            (
                "an offer of other content under a held name",
                offer_fields(name.as_str().as_bytes(), FILE_BYTES + 4096, &other.digest()),
                6,
            ),
            ("an offer whose stream ends early", truncated, 12),
            (
                "an offer with a separator in its name",
                offer_fields(b"a/b", FILE_BYTES, &file.digest()),
                12,
            ),
            (
                "an offer with a drive designator in its name",
                offer_fields(b"C:file", FILE_BYTES, &file.digest()),
                12,
            ),
            (
                "an offer named `..`",
                offer_fields(b"..", FILE_BYTES, &file.digest()),
                12,
            ),
            (
                "an offer with a NUL in its name",
                offer_fields(b"a\0b", FILE_BYTES, &file.digest()),
                12,
            ),
        ];
        for (what, bytes, want) in offers {
            let answer =
                within(&sim, BUDGET, offer_frame(&connection, &bytes, ANSWER_BYTES)).await??;
            let fields = answer_fields(&answer)?;
            if fields.status != want {
                return Err(format!(
                    "{what} was answered with status {} rather than {want}",
                    fields.status
                ));
            }
        }
        if holding.writes() != writes {
            return Err(format!(
                "the sink was written {} times for offers it could not take, after {writes}",
                holding.writes()
            ));
        }
        if holding.held_bytes(&from, &name) != held {
            return Err(format!(
                "the sink holds {} bytes of `{name}` after offers it could not take, not \
                 the {held} it held",
                holding.held_bytes(&from, &name)
            ));
        }
        let shrunk = Generated::new(FILE_NAME, FILE_BYTES);
        let mut offering = shrunk.offering();
        offering.length = FILE_BYTES - 4096;
        let transfer = transfer::send(
            duo.sending.transfers(),
            &duo.sending.managed.connections,
            &duo.sending.managed.endpoint,
            &duo.receiver.fingerprint(),
            offering,
        )
        .map_err(|error| error.to_string())?;
        let state = drive_transfer(&sim, BUDGET, &transfer).await?;
        failed(state, TransferFailure::Malformed)
    })
}

pub(crate) fn an_unknown_answer_status_is_not_understood() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let raw = raw_pair(
            &sim,
            &beacon,
            vec![
                answer_frame(&field(0x01, &[200])),
                // Status 15 is a byte from a vocabulary this build cannot speak.
                answer_frame(&field(0x01, &[15])),
                answer_frame(&field(0x09, b"a body with no status field")),
            ],
        )
        .await?;
        let (receiver, managed, transfers) = (&raw.receiver, &raw.managed, &raw.transfers);
        for name in [
            "a-status-200.bin",
            "a-status-15.bin",
            "a-body-with-no-status.bin",
        ] {
            let file = Generated::new(name, FILE_BYTES);
            let transfer = transfer::send(
                transfers,
                &managed.connections,
                &managed.endpoint,
                &receiver.fingerprint(),
                file.offering(),
            )
            .map_err(|error| error.to_string())?;
            let state = drive_transfer(&sim, BUDGET, &transfer).await?;
            failed(state, TransferFailure::NotUnderstood)?;
        }
        Ok(())
    })
}

pub(crate) fn a_peer_that_answers_resume_and_resets_is_abandoned() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let mut body = Vec::new();
        body.extend_from_slice(&field(0x01, &[10]));
        body.extend_from_slice(&field(0x02, &0u64.to_be_bytes()));
        let raw = raw_pair(&sim, &beacon, vec![answer_frame(&body)]).await?;
        let (receiver, managed, transfers) = (&raw.receiver, &raw.managed, &raw.transfers);
        let file = Generated::new("a-thrown-away.bin", FILE_BYTES);
        let transfer = transfer::send(
            transfers,
            &managed.connections,
            &managed.endpoint,
            &receiver.fingerprint(),
            file.offering(),
        )
        .map_err(|error| error.to_string())?;
        let state = drive_transfer_in(
            &sim,
            TRANSFER_STALL + BUDGET,
            Duration::from_secs(1),
            &transfer,
        )
        .await?;
        failed(state, TransferFailure::NoProgress)?;
        let spent = sim.clock().elapsed();
        if spent < TRANSFER_STALL {
            return Err(format!(
                "the transfer was over after {spent:?}, before the {TRANSFER_STALL:?} bound that \
                 is the only thing it could have been ended by"
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_resume_past_the_end_is_not_understood() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let mut body = Vec::new();
        body.extend_from_slice(&field(0x01, &[10]));
        body.extend_from_slice(&field(0x02, &(FILE_BYTES + 1).to_be_bytes()));
        let raw = raw_pair(&sim, &beacon, vec![answer_frame(&body)]).await?;
        let (receiver, managed, transfers) = (&raw.receiver, &raw.managed, &raw.transfers);
        let file = Generated::new("a-past-the-end.bin", FILE_BYTES);
        let transfer = transfer::send(
            transfers,
            &managed.connections,
            &managed.endpoint,
            &receiver.fingerprint(),
            file.offering(),
        )
        .map_err(|error| error.to_string())?;
        let state = drive_transfer(&sim, BUDGET, &transfer).await?;
        failed(state, TransferFailure::NotUnderstood)
    })
}

/// Both ends of it are bounded.
pub(crate) fn a_throttle_from_the_wire_is_bounded() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        for (name, asked, want) in [
            ("a-year.bin", Some(u32::MAX), TRANSFER_THROTTLE_CAP),
            ("no-wait.bin", Some(0), MIN_THROTTLE_WAIT),
            ("unnamed-wait.bin", None, MIN_THROTTLE_WAIT),
        ] {
            let mut body = Vec::new();
            body.extend_from_slice(&field(0x01, &[5]));
            body.extend_from_slice(&field(0x04, &[2]));
            if let Some(asked) = asked {
                body.extend_from_slice(&field(0x03, &asked.to_be_bytes()));
            }
            let raw = raw_pair(&sim, &beacon, vec![answer_frame(&body)]).await?;
            let (receiver, managed, transfers) = (&raw.receiver, &raw.managed, &raw.transfers);
            let file = Generated::new(name, FILE_BYTES);
            let transfer = transfer::send(
                transfers,
                &managed.connections,
                &managed.endpoint,
                &receiver.fingerprint(),
                file.offering(),
            )
            .map_err(|error| error.to_string())?;
            advance_until(&sim, BUDGET, Duration::from_millis(100), || {
                matches!(transfer.state(), TransferState::Throttled { .. })
            })
            .await
            .map_err(|why| format!("{why}: the transfer reads `{:?}`", transfer.state()))?;
            let TransferState::Throttled { retry_after } = transfer.state() else {
                return Err("the transfer stopped being throttled as it was read".to_owned());
            };
            if retry_after != want {
                return Err(format!(
                    "a peer that named {asked:?} seconds of throttle was waited on for \
                     {retry_after:?}, not {want:?}"
                ));
            }
            transfer.stop();
        }
        Ok(())
    })
}

/// Ends with the limit, not as a pair that never came back.
pub(crate) fn a_peer_that_keeps_throttling_ends_the_transfer() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let asked = u32::try_from(TRANSFER_THROTTLE_CAP.as_secs())
            .expect("a throttle cap is far below four billion seconds");
        let throttle = answer_frame(
            &[
                field(0x01, &[5]),
                field(0x04, &[2]),
                field(0x03, &asked.to_be_bytes()),
            ]
            .concat(),
        );
        let lost = SILENT_OFFERS as usize;
        let raw = raw_pair_with(&sim, &beacon, |receiver| {
            raw_throttling_receiver(receiver, throttle, lost)
        })
        .await?;
        let (receiver, managed, transfers) = (&raw.receiver, &raw.managed, &raw.transfers);
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let transfer = transfer::send(
            transfers,
            &managed.connections,
            &managed.endpoint,
            &receiver.fingerprint(),
            file.offering(),
        )
        .map_err(|error| error.to_string())?;
        let start = sim.clock().elapsed();
        let state = drive_transfer_in(
            &sim,
            TRANSFER_WAIT + BUDGET,
            Duration::from_secs(1),
            &transfer,
        )
        .await?;
        let spent = sim.clock().elapsed() - start;
        failed(
            state,
            TransferFailure::Limit {
                which: TransferLimit::Starts,
                retry_after: Some(TRANSFER_THROTTLE_CAP),
            },
        )?;
        if spent < TRANSFER_WAIT {
            return Err(format!(
                "a peer that throttled for {spent:?} ended the transfer, which is not the \
                 {TRANSFER_WAIT:?} the wait bound allows"
            ));
        }
        Ok(())
    })
}

/// Reported as the limit it met, never as a pair that was not there.
pub(crate) fn a_bound_pair_with_no_room_is_the_limit_it_met() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let asked = u32::try_from(TRANSFER_THROTTLE_CAP.as_secs())
            .expect("a throttle cap is far below four billion seconds");
        let throttle = answer_frame(
            &[
                field(0x01, &[5]),
                field(0x04, &[2]),
                field(0x03, &asked.to_be_bytes()),
            ]
            .concat(),
        );
        let raw = raw_pair(&sim, &beacon, vec![throttle]).await?;
        let (receiver, managed, transfers) = (&raw.receiver, &raw.managed, &raw.transfers);
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let transfer = transfer::send(
            transfers,
            &managed.connections,
            &managed.endpoint,
            &receiver.fingerprint(),
            file.offering(),
        )
        .map_err(|error| error.to_string())?;
        let state = drive_transfer_in(
            &sim,
            TRANSFER_WAIT + BUDGET,
            Duration::from_secs(1),
            &transfer,
        )
        .await?;
        failed(
            state,
            TransferFailure::Limit {
                which: TransferLimit::Starts,
                retry_after: Some(TRANSFER_THROTTLE_CAP),
            },
        )
    })
}

/// A connection that comes back gives the transfer no fresh budget.
pub(crate) fn a_pair_that_comes_back_and_moves_nothing_spends_the_wait() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let raw = raw_pair(&sim, &beacon, Vec::new()).await?;
        let (receiver, managed, transfers) = (&raw.receiver, &raw.managed, &raw.transfers);
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let transfer = transfer::send(
            transfers,
            &managed.connections,
            &managed.endpoint,
            &receiver.fingerprint(),
            file.offering(),
        )
        .map_err(|error| error.to_string())?;
        let start = sim.clock().elapsed();
        sim.link().silence(receiver.addr());
        if !managed.connections.disconnect(&receiver.fingerprint()) {
            return Err("the pair had no live connection to close".to_owned());
        }
        advance_until(&sim, BUDGET, Duration::from_millis(100), || {
            transfer.state() == TransferState::Waiting
        })
        .await
        .map_err(|why| format!("{why}: the transfer reads `{:?}`", transfer.state()))?;
        sim.clock().advance(TRANSFER_WAIT / 2).await;
        sim.link().resume(receiver.addr());
        let carried = sim.link().delivered();
        let spent = sim.clock().elapsed() - start;
        let left = TRANSFER_WAIT.saturating_sub(spent) + BUDGET;
        let state = drive_transfer_in(&sim, left, Duration::from_secs(1), &transfer)
            .await
            .map_err(|why| {
                format!(
                    "{why}: the pair came back after {spent:?}, most of the wait bound, and gave \
                     the transfer a fresh budget instead of the rest of the one it had spent"
                )
            })?;
        failed(state, TransferFailure::NoPair)?;
        if sim.link().delivered() == carried {
            return Err(
                "no datagram reached the pair after it came back, so the wait was spent by a \
                 link that stayed quiet rather than by a live connection answering nothing"
                    .to_owned(),
            );
        }
        Ok(())
    })
}

/// The store's failure, not the peer's source.
pub(crate) fn a_clean_stream_end_at_a_slow_sink_is_a_store_failure() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let name = file.name().clone();
        let from = duo.sender.fingerprint();
        hashing.fill_short_of(FILE_BYTES, 1);
        let transfer = offer(&duo, &file)?;
        let state = drive_transfer_in(
            &sim,
            TRANSFER_STALL + Duration::from_secs(120),
            Duration::from_secs(1),
            &transfer,
        )
        .await?;
        failed(state, TransferFailure::StoreFailed)?;
        let held = hashing.held_bytes(&from, &name);
        if held == 0 || held >= FILE_BYTES {
            return Err(format!(
                "the sink holds {held} bytes of a {FILE_BYTES}-byte file it could not finish"
            ));
        }
        let arriving = incoming_state(&duo, &name)?;
        if arriving
            != Some(TransferState::Failed {
                failure: TransferFailure::StoreFailed,
            })
        {
            return Err(format!(
                "the receiving machine reads `{arriving:?}` of a transfer its own sink could not \
                 take"
            ));
        }
        Ok(())
    })
}

/// Refused at the floor, whatever the peer's own rows say.
pub(crate) fn a_peer_with_no_sink_is_refused_at_the_floor() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let duo = duo(&sim, &beacon, Files::sending(), Files::sending()).await?;
        allow_files(&duo)?;
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let transfer = offer(&duo, &file)?;
        let state = drive_transfer(&sim, BUDGET, &transfer).await?;
        failed(state, TransferFailure::Refused { step: Step::Floor })?;
        let recorded = refusals(&duo.receiver)?;
        if recorded != 1 {
            return Err(format!(
                "the log holds {recorded} refusals for one offer a product with no sink refused"
            ));
        }
        let entries = duo
            .receiver
            .audit()?
            .entries()
            .map_err(|error| error.to_string())?;
        let at_the_floor = entries
            .iter()
            .filter(|entry| {
                matches!(
                    &entry.act,
                    Act::Refused {
                        capability,
                        refusal,
                        ..
                    } if *capability == Capability::PUT_FILES && refusal_step(refusal) == Step::Floor
                )
            })
            .count();
        if at_the_floor != 1 {
            return Err(format!(
                "the log holds {at_the_floor} refusals of `put files on me` at the floor for one \
                 offer a product with no sink refused"
            ));
        }
        duo.receiver
            .rights()?
            .withdraw(
                &pair(&duo.sender, &duo.assistant),
                Capability::PUT_FILES,
                person("the operator")?,
            )
            .map_err(|error| error.to_string())?;
        let second = Generated::new("a-file-with-no-right.bin", FILE_BYTES);
        let transfer = offer(&duo, &second)?;
        let state = drive_transfer(&sim, BUDGET, &transfer).await?;
        failed(state, TransferFailure::Refused { step: Step::Floor })?;
        let after = refusals(&duo.receiver)?;
        if after != recorded + 1 {
            return Err(format!(
                "the log holds {after} refusals after one floor refusal and one for a row this \
                 machine cannot serve"
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_source_that_ends_early_is_its_own_answer() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        file.end_after(FILE_BYTES / 2);
        let transfer = offer(&duo, &file)?;
        let state = drive_transfer(&sim, BUDGET, &transfer).await?;
        failed(state, TransferFailure::SourceUnreadable)?;
        let failing = Generated::new("a-failing-report.pdf", FILE_BYTES);
        failing.fail_at(FILE_BYTES / 2);
        let transfer = offer(&duo, &failing)?;
        let state = drive_transfer(&sim, BUDGET, &transfer).await?;
        failed(state, TransferFailure::SourceUnreadable)
    })
}

/// Flow control stops the sender, not the pair.
pub(crate) fn a_slow_sink_slows_the_sender() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        hashing.stop_accepting();
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let transfer = offer(&duo, &file)?;
        advance_until(&sim, BUDGET, Duration::from_millis(100), || {
            matches!(transfer.state(), TransferState::Running { .. })
        })
        .await
        .map_err(|why| format!("{why}: the transfer reads `{:?}`", transfer.state()))?;
        let stopped = transfer.state();
        sim.clock().advance(Duration::from_secs(2)).await;
        if transfer.state() != stopped {
            return Err(format!(
                "the sender moved from `{stopped:?}` to `{:?}` while the sink took nothing",
                transfer.state()
            ));
        }
        if !matches!(stopped, TransferState::Running { .. }) {
            return Err(format!(
                "the transfer reads `{stopped:?}` with its sink blocked, not running"
            ));
        }
        messages::send(
            &duo.sending.messages,
            &duo.receiver.fingerprint(),
            b"a word beside the file",
        )
        .map_err(|error| error.to_string())?;
        let delivered = wait_for(&sim, &duo.arriving.collected, 1, BUDGET).await?;
        let first = delivered
            .first()
            .ok_or("no message arrived beside the file")?;
        if first.body != b"a word beside the file" {
            return Err("the message beside the file was not the one sent".to_owned());
        }
        hashing.start_accepting();
        let state = drive_transfer(&sim, BUDGET, &transfer).await?;
        ended(state, TransferState::Finished { bytes: FILE_BYTES })
    })
}

pub(crate) fn a_transfer_that_makes_progress_is_never_abandoned() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let from = duo.sender.fingerprint();
        let length = 2 * 1024 * 1024;
        let file = Generated::new(FILE_NAME, length);
        let name = file.name().clone();
        file.stall_every(2);
        let transfer = offer(&duo, &file)?;
        let mut watched = Duration::ZERO;
        while watched < TRANSFER_STALL + Duration::from_secs(5) {
            sim.clock().advance(Duration::from_secs(1)).await;
            watched += Duration::from_secs(1);
            if let Some(TransferState::Failed { failure }) = incoming_state(&duo, &name)? {
                return Err(format!(
                    "the receiving machine reported `{failure}` while its sink was still \
                     storing the file"
                ));
            }
        }
        let state = drive_transfer_in(&sim, BUDGET * 3, Duration::from_secs(1), &transfer).await?;
        let spent = sim.clock().elapsed();
        ended(state, TransferState::Finished { bytes: length })?;
        if spent <= TRANSFER_STALL {
            return Err(format!(
                "the transfer was over after {spent:?} of virtual time, which is not past the \
                 {TRANSFER_STALL:?} the case has to cross"
            ));
        }
        if hashing.held_bytes(&from, &name) != length {
            return Err(format!(
                "the sink holds {} bytes of a two-mebibyte file",
                hashing.held_bytes(&from, &name)
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_slow_sink_never_makes_the_sender_abandon_the_file() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let from = duo.sender.fingerprint();
        let file = Generated::new(FILE_NAME, PAST_A_WINDOW);
        let name = file.name().clone();
        hashing.slow(10);
        let transfer = offer(&duo, &file)?;
        let state = drive_transfer_in(
            &sim,
            Duration::from_secs(1800),
            Duration::from_secs(1),
            &transfer,
        )
        .await?;
        let spent = sim.clock().elapsed();
        ended(
            state,
            TransferState::Finished {
                bytes: PAST_A_WINDOW,
            },
        )?;
        if spent <= TRANSFER_STALL + Duration::from_secs(1) {
            return Err(format!(
                "the transfer was over after {spent:?} of virtual time, which is not past the \
                 stall bound and the poll past it the sender's verdict wait has to cross"
            ));
        }
        let arriving = incoming_state(&duo, &name)?;
        let finished = Some(TransferState::Finished {
            bytes: PAST_A_WINDOW,
        });
        if arriving != finished {
            return Err(format!(
                "the receiving machine reads `{arriving:?}` of a file it stored whole"
            ));
        }
        if hashing.held_bytes(&from, &name) != PAST_A_WINDOW {
            return Err(format!(
                "the sink holds {} bytes of a {PAST_A_WINDOW}-byte file",
                hashing.held_bytes(&from, &name)
            ));
        }
        let assembled = hashing
            .assembled(&from, &name)
            .ok_or("the sink assembled nothing")?;
        if assembled != file.digest() {
            return Err(format!(
                "the sink assembled {assembled} but the source offered {}",
                file.digest()
            ));
        }
        Ok(())
    })
}

pub(crate) fn the_transfer_state_is_visible() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let file = Generated::new(FILE_NAME, LONG_BYTES);
        let name = file.name().clone();
        let transfer = offer(&duo, &file)?;
        if transfer.state() != TransferState::Waiting {
            return Err(format!(
                "a transfer that was just offered reads `{:?}`, not waiting",
                transfer.state()
            ));
        }
        let mut seen_running = false;
        let mut seen_incoming = false;
        advance_until(&sim, BUDGET, Duration::from_millis(10), || {
            let state = transfer.state();
            if matches!(state, TransferState::Running { .. }) {
                seen_running = true;
                if matches!(
                    incoming_state(&duo, &name),
                    Ok(Some(TransferState::Running { .. }))
                ) {
                    seen_incoming = true;
                }
            }
            state.is_over()
        })
        .await
        .map_err(|why| format!("{why}: the transfer reads `{:?}`", transfer.state()))?;
        ended(
            transfer.state(),
            TransferState::Finished { bytes: LONG_BYTES },
        )?;
        if !seen_running {
            return Err("the handle never showed the transfer running".to_owned());
        }
        if !seen_incoming {
            return Err(
                "the receiving machine never showed the transfer running while the sender did"
                    .to_owned(),
            );
        }
        Ok(())
    })
}

/// An offer frame is never handed to the machine's own code.
pub(crate) fn a_transfer_frame_is_not_an_action() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let connection = wait_live(
            &sim,
            &duo.sending.managed.connections,
            &duo.receiver.fingerprint(),
        )
        .await?;
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let bytes = offer_bytes(file.name(), FILE_BYTES, &file.digest());
        let answer = within(&sim, BUDGET, offer_frame(&connection, &bytes, ANSWER_BYTES)).await??;
        if !answer.starts_with(b"mahbot-peer-transfer-answer") {
            return Err(format!(
                "an offer of {} bytes was answered with {} bytes that are not a transfer's",
                bytes.len(),
                answer.len()
            ));
        }
        if duo.arriving.executions.count() != 0 {
            return Err(format!(
                "the receiving machine's own code was handed {} actions for a transfer frame",
                duo.arriving.executions.count()
            ));
        }
        Ok(())
    })
}

/// The plan is set before the first datagram.
pub(crate) fn a_hundred_mebibytes_arrive_within_thirty_round_trips() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        sim.link()
            .set_plan(FaultPlan::Latency(Duration::from_millis(5)));
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        wait_live(
            &sim,
            &duo.arriving.managed.connections,
            &duo.sender.fingerprint(),
        )
        .await?;
        let file = Generated::new(FILE_NAME, HUNDRED_MEBIBYTES);
        let name = file.name().clone();
        let from = duo.sender.fingerprint();
        let transfer = offer(&duo, &file)?;
        let state = drive_in(&sim, BUDGET, RTT, &transfer).await?;
        ended(
            state,
            TransferState::Finished {
                bytes: HUNDRED_MEBIBYTES,
            },
        )?;
        let assembled = hashing
            .assembled(&from, &name)
            .ok_or("the sink assembled nothing")?;
        if assembled != file.digest() {
            return Err(format!(
                "the sink assembled {assembled} but the source offered {}",
                file.digest()
            ));
        }
        if hashing.held_bytes(&from, &name) != HUNDRED_MEBIBYTES {
            return Err(format!(
                "the sink holds {} bytes of a {HUNDRED_MEBIBYTES}-byte file",
                hashing.held_bytes(&from, &name)
            ));
        }
        let trips = sim.link().round_trips(0, RTT);
        if trips > ROUND_TRIPS {
            return Err(format!(
                "a hundred mebibytes took {trips} round trips of a {RTT:?} link, more than the \
                 {ROUND_TRIPS} the case allows"
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_file_beyond_every_window_arrives_in_one_transfer() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        sim.link().record_trace(false);
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let file = Generated::new(FILE_NAME, ONE_GO_BYTES);
        let name = file.name().clone();
        let from = duo.sender.fingerprint();
        let transfer = offer(&duo, &file)?;
        let state = drive_in(&sim, BUDGET, STEP, &transfer).await?;
        ended(
            state,
            TransferState::Finished {
                bytes: ONE_GO_BYTES,
            },
        )?;
        let assembled = hashing
            .assembled(&from, &name)
            .ok_or("the sink assembled nothing")?;
        if assembled != file.digest() {
            return Err(format!(
                "the sink assembled {assembled} but the source offered {}",
                file.digest()
            ));
        }
        if hashing.held_bytes(&from, &name) != ONE_GO_BYTES {
            return Err(format!(
                "the sink holds {} bytes of a {ONE_GO_BYTES}-byte file",
                hashing.held_bytes(&from, &name)
            ));
        }
        let writes = u64::try_from(hashing.writes()).expect("a write count is far below a u64");
        if writes < ONE_GO_BYTES / CHUNK {
            return Err(format!(
                "the sink took {writes} writes, fewer than the {} a {ONE_GO_BYTES}-byte file in \
                 {CHUNK}-byte chunks is",
                ONE_GO_BYTES / CHUNK
            ));
        }
        if !sim.link().trace().is_empty() {
            return Err(format!(
                "the trace recorded {} datagrams of a transfer the case asked it to keep out of \
                 the trace",
                sim.link().trace().len()
            ));
        }
        if sim.link().delivered() == 0 {
            return Err(format!(
                "the link delivered nothing for a {ONE_GO_BYTES}-byte file that arrived"
            ));
        }
        Ok(())
    })
}

pub(crate) fn the_transport_bounds_what_a_peer_can_buffer() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (client, server) = sim.trusting_pair().map_err(io_error)?;
        let (accepting, _first) = accept_raw(&server)?;
        let connection = raw_connection(&sim, &client, &server).await?;
        let mut streams = Vec::new();
        // One more stream than the connection window holds, so the last one cannot take a byte
        // until the others drain; filling 8192 streams would measure the same bound far slower.
        let fill_streams = (MAX_BUFFERED_BYTES / MAX_STREAM_BYTES) + 1;
        for _ in 0..fill_streams {
            let opened = within(&sim, BUDGET, connection.open_bi())
                .await?
                .map_err(|error| error.to_string())?;
            streams.push(opened);
        }
        let chunk = vec![0x5a; TRANSFER_CHUNK];
        let mut most = 0u64;
        let mut total = 0u64;
        for (mut send, _recv) in streams {
            let accepted = fill(&sim, &mut send, &chunk).await;
            most = most.max(accepted);
            total = total.saturating_add(accepted);
        }
        let stream_bound =
            u64::try_from(MAX_STREAM_BYTES).expect("eight mebibytes fit a u64") + STREAM_SLACK;
        if most > stream_bound {
            return Err(format!(
                "one stream took {most} bytes, more than the {MAX_STREAM_BYTES} its window \
                 advertises and the {STREAM_SLACK} of slack the case allows"
            ));
        }
        let connection_bound = u64::try_from(MAX_BUFFERED_BYTES)
            .expect("the connection window fits a u64")
            + CONNECTION_SLACK;
        if total > connection_bound {
            return Err(format!(
                "the streams took {total} bytes together, more than the {MAX_BUFFERED_BYTES} the \
                 connection's window advertises and the {CONNECTION_SLACK} of slack the case \
                 allows"
            ));
        }
        if most == 0 {
            return Err("no stream took a byte: the case measured nothing".to_owned());
        }
        accepting.abort();
        Ok(())
    })
}

pub(crate) fn the_peer_connection_advertises_only_what_it_serves() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (client, server) = sim.trusting_pair().map_err(io_error)?;
        let (accepting, handoff) = accept_raw(&server)?;
        let connection = raw_connection(&sim, &client, &server).await?;
        if let Some(size) = connection.max_datagram_size() {
            return Err(format!(
                "the pair's connection advertises a {size}-byte datagram it never reads"
            ));
        }
        if within(&sim, BLOCKED, connection.open_uni()).await.is_ok() {
            return Err(
                "the pair's connection opened a unidirectional stream it never reads".to_owned(),
            );
        }
        let live = accepted(&sim, &handoff).await?;
        within(&sim, BUDGET, round_trip(&connection, &live)).await??;
        accepting.abort();
        Ok(())
    })
}

/// Both sides count the same ceiling.
pub(crate) fn a_transfer_beyond_the_running_limit_is_refused() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        hashing.stop_accepting();
        let held: Vec<Arc<Generated>> = (0..3)
            .map(|index| Generated::new(&format!("held-{index}.bin"), FILE_BYTES))
            .collect();
        let mut offered = Vec::new();
        for file in &held {
            offered.push(offer(&duo, file)?);
        }
        advance_until(&sim, BUDGET, Duration::from_millis(10), || {
            duo.arriving
                .transfers()
                .incoming(&duo.sender.fingerprint())
                .len()
                >= held.len()
        })
        .await
        .map_err(|why| {
            format!("{why}: the receiving machine did not authorise every held transfer")
        })?;
        if offered.iter().any(|transfer| transfer.state().is_over()) {
            return Err("a held transfer ended while the others were authorised".to_owned());
        }

        let sender_sim = Sim::new().map_err(io_error)?;
        let sender_beacon = TestBeacon::start(&sender_sim).map_err(io_error)?;
        let waiting = wired_pair(
            &sender_sim,
            &sender_beacon,
            Files::sending(),
            Files::taking(Store::hashing()),
        )?;
        let peer = waiting.receiver.fingerprint();
        let transfers = waiting.sending.transfers();
        let one = Generated::new("cap.bin", FILE_BYTES);
        let offering = |name: &str| Offering {
            name: TransferName::new(name).expect("the rig's transfer name is a name"),
            length: FILE_BYTES,
            digest: one.digest(),
            source: Arc::clone(&one) as Arc<dyn Source>,
        };
        let names = (0..MAX_RUNNING_TRANSFERS)
            .map(|index| {
                TransferName::new(&format!("held-{index}.bin")).map_err(|error| error.to_string())
            })
            .collect::<Result<Vec<_>, _>>()?;
        transfer::seed_outgoing(transfers, peer, names);
        if transfer::send(
            transfers,
            &waiting.sending.managed.connections,
            &waiting.sending.managed.endpoint,
            &peer,
            offering("held-0.bin"),
        )
        .is_err()
        {
            return Err("an offer of a running name was refused locally at the ceiling".to_owned());
        }
        match transfer::send(
            transfers,
            &waiting.sending.managed.connections,
            &waiting.sending.managed.endpoint,
            &peer,
            offering("one-too-many.bin"),
        ) {
            Err(TransferError::Limit { peer: named }) if named == peer => {}
            other => {
                return Err(format!(
                    "a transfer past the {MAX_RUNNING_TRANSFERS} ceiling was answered \
                     `{other:?}`, not a limit"
                ));
            }
        }
        let bound = pair(&duo.sender, &duo.assistant);
        let right = duo
            .receiver
            .rights()?
            .grant(&bound, Capability::PUT_FILES, person("the operator")?, None)
            .map_err(|error| error.to_string())?;
        for index in 0..MAX_RUNNING_TRANSFERS {
            let name = TransferName::new(&format!("seeded-{index}.bin"))
                .map_err(|error| error.to_string())?;
            transfer::seed_running(
                duo.arriving.transfers(),
                duo.sender.fingerprint(),
                name,
                &bound,
                &right,
                FILE_BYTES,
                one.digest(),
                NOW,
            );
        }
        let extra = Generated::new("receiver-cap.bin", FILE_BYTES);
        let refused = offer(&duo, &extra)?;
        let state = drive_transfer_in(&sim, BUDGET, Duration::from_millis(10), &refused).await?;
        failed(
            state,
            TransferFailure::Limit {
                which: TransferLimit::Transfers,
                retry_after: None,
            },
        )?;
        Ok(())
    })
}

struct ResumableSink {
    inner: Arc<Store>,
    resume: TransferName,
}

impl Sink for ResumableSink {
    fn held(&self, peer: &Fingerprint, name: &TransferName, length: u64) -> Held {
        if name == &self.resume {
            self.inner.held(peer, name, length)
        } else {
            Held {
                bytes: 0,
                toward: None,
                taken: true,
                full: false,
            }
        }
    }

    fn write(
        &self,
        peer: &Fingerprint,
        name: &TransferName,
        toward: &Digest,
        offset: u64,
        bytes: &[u8],
    ) -> Stored {
        self.inner.write(peer, name, toward, offset, bytes)
    }

    fn assembled(&self, peer: &Fingerprint, name: &TransferName) -> Option<Digest> {
        self.inner.assembled(peer, name)
    }

    fn ended(&self, peer: &Fingerprint, name: &TransferName, outcome: TransferOutcome) -> Settled {
        self.inner.ended(peer, name, outcome)
    }
}

struct TakenSink;

impl Sink for TakenSink {
    fn held(&self, _peer: &Fingerprint, _name: &TransferName, _length: u64) -> Held {
        Held {
            bytes: 0,
            toward: None,
            taken: true,
            full: false,
        }
    }

    fn write(
        &self,
        _peer: &Fingerprint,
        _name: &TransferName,
        _toward: &Digest,
        _offset: u64,
        _bytes: &[u8],
    ) -> Stored {
        Stored::Refused
    }

    fn assembled(&self, _peer: &Fingerprint, _name: &TransferName) -> Option<Digest> {
        None
    }

    fn ended(
        &self,
        _peer: &Fingerprint,
        _name: &TransferName,
        _outcome: TransferOutcome,
    ) -> Settled {
        Settled::Done
    }
}

/// So a peer cannot fill the log with refusals.
pub(crate) fn the_start_limit_is_checked_before_the_decision() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let sink: Arc<dyn Sink> = Arc::new(TakenSink);
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let connection = wait_live(
            &sim,
            &duo.sending.managed.connections,
            &duo.receiver.fingerprint(),
        )
        .await?;
        let before = audit_len(&duo.receiver)?;
        let template = Generated::new("a-taken-0.bin", FILE_BYTES);
        let digest = template.digest();
        transfer::seed_starts(
            duo.arriving.transfers(),
            &duo.sender.fingerprint(),
            NOW.plus(sim.clock().elapsed()),
        );
        let beyond = TransferName::new("a-taken-beyond.bin").map_err(|error| error.to_string())?;
        let bytes = offer_bytes(&beyond, FILE_BYTES, &digest);
        let answer = within(&sim, BUDGET, offer_frame(&connection, &bytes, ANSWER_BYTES)).await??;
        let fields = answer_fields(&answer)?;
        if fields.status != 5 || fields.which != Some(2) {
            return Err(format!(
                "an offer past the start limit was answered with status {} and limit {:?}, not \
                 the start limit",
                fields.status, fields.which
            ));
        }
        let retry = fields
            .retry_after
            .ok_or("the start limit named no wait at all")?;
        if Duration::from_secs(u64::from(retry)) > TRANSFER_START_WINDOW {
            return Err(format!(
                "the start limit asked for {retry} seconds, longer than the \
                 {TRANSFER_START_WINDOW:?} window"
            ));
        }
        if audit_len(&duo.receiver)? != before {
            return Err("the offers inside or past the start limit wrote an audit row".to_owned());
        }
        Ok(())
    })
}

fn audit_len(machine: &Machine) -> Result<usize, String> {
    Ok(machine
        .audit()?
        .entries()
        .map_err(|error| error.to_string())?
        .len())
}

pub(crate) fn a_resume_does_not_count_against_the_start_limit() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let holding = Store::holding();
        let file = Generated::new("a-resumed-sixth.bin", LONG_BYTES);
        let name = file.name().clone();
        let sink: Arc<dyn Sink> = Arc::new(ResumableSink {
            inner: Arc::clone(&holding),
            resume: name.clone(),
        });
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        let from = duo.sender.fingerprint();
        allow_files(&duo)?;
        holding.accept_burst(1);
        let transfer = offer(&duo, &file)?;
        advance_until(&sim, BUDGET, Duration::from_millis(10), || {
            holding.held_bytes(&from, &name) > 0
        })
        .await
        .map_err(|why| {
            format!(
                "{why}: the sink holds {} bytes and the transfer reads `{:?}`",
                holding.held_bytes(&from, &name),
                transfer.state()
            )
        })?;
        let connection = wait_live(
            &sim,
            &duo.sending.managed.connections,
            &duo.receiver.fingerprint(),
        )
        .await?;
        let refusals_before = refusals(&duo.receiver)?;
        transfer::seed_starts(
            duo.arriving.transfers(),
            &duo.sender.fingerprint(),
            NOW.plus(sim.clock().elapsed()),
        );
        let filler = Generated::new("filler.bin", FILE_BYTES);
        let probe =
            TransferName::new("start-limit-probe.bin").map_err(|error| error.to_string())?;
        let bytes = offer_bytes(&probe, FILE_BYTES, &filler.digest());
        let answer = within(&sim, BUDGET, offer_frame(&connection, &bytes, ANSWER_BYTES)).await??;
        let fields = answer_fields(&answer)?;
        if fields.status != 5 || fields.which != Some(2) {
            return Err(format!(
                "a new offer with the start window full was answered with status {} and limit \
                 {:?}, not the start limit",
                fields.status, fields.which
            ));
        }
        if !duo
            .sending
            .managed
            .connections
            .disconnect(&duo.receiver.fingerprint())
        {
            return Err("the pair had no live connection to close".to_owned());
        }
        advance_until(&sim, BUDGET, Duration::from_millis(100), || {
            transfer.state() == TransferState::Waiting
        })
        .await
        .map_err(|why| format!("{why}: the transfer reads `{:?}`", transfer.state()))?;
        holding.accept_burst(usize::MAX);
        let state = drive_transfer_in(&sim, BUDGET, Duration::from_secs(1), &transfer).await?;
        ended(state, TransferState::Finished { bytes: LONG_BYTES })?;
        if refusals(&duo.receiver)? != refusals_before {
            return Err("a resume wrote a refusal row".to_owned());
        }
        Ok(())
    })
}

fn place_bytes(received: &Received) -> Result<u64, String> {
    let mut total = 0u64;
    for entry in
        fs::read_dir(received.dir().join(UNFINISHED_DIR)).map_err(|error| error.to_string())?
    {
        let entry = entry.map_err(|error| error.to_string())?;
        let length = fs::metadata(entry.path())
            .map_err(|error| error.to_string())?
            .len();
        total = total.saturating_add(length);
    }
    Ok(total)
}

struct PartialSink {
    digest: Digest,
}

impl Sink for PartialSink {
    fn held(&self, _peer: &Fingerprint, _name: &TransferName, _length: u64) -> Held {
        Held {
            bytes: 1,
            toward: Some(self.digest),
            taken: false,
            full: false,
        }
    }

    fn write(
        &self,
        _peer: &Fingerprint,
        _name: &TransferName,
        _toward: &Digest,
        _offset: u64,
        _bytes: &[u8],
    ) -> Stored {
        Stored::Refused
    }

    fn assembled(&self, _peer: &Fingerprint, _name: &TransferName) -> Option<Digest> {
        None
    }

    fn ended(
        &self,
        _peer: &Fingerprint,
        _name: &TransferName,
        _outcome: TransferOutcome,
    ) -> Settled {
        Settled::Done
    }
}

/// A resume spends no start but has a rate of its own.
pub(crate) fn a_resume_is_rate_limited() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let file = Generated::new("a-resumed-loop.bin", LONG_BYTES);
        let digest = file.digest();
        let sink: Arc<dyn Sink> = Arc::new(PartialSink { digest });
        let rate_duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        let from = rate_duo.sender.fingerprint();
        let peer = rate_duo.receiver.fingerprint();
        let bound = pair(&rate_duo.sender, &rate_duo.assistant);
        let right = rate_duo
            .receiver
            .rights()?
            .grant(&bound, Capability::PUT_FILES, person("the operator")?, None)
            .map_err(|error| error.to_string())?;
        let connection = wait_live(&sim, &rate_duo.sending.managed.connections, &peer).await?;
        let names = (0..2)
            .map(|index| {
                TransferName::new(&format!("resume-{index}.bin")).map_err(|error| error.to_string())
            })
            .collect::<Result<Vec<_>, _>>()?;
        for name in &names {
            transfer::seed_running(
                rate_duo.arriving.transfers(),
                from,
                name.clone(),
                &bound,
                &right,
                LONG_BYTES,
                digest,
                NOW,
            );
        }
        transfer::seed_resumes(
            rate_duo.arriving.transfers(),
            &from,
            NOW.plus(sim.clock().elapsed()),
            MAX_TRANSFER_RESUMES - 1,
        );
        let bytes = offer_bytes(&names[0], LONG_BYTES, &digest);
        let answer = within(&sim, BUDGET, offer_answer(&connection, &bytes)).await??;
        let fields = answer_fields(&answer)?;
        if fields.status != 10 {
            return Err(format!(
                "a resume inside the rate was answered with status {}, not a resume",
                fields.status
            ));
        }
        let bytes = offer_bytes(&names[1], LONG_BYTES, &digest);
        let answer = within(&sim, BUDGET, offer_answer(&connection, &bytes)).await??;
        let fields = answer_fields(&answer)?;
        if fields.status != 5 || fields.which != Some(3) {
            return Err(format!(
                "a resume past the rate was answered with status {} and limit {:?}, not the \
                 resume limit",
                fields.status, fields.which
            ));
        }
        let retry_after = fields
            .retry_after
            .map(|seconds| Duration::from_secs(u64::from(seconds)))
            .ok_or("the resume rate named no wait")?;
        if retry_after == Duration::ZERO || retry_after > TRANSFER_START_WINDOW {
            return Err(format!(
                "the resume rate told the product to wait `{retry_after:?}`, not inside the \
                 {TRANSFER_START_WINDOW:?} window"
            ));
        }
        let received = Received::open(sim.place("flaky"), Unfinished::Remove)?;
        let flaky = Generated::new("a-flaky.bin", LONG_BYTES);
        flaky.stall_every(1);
        let flaky_duo = duo(
            &sim,
            &beacon,
            Files::sending(),
            Files::taking(received.sink()),
        )
        .await?;
        allow_files(&flaky_duo)?;
        let transfer = offer(&flaky_duo, &flaky)?;
        for round in 0..2 {
            let before = place_bytes(&received)?;
            advance_until(&sim, BUDGET, Duration::from_millis(100), || {
                place_bytes(&received).is_ok_and(|now| now > before)
            })
            .await
            .map_err(|why| {
                format!(
                    "round {round}: {why}: the place holds {:?} and the transfer reads `{:?}`",
                    received.unfinished(),
                    transfer.state()
                )
            })?;
            sim.link().silence(flaky_duo.receiver.addr());
            if !flaky_duo
                .arriving
                .managed
                .connections
                .disconnect(&flaky_duo.sender.fingerprint())
            {
                return Err("the pair had no live connection to close".to_owned());
            }
            advance_until(&sim, BUDGET, Duration::from_secs(1), || {
                matches!(transfer.state(), TransferState::Waiting)
            })
            .await
            .map_err(|why| {
                format!(
                    "round {round}: {why}: the transfer reads `{:?}`",
                    transfer.state()
                )
            })?;
            if matches!(transfer.state(), TransferState::Throttled { .. }) {
                return Err(format!(
                    "round {round}: the reconnect throttled the transfer"
                ));
            }
            sim.link().resume(flaky_duo.receiver.addr());
        }
        flaky.stall_every(0);
        let state = drive_transfer_in(&sim, BUDGET, Duration::from_secs(1), &transfer).await?;
        ended(state, TransferState::Finished { bytes: LONG_BYTES })
    })
}

/// An offer past [`MAX_UNFINISHED_BYTES`] is refused with the unfinished limit.
pub(crate) fn the_unfinished_place_is_bounded() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let received = Received::open(sim.place("received"), Unfinished::Keep)?;
        let file = Generated::new(FILE_NAME, LONG_BYTES);
        file.stall_every(1);
        let duo = duo(
            &sim,
            &beacon,
            Files::sending(),
            Files::taking(received.sink()),
        )
        .await?;
        allow_files(&duo)?;
        let transfer = offer(&duo, &file)?;
        advance_until(&sim, BUDGET, Duration::from_millis(100), || {
            !received.unfinished().is_empty()
        })
        .await
        .map_err(|why| {
            format!(
                "{why}: the place holds {:?} and the transfer reads `{:?}`",
                received.unfinished(),
                transfer.state()
            )
        })?;
        sim.link().silence(duo.receiver.addr());
        if !duo
            .arriving
            .managed
            .connections
            .disconnect(&duo.sender.fingerprint())
        {
            return Err("the pair had no live connection to close".to_owned());
        }
        advance_until(&sim, BUDGET, Duration::from_secs(1), || {
            matches!(transfer.state(), TransferState::Waiting)
        })
        .await
        .map_err(|why| format!("{why}: the transfer reads `{:?}`", transfer.state()))?;
        transfer.stop();
        advance_until(&sim, BUDGET, Duration::from_secs(1), || {
            transfer.state() == TransferState::Stopped
        })
        .await
        .map_err(|why| format!("{why}: the transfer reads `{:?}`", transfer.state()))?;
        let kept = unfinished_bytes(&received)?;
        if kept == 0 || kept >= LONG_BYTES {
            return Err(format!(
                "the place holds {kept} bytes of a {LONG_BYTES}-byte file: the case did not                  interrupt a transfer in the middle"
            ));
        }
        let filler = received.dir().join(UNFINISHED_DIR).join("filler");
        let fill = MAX_UNFINISHED_BYTES - LONG_BYTES - kept + 1;
        fs::File::create(&filler)
            .map_err(|error| error.to_string())?
            .set_len(fill)
            .map_err(|error| error.to_string())?;
        let before = place_bytes(&received)?;
        sim.link().resume(duo.receiver.addr());
        let other = Generated::new("another-report.pdf", LONG_BYTES);
        let refused = offer(&duo, &other)?;
        let state = drive_transfer_in(&sim, BUDGET, Duration::from_secs(1), &refused).await?;
        failed(
            state,
            TransferFailure::Limit {
                which: TransferLimit::Unfinished,
                retry_after: None,
            },
        )?;
        if received
            .names()
            .iter()
            .any(|held| held == other.name().as_str())
        {
            return Err("a refused offer published its file anyway".to_owned());
        }
        if place_bytes(&received)? != before {
            return Err(format!(
                "a refused offer changed the place from {before} to {} bytes",
                place_bytes(&received)?
            ));
        }
        if !filler.exists() {
            return Err("a refused offer evicted what the place already held".to_owned());
        }
        file.stall_every(0);
        let again = offer(&duo, &file)?;
        let state = drive_transfer_in(&sim, BUDGET, Duration::from_secs(1), &again).await?;
        ended(state, TransferState::Finished { bytes: LONG_BYTES })?;
        let want = file.bytes(0, usize::try_from(LONG_BYTES).expect("half a mebibyte"));
        if received.read(FILE_NAME).as_deref() != Some(want.as_slice()) {
            return Err("the resumed file did not arrive byte-exact".to_owned());
        }
        if !filler.exists() || place_bytes(&received)? != fill {
            return Err(
                "finishing the resumed file disturbed what the place already held".to_owned(),
            );
        }
        Ok(())
    })
}

pub(crate) fn a_panicking_source_or_sink_ends_the_transfer() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        hashing.panic_on_held();
        let file = Generated::new("a-panicking-sink.bin", FILE_BYTES);
        let transfer = offer(&duo, &file)?;
        let state = drive_transfer(&sim, BUDGET, &transfer).await?;
        failed(state, TransferFailure::StoreFailed)?;
        let panicking = Generated::new("a-panicking-source.bin", FILE_BYTES);
        panicking.panic_at(0);
        let transfer = offer(&duo, &panicking)?;
        let state = drive_transfer(&sim, BUDGET, &transfer).await?;
        failed(state, TransferFailure::SourceUnreadable)?;
        let file = Generated::new("a-report-after-a-panic.pdf", FILE_BYTES);
        let transfer = offer(&duo, &file)?;
        let state = drive_transfer(&sim, BUDGET, &transfer).await?;
        ended(state, TransferState::Finished { bytes: FILE_BYTES })
    })
}

/// One entry: the pair, the permission, the name's bytes, the length, the digest.
pub(crate) fn an_allowed_transfer_is_recorded_before_it_starts() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let transfer = offer(&duo, &file)?;
        let state = drive_transfer(&sim, BUDGET, &transfer).await?;
        ended(state, TransferState::Finished { bytes: FILE_BYTES })?;
        let entries = duo
            .receiver
            .audit()?
            .entries()
            .map_err(|error| error.to_string())?;
        let mut allowed = Vec::new();
        for entry in &entries {
            if matches!(entry.act, Act::TransferAllowed { .. }) {
                allowed.push(entry);
            }
        }
        let [entry] = &allowed[..] else {
            return Err(format!(
                "the log holds {} entries for one authorised transfer",
                allowed.len()
            ));
        };
        let Act::TransferAllowed {
            pair: named,
            capability,
            name,
            length,
            digest,
            issuer,
            expires_at,
        } = &entry.act
        else {
            return Err("the entry is not a transfer's".to_owned());
        };
        if *named != pair(&duo.sender, &duo.assistant) {
            return Err(format!(
                "the entry names the pair `{named:?}`, not the one the transfer was authorised \
                 under"
            ));
        }
        if *capability != Capability::PUT_FILES {
            return Err(format!(
                "the entry names `{capability}` rather than the permission a file needs"
            ));
        }
        if name.as_slice() != file.name().as_str().as_bytes() {
            return Err(format!(
                "the entry names {} bytes that are not the transfer's name",
                name.len()
            ));
        }
        if *length != FILE_BYTES {
            return Err(format!(
                "the entry names a length of {length}, not {FILE_BYTES}"
            ));
        }
        if digest.as_slice() != file.digest().as_bytes() {
            return Err(
                "the entry's digest is not the one the transfer was offered with".to_owned(),
            );
        }
        if *issuer != Issuer::Person(person("the operator")?) {
            return Err(format!("the entry names the issuer `{issuer}`"));
        }
        if expires_at.is_some() {
            return Err(format!(
                "the entry names a term of {expires_at:?} for a right granted with none"
            ));
        }
        let moment = crate::messages::layer_moment(duo.receiver.clock.clone());
        let granted_at = mahbot_peers::peer::Moment::now(&*moment);
        mahbot_peers::internals::peer::rights::new(
            duo.receiver.records(),
            duo.receiver.audit()?,
            Arc::clone(&moment) as Arc<dyn mahbot_peers::peer::Moment>,
        )
        .grant(
            &pair(&duo.sender, &duo.assistant),
            Capability::WORK,
            person("the operator")?,
            None,
        )
        .map_err(|error| error.to_string())?;
        let entries = duo
            .receiver
            .audit()?
            .entries()
            .map_err(|error| error.to_string())?;
        if !entries.iter().any(|entry| {
            entry.at == granted_at
                && matches!(
                    &entry.act,
                    Act::Granted { capability, .. } if *capability == Capability::WORK
                )
        }) {
            return Err("a person's grant left no entry of its own".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn a_transfer_that_cannot_be_recorded_is_not_run() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let transfer = offer(&duo, &file)?;
        let state = drive_transfer(&sim, BUDGET, &transfer).await?;
        ended(state, TransferState::Finished { bytes: FILE_BYTES })?;
        duo.receiver
            .storage()
            .replace_audit_with_a_directory()
            .map_err(io_error)?;
        let writes = hashing.writes();
        let next = Generated::new("a-second.bin", FILE_BYTES);
        let blocked = offer(&duo, &next)?;
        let state = drive_transfer(&sim, BUDGET, &blocked).await?;
        failed(state, TransferFailure::NotRecorded)?;
        if hashing.writes() != writes {
            return Err(format!(
                "the sink was written {} times for a transfer the receiving machine could not \
                 record",
                hashing.writes() - writes
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_transfer_counts_as_carried_only_once_it_moved() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let refusing = wired_pair(&sim, &beacon, Files::sending(), Files::taking(sink))?;
        let peer = refusing.receiver.fingerprint();
        let keeper = spawn_keeper(&refusing.sending.managed, &refusing.receiver);
        let mut previous = None;
        for round in 1..=RECOVERY_DIALS {
            let connection = connection::wait_connected(
                &sim,
                &refusing.sending.managed.connections,
                &peer,
                previous,
            )
            .await?;
            previous = Some(connection.stable_id());
            let file = Generated::new(&format!("a-strike-{round}.bin"), FILE_BYTES);
            let transfer = offer(&refusing, &file)?;
            let state = drive_transfer(&sim, BUDGET, &transfer).await?;
            failed(state, TransferFailure::Refused { step: Step::Right })?;
            if !refusing.sending.managed.connections.disconnect(&peer) {
                return Err(format!(
                    "round {round}: the pair had no live connection to close"
                ));
            }
            let counted = counted_dial(&sim, &refusing.sending.managed.connections, &peer).await?;
            if counted != round {
                return Err(format!(
                    "round {round}: the connection that carried only a refused offer was counted \
                     as dial {counted} of the episode"
                ));
            }
        }
        if !matches!(
            refusing.sending.managed.connections.recovery(&peer),
            Recovery::Exhausted { .. }
        ) {
            return Err(format!(
                "the episode is not used up after {RECOVERY_DIALS} connections that carried only \
                 a refused offer: the pair reads `{}`",
                refusing.sending.managed.connections.recovery(&peer)
            ));
        }
        keeper.abort();
        let carrying = Store::hashing();
        let sink: Arc<dyn Sink> = carrying.clone();
        let second = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&second)?;
        let peer = second.receiver.fingerprint();
        let keeper = spawn_keeper(&second.sending.managed, &second.receiver);
        let first =
            connection::wait_connected(&sim, &second.sending.managed.connections, &peer, None)
                .await?;
        let file = Generated::new("a-carried.bin", FILE_BYTES);
        let transfer = offer(&second, &file)?;
        let state = drive_transfer(&sim, BUDGET, &transfer).await?;
        ended(state, TransferState::Finished { bytes: FILE_BYTES })?;
        if !second.sending.managed.connections.disconnect(&peer) {
            return Err("the pair had no live connection to close".to_owned());
        }
        redialled_without_a_strike(&sim, &second, first.stable_id(), "a whole file").await?;
        keeper.abort();
        let failing = Store::hashing();
        let sink: Arc<dyn Sink> = failing.clone();
        let third = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&third)?;
        let peer = third.receiver.fingerprint();
        let keeper = spawn_keeper(&third.sending.managed, &third.receiver);
        let first =
            connection::wait_connected(&sim, &third.sending.managed.connections, &peer, None)
                .await?;
        let file = Generated::new("a-failed-halfway.bin", FILE_BYTES);
        file.fail_at(CHUNK);
        let transfer = offer(&third, &file)?;
        let state = drive_transfer(&sim, BUDGET, &transfer).await?;
        failed(state, TransferFailure::SourceUnreadable)?;
        if failing.held_bytes(&third.sender.fingerprint(), file.name()) != CHUNK {
            return Err(format!(
                "the sink holds {} bytes of a transfer whose source failed at {CHUNK}",
                failing.held_bytes(&third.sender.fingerprint(), file.name())
            ));
        }
        if !third.sending.managed.connections.disconnect(&peer) {
            return Err("the pair had no live connection to close".to_owned());
        }
        redialled_without_a_strike(&sim, &third, first.stable_id(), "a byte and then a failure")
            .await?;
        keeper.abort();
        let moving = Store::hashing();
        let sink: Arc<dyn Sink> = moving.clone();
        let fourth = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&fourth)?;
        let peer = fourth.receiver.fingerprint();
        let keeper = spawn_keeper(&fourth.sending.managed, &fourth.receiver);
        let first =
            connection::wait_connected(&sim, &fourth.sending.managed.connections, &peer, None)
                .await?;
        let file = Generated::new("a-still-arriving.bin", PAST_A_WINDOW);
        moving.stop_accepting();
        let transfer = offer(&fourth, &file)?;
        let half = u64::try_from(MAX_STREAM_BYTES).expect("eight mebibytes fit a u64") / 2;
        advance_until(
            &sim,
            BUDGET,
            Duration::from_millis(100),
            || matches!(transfer.state(), TransferState::Running { moved, .. } if moved >= half),
        )
        .await
        .map_err(|why| {
            format!(
                "{why}: the sender reads `{:?}` of a file that fills its window",
                transfer.state()
            )
        })?;
        let traffic = fourth
            .sending
            .managed
            .connections
            .traffic(&peer)
            .ok_or("the pair holds no live connection to read")?;
        if traffic.taken() == 0 {
            return Err(format!(
                "a connection with {half} bytes of a file on the wire counted no use of the pair"
            ));
        }
        if !fourth.sending.managed.connections.disconnect(&peer) {
            return Err("the pair had no live connection to close".to_owned());
        }
        redialled_without_a_strike(&sim, &fourth, first.stable_id(), "a byte mid-attempt").await?;
        keeper.abort();
        transfer.stop();
        Ok(())
    })
}

async fn redialled_without_a_strike(
    sim: &Sim,
    duo: &Duo,
    first: usize,
    carried: &str,
) -> Result<(), String> {
    let connections = &duo.sending.managed.connections;
    let peer = duo.receiver.fingerprint();
    let mut struck = None;
    advance_until(sim, BUDGET, Duration::from_millis(100), || {
        if struck.is_none() {
            match connections.recovery(&peer) {
                Recovery::Waiting {
                    dial,
                    last: Some(_),
                    ..
                } if dial >= 1 => struck = Some(connections.recovery(&peer)),
                Recovery::Exhausted { .. } => struck = Some(connections.recovery(&peer)),
                _ => {}
            }
        }
        connections
            .live(&peer)
            .is_some_and(|live| live.stable_id() != first)
    })
    .await
    .map_err(|why| format!("{why}: the pair did not dial again after a transfer carried bytes"))?;
    if let Some(state) = struck {
        return Err(format!(
            "a connection that carried {carried} was counted as a dial that carried nothing: \
             the pair read `{state}`"
        ));
    }
    Ok(())
}

pub(crate) fn a_transfer_causes_a_dial() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (sender, receiver) = paired_without_addresses(&sim)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = wire_pair(
            &sim,
            &beacon,
            sender,
            receiver,
            Files::sending(),
            Files::taking(sink),
            Arc::new(NoFloor),
        )?;
        allow_files(&duo)?;
        let peer = duo.receiver.fingerprint();
        if duo.sending.managed.connections.recovery(&peer) != Recovery::Unwatched {
            return Err(format!(
                "a pair no transfer has been offered to reads `{}`, not unwatched",
                duo.sending.managed.connections.recovery(&peer)
            ));
        }
        let first = Generated::new("a-dialled-one.bin", FILE_BYTES);
        let one = offer(&duo, &first)?;
        let mut dialled = None;
        for _ in 0..YIELDS * 4 {
            let state = duo.sending.managed.connections.recovery(&peer);
            let now = sim.clock().now();
            match &state {
                Recovery::Dialling { .. } | Recovery::Connected => {
                    dialled = Some(state.clone());
                    break;
                }
                Recovery::Waiting { dial, .. } if *dial >= 1 => {
                    dialled = Some(state.clone());
                    break;
                }
                Recovery::Waiting { until, .. } if *until <= now => {
                    dialled = Some(state.clone());
                    break;
                }
                _ => {}
            }
            tokio::task::yield_now().await;
        }
        if dialled.is_none() {
            return Err(format!(
                "offering a file to a pair that is down left the pair `{}`: nothing dialled",
                duo.sending.managed.connections.recovery(&peer)
            ));
        }
        advance_until(&sim, BUDGET, Duration::from_millis(100), || {
            matches!(
                duo.sending.managed.connections.recovery(&peer),
                Recovery::Waiting {
                    dial,
                    last: Some(_),
                    ..
                } if dial >= 1
            )
        })
        .await
        .map_err(|why| {
            format!(
                "{why}: the first dial ended as `{}`",
                duo.sending.managed.connections.recovery(&peer)
            )
        })?;
        let Recovery::Waiting { dial: counted, .. } =
            duo.sending.managed.connections.recovery(&peer)
        else {
            return Err(format!(
                "the episode reads `{}` after its first dial",
                duo.sending.managed.connections.recovery(&peer)
            ));
        };
        let second = Generated::new("a-dialled-two.bin", FILE_BYTES);
        let two = offer(&duo, &second)?;
        let mut after_second = None;
        for _ in 0..YIELDS {
            match duo.sending.managed.connections.recovery(&peer) {
                Recovery::Waiting { dial, .. } | Recovery::Dialling { dial, .. } => {
                    after_second = Some(dial);
                    break;
                }
                _ => tokio::task::yield_now().await,
            }
        }
        let Some(after_second) = after_second else {
            return Err(format!(
                "a second offer left the pair `{}`, not the episode it was in",
                duo.sending.managed.connections.recovery(&peer)
            ));
        };
        if after_second < counted {
            return Err(format!(
                "a second offer restarted the episode: the pair reads dial {after_second} of \
                 {counted} it had reached"
            ));
        }
        let _findable = keep_findable(&sim, &beacon, &duo.receiver).await?;
        let state = drive_transfer_in(&sim, BUDGET, Duration::from_secs(1), &one).await?;
        ended(state, TransferState::Finished { bytes: FILE_BYTES })?;
        let state = drive_transfer_in(&sim, BUDGET, Duration::from_secs(1), &two).await?;
        ended(state, TransferState::Finished { bytes: FILE_BYTES })?;
        if let Recovery::Dialling { .. } = duo.sending.managed.connections.recovery(&peer) {
            return Err("the pair is still dialling with both transfers finished".to_owned());
        }
        Ok(())
    })
}

/// Both sides answer a larger offer with `too large` before a byte moves.
pub(crate) fn an_oversized_offer_is_refused_before_a_byte() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let (from, to) = (duo.sender.fingerprint(), duo.receiver.fingerprint());
        let allowed = allowed_transfers(&duo.receiver)?;
        let file = Generated::new("too-large.bin", 1);
        let name = file.name().clone();
        let connection = wait_live(&sim, &duo.sending.managed.connections, &to).await?;
        let bytes = offer_bytes(&name, MAX_TRANSFER_BYTES + 1, &file.digest());
        let answer = within(&sim, BUDGET, offer_frame(&connection, &bytes, ANSWER_BYTES)).await??;
        let fields = answer_fields(&answer)?;
        // Status 13 is `too large`, this build's answer to an offer past the bound.
        if fields.status != 13 {
            return Err(format!(
                "an offer one byte past the bound was answered with status {} rather than the \
                 size refusal",
                fields.status
            ));
        }
        if !duo.arriving.transfers().incoming(&from).is_empty() {
            return Err("an oversized offer was remembered as a transfer".to_owned());
        }
        if allowed_transfers(&duo.receiver)? != allowed {
            return Err("an oversized offer was recorded as an authorised transfer".to_owned());
        }
        if hashing.held_bytes(&from, &name) != 0 {
            return Err("an oversized offer reached the sink".to_owned());
        }
        let mut offering = file.offering();
        offering.length = MAX_TRANSFER_BYTES + 1;
        match transfer::send(
            duo.sending.transfers(),
            &duo.sending.managed.connections,
            &duo.sending.managed.endpoint,
            &to,
            offering,
        ) {
            Err(TransferError::TooLarge) => {}
            Err(other) => {
                return Err(format!(
                    "an oversized file was refused as `{other}`, not the size bound"
                ));
            }
            Ok(_) => return Err("this machine offered a file larger than the bound".to_owned()),
        }
        // The bound is inclusive: the same length is accepted, and stopped here so the
        // case does not move a gibibyte.
        let mut exact = file.offering();
        exact.length = MAX_TRANSFER_BYTES;
        let started = transfer::send(
            duo.sending.transfers(),
            &duo.sending.managed.connections,
            &duo.sending.managed.endpoint,
            &to,
            exact,
        )
        .map_err(|error| format!("a file exactly at the bound was refused: {error}"))?;
        started.stop();
        Ok(())
    })
}

/// The magic, the version, the body's length, then the name, the length and the digest.
async fn offer_answer(connection: &quinn::Connection, bytes: &[u8]) -> Result<Vec<u8>, String> {
    let (mut send, mut recv) = connection
        .open_bi()
        .await
        .map_err(|error| error.to_string())?;
    send.write_all(bytes)
        .await
        .map_err(|error| error.to_string())?;
    let magic = b"mahbot-peer-transfer-answer";
    let mut head = vec![0u8; magic.len() + 5];
    recv.read_exact(&mut head)
        .await
        .map_err(|error| error.to_string())?;
    if !head.starts_with(magic) {
        return Err("the answer does not open with a transfer answer's magic".to_owned());
    }
    let length = u32::from_be_bytes(
        head[magic.len() + 1..]
            .try_into()
            .expect("the answer header has its four length bytes"),
    );
    let mut body = vec![0u8; usize::try_from(length).expect("a body is far below 4 GiB")];
    recv.read_exact(&mut body)
        .await
        .map_err(|error| error.to_string())?;
    let _ = send.reset(quinn::VarInt::from_u32(1));
    head.extend_from_slice(&body);
    Ok(head)
}

fn offer_bytes(name: &TransferName, length: u64, digest: &Digest) -> Vec<u8> {
    offer_fields(name.as_str().as_bytes(), length, digest)
}

fn offer_fields(name: &[u8], length: u64, digest: &Digest) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&field(0x01, name));
    body.extend_from_slice(&field(0x02, &length.to_be_bytes()));
    body.extend_from_slice(&field(0x03, digest.as_bytes()));
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"mahbot-peer-transfer");
    bytes.push(1);
    bytes.extend_from_slice(
        &u32::try_from(body.len())
            .expect("an offer is far below four gibibytes")
            .to_be_bytes(),
    );
    bytes.extend_from_slice(&body);
    bytes
}

fn answer_frame(body: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"mahbot-peer-transfer-answer");
    bytes.push(1);
    bytes.extend_from_slice(
        &u32::try_from(body.len())
            .expect("an answer is far below four gibibytes")
            .to_be_bytes(),
    );
    bytes.extend_from_slice(body);
    bytes
}

/// A transport with no layer under it; `body` runs for every accepted connection.
pub(super) fn raw_side<F, Fut>(
    machine: &Machine,
    body: F,
) -> Result<tokio::task::JoinHandle<()>, String>
where
    F: Fn(quinn::Connection) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let endpoint = machine.endpoint().map_err(|error| error.to_string())?;
    Ok(tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let Ok(connecting) = incoming.accept() else {
                continue;
            };
            let Ok(connection) = connecting.await else {
                continue;
            };
            tokio::spawn(body(connection));
        }
    }))
}

async fn read_offer(recv: &mut quinn::RecvStream) {
    let mut offer = [0u8; 512];
    let _ = recv.read(&mut offer).await;
}

fn raw_receiver(
    machine: &Machine,
    answers: Vec<Vec<u8>>,
) -> Result<tokio::task::JoinHandle<()>, String> {
    raw_side(machine, move |connection| {
        let answers = answers.clone();
        async move {
            answer_exchange(&connection).await;
            let mut answers = answers.into_iter();
            let mut last = Vec::new();
            while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                read_offer(&mut recv).await;
                let answer = answers.next().unwrap_or_else(|| last.clone());
                last = answer.clone();
                let _ = send.write_all(&answer).await;
                let _ = send.finish();
            }
        }
    })
}

fn raw_repeating_receiver(
    machine: &Machine,
    resume: Vec<u8>,
    word: Vec<u8>,
    repeats: usize,
) -> Result<tokio::task::JoinHandle<()>, String> {
    raw_side(machine, move |connection| {
        let resume = resume.clone();
        let word = word.clone();
        async move {
            answer_exchange(&connection).await;
            while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                read_offer(&mut recv).await;
                if send.write_all(&resume).await.is_err() {
                    continue;
                }
                while let Ok(Some(_)) = recv.read_chunk(TRANSFER_CHUNK, true).await {}
                for _ in 0..repeats {
                    if send.write_all(&word).await.is_err() {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            }
        }
    })
}

#[derive(Clone, Copy)]
enum Silence {
    /// Held open: the offer hangs until the sender's own answer budget runs out.
    Hold,
    /// Finished at once: the sender reads a lost attempt, costing the retry pause and no budget.
    End,
}

#[derive(Clone)]
struct OneAnswer {
    offer: usize,
    bytes: Vec<u8>,
}

fn raw_mostly_silent_receiver(
    machine: &Machine,
    clock: &MockClock,
    silence: Silence,
    answer: Option<OneAnswer>,
    offers: Arc<Mutex<Vec<Duration>>>,
) -> Result<tokio::task::JoinHandle<()>, String> {
    let clock = clock.clone();
    raw_side(machine, move |connection| {
        let clock = clock.clone();
        let offers = Arc::clone(&offers);
        let answer = answer.clone();
        async move {
            answer_exchange(&connection).await;
            // Held, not dropped: a finished stream is an answer, and silence is what this
            // peer must say.
            let mut held = Vec::new();
            let mut seen = 0usize;
            while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                read_offer(&mut recv).await;
                seen += 1;
                offers
                    .lock()
                    .expect("the offer times are not poisoned")
                    .push(clock.elapsed());
                match answer.as_ref().filter(|one| one.offer == seen) {
                    Some(one) => {
                        let _ = send.write_all(&one.bytes).await;
                        let _ = send.finish();
                    }
                    None => match silence {
                        Silence::Hold => held.push(send),
                        Silence::End => {
                            let _ = send.finish();
                        }
                    },
                }
            }
        }
    })
}

fn raw_slow_repeating_receiver(
    machine: &Machine,
    clock: &MockClock,
    after: Duration,
    offers: Arc<AtomicUsize>,
) -> Result<tokio::task::JoinHandle<()>, String> {
    let clock = clock.clone();
    let answered = offers;
    raw_side(machine, move |connection| {
        let clock = clock.clone();
        let answered = Arc::clone(&answered);
        async move {
            answer_exchange(&connection).await;
            let mut first = true;
            while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                read_offer(&mut recv).await;
                if first {
                    first = false;
                    let _ = send.finish();
                    continue;
                }
                let word =
                    answer_frame(&[field(0x01, &[2]), field(0x02, &0u64.to_be_bytes())].concat());
                let answered = Arc::clone(&answered);
                clock.schedule(after, move || {
                    tokio::spawn(async move {
                        let mut send = send;
                        answered.fetch_add(1, Ordering::SeqCst);
                        let _ = send.write_all(&word).await;
                        let _ = send.finish();
                    });
                });
            }
        }
    })
}

fn raw_throttling_receiver(
    machine: &Machine,
    throttle: Vec<u8>,
    lost: usize,
) -> Result<tokio::task::JoinHandle<()>, String> {
    raw_side(machine, move |connection| {
        let throttle = throttle.clone();
        async move {
            answer_exchange(&connection).await;
            let mut first = true;
            let mut lost = lost;
            while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                read_offer(&mut recv).await;
                if lost > 0 {
                    lost -= 1;
                    let _ = send.finish();
                    continue;
                }
                if first {
                    first = false;
                    let resume = answer_frame(
                        &[field(0x01, &[10]), field(0x02, &0u64.to_be_bytes())].concat(),
                    );
                    if send.write_all(&resume).await.is_err() {
                        continue;
                    }
                    while let Ok(Some(_)) = recv.read_chunk(TRANSFER_CHUNK, true).await {}
                }
                let _ = send.write_all(&throttle).await;
                let _ = send.finish();
            }
        }
    })
}

fn raw_split_answer_receiver(
    machine: &Machine,
    clock: &MockClock,
    gap: Duration,
) -> Result<tokio::task::JoinHandle<()>, String> {
    let clock = clock.clone();
    raw_side(machine, move |connection| {
        let clock = clock.clone();
        async move {
            answer_exchange(&connection).await;
            while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                read_offer(&mut recv).await;
                let resume =
                    answer_frame(&[field(0x01, &[10]), field(0x02, &0u64.to_be_bytes())].concat());
                let (head, tail) = resume.split_at(resume.len() - 1);
                let tail = tail.to_vec();
                if send.write_all(head).await.is_err() {
                    continue;
                }
                clock.schedule(gap, move || {
                    tokio::spawn(async move {
                        let mut send = send;
                        let _ = send.write_all(&tail).await;
                        while let Ok(Some(_)) = recv.read_chunk(TRANSFER_CHUNK, true).await {}
                        let _ = send.write_all(&answer_frame(&field(0x01, &[11]))).await;
                        let _ = send.finish();
                    });
                });
            }
        }
    })
}

fn raw_late_verdict(
    machine: &Machine,
    clock: &MockClock,
    after: Duration,
) -> Result<tokio::task::JoinHandle<()>, String> {
    let clock = clock.clone();
    raw_side(machine, move |connection| {
        let clock = clock.clone();
        async move {
            answer_exchange(&connection).await;
            while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                read_offer(&mut recv).await;
                let resume =
                    answer_frame(&[field(0x01, &[10]), field(0x02, &0u64.to_be_bytes())].concat());
                if send.write_all(&resume).await.is_err() {
                    continue;
                }
                while let Ok(Some(_)) = recv.read_chunk(TRANSFER_CHUNK, true).await {}
                let verdict = answer_frame(&field(0x01, &[11]));
                clock.schedule(after, move || {
                    tokio::spawn(async move {
                        let mut send = send;
                        let _ = send.write_all(&verdict).await;
                        let _ = send.finish();
                    });
                });
            }
        }
    })
}

fn raw_running_then_throttling_receiver(
    machine: &Machine,
    lost: usize,
    throttle: Vec<u8>,
) -> Result<tokio::task::JoinHandle<()>, String> {
    raw_side(machine, move |connection| {
        let throttle = throttle.clone();
        async move {
            answer_exchange(&connection).await;
            let mut lost = lost;
            let mut answered = false;
            while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                read_offer(&mut recv).await;
                if lost > 0 {
                    lost -= 1;
                    let _ = send.finish();
                    continue;
                }
                if !answered {
                    answered = true;
                    let running = answer_frame(
                        &[field(0x01, &[2]), field(0x02, &0u64.to_be_bytes())].concat(),
                    );
                    if send.write_all(&running).await.is_err() {
                        continue;
                    }
                }
                let _ = send.write_all(&throttle).await;
                let _ = send.finish();
            }
        }
    })
}

fn raw_late_store_failure(
    machine: &Machine,
    clock: &MockClock,
    after: Duration,
) -> Result<tokio::task::JoinHandle<()>, String> {
    let clock = clock.clone();
    raw_side(machine, move |connection| {
        let clock = clock.clone();
        async move {
            answer_exchange(&connection).await;
            while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                read_offer(&mut recv).await;
                let resume =
                    answer_frame(&[field(0x01, &[10]), field(0x02, &0u64.to_be_bytes())].concat());
                if send.write_all(&resume).await.is_err() {
                    continue;
                }
                let _ = recv.read_chunk(TRANSFER_CHUNK, true).await;
                let verdict = answer_frame(&field(0x01, &[8]));
                clock.schedule(after, move || {
                    tokio::spawn(async move {
                        // The receive half is dropped only when this task ends: dropping it
                        // earlier sends STOP_SENDING.
                        let _held = recv;
                        let mut send = send;
                        let _ = send.write_all(&verdict).await;
                        let _ = send.finish();
                    });
                });
            }
        }
    })
}

fn drain(clock: MockClock, mut recv: quinn::RecvStream, batch: u64, step: Duration) {
    clock.clone().schedule(step, move || {
        tokio::spawn(async move {
            let mut buffer = vec![0u8; TRANSFER_CHUNK];
            let mut read = 0u64;
            while read < batch {
                match recv.read(&mut buffer).await {
                    Ok(Some(count)) => {
                        read += u64::try_from(count).expect("a read is far below a u64");
                    }
                    _ => return,
                }
            }
            drain(clock, recv, batch, step);
        });
    });
}

fn raw_slow_drain(
    machine: &Machine,
    clock: &MockClock,
    batch: u64,
    step: Duration,
) -> Result<tokio::task::JoinHandle<()>, String> {
    let clock = clock.clone();
    raw_side(machine, move |connection| {
        let clock = clock.clone();
        async move {
            answer_exchange(&connection).await;
            let mut held = Vec::new();
            while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                read_offer(&mut recv).await;
                let resume =
                    answer_frame(&[field(0x01, &[10]), field(0x02, &0u64.to_be_bytes())].concat());
                if send.write_all(&resume).await.is_err() {
                    continue;
                }
                drain(clock.clone(), recv, batch, step);
                held.push(send);
            }
        }
    })
}

fn answer_fields(bytes: &[u8]) -> Result<AnswerFields, String> {
    let rest = bytes
        .strip_prefix(b"mahbot-peer-transfer-answer")
        .ok_or("the answer does not open with a transfer answer's magic")?;
    let (&version, rest) = rest
        .split_first()
        .ok_or("the answer ends after its magic")?;
    if version != 1 {
        return Err(format!("the answer names version {version}, not one"));
    }
    let (length, rest) = rest
        .split_first_chunk::<4>()
        .ok_or("the answer states no body length")?;
    let length = usize::try_from(u32::from_be_bytes(*length)).expect("a body is far below 4 GiB");
    let mut body = rest
        .get(..length)
        .ok_or("the answer is shorter than the body length it states")?;
    let mut fields = AnswerFields {
        status: 0,
        offset: None,
        retry_after: None,
        which: None,
    };
    let mut seen_status = false;
    while !body.is_empty() {
        let (&tag, after_tag) = body.split_first().ok_or("a field has no tag")?;
        let (length, after_length) = after_tag
            .split_first_chunk::<2>()
            .ok_or("a field has no length")?;
        let length = usize::from(u16::from_be_bytes(*length));
        let (value, after) = after_length
            .split_at_checked(length)
            .ok_or("a field runs past the answer's body")?;
        match tag {
            0x01 => {
                fields.status = *value.first().ok_or("the status field is empty")?;
                seen_status = true;
            }
            0x02 => {
                let bytes: [u8; 8] = value
                    .try_into()
                    .map_err(|_| "the offset field is not eight bytes")?;
                fields.offset = Some(u64::from_be_bytes(bytes));
            }
            0x03 => {
                let seconds: [u8; 4] = value
                    .try_into()
                    .map_err(|_| "the retry field is not four bytes")?;
                fields.retry_after = Some(u32::from_be_bytes(seconds));
            }
            0x04 => fields.which = value.first().copied(),
            _ => {}
        }
        body = after;
    }
    if !seen_status {
        return Err("the answer carries no status field".to_owned());
    }
    Ok(fields)
}

fn refusals(machine: &Machine) -> Result<u64, String> {
    let entries = machine
        .audit()?
        .entries()
        .map_err(|error| error.to_string())?;
    let refusals = entries
        .iter()
        .filter(|entry| {
            matches!(
                &entry.act,
                Act::Refused { capability, .. } if *capability == Capability::PUT_FILES
            )
        })
        .count();
    Ok(u64::try_from(refusals).expect("an entry count is far below a u64"))
}

fn allowed_transfers(machine: &Machine) -> Result<usize, String> {
    let entries = machine
        .audit()?
        .entries()
        .map_err(|error| error.to_string())?;
    Ok(entries
        .iter()
        .filter(|entry| matches!(entry.act, Act::TransferAllowed { .. }))
        .count())
}

/// The peer is a transport and nothing more; the pair is recorded on both sides.
async fn raw_pair(sim: &Sim, beacon: &TestBeacon, answers: Vec<Vec<u8>>) -> Result<Raw, String> {
    raw_pair_with(sim, beacon, move |receiver| raw_receiver(receiver, answers)).await
}

async fn raw_pair_with(
    sim: &Sim,
    beacon: &TestBeacon,
    peer: impl FnOnce(&Machine) -> Result<tokio::task::JoinHandle<()>, String>,
) -> Result<Raw, String> {
    let (sender, receiver) = sim.trusting_pair().map_err(io_error)?;
    for (machine, peer) in [(&sender, &receiver), (&receiver, &sender)] {
        machine
            .records()
            .record_pairing(peer.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        machine
            .records()
            .record_address(&peer.fingerprint(), peer.addr(), NOW)
            .map_err(|error| error.to_string())?;
    }
    let moment: Arc<dyn Moment> = Arc::new(SimMoment::new(sim.clock().clone(), NOW));
    let floor: Arc<dyn Floor> = Arc::new(NoFloor);
    let managed = Managed::start(sim, beacon, &sender, &sender.records())?;
    let transfers = Arc::new(sender.transfers(floor, moment, None)?);
    let _raw = peer(&receiver)?;
    within(
        sim,
        BUDGET,
        crate::connect::dial(
            sim.clock(),
            &managed.connections,
            &managed.endpoint,
            &receiver.fingerprint(),
        ),
    )
    .await?
    .map_err(|error| error.to_string())?;
    wait_live(sim, &managed.connections, &receiver.fingerprint()).await?;
    Ok(Raw {
        _sender: sender,
        receiver,
        managed,
        transfers,
    })
}

struct Raw {
    _sender: Machine,
    receiver: Machine,
    managed: Managed,
    transfers: Arc<Transfers>,
}

type Handoff = Arc<Mutex<Option<quinn::Connection>>>;

fn accept_raw(machine: &Machine) -> Result<(tokio::task::JoinHandle<()>, Handoff), String> {
    let endpoint = machine.endpoint().map_err(|error| error.to_string())?;
    let first: Handoff = Arc::new(Mutex::new(None));
    let handoff = Arc::clone(&first);
    let task = tokio::spawn(async move {
        // Held for the case's lifetime: a connection dropped here would be closed.
        let mut held = Vec::new();
        while let Some(incoming) = endpoint.accept().await {
            if let Ok(connecting) = incoming.accept()
                && let Ok(connection) = connecting.await
            {
                let mut slot = handoff.lock().expect("the raw handoff is not poisoned");
                if slot.is_none() {
                    *slot = Some(connection.clone());
                }
                drop(slot);
                held.push(connection);
            }
        }
    });
    Ok((task, first))
}

async fn accepted(sim: &Sim, handoff: &Handoff) -> Result<quinn::Connection, String> {
    within(sim, BUDGET, async {
        loop {
            let held = handoff
                .lock()
                .expect("the raw handoff is not poisoned")
                .clone();
            if let Some(connection) = held {
                return Ok::<quinn::Connection, String>(connection);
            }
            tokio::task::yield_now().await;
        }
    })
    .await?
}

async fn raw_connection(
    sim: &Sim,
    client: &Machine,
    server: &Machine,
) -> Result<quinn::Connection, String> {
    let endpoint = client.endpoint().map_err(|error| error.to_string())?;
    let connecting = endpoint
        .connect(server.addr(), SERVER_NAME)
        .map_err(|error| error.to_string())?;
    within(sim, BUDGET, connecting)
        .await?
        .map_err(|error| error.to_string())
}

/// A stream with no credit for one more chunk parks the write.
async fn fill(sim: &Sim, send: &mut quinn::SendStream, chunk: &[u8]) -> u64 {
    let mut accepted = 0u64;
    let _ = within(sim, BLOCKED, async {
        loop {
            if send.write_all(chunk).await.is_err() {
                return;
            }
            accepted += u64::try_from(chunk.len()).expect("a chunk is far below a u64");
        }
    })
    .await;
    accepted
}

/// The floor is asked which permission is at stake.
pub(crate) fn the_hosts_floor_can_allow_messages_and_refuse_files() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let floor: Arc<dyn Floor> = Arc::new(|_: &Pair, capability: Capability| {
            (capability == Capability::PUT_FILES).then(|| "this machine takes no files".to_owned())
        });
        let (sender, receiver) = paired_machines(&sim)?;
        let duo = wire_pair(
            &sim,
            &beacon,
            sender,
            receiver,
            Files::sending(),
            Files::taking(sink),
            floor,
        )?;
        allow_files(&duo)?;
        connect(&sim, &duo).await?;
        messages::send(
            &duo.sending.messages,
            &duo.receiver.fingerprint(),
            b"a word the floor allows",
        )
        .map_err(|error| error.to_string())?;
        let delivered = wait_for(&sim, &duo.arriving.collected, 1, BUDGET).await?;
        if delivered.len() != 1 {
            return Err(format!(
                "a message the floor allows did not arrive: {} deliveries",
                delivered.len()
            ));
        }
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let transfer = offer(&duo, &file)?;
        let state = drive_transfer_in(&sim, BUDGET, Duration::from_millis(100), &transfer).await?;
        ended(
            state,
            TransferState::Failed {
                failure: TransferFailure::Refused { step: Step::Floor },
            },
        )?;
        let audit = duo.receiver.audit()?;
        let entries = audit.entries().map_err(|error| error.to_string())?;
        let recorded = entries.iter().any(|entry| {
            matches!(
                &entry.act,
                Act::Refused {
                    capability,
                    refusal,
                    ..
                } if *capability == Capability::PUT_FILES && refusal_step(refusal) == Step::Floor
            )
        });
        if !recorded {
            return Err(
                "the floor's refusal was not recorded naming the permission and the step"
                    .to_owned(),
            );
        }
        Ok(())
    })
}

pub(crate) fn a_sink_that_refuses_is_its_own_answer() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        hashing.refuse();
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let name = file.name().clone();
        let from = duo.sender.fingerprint();
        let transfer = offer(&duo, &file)?;
        let state = drive_transfer_in(&sim, BUDGET, Duration::from_millis(100), &transfer).await?;
        ended(
            state,
            TransferState::Failed {
                failure: TransferFailure::RefusedByProduct,
            },
        )?;
        if hashing.held_bytes(&from, &name) != 0 {
            return Err(format!(
                "a refusing sink was handed {} bytes",
                hashing.held_bytes(&from, &name)
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_directory_sink_receives_the_file() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let received = Received::open(sim.place("received"), Unfinished::Remove)?;
        let duo = duo(
            &sim,
            &beacon,
            Files::sending(),
            Files::taking(received.sink()),
        )
        .await?;
        allow_files(&duo)?;
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let transfer = offer(&duo, &file)?;
        ended(
            drive_transfer(&sim, BUDGET, &transfer).await?,
            TransferState::Finished { bytes: FILE_BYTES },
        )?;
        if received.names() != [FILE_NAME.to_owned()] {
            return Err(format!(
                "the directory holds {:?} after one file arrived",
                received.names()
            ));
        }
        let want = file.bytes(0, usize::try_from(FILE_BYTES).expect("four chunks"));
        match received.read(FILE_NAME) {
            Some(bytes) if bytes == want => {}
            Some(bytes) => {
                return Err(format!(
                    "the file in the directory is {} bytes of content the source never made",
                    bytes.len()
                ));
            }
            None => return Err(format!("no file called `{FILE_NAME}` is in the directory")),
        }
        if !received.unfinished().is_empty() {
            return Err(format!(
                "the unfinished place holds {:?} after the file arrived",
                received.unfinished()
            ));
        }
        Ok(())
    })
}

/// The names are the shapes a sender could use to escape the directory.
pub(crate) fn a_name_that_is_not_a_bare_name_is_refused() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let received = Received::open(sim.place("received"), Unfinished::Remove)?;
        let duo = duo(
            &sim,
            &beacon,
            Files::sending(),
            Files::taking(received.sink()),
        )
        .await?;
        allow_files(&duo)?;
        // A name a path could be read from is not a name: a separator, a drive designator,
        // and the two names a directory answers to itself.
        for name in [
            "../escape",
            "a/b",
            "a\\b",
            "a/b/c",
            "..\\escape",
            "C:file",
            "C:\\file",
            "D:",
            ".",
            "..",
        ] {
            match TransferName::new(name) {
                Err(TransferNameError::NotOneComponent) => {}
                other => {
                    return Err(format!(
                        "`{name}` was not refused as a path: {:?}",
                        other.map(|name| name.as_str().to_owned())
                    ));
                }
            }
        }
        // A NUL is a control character, so the label rule refuses it before the path rule is asked.
        match TransferName::new("a\0b") {
            Err(TransferNameError::Label(_)) => {}
            other => {
                return Err(format!(
                    "a name holding a NUL was not refused as a label: {:?}",
                    other.map(|name| name.as_str().to_owned())
                ));
            }
        }
        let names = [
            "trailing.",
            "trailing ",
            "CON",
            "con.txt",
            "COM1",
            "LPT9.tar.gz",
            "CONIN$",
            "CLOCK$",
            "COM¹",
            ".unfinished",
        ];
        for name in names {
            let file = Generated::new(name, 2 * CHUNK);
            let transfer = offer(&duo, &file)?;
            let state = drive_transfer(&sim, BUDGET, &transfer).await?;
            failed(state, TransferFailure::StoreFailed)
                .map_err(|why| format!("`{name}`: {why}"))?;
        }
        if !received.names().is_empty() {
            return Err(format!(
                "the directory holds {:?} after names it may not hold were offered",
                received.names()
            ));
        }
        if !received.unfinished().is_empty() {
            return Err(format!(
                "the unfinished place holds {:?} after names it may not hold were offered",
                received.unfinished()
            ));
        }
        let parent = received
            .dir()
            .parent()
            .ok_or("the sink's directory has no parent")?;
        if parent.join("escape").exists() {
            return Err("a refused name wrote a file beside the directory".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn a_full_unfinished_file_is_published_by_the_next_offer() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let received = Received::open(sim.place("received"), Unfinished::Keep)?;
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let want = file.bytes(0, usize::try_from(FILE_BYTES).expect("four chunks"));
        let duo = duo(
            &sim,
            &beacon,
            Files::sending(),
            Files::taking(received.sink()),
        )
        .await?;
        allow_files(&duo)?;
        let from = duo.sender.fingerprint();
        if received
            .sink()
            .write(&from, file.name(), &file.digest(), 0, &want)
            != Stored::Accepted
        {
            return Err("the sink refused a whole file handed to it directly".to_owned());
        }
        if received.unfinished().len() != 1 || !received.names().is_empty() {
            return Err(format!(
                "the crash state is not one unfinished file and no final one: {:?} / {:?}",
                received.unfinished(),
                received.names()
            ));
        }
        let connection = wait_live(
            &sim,
            &duo.sending.managed.connections,
            &duo.receiver.fingerprint(),
        )
        .await?;
        let answer = within(
            &sim,
            BUDGET,
            offer_frame(
                &connection,
                &offer_fields(file.name().as_str().as_bytes(), FILE_BYTES, &file.digest()),
                ANSWER_BYTES,
            ),
        )
        .await??;
        if answer_fields(&answer)?.status != 1 {
            return Err(
                "the offer a crash-left file was published for was not answered already complete"
                    .to_owned(),
            );
        }
        if received.read(FILE_NAME).as_deref() != Some(want.as_slice()) {
            return Err("the file a crash left did not land byte-exact".to_owned());
        }
        if !received.unfinished().is_empty() {
            return Err(format!(
                "the unfinished place holds {:?} after the file was put in place",
                received.unfinished()
            ));
        }
        let transfer = offer(&duo, &file)?;
        ended(
            drive_transfer(&sim, BUDGET, &transfer).await?,
            TransferState::Finished { bytes: FILE_BYTES },
        )?;
        Ok(())
    })
}

pub(crate) fn an_existing_name_is_never_replaced() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let received = Received::open(sim.place("received"), Unfinished::Remove)?;
        let before = b"a file the product put there".to_vec();
        fs::write(received.dir().join(FILE_NAME), &before).map_err(io_error)?;
        let duo = duo(
            &sim,
            &beacon,
            Files::sending(),
            Files::taking(received.sink()),
        )
        .await?;
        allow_files(&duo)?;
        let allowed = allowed_transfers(&duo.receiver)?;
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let transfer = offer(&duo, &file)?;
        failed(
            drive_transfer(&sim, BUDGET, &transfer).await?,
            TransferFailure::Conflict,
        )?;
        if received.read(FILE_NAME).as_deref() != Some(before.as_slice()) {
            return Err("the file under a taken name changed".to_owned());
        }
        if !received.unfinished().is_empty() {
            return Err(format!(
                "the unfinished place holds {:?} after a name it refused was offered",
                received.unfinished()
            ));
        }
        let after = allowed_transfers(&duo.receiver)?;
        if after != allowed {
            return Err(format!(
                "the log holds {after} entries for an authorised transfer, and held {allowed} \
                 before one answered `conflict`"
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_repeat_of_a_published_file_is_already_complete() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let received = Received::open(sim.place("received"), Unfinished::Remove)?;
        let duo = duo(
            &sim,
            &beacon,
            Files::sending(),
            Files::taking(received.sink()),
        )
        .await?;
        allow_files(&duo)?;
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let want = file.bytes(0, usize::try_from(FILE_BYTES).expect("four chunks"));
        let first = offer(&duo, &file)?;
        ended(
            drive_transfer(&sim, BUDGET, &first).await?,
            TransferState::Finished { bytes: FILE_BYTES },
        )?;
        let again = offer(&duo, &file)?;
        ended(
            drive_transfer(&sim, BUDGET, &again).await?,
            TransferState::Finished { bytes: FILE_BYTES },
        )?;
        if received.read(FILE_NAME).as_deref() != Some(want.as_slice()) {
            return Err("a file answered already complete was not left as it was".to_owned());
        }
        fs::remove_file(received.dir().join(FILE_NAME)).map_err(io_error)?;
        let third = offer(&duo, &file)?;
        ended(
            drive_transfer(&sim, BUDGET, &third).await?,
            TransferState::Finished { bytes: FILE_BYTES },
        )?;
        if received.read(FILE_NAME).as_deref() != Some(want.as_slice()) {
            return Err("a file deleted after it arrived was not delivered again".to_owned());
        }
        if !received.unfinished().is_empty() {
            return Err(format!(
                "the unfinished place holds {:?} after the file arrived three times",
                received.unfinished()
            ));
        }
        Ok(())
    })
}

/// A sink that has published nothing cannot vouch for the file it finds, so it refuses
/// at the offer.
pub(crate) fn a_published_name_the_sink_forgot_is_refused_at_the_end() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let received = Received::open(sim.place("received"), Unfinished::Remove)?;
        let sink = received.sink();
        let duo = duo(
            &sim,
            &beacon,
            Files::sending(),
            Files::taking(Arc::clone(&sink)),
        )
        .await?;
        allow_files(&duo)?;
        let peer = duo.sender.fingerprint();
        let mut published = Vec::with_capacity(MAX_PUBLISHED_NAMES + 1);
        for at in 0..=MAX_PUBLISHED_NAMES {
            let file = Generated::new(&format!("file-{at}.txt"), SMALL_BYTES);
            let name = file.name().clone();
            let bytes = file.bytes(0, usize::try_from(SMALL_BYTES).expect("a small file"));
            if sink.write(&peer, &name, &file.digest(), 0, &bytes) != Stored::Accepted {
                return Err(format!("the sink refused a first write of `{name}`"));
            }
            if sink.assembled(&peer, &name) != Some(file.digest()) {
                return Err(format!("the sink did not assemble `{name}` from its bytes"));
            }
            published.push((name, file.digest()));
        }
        let (first, _) = &published[0];
        let held = sink.held(&peer, first, SMALL_BYTES);
        if held.taken || held.bytes != 0 {
            return Err(format!(
                "the sink does not accept `{first}`, the first of {} published names: it holds \
                 {held:?}",
                MAX_PUBLISHED_NAMES + 1
            ));
        }
        if sink.assembled(&peer, first).is_some() {
            return Err(format!(
                "the sink still vouches for `{first}` after forgetting it: the offer would be \
                 answered complete"
            ));
        }
        let forgotten = Generated::new("file-0.txt", SMALL_BYTES);
        let transfer = offer(&duo, &forgotten)?;
        failed(
            drive_transfer(&sim, BUDGET, &transfer).await?,
            TransferFailure::StoreFailed,
        )?;
        let fresh = Received::open(received.dir().to_owned(), Unfinished::Remove)?;
        if !fresh.sink().held(&peer, first, SMALL_BYTES).taken {
            return Err(format!(
                "a sink that has published nothing does not refuse `{first}` at the offer"
            ));
        }
        let (last, digest) = published
            .last()
            .expect("the loop published at least one file");
        let held = sink.held(&peer, last, SMALL_BYTES);
        if held.taken || held.bytes != SMALL_BYTES || held.toward != Some(*digest) {
            return Err(format!(
                "the sink forgot `{last}` as well as `{first}`: it holds {held:?}"
            ));
        }
        if received.names().len() != MAX_PUBLISHED_NAMES + 1 {
            return Err(format!(
                "the directory holds {:?} after {} files arrived",
                received.names(),
                MAX_PUBLISHED_NAMES + 1
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_mismatched_digest_discards_the_file() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let received = Received::open(sim.place("received"), Unfinished::Remove)?;
        let duo = duo(
            &sim,
            &beacon,
            Files::sending(),
            Files::taking(received.sink()),
        )
        .await?;
        allow_files(&duo)?;
        let file = Generated::new(FILE_NAME, 2 * CHUNK);
        let mut offering = file.offering();
        let mut digest = *offering.digest.as_bytes();
        digest[0] ^= 0xff;
        offering.digest = Digest::from_slice(&digest).expect("a digest is 32 bytes");
        let wrong = transfer::send(
            duo.sending.transfers(),
            &duo.sending.managed.connections,
            &duo.sending.managed.endpoint,
            &duo.receiver.fingerprint(),
            offering,
        )
        .map_err(|error| error.to_string())?;
        failed(
            drive_transfer(&sim, BUDGET, &wrong).await?,
            TransferFailure::DigestMismatch,
        )?;
        if !received.names().is_empty() {
            return Err(format!(
                "the directory holds {:?} after a mismatched digest",
                received.names()
            ));
        }
        if !received.unfinished().is_empty() {
            return Err(format!(
                "the unfinished place holds {:?} after a mismatched digest",
                received.unfinished()
            ));
        }
        let right = offer(&duo, &file)?;
        ended(
            drive_transfer(&sim, BUDGET, &right).await?,
            TransferState::Finished { bytes: 2 * CHUNK },
        )?;
        let want = file.bytes(0, usize::try_from(2 * CHUNK).expect("two chunks"));
        if received.read(FILE_NAME).as_deref() != Some(want.as_slice()) {
            return Err(
                "the file offered again with its own digest did not land byte-exact".to_owned(),
            );
        }
        Ok(())
    })
}

pub(crate) fn two_peers_offering_one_name_do_not_overwrite() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let received = Received::open(sim.place("received"), Unfinished::Remove)?;
        let first = Generated::new(FILE_NAME, FILE_BYTES);
        let first_duo = duo(
            &sim,
            &beacon,
            Files::sending(),
            Files::taking(received.sink()),
        )
        .await?;
        allow_files(&first_duo)?;
        let transfer = offer(&first_duo, &first)?;
        ended(
            drive_transfer(&sim, BUDGET, &transfer).await?,
            TransferState::Finished { bytes: FILE_BYTES },
        )?;
        let published = first.bytes(0, usize::try_from(FILE_BYTES).expect("four chunks"));
        drop(first_duo);
        let other = Generated::new(FILE_NAME, FILE_BYTES + CHUNK);
        let second_duo = duo(
            &sim,
            &beacon,
            Files::sending(),
            Files::taking(received.sink()),
        )
        .await?;
        allow_files(&second_duo)?;
        let transfer = offer(&second_duo, &other)?;
        failed(
            drive_transfer(&sim, BUDGET, &transfer).await?,
            TransferFailure::Conflict,
        )?;
        if received.read(FILE_NAME).as_deref() != Some(published.as_slice()) {
            return Err("a second peer's offer changed a file the first peer published".to_owned());
        }
        if received.names() != [FILE_NAME.to_owned()] {
            return Err(format!(
                "the directory holds {:?} after two peers offered one name",
                received.names()
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_name_that_appears_during_a_transfer_is_not_replaced() -> Result<(), String> {
    block_on(async {
        for policy in [Unfinished::Remove, Unfinished::Keep] {
            let sim = Sim::new().map_err(io_error)?;
            let beacon = TestBeacon::start(&sim).map_err(io_error)?;
            let place = sim.place("received");
            let received = Received::open(place.clone(), policy)?;
            let file = Generated::new(FILE_NAME, FILE_BYTES);
            file.stall_every(1);
            let duo = duo(
                &sim,
                &beacon,
                Files::sending(),
                Files::taking(received.sink()),
            )
            .await?;
            allow_files(&duo)?;
            let transfer = offer(&duo, &file)?;
            advance_until(&sim, BUDGET, Duration::from_millis(100), || {
                !received.unfinished().is_empty()
            })
            .await
            .map_err(|why| {
                format!(
                    "{why}: the unfinished place holds {:?} and the transfer reads `{:?}`",
                    received.unfinished(),
                    transfer.state()
                )
            })?;
            let other = b"a file another writer put there".to_vec();
            fs::write(place.join(FILE_NAME), &other).map_err(io_error)?;
            file.stall_every(0);
            failed(
                drive_transfer(&sim, BUDGET, &transfer).await?,
                TransferFailure::StoreFailed,
            )?;
            if received.read(FILE_NAME).as_deref() != Some(other.as_slice()) {
                return Err("the file under the name the transfer reached was replaced".to_owned());
            }
            if received.names() != [FILE_NAME.to_owned()] {
                return Err(format!(
                    "the directory holds {:?} after a name appeared under a running transfer",
                    received.names()
                ));
            }
            match policy {
                Unfinished::Remove if !received.unfinished().is_empty() => {
                    return Err(format!(
                        "the unfinished place holds {:?} after a finished file could not be \
                         published under `Remove`",
                        received.unfinished()
                    ));
                }
                Unfinished::Keep if unfinished_bytes(&received)? != FILE_BYTES => {
                    return Err(format!(
                        "the unfinished place holds {} bytes after a finished file could not be \
                         published under `Keep`, not the whole {FILE_BYTES}",
                        unfinished_bytes(&received)?
                    ));
                }
                _ => {}
            }
        }
        Ok(())
    })
}

/// A transfer still moving is not merely unfinished: the wait bound does not count against it.
pub(crate) fn a_transfer_that_ran_past_the_wait_bound_still_resumes() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let length = 2 * 1024 * 1024;
        let file = Generated::new(FILE_NAME, length);
        let name = file.name().clone();
        let from = duo.sender.fingerprint();
        hashing.slow(22);
        let transfer = offer(&duo, &file)?;
        let start = sim.clock().elapsed();
        advance_until(&sim, TRANSFER_WAIT * 2, Duration::from_secs(5), || {
            sim.clock().elapsed() > start + TRANSFER_WAIT + Duration::from_secs(30)
        })
        .await?;
        if !matches!(transfer.state(), TransferState::Running { .. }) {
            return Err(format!(
                "the transfer reads `{:?}` after {:?} of moving, not running",
                transfer.state(),
                sim.clock().elapsed() - start
            ));
        }
        if hashing.held_bytes(&from, &name) < length / 2 {
            return Err(format!(
                "the sink holds {} bytes of a {length}-byte file after {:?} of moving: the case \
                 did not keep the transfer running past the wait bound",
                hashing.held_bytes(&from, &name),
                sim.clock().elapsed() - start
            ));
        }
        sim.link().silence(duo.receiver.addr());
        if !duo
            .sending
            .managed
            .connections
            .disconnect(&duo.receiver.fingerprint())
        {
            return Err("the pair had no live connection to close".to_owned());
        }
        advance_until(&sim, BUDGET, Duration::from_millis(100), || {
            transfer.state() == TransferState::Waiting
        })
        .await
        .map_err(|why| format!("{why}: the transfer reads `{:?}`", transfer.state()))?;
        sim.clock()
            .advance(TRANSFER_STALL + Duration::from_secs(10))
            .await;
        if transfer.state() != TransferState::Waiting {
            return Err(format!(
                "the transfer reads `{:?}` after {:?} with no pair, not waiting",
                transfer.state(),
                TRANSFER_STALL + Duration::from_secs(10)
            ));
        }
        sim.link().resume(duo.receiver.addr());
        let state = drive_transfer_in(&sim, BUDGET * 4, Duration::from_secs(1), &transfer).await?;
        ended(state, TransferState::Finished { bytes: length })?;
        if hashing.held_bytes(&from, &name) != length {
            return Err(format!(
                "the sink holds {} bytes of a {length}-byte file",
                hashing.held_bytes(&from, &name)
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_waiting_transfer_that_never_resumes_ends() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let file = Generated::new(FILE_NAME, LONG_BYTES);
        let name = file.name().clone();
        let from = duo.sender.fingerprint();
        file.stall_every(2);
        let transfer = offer(&duo, &file)?;
        advance_until(&sim, BUDGET, Duration::from_millis(10), || {
            hashing.held_bytes(&from, &name) > 0
        })
        .await
        .map_err(|why| {
            format!(
                "{why}: the sink holds {} bytes and the transfer reads `{:?}`",
                hashing.held_bytes(&from, &name),
                transfer.state()
            )
        })?;
        sim.link().silence(duo.receiver.addr());
        if !duo
            .sending
            .managed
            .connections
            .disconnect(&duo.receiver.fingerprint())
        {
            return Err("the pair had no live connection to close".to_owned());
        }
        advance_until(&sim, BUDGET, Duration::from_millis(100), || {
            transfer.state() == TransferState::Waiting
        })
        .await
        .map_err(|why| format!("{why}: the transfer reads `{:?}`", transfer.state()))?;
        advance_until(
            &sim,
            TRANSFER_WAIT + 2 * TRANSFER_STALL,
            Duration::from_secs(30),
            || incoming_state(&duo, &name).is_ok_and(|state| state.is_some_and(|s| s.is_over())),
        )
        .await
        .map_err(|why| {
            format!(
                "{why}: the receiving machine reads `{:?}`",
                incoming_state(&duo, &name)
            )
        })?;
        let arriving = incoming_state(&duo, &name)?;
        let ended_without_a_pair = Some(TransferState::Failed {
            failure: TransferFailure::NoPair,
        });
        if arriving != ended_without_a_pair {
            return Err(format!(
                "the receiving machine reads `{arriving:?}` of a transfer that waited \
                 {TRANSFER_WAIT:?} for a pair that never came, not `no pair`"
            ));
        }
        let state = drive_transfer_in(&sim, BUDGET, Duration::from_secs(1), &transfer).await?;
        failed(state, TransferFailure::NoPair)
    })
}

/// A record this machine cannot read is waited for, but bounded.
pub(crate) fn a_record_that_cannot_be_read_ends_the_transfer() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let file = Generated::new(FILE_NAME, LONG_BYTES);
        let name = file.name().clone();
        let from = duo.sender.fingerprint();
        hashing.accept_burst(1);
        let transfer = offer(&duo, &file)?;
        advance_until(&sim, BUDGET, Duration::from_millis(10), || {
            hashing.held_bytes(&from, &name) > 0
        })
        .await
        .map_err(|why| {
            format!(
                "{why}: the sink holds {} bytes and the transfer reads `{:?}`",
                hashing.held_bytes(&from, &name),
                transfer.state()
            )
        })?;
        duo.sender
            .root
            .write_record(&duo.receiver.fingerprint(), b"not a record at all")
            .map_err(io_error)?;
        sim.link().silence(duo.receiver.addr());
        sim.clock()
            .advance(TRANSFER_WAIT + Duration::from_secs(10))
            .await;
        let state = drive_transfer_in(&sim, BUDGET, Duration::from_secs(1), &transfer).await?;
        if matches!(
            state,
            TransferState::Failed {
                failure: TransferFailure::NoPair,
            }
        ) {
            return Err(format!(
                "the transfer ended `{state:?}`, naming the pair rather than this machine's own \
                 record"
            ));
        }
        failed(state, TransferFailure::NoProgress)
    })
}

pub(crate) fn a_retry_never_reports_its_own_transfer_as_running() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        hashing.accept_burst(1);
        let length = 9 * 1024 * 1024;
        let file = Generated::new(FILE_NAME, length);
        let name = file.name().clone();
        let from = duo.sender.fingerprint();
        let transfer = offer(&duo, &file)?;
        advance_until(&sim, BUDGET, Duration::from_millis(10), || {
            moved(&transfer) > 0 && hashing.writes() >= 1
        })
        .await
        .map_err(|why| {
            format!(
                "{why}: the transfer reads `{:?}` and the sink was written {} times",
                transfer.state(),
                hashing.writes()
            )
        })?;
        sim.clock().advance(Duration::from_secs(10)).await;
        if !duo
            .sending
            .managed
            .connections
            .disconnect(&duo.receiver.fingerprint())
        {
            return Err("the pair had no live connection to close".to_owned());
        }
        advance_until(&sim, BUDGET, Duration::from_millis(100), || {
            transfer.state() == TransferState::Waiting
        })
        .await
        .map_err(|why| format!("{why}: the transfer reads `{:?}`", transfer.state()))?;
        wait_live(
            &sim,
            &duo.sending.managed.connections,
            &duo.receiver.fingerprint(),
        )
        .await?;
        let asked = hashing.held_asks();
        sim.clock().advance(Duration::from_secs(5)).await;
        if hashing.held_asks() != asked {
            return Err(format!(
                "the sink was asked what it holds {} more times while the receiving machine's \
                 first stream still held the name: the retry was not answered `running`",
                hashing.held_asks() - asked
            ));
        }
        let state =
            drive_transfer_in(&sim, TRANSFER_WAIT, Duration::from_secs(1), &transfer).await?;
        if matches!(state, TransferState::AlreadyRunning) {
            return Err(
                "the sender was told its own transfer was already running on the receiving \
                 machine"
                    .to_owned(),
            );
        }
        if !matches!(
            state,
            TransferState::Failed {
                failure: TransferFailure::StoreFailed | TransferFailure::NoProgress,
            }
        ) {
            return Err(format!(
                "the transfer ended `{state:?}`, which is neither the receiving side's own \
                 failure nor the stall bound"
            ));
        }
        if hashing.held_bytes(&from, &name) == 0 {
            return Err(
                "the sink holds nothing: the case never got past the first chunk".to_owned(),
            );
        }
        Ok(())
    })
}

/// A store failure, not a digest mismatch.
pub(crate) fn a_sink_that_cannot_answer_the_digest_is_a_store_failure() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let name = file.name().clone();
        let from = duo.sender.fingerprint();
        hashing.cannot_answer();
        let transfer = offer(&duo, &file)?;
        let state = drive_transfer(&sim, BUDGET, &transfer).await?;
        ended(
            state,
            TransferState::Failed {
                failure: TransferFailure::StoreFailed,
            },
        )?;
        if !hashing.finished(&from, &name) {
            return Err("the sink was never asked what it assembled".to_owned());
        }
        let arriving = incoming_state(&duo, &name)?;
        let store_failed = Some(TransferState::Failed {
            failure: TransferFailure::StoreFailed,
        });
        if arriving != store_failed {
            return Err(format!(
                "the receiving machine reads `{arriving:?}` of a sink that could not say what it \
                 assembled, not a store failure"
            ));
        }
        Ok(())
    })
}

/// Answered nothing, not refused: the sender keeps asking.
pub(crate) fn an_offer_to_an_unbound_pair_is_answered_nothing() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = wired_pair(&sim, &beacon, Files::sending(), Files::taking(sink))?;
        connect(&sim, &duo).await?;
        duo.receiver
            .root
            .remove_record(&duo.sender.fingerprint())
            .map_err(io_error)?;
        duo.receiver
            .records()
            .record_pairing(duo.sender.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        allow_files(&duo)?;
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let name = file.name().clone();
        let from = duo.sender.fingerprint();
        let transfer = offer(&duo, &file)?;
        let start = sim.clock().elapsed();
        advance_until(&sim, BUDGET, Duration::from_millis(100), || {
            sim.clock().elapsed() > start + Duration::from_secs(15)
        })
        .await?;
        if hashing.held_bytes(&from, &name) != 0 {
            return Err(format!(
                "the sink holds {} bytes for an offer that named no pair",
                hashing.held_bytes(&from, &name)
            ));
        }
        if incoming_state(&duo, &name)?.is_some() {
            return Err(format!(
                "the receiving machine holds a transfer under `{name}` an offer with no pair \
                 never authorised"
            ));
        }
        let state = transfer.state();
        if state.is_over() {
            return Err(format!(
                "the transfer reads `{state:?}` after an offer the receiving machine answered \
                 nothing"
            ));
        }
        if matches!(
            state,
            TransferState::Failed {
                failure: TransferFailure::Refused { .. },
            }
        ) {
            return Err(format!(
                "an offer with no pair was refused at a step: `{state:?}`"
            ));
        }
        duo.receiver
            .rights()?
            .bind(
                &duo.sender.fingerprint(),
                binding("second-account", "second-instance", &duo.assistant)?,
            )
            .map_err(|error| error.to_string())?;
        let state = drive_transfer_in(&sim, BUDGET, Duration::from_secs(1), &transfer).await?;
        ended(state, TransferState::Finished { bytes: FILE_BYTES })?;
        if hashing.held_bytes(&from, &name) != FILE_BYTES {
            return Err(format!(
                "the sink holds {} bytes of a {FILE_BYTES}-byte file offered through the unbound \
                 window",
                hashing.held_bytes(&from, &name)
            ));
        }
        Ok(())
    })
}

/// Ends as the pair, not as a limit.
pub(crate) fn a_pair_that_never_binds_ends_as_the_pair() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = wired_pair(&sim, &beacon, Files::sending(), Files::taking(sink))?;
        connect(&sim, &duo).await?;
        duo.receiver
            .root
            .remove_record(&duo.sender.fingerprint())
            .map_err(io_error)?;
        duo.receiver
            .records()
            .record_pairing(duo.sender.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        allow_files(&duo)?;
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let name = file.name().clone();
        let transfer = offer(&duo, &file)?;
        let state = drive_transfer_in(
            &sim,
            TRANSFER_WAIT + BUDGET,
            Duration::from_secs(1),
            &transfer,
        )
        .await?;
        failed(state, TransferFailure::NoPair)?;
        if hashing.held_bytes(&duo.sender.fingerprint(), &name) != 0 {
            return Err(format!(
                "the sink holds {} bytes for a pair that never bound",
                hashing.held_bytes(&duo.sender.fingerprint(), &name)
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_stop_during_the_tail_is_stopped() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        hashing.slow(30);
        let sink: Arc<dyn Sink> = hashing.clone();
        let duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let name = file.name().clone();
        let transfer = offer(&duo, &file)?;
        advance_until(&sim, BUDGET, Duration::from_millis(100), || {
            moved(&transfer) == FILE_BYTES
        })
        .await
        .map_err(|why| format!("{why}: the transfer reads `{:?}`", transfer.state()))?;
        if hashing.held_bytes(&duo.sender.fingerprint(), &name) >= FILE_BYTES {
            return Err("the sink stored the whole file before the tail began".to_owned());
        }
        transfer.stop();
        let stopped = sim.clock().elapsed();
        advance_until(&sim, BUDGET, Duration::from_millis(100), || {
            sim.clock().elapsed() > stopped + Duration::from_secs(5)
        })
        .await?;
        ended(transfer.state(), TransferState::Stopped)?;
        let transfers = duo.sending.transfers();
        let mut later = Vec::new();
        for name in ["after-the-stop.bin", "after-the-stop-too.bin"] {
            let file = Generated::new(name, FILE_BYTES);
            later.push(
                transfer::send(
                    transfers,
                    &duo.sending.managed.connections,
                    &duo.sending.managed.endpoint,
                    &duo.receiver.fingerprint(),
                    file.offering(),
                )
                .map_err(|error| {
                    format!("a transfer after a stop in the tail was refused: {error}")
                })?,
            );
        }
        for each in &later {
            each.stop();
        }
        Ok(())
    })
}

pub(crate) fn a_verdict_past_the_receivers_stall_bound_is_heard() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let clock = sim.clock().clone();
        let raw = raw_pair_with(&sim, &beacon, move |receiver| {
            // Two and a half seconds past the bound, and well inside the margin it allows past it.
            raw_late_verdict(
                receiver,
                &clock,
                TRANSFER_STALL + Duration::from_millis(2500),
            )
        })
        .await?;
        let (receiver, managed, transfers) = (&raw.receiver, &raw.managed, &raw.transfers);
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let transfer = transfer::send(
            transfers,
            &managed.connections,
            &managed.endpoint,
            &receiver.fingerprint(),
            file.offering(),
        )
        .map_err(|error| error.to_string())?;
        let state = drive_transfer_in(&sim, BUDGET, Duration::from_millis(500), &transfer).await?;
        ended(state, TransferState::Finished { bytes: FILE_BYTES })
    })
}

pub(crate) fn a_stop_during_a_dial_is_stopped() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (sender, receiver) = paired_machines(&sim)?;
        let sink: Arc<dyn Sink> = Store::hashing();
        let duo = wire_pair(
            &sim,
            &beacon,
            sender,
            receiver,
            Files::sending(),
            Files::taking(sink),
            Arc::new(NoFloor),
        )?;
        allow_files(&duo)?;
        let peer = duo.receiver.fingerprint();
        sim.link().silence(duo.receiver.addr());
        let file = Generated::new("a-stop-during-the-dial.bin", FILE_BYTES);
        let transfer = offer(&duo, &file)?;
        advance_until(&sim, BUDGET, Duration::from_millis(100), || {
            matches!(
                duo.sending.managed.connections.recovery(&peer),
                Recovery::Dialling { .. }
            )
        })
        .await
        .map_err(|why| {
            format!(
                "{why}: the pair reads `{}`",
                duo.sending.managed.connections.recovery(&peer)
            )
        })?;
        transfer.stop();
        ended(transfer.state(), TransferState::Stopped)?;
        sim.link().resume(duo.receiver.addr());
        advance_until(&sim, BUDGET, Duration::from_millis(100), || {
            matches!(
                duo.sending.managed.connections.recovery(&peer),
                Recovery::Connected
            )
        })
        .await
        .map_err(|why| {
            format!(
                "{why}: the dial reads `{}`",
                duo.sending.managed.connections.recovery(&peer)
            )
        })?;
        ended(transfer.state(), TransferState::Stopped)?;
        let mut later = Vec::new();
        for name in ["after-the-dial.bin", "after-the-dial-too.bin"] {
            let file = Generated::new(name, FILE_BYTES);
            later.push(offer(&duo, &file).map_err(|error| {
                format!("a transfer after a stop during the dial was refused: {error}")
            })?);
        }
        for each in &later {
            each.stop();
        }
        Ok(())
    })
}

/// Cut off inside its frame is a lost attempt, never a refusal.
pub(crate) fn a_truncated_answer_is_a_lost_attempt() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let mut resume = Vec::new();
        resume.extend_from_slice(&field(0x01, &[10]));
        resume.extend_from_slice(&field(0x02, &0u64.to_be_bytes()));
        let full = answer_frame(&resume);
        let cut = full[..29].to_vec();
        // Status 3 is `refused`; 0x04 is which step: 2 is the right.
        let mut refused = Vec::new();
        refused.extend_from_slice(&field(0x01, &[3]));
        refused.extend_from_slice(&field(0x04, &[2]));
        let raw = raw_pair(&sim, &beacon, vec![cut, answer_frame(&refused)]).await?;
        let (receiver, managed, transfers) = (&raw.receiver, &raw.managed, &raw.transfers);
        let file = Generated::new("a-cut-off.bin", FILE_BYTES);
        let transfer = transfer::send(
            transfers,
            &managed.connections,
            &managed.endpoint,
            &receiver.fingerprint(),
            file.offering(),
        )
        .map_err(|error| error.to_string())?;
        let state = drive_transfer_in(&sim, BUDGET, Duration::from_secs(1), &transfer).await?;
        failed(state, TransferFailure::Refused { step: Step::Right })
    })
}

pub(crate) fn a_peer_that_repeats_one_offset_is_abandoned() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let mut resume = Vec::new();
        resume.extend_from_slice(&field(0x01, &[10]));
        resume.extend_from_slice(&field(0x02, &0u64.to_be_bytes()));
        let mut word = Vec::new();
        word.extend_from_slice(&field(0x01, &[2]));
        word.extend_from_slice(&field(0x02, &0u64.to_be_bytes()));
        let raw = raw_pair_with(&sim, &beacon, move |receiver| {
            raw_repeating_receiver(
                receiver,
                answer_frame(&resume),
                answer_frame(&word),
                REPEATS,
            )
        })
        .await?;
        let (receiver, managed, transfers) = (&raw.receiver, &raw.managed, &raw.transfers);
        let file = Generated::new("one-offset.bin", FILE_BYTES);
        let transfer = transfer::send(
            transfers,
            &managed.connections,
            &managed.endpoint,
            &receiver.fingerprint(),
            file.offering(),
        )
        .map_err(|error| error.to_string())?;
        let state = drive_transfer_in(
            &sim,
            TRANSFER_STALL + BUDGET,
            Duration::from_secs(1),
            &transfer,
        )
        .await?;
        failed(state, TransferFailure::NoProgress)?;
        let spent = sim.clock().elapsed();
        if spent < TRANSFER_STALL {
            return Err(format!(
                "the transfer was over after {spent:?}, before the {TRANSFER_STALL:?} bound that \
                 a repeated offset may not hold off"
            ));
        }
        Ok(())
    })
}

pub(crate) fn an_offer_answered_with_nothing_new_is_abandoned() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let answered = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&answered);
        let raw = raw_pair_with(&sim, &beacon, |receiver| {
            raw_slow_repeating_receiver(receiver, sim.clock(), LATE_ANSWER, counted)
        })
        .await?;
        let (receiver, managed, transfers) = (&raw.receiver, &raw.managed, &raw.transfers);
        let file = Generated::new("one-hanging-offer.bin", FILE_BYTES);
        let transfer = transfer::send(
            transfers,
            &managed.connections,
            &managed.endpoint,
            &receiver.fingerprint(),
            file.offering(),
        )
        .map_err(|error| error.to_string())?;
        let state = drive_transfer_in(
            &sim,
            TRANSFER_STALL + BUDGET,
            Duration::from_secs(1),
            &transfer,
        )
        .await?;
        failed(state, TransferFailure::NoProgress)?;
        let spent = sim.clock().elapsed();
        if spent < TRANSFER_STALL {
            return Err(format!(
                "the transfer was over after {spent:?}, before the {TRANSFER_STALL:?} bound that \
                 nothing moving may not hold off"
            ));
        }
        let offers = answered.load(Ordering::SeqCst);
        let allowed =
            usize::try_from(SILENT_OFFERS).expect("a silent-offer bound is a small count");
        if offers > allowed {
            return Err(format!(
                "the transfer made {offers} offers to spend one stall bound: the time an attempt \
                 spends being answered with nothing is not counted against it"
            ));
        }
        Ok(())
    })
}

/// The bound is spent on the attempt itself, not only on the pause after it.
pub(crate) fn a_hanging_offer_spends_the_wait_bound() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let offers = Arc::new(Mutex::new(Vec::new()));
        let counted = Arc::clone(&offers);
        let clock = sim.clock().clone();
        let raw = raw_pair_with(&sim, &beacon, move |receiver| {
            raw_mostly_silent_receiver(receiver, &clock, Silence::Hold, None, counted)
        })
        .await?;
        let (receiver, managed, transfers) = (&raw.receiver, &raw.managed, &raw.transfers);
        let file = Generated::new("a-hanging-offer.bin", FILE_BYTES);
        let transfer = transfer::send(
            transfers,
            &managed.connections,
            &managed.endpoint,
            &receiver.fingerprint(),
            file.offering(),
        )
        .map_err(|error| error.to_string())?;
        let state = drive_transfer_in(
            &sim,
            TRANSFER_WAIT + BUDGET,
            Duration::from_secs(1),
            &transfer,
        )
        .await?;
        failed(state, TransferFailure::NoPair)?;
        let spent = sim.clock().elapsed();
        if spent < TRANSFER_WAIT {
            return Err(format!(
                "the transfer was over after {spent:?}, before the {TRANSFER_WAIT:?} bound that \
                 an unanswered offer must spend"
            ));
        }
        let rounds = offers
            .lock()
            .expect("the offer times are not poisoned")
            .len();
        let allowed =
            usize::try_from(TRANSFER_WAIT.as_secs() / TRANSFER_ANSWER_BUDGET.as_secs() + 3)
                .expect("a wait bound is a small count");
        if rounds > allowed {
            return Err(format!(
                "the transfer made {rounds} offers to spend one wait bound: the time an attempt \
                 spends being answered with nothing is not counted against it"
            ));
        }
        Ok(())
    })
}

/// A second, then double, capped at eight.
pub(crate) fn a_silent_pair_is_asked_again_at_a_doubling_gap() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let offers = Arc::new(Mutex::new(Vec::new()));
        let counted = Arc::clone(&offers);
        let clock = sim.clock().clone();
        let raw = raw_pair_with(&sim, &beacon, move |receiver| {
            raw_mostly_silent_receiver(receiver, &clock, Silence::End, None, counted)
        })
        .await?;
        let (receiver, managed, transfers) = (&raw.receiver, &raw.managed, &raw.transfers);
        let file = Generated::new("a-silent-pair.bin", FILE_BYTES);
        let transfer = transfer::send(
            transfers,
            &managed.connections,
            &managed.endpoint,
            &receiver.fingerprint(),
            file.offering(),
        )
        .map_err(|error| error.to_string())?;
        let minute = Duration::from_secs(60);
        advance_until(&sim, BUDGET, Duration::from_secs(1), || {
            sim.clock().elapsed() > minute
        })
        .await?;
        let times = offers
            .lock()
            .expect("the offer times are not poisoned")
            .clone();
        if times.len() < 5 {
            return Err(format!(
                "the transfer made {} offers in {minute:?}: too few to read the schedule",
                times.len()
            ));
        }
        let mut expected = Duration::from_secs(1);
        for (index, pair) in times.windows(2).enumerate() {
            let gap = pair[1] - pair[0];
            if gap != expected {
                return Err(format!(
                    "the gap after offer {index} is {gap:?}, not the {expected:?} the doubling \
                     states"
                ));
            }
            expected = (expected * 2).min(Duration::from_secs(8));
        }
        ended(transfer.state(), TransferState::Waiting)
    })
}

/// A half-read frame is kept and continued, not read as a new one.
pub(crate) fn an_answer_cut_by_a_poll_is_continued() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let clock = sim.clock().clone();
        let raw = raw_pair_with(&sim, &beacon, move |receiver| {
            raw_split_answer_receiver(receiver, &clock, Duration::from_secs(2))
        })
        .await?;
        let (receiver, managed, transfers) = (&raw.receiver, &raw.managed, &raw.transfers);
        let file = Generated::new("a-cut-by-a-poll.bin", FILE_BYTES);
        let transfer = transfer::send(
            transfers,
            &managed.connections,
            &managed.endpoint,
            &receiver.fingerprint(),
            file.offering(),
        )
        .map_err(|error| error.to_string())?;
        let state = drive_transfer_in(&sim, BUDGET, Duration::from_secs(1), &transfer).await?;
        ended(state, TransferState::Finished { bytes: FILE_BYTES })
    })
}

/// A throttle after an answer is the start limit, not the pair.
pub(crate) fn a_pair_that_answered_is_not_a_pair_that_was_not_there() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let asked = u32::try_from(TRANSFER_THROTTLE_CAP.as_secs())
            .expect("a throttle cap is far below four billion seconds");
        let throttle = answer_frame(
            &[
                field(0x01, &[5]),
                field(0x04, &[2]),
                field(0x03, &asked.to_be_bytes()),
            ]
            .concat(),
        );
        let lost = SILENT_OFFERS as usize;
        let raw = raw_pair_with(&sim, &beacon, move |receiver| {
            raw_running_then_throttling_receiver(receiver, lost, throttle)
        })
        .await?;
        let (receiver, managed, transfers) = (&raw.receiver, &raw.managed, &raw.transfers);
        let file = Generated::new("a-answered-offer.bin", FILE_BYTES);
        let transfer = transfer::send(
            transfers,
            &managed.connections,
            &managed.endpoint,
            &receiver.fingerprint(),
            file.offering(),
        )
        .map_err(|error| error.to_string())?;
        let state = drive_transfer_in(
            &sim,
            TRANSFER_WAIT + BUDGET,
            Duration::from_secs(1),
            &transfer,
        )
        .await?;
        failed(
            state,
            TransferFailure::Limit {
                which: TransferLimit::Starts,
                retry_after: Some(TRANSFER_THROTTLE_CAP),
            },
        )?;
        let spent = sim.clock().elapsed();
        if spent < TRANSFER_WAIT {
            return Err(format!(
                "the transfer was over after {spent:?}, before the {TRANSFER_WAIT:?} bound a \
                 throttle streak must spend: it ended for some reason other than the streak"
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_pair_that_answered_and_then_went_silent_ends_as_the_pair() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let offers = Arc::new(Mutex::new(Vec::new()));
        let counted = Arc::clone(&offers);
        let clock = sim.clock().clone();
        let raw = raw_pair_with(&sim, &beacon, move |receiver| {
            let running =
                answer_frame(&[field(0x01, &[2]), field(0x02, &0u64.to_be_bytes())].concat());
            raw_mostly_silent_receiver(
                receiver,
                &clock,
                Silence::End,
                Some(OneAnswer {
                    offer: 2,
                    bytes: running,
                }),
                counted,
            )
        })
        .await?;
        let (receiver, managed, transfers) = (&raw.receiver, &raw.managed, &raw.transfers);
        let file = Generated::new("answered-then-silent.bin", FILE_BYTES);
        let transfer = transfer::send(
            transfers,
            &managed.connections,
            &managed.endpoint,
            &receiver.fingerprint(),
            file.offering(),
        )
        .map_err(|error| error.to_string())?;
        let state = drive_transfer_in(
            &sim,
            TRANSFER_WAIT + BUDGET,
            Duration::from_secs(1),
            &transfer,
        )
        .await?;
        failed(state, TransferFailure::NoPair)?;
        let spent = sim.clock().elapsed();
        if spent < TRANSFER_WAIT {
            return Err(format!(
                "the transfer was over after {spent:?}, before the {TRANSFER_WAIT:?} bound a pair \
                 that answered once and then stopped answering must spend"
            ));
        }
        let times = offers
            .lock()
            .expect("the offer times are not poisoned")
            .clone();
        if times.len() < 3 {
            return Err(format!(
                "the transfer made {} offers: the answered attempt was not followed by another \
                 the pair left unanswered",
                times.len()
            ));
        }
        // The answered attempt reset the retry gap to one second.
        let after_answer = times[2] - times[1];
        if after_answer != Duration::from_secs(1) {
            return Err(format!(
                "the offer after the answered one came {after_answer:?} later, not the one-second \
                 gap an answer resets: the `running` answer never reached the transfer"
            ));
        }
        Ok(())
    })
}

/// The sending side's bound outlasts the receiving side's worst bound.
pub(crate) fn a_store_that_spends_its_whole_bound_is_heard() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let clock = sim.clock().clone();
        let raw = raw_pair_with(&sim, &beacon, move |receiver| {
            raw_late_store_failure(
                receiver,
                &clock,
                TRANSFER_STALL + Duration::from_millis(3500),
            )
        })
        .await?;
        let (receiver, managed, transfers) = (&raw.receiver, &raw.managed, &raw.transfers);
        let file = Generated::new("a-slow-store.bin", 2 * MAX_STREAM_BYTES as u64);
        let transfer = transfer::send(
            transfers,
            &managed.connections,
            &managed.endpoint,
            &receiver.fingerprint(),
            file.offering(),
        )
        .map_err(|error| error.to_string())?;
        let state = drive_transfer_in(
            &sim,
            TRANSFER_STALL + BUDGET,
            Duration::from_secs(1),
            &transfer,
        )
        .await?;
        failed(state, TransferFailure::StoreFailed)?;
        let spent = sim.clock().elapsed();
        if spent < TRANSFER_STALL {
            return Err(format!(
                "the transfer was over after {spent:?}, before the {TRANSFER_STALL:?} the \
                 receiving machine's sink spends before it answers"
            ));
        }
        Ok(())
    })
}

/// An accepted write does not refresh the attempt's own stall clock.
pub(crate) fn a_write_the_stream_accepts_is_not_progress() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let clock = sim.clock().clone();
        let raw = raw_pair_with(&sim, &beacon, move |receiver| {
            raw_slow_drain(receiver, &clock, 6 * 1024 * 1024, Duration::from_secs(10))
        })
        .await?;
        let (receiver, managed, transfers) = (&raw.receiver, &raw.managed, &raw.transfers);
        let file = Generated::new(
            "a-slow-drain.bin",
            MAX_BUFFERED_BYTES as u64 + MAX_STREAM_BYTES as u64,
        );
        let transfer = transfer::send(
            transfers,
            &managed.connections,
            &managed.endpoint,
            &receiver.fingerprint(),
            file.offering(),
        )
        .map_err(|error| error.to_string())?;
        let state = drive_transfer_in(
            &sim,
            TRANSFER_STALL + Duration::from_secs(30),
            Duration::from_secs(1),
            &transfer,
        )
        .await?;
        failed(state, TransferFailure::NoProgress)?;
        let spent = sim.clock().elapsed();
        if spent < TRANSFER_STALL {
            return Err(format!(
                "the transfer was over after {spent:?}, before the {TRANSFER_STALL:?} bound that \
                 bytes the stream accepted may not hold off"
            ));
        }
        Ok(())
    })
}

/// A decision filed after its round has ended still ends the service, and outranks a
/// fault of the moment.
#[cfg(unix)]
pub(crate) fn a_decision_outlives_its_round() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let sink: Arc<dyn Sink> = Store::hashing();
        let mut duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        // The queue must exist for its unreadable state to be a fault of the moment rather
        // than an absent queue.
        messages::send(
            &duo.arriving.messages,
            &duo.sender.fingerprint(),
            b"queued behind a queue that cannot be read",
        )
        .map_err(|error| error.to_string())?;
        duo.receiver
            .storage()
            .set_message_mode(&duo.sender.fingerprint(), 0o000)
            .map_err(io_error)?;
        sim.clock().advance(Duration::from_secs(2)).await;
        if duo.arriving.service.is_finished() {
            return Err(
                "a queue this machine cannot read ended the receiving service instead of being \
                 retried"
                    .to_owned(),
            );
        }

        let hidden = duo
            .receiver
            .storage()
            .remove_records_dir()
            .map_err(io_error)?;
        let first = Generated::new("first-report.pdf", FILE_BYTES);
        let _first = offer(&duo, &first)?;
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        if duo.arriving.service.is_finished() {
            return Err(
                "a records directory that is not there ended the receiving service instead of \
                 being retried"
                    .to_owned(),
            );
        }
        hidden.restore().map_err(io_error)?;

        duo.receiver
            .storage()
            .write_audit(b"not an audit")
            .map_err(io_error)?;
        let second = Generated::new("second-report.pdf", FILE_BYTES);
        let _second = offer(&duo, &second)?;
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }

        let ending = within(&sim, BUDGET, &mut duo.arriving.service)
            .await?
            .map_err(|error| format!("the service task did not finish: {error}"))?;
        match ending {
            Err(InboxError::Transfers(error)) if matches!(&*error, TransferError::Audit(_)) => {
                let text = error.to_string();
                if !text.contains("audit") {
                    return Err(format!("the refusal does not name the audit log: `{text}`"));
                }
            }
            other => {
                return Err(format!(
                    "the service ended with `{other:?}`, not the transfer layer's audit decision"
                ));
            }
        }
        Ok(())
    })
}

/// A created directory is 0700 and its published files 0600.
#[cfg(unix)]
pub(crate) fn the_sink_directory_is_private() -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let dir = sim.place("received");
        let received = Received::open(dir.clone(), Unfinished::Remove)?;
        let mode_of = |path: &std::path::Path| {
            fs::metadata(path)
                .map(|metadata| metadata.permissions().mode() & 0o777)
                .map_err(io_error)
        };
        for (what, path) in [
            ("the directory the sink created", dir.clone()),
            ("the unfinished place", dir.join(UNFINISHED_DIR)),
        ] {
            let mode = mode_of(&path)?;
            if mode != 0o700 {
                return Err(format!("{what} has mode {mode:o}, not 0700"));
            }
        }
        let duo = duo(
            &sim,
            &beacon,
            Files::sending(),
            Files::taking(received.sink()),
        )
        .await?;
        allow_files(&duo)?;
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let transfer = offer(&duo, &file)?;
        ended(
            drive_transfer(&sim, BUDGET, &transfer).await?,
            TransferState::Finished { bytes: FILE_BYTES },
        )?;
        let mode = mode_of(&received.dir().join(FILE_NAME))?;
        if mode != 0o600 {
            return Err(format!("the published file has mode {mode:o}, not 0600"));
        }
        // A directory another account can write in is refused, named, and left as it was found.
        let open = sim.place("open");
        fs::create_dir(&open).map_err(io_error)?;
        fs::set_permissions(&open, fs::Permissions::from_mode(0o775)).map_err(io_error)?;
        let named = open.display().to_string();
        match Received::open(open.clone(), Unfinished::Remove) {
            Err(why) if why.contains(&named) => {}
            Err(why) => {
                return Err(format!(
                    "a writable directory was refused as `{why}`, which does not name it"
                ));
            }
            Ok(_) => return Err("a directory another account can write in was accepted".to_owned()),
        }
        let mode = mode_of(&open)?;
        if mode != 0o775 {
            return Err(format!(
                "a refused directory was repaired to mode {mode:o}, not left at 0775"
            ));
        }
        // One another account can only read is accepted: reading takes no file away.
        let readable = sim.place("readable");
        fs::create_dir(&readable).map_err(io_error)?;
        fs::set_permissions(&readable, fs::Permissions::from_mode(0o755)).map_err(io_error)?;
        if Received::open(readable, Unfinished::Remove).is_err() {
            return Err("a directory another account can only read was refused".to_owned());
        }
        // A link at the path is refused as a link, whatever it points at.
        let link = sim.place("linked");
        std::os::unix::fs::symlink(&dir, &link).map_err(io_error)?;
        match Received::open(link, Unfinished::Remove) {
            Err(why) if why.contains("symbolic link") => Ok(()),
            Err(why) => Err(format!(
                "a linked directory was refused as `{why}`, not as a link"
            )),
            Ok(_) => Err("a linked directory was accepted".to_owned()),
        }
    })
}

pub(crate) fn a_product_refuses_a_transfer_offer() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let hashing = Store::hashing();
        let sink: Arc<dyn Sink> = hashing.clone();
        let mut duo = duo(&sim, &beacon, Files::sending(), Files::taking(sink)).await?;
        allow_files(&duo)?;
        hashing.refuse_offer();
        let file = Generated::new(FILE_NAME, FILE_BYTES);
        let name = file.name().clone();
        let from = duo.sender.fingerprint();
        let transfer = offer(&duo, &file)?;
        let state = drive_transfer_in(&sim, BUDGET, Duration::from_millis(100), &transfer).await?;
        ended(
            state,
            TransferState::Failed {
                failure: TransferFailure::RefusedByProduct,
            },
        )?;
        if TransferFailure::RefusedByProduct.person_can_help() {
            return Err("a transfer product refusal claims a person can mend it".to_owned());
        }
        if hashing.held_bytes(&from, &name) != 0 || hashing.writes() != 0 {
            return Err("a refused transfer offer moved bytes".to_owned());
        }
        hashing.panic_refuses(true);
        let panicking = Generated::new("panic.bin", FILE_BYTES);
        let panicked_transfer = offer(&duo, &panicking)?;
        let panicked_state =
            drive_transfer_in(&sim, BUDGET, Duration::from_millis(100), &panicked_transfer).await?;
        ended(
            panicked_state,
            TransferState::Failed {
                failure: TransferFailure::RefusedByProduct,
            },
        )?;
        if hashing.held_bytes(&from, panicking.name()) != 0 {
            return Err("a panicking refusal supply moved bytes".to_owned());
        }
        hashing.panic_refuses(false);
        let acts = duo
            .receiver
            .audit()?
            .entries()
            .map_err(|error| error.to_string())?
            .into_iter()
            .map(|entry| entry.act)
            .collect::<Vec<_>>();
        if !acts.iter().any(|act| {
            matches!(
                act,
                Act::Refused {
                    refusal: Refusal::Product,
                    capability: Capability::PUT_FILES,
                    ..
                }
            )
        }) {
            return Err("a refused transfer offer left no product refusal row".to_owned());
        }

        hashing.allow_offer();
        let refusing = Generated::new("source-refused.bin", FILE_BYTES);
        refusing.refuse_at(CHUNK);
        let refused_source = offer(&duo, &refusing)?;
        let state =
            drive_transfer_in(&sim, BUDGET, Duration::from_millis(100), &refused_source).await?;
        ended(
            state,
            TransferState::Failed {
                failure: TransferFailure::RefusedByProduct,
            },
        )?;
        let sender_acts = duo
            .sender
            .audit()?
            .entries()
            .map_err(|error| error.to_string())?
            .into_iter()
            .map(|entry| entry.act)
            .collect::<Vec<_>>();
        if !sender_acts.iter().any(|act| {
            matches!(
                act,
                Act::Refused {
                    refusal: Refusal::Product,
                    capability: Capability::PUT_FILES,
                    ..
                }
            )
        }) {
            return Err("a refused transfer source left no product refusal row".to_owned());
        }
        duo.receiver
            .storage()
            .write_audit(b"not an audit")
            .map_err(io_error)?;
        hashing.refuse_offer();
        let unreported = Generated::new("unreported-refusal.bin", FILE_BYTES);
        let transfer = offer(&duo, &unreported)?;
        let state = drive_transfer_in(&sim, BUDGET, Duration::from_millis(100), &transfer).await?;
        ended(
            state,
            TransferState::Failed {
                failure: TransferFailure::NotRecorded,
            },
        )?;
        let ending = within(&sim, BUDGET, &mut duo.arriving.service)
            .await?
            .map_err(|error| format!("the receiving service did not finish: {error}"))?;
        match ending {
            Err(InboxError::Transfers(error))
                if matches!(&*error, TransferError::Rights(_))
                    && error.to_string().contains("audit") => {}
            other => {
                return Err(format!(
                    "a product refusal the receiver could not audit ended the service as `{other:?}`, not an audit fault"
                ));
            }
        }
        Ok(())
    })
}
