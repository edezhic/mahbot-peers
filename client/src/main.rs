//! The client an operator runs on two machines to exercise the library against a real beacon: it
//! pairs, sends messages, offers files, grants and withdraws rights, and shows which route a pair
//! takes. It is not a product: it hosts no assistant, shows no screen, declares no tools and runs
//! no actions. The storage root and the receive and send directories are the operator's to create.

#![warn(clippy::pedantic)]
#![allow(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::doc_markdown
)]

#[cfg(not(unix))]
compile_error!("the client is a manual-test tool for macOS and Linux; Windows is not supported");

mod console;
mod document;
mod source;

use std::collections::BTreeSet;
use std::io::Write as _;
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mahbot_peers::identity::Fingerprint;
use mahbot_peers::peer::{
    Account, BeaconConfig, Binding, Capability, Confirmation, Directory, Incoming, Instance, Label,
    Machine, MachineConfig, MachineState, Moment, NoFloor, Opening, Outcome, Pair, PairError,
    PairedPeer, Peer, PeerState, Person, PersonName, Recovery, Refusal, Source, Timestamp,
    Transfer, TransferName, Unfinished,
};
use quinn::{Runtime, TokioRuntime};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::sync::mpsc;
use tokio::sync::mpsc::UnboundedReceiver;

const TICK: Duration = Duration::from_secs(2);

const AUDIT_FIRST_ROWS: usize = 20;

const AUDIT_EVERY: u32 = 5;

const PAIR_WAIT: Duration = Duration::from_secs(300);

/// Without it the default mode would hang forever on a machine with no route to the host.
const DOCUMENT_TIMEOUT: Duration = Duration::from_secs(20);

const SOCKET_BUFFER: usize = 4 * 1024 * 1024;

const USAGE: &str = "\
usage: mahbot-peers-client --root DIR --receive DIR --send DIR --assistant LABEL --listen ADDR:PORT
                           [--beacon ADDR:PORT --pin FINGERPRINT]
";

fn main() -> ExitCode {
    let mut invocation = match parse_args(std::env::args().skip(1)) {
        Ok(Arguments::Help) => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(Arguments::Run(invocation)) => invocation,
        Err(error) => {
            eprintln!("{error}");
            eprint!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    if let Err(error) = check_directories(&invocation) {
        return fail(error);
    }
    // A mistake the operator can mend without the network is settled before the fetch.
    let socket = match bind(invocation.listen) {
        Ok(socket) => socket,
        Err(error) => return fail(error),
    };
    // A port of zero asks the system for one: what is printed must be the port the socket holds.
    invocation.listen = match socket.local_addr() {
        Ok(address) => address,
        Err(error) => return fail(format!("the bound address could not be read: {error}")),
    };
    // `Unfinished::Keep` leaves an unfinished file in `.unfinished`, so the next offer resumes.
    let sink = match Directory::open(&invocation.receive, Unfinished::Keep) {
        Ok(sink) => sink,
        Err(error) => return fail(error),
    };
    let (beacon, origin) = match resolve(&invocation) {
        Ok(resolved) => resolved,
        Err(error) => return fail(error),
    };
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(error) => return fail(format!("the runtime could not be built: {error}")),
    };
    match runtime.block_on(run(invocation, beacon, origin, socket, sink)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => fail(error),
    }
}

fn fail(error: impl std::fmt::Display) -> ExitCode {
    eprintln!("{}", console::escaped(error));
    ExitCode::FAILURE
}

fn say(error: &impl std::fmt::Display) {
    println!("{}", console::escaped(error));
}

enum Arguments {
    Help,
    Run(Invocation),
}

struct Invocation {
    root: PathBuf,
    receive: PathBuf,
    send: PathBuf,
    assistant: Label,
    listen: SocketAddr,
    beacon: Option<BeaconConfig>,
}

fn parse_args(mut args: impl Iterator<Item = String>) -> Result<Arguments, String> {
    let mut root = None;
    let mut receive = None;
    let mut send = None;
    let mut assistant = None;
    let mut listen = None;
    let mut beacon = None;
    let mut pin = None;
    while let Some(argument) = args.next() {
        match argument.as_str() {
            "-h" | "--help" => return Ok(Arguments::Help),
            "--root" => {
                let text = value(&mut args, "--root")?;
                set(&mut root, PathBuf::from(text), "--root")?;
            }
            "--receive" => {
                let text = value(&mut args, "--receive")?;
                set(&mut receive, PathBuf::from(text), "--receive")?;
            }
            "--send" => {
                let text = value(&mut args, "--send")?;
                set(&mut send, PathBuf::from(text), "--send")?;
            }
            "--assistant" => {
                let text = value(&mut args, "--assistant")?;
                let label = Label::new(&text)
                    .map_err(|error| format!("--assistant is not a label: {error}"))?;
                set(&mut assistant, label, "--assistant")?;
            }
            "--listen" => {
                let text = value(&mut args, "--listen")?;
                let address = text
                    .parse::<SocketAddr>()
                    .map_err(|_| format!("--listen is not a literal address and a port: {text}"))?;
                if address.ip().is_unspecified() {
                    return Err(format!(
                        "--listen {address} names the wildcard address, which declares nothing to peers"
                    ));
                }
                set(&mut listen, address, "--listen")?;
            }
            "--beacon" => {
                let text = value(&mut args, "--beacon")?;
                let address = text
                    .parse::<SocketAddr>()
                    .map_err(|_| format!("--beacon is not an address and a port: {text}"))?;
                if address.ip().is_unspecified() || address.port() == 0 {
                    return Err(format!("--beacon {address} is not a dial target"));
                }
                set(&mut beacon, address, "--beacon")?;
            }
            "--pin" => {
                let text = value(&mut args, "--pin")?;
                let fingerprint = Fingerprint::from_hex(&text)
                    .ok_or_else(|| format!("--pin is not 64 lowercase hex characters: {text}"))?;
                set(&mut pin, fingerprint, "--pin")?;
            }
            other => {
                return Err(format!("{other} is not an argument this client takes"));
            }
        }
    }
    let root = root.ok_or_else(|| "--root is missing".to_owned())?;
    let receive = receive.ok_or_else(|| "--receive is missing".to_owned())?;
    let send = send.ok_or_else(|| "--send is missing".to_owned())?;
    let assistant = assistant.ok_or_else(|| "--assistant is missing".to_owned())?;
    let listen = listen.ok_or_else(|| "--listen is missing".to_owned())?;
    let beacon = match (beacon, pin) {
        (Some(address), Some(pinned)) => Some(BeaconConfig::new(address, pinned)),
        (None, None) => None,
        _ => return Err("--beacon and --pin are given together or not at all".to_owned()),
    };
    Ok(Arguments::Run(Invocation {
        root,
        receive,
        send,
        assistant,
        listen,
        beacon,
    }))
}

fn value(args: &mut impl Iterator<Item = String>, name: &str) -> Result<String, String> {
    args.next().ok_or_else(|| format!("{name} needs a value"))
}

/// Refusing a second one: every argument here is given at most once.
fn set<T>(slot: &mut Option<T>, value: T, name: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("{name} was given twice"));
    }
    *slot = Some(value);
    Ok(())
}

fn check_directories(invocation: &Invocation) -> Result<(), String> {
    check_directory("storage root", &invocation.root)?;
    check_directory("receive directory", &invocation.receive)?;
    check_directory("send directory", &invocation.send)
}

fn check_directory(role: &str, dir: &Path) -> Result<(), String> {
    match std::fs::metadata(dir) {
        Ok(metadata) if metadata.is_dir() => Ok(()),
        Ok(_) => Err(format!("the {role} {} is not a directory", dir.display())),
        Err(_) => Err(format!(
            "the {role} {} does not exist; create it with: install -d -m 700 {}",
            dir.display(),
            dir.display()
        )),
    }
}

enum Origin {
    CommandLine,
    Published,
}

impl std::fmt::Display for Origin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CommandLine => f.write_str("the command line"),
            Self::Published => f.write_str(document::DOCUMENT_URL),
        }
    }
}

fn resolve(invocation: &Invocation) -> Result<(BeaconConfig, Origin), String> {
    if let Some(beacon) = invocation.beacon {
        return Ok((beacon, Origin::CommandLine));
    }
    let published = fetch_document()?;
    Ok((
        BeaconConfig::new(published.address, published.fingerprint),
        Origin::Published,
    ))
}

fn fetch_document() -> Result<document::Published, String> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(DOCUMENT_TIMEOUT))
        // A redirect is followed only while it stays on HTTPS: cleartext would defeat the pin.
        .https_only(true)
        .tls_config(
            ureq::tls::TlsConfig::builder()
                .provider(ureq::tls::TlsProvider::Rustls)
                .unversioned_rustls_crypto_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .root_certs(ureq::tls::RootCerts::WebPki)
                .build(),
        )
        .build()
        .into();
    let mut response = match agent.get(document::DOCUMENT_URL).call() {
        Ok(response) => response,
        Err(ureq::Error::StatusCode(404)) => {
            return Err(format!(
                "the host publishes no beacon document yet: {} answered 404, so the deploy has not published it",
                document::DOCUMENT_URL
            ));
        }
        Err(ureq::Error::StatusCode(status)) => {
            return Err(format!("{} answered {status}", document::DOCUMENT_URL));
        }
        Err(ureq::Error::Timeout(_)) => {
            return Err(format!(
                "{} did not answer within {}s: the host or this machine's network is not answering",
                document::DOCUMENT_URL,
                DOCUMENT_TIMEOUT.as_secs()
            ));
        }
        Err(error) => {
            return Err(format!(
                "{} could not be read: {error}",
                document::DOCUMENT_URL
            ));
        }
    };
    let text = response
        .body_mut()
        .with_config()
        .limit(document::MAX_BYTES)
        .read_to_string()
        .map_err(|error| format!("{} could not be read: {error}", document::DOCUMENT_URL))?;
    document::parse(&text).map_err(|detail| {
        format!(
            "{} is not the beacon document: {detail}",
            document::DOCUMENT_URL
        )
    })
}

fn bind(listen: SocketAddr) -> Result<UdpSocket, String> {
    let socket = Socket::new(
        Domain::for_address(listen),
        Type::DGRAM,
        Some(Protocol::UDP),
    )
    .map_err(|error| format!("the socket could not be created: {error}"))?;
    socket
        .set_send_buffer_size(SOCKET_BUFFER)
        .map_err(|error| format!("the socket's send buffer could not be sized: {error}"))?;
    socket
        .set_recv_buffer_size(SOCKET_BUFFER)
        .map_err(|error| format!("the socket's receive buffer could not be sized: {error}"))?;
    socket
        .bind(&listen.into())
        .map_err(|error| format!("the socket could not be bound to {listen}: {error}"))?;
    socket
        .set_nonblocking(true)
        .map_err(|error| format!("the socket could not be made non-blocking: {error}"))?;
    Ok(socket.into())
}

struct Clock;

impl Moment for Clock {
    fn now(&self) -> Timestamp {
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        Timestamp::from_unix_seconds(seconds)
    }
}

/// The pairing prompt and the command loop share one receiver, so the two never race over input.
struct Operator {
    /// A line that is not valid text is not the operator quitting, and must not be read as one.
    lines: UnboundedReceiver<Result<String, String>>,
    prompted: bool,
    ended: Option<String>,
}

impl Operator {
    fn new() -> Self {
        let (queue, lines) = mpsc::unbounded_channel();
        std::thread::spawn(move || {
            for line in std::io::stdin().lines() {
                let line = match line {
                    Ok(line) => Ok(line),
                    Err(error) => {
                        let _ = queue.send(Err(format!("the command input is not text: {error}")));
                        break;
                    }
                };
                if queue.send(line).is_err() {
                    break;
                }
            }
        });
        Self {
            lines,
            prompted: false,
            ended: None,
        }
    }

    async fn line(&mut self) -> Result<Option<String>, String> {
        if let Some(reason) = self.ended.take() {
            return Err(reason);
        }
        match self.lines.recv().await {
            Some(Ok(line)) => Ok(Some(line)),
            Some(Err(reason)) => Err(reason),
            None => Ok(None),
        }
    }
}

impl Person for &mut Operator {
    async fn ask(&mut self, confirmation: Confirmation) -> bool {
        self.prompted = true;
        println!("{confirmation}");
        print!("do they match? [y/N] ");
        let _ = std::io::stdout().flush();
        match self.lines.recv().await {
            Some(Ok(answer)) => matches!(answer.trim().to_lowercase().as_str(), "y" | "yes"),
            Some(Err(reason)) => {
                self.ended = Some(reason);
                false
            }
            None => false,
        }
    }
}

async fn run(
    invocation: Invocation,
    beacon: BeaconConfig,
    origin: Origin,
    socket: UdpSocket,
    sink: Directory,
) -> Result<(), String> {
    let runtime = Arc::new(TokioRuntime) as Arc<dyn Runtime>;
    let socket = runtime
        .wrap_udp_socket(socket)
        .map_err(|error| format!("the socket could not be handed to the runtime: {error}"))?;
    let files = Arc::new(source::Files::new(&invocation.send));
    let person = PersonName::new("operator")
        .map_err(|error| format!("the operator's name is not a label: {error}"))?;
    let binding = Binding::new(
        Account::new("client").map_err(|error| error.to_string())?,
        Instance::new("manual-test").map_err(|error| error.to_string())?,
        invocation.assistant.clone(),
    );
    let config = MachineConfig::new(
        invocation.root.clone(),
        socket,
        Arc::clone(&runtime),
        Arc::new(Clock),
        Arc::new(NoFloor),
    )
    .beacon(beacon)
    .deliveries(Arc::new(console::Printer))
    .source(Arc::clone(&files) as Arc<dyn Source>)
    .sink(Arc::new(sink))
    .binding(binding)
    .declared(vec![invocation.listen]);
    let machine = Machine::open(config).map_err(|error| error.to_string())?;

    println!("this machine is {}", machine.identity());
    println!(
        "beacon {} pinned to {}, from {origin}",
        beacon.address(),
        beacon.pinned()
    );
    println!(
        "listening on {} and declaring it to peers",
        invocation.listen
    );
    println!(
        "storage root {}, receiving into {}, offering from {}",
        invocation.root.display(),
        invocation.receive.display(),
        invocation.send.display()
    );
    println!("the pair's assistant label is \"{}\"", invocation.assistant);
    println!("type `help` for the commands");

    let running = tokio::spawn(machine.clone().run());
    let sending = Arc::new(Mutex::new(Vec::new()));
    // The first block is printed before the tick task starts, so a piped operator still sees it.
    let printed = status_once(&machine, &sending);
    print!("{printed}");
    let display = tokio::spawn(tick(Arc::clone(&machine), Arc::clone(&sending), printed));
    let mut operator = Operator::new();
    let mut failure = None;
    {
        let mut client = Client {
            machine: &machine,
            operator: &mut operator,
            sending: &sending,
            files: &files,
            person,
        };
        loop {
            let line = match client.operator.line().await {
                Ok(Some(line)) => line,
                Ok(None) => break,
                Err(reason) => {
                    failure = Some(reason);
                    break;
                }
            };
            match console::parse(&line) {
                Ok(Some(command)) => {
                    if !client.run_command(command).await {
                        break;
                    }
                }
                Ok(None) => {}
                Err(error) => println!("{error}"),
            }
        }
    }
    display.abort();
    running.abort();
    drop(machine);
    match failure {
        Some(reason) => Err(reason),
        None => Ok(()),
    }
}

struct Shown {
    peer: PairedPeer,
    /// `machine.peer` resolved once for the tick: the runner and its state, or the refusal it
    /// answered for a peer this machine will not run.
    resolved: Result<(Arc<Peer>, Option<PeerState>), Refusal>,
}

impl Shown {
    fn state(&self) -> Option<&PeerState> {
        self.resolved
            .as_ref()
            .ok()
            .and_then(|(_, state)| state.as_ref())
    }

    /// The refusal `machine.peer` answered, unless the record's own trouble already says it.
    fn refusal(&self) -> Option<&Refusal> {
        let Err(refusal) = &self.resolved else {
            return None;
        };
        let line = |refusal: &Refusal| console::trouble_line(Some(self.peer.peer), refusal);
        let repeated = self
            .peer
            .trouble
            .as_ref()
            .is_some_and(|trouble| line(trouble) == line(refusal));
        (!repeated).then_some(refusal)
    }
}

struct Client<'a> {
    machine: &'a Machine,
    operator: &'a mut Operator,
    sending: &'a Mutex<Vec<Transfer>>,
    files: &'a Arc<source::Files>,
    person: PersonName,
}

impl Client<'_> {
    async fn run_command(&mut self, command: console::Command) -> bool {
        match command {
            console::Command::Help => console::help(),
            console::Command::Pair(peer) => self.pair(peer).await,
            console::Command::Wait => self.wait().await,
            console::Command::Send(peer, text) => self.send(peer, &text),
            console::Command::Offer(peer, name) => self.offer(peer, name).await,
            console::Command::Grant(peer, capability) => self.grant(peer, capability),
            console::Command::Withdraw(peer, capability) => self.withdraw(peer, capability),
            console::Command::Clear(peer) => self.clear(peer),
            console::Command::Reconnect => self.reconnect(),
            console::Command::Peers => self.peers(),
            console::Command::Quit => return false,
        }
        true
    }

    async fn pair(&mut self, peer: Fingerprint) {
        // Boxed because the ceremony's future is too large for clippy's `large_futures`.
        let outcome = Box::pin(
            self.machine
                .pair(Opening::Initiate(peer), &mut *self.operator),
        )
        .await;
        report_pair(outcome);
    }

    async fn wait(&mut self) {
        println!("waiting for a machine to start a pairing, for five minutes");
        self.operator.prompted = false;
        let outcome = Box::pin(tokio::time::timeout(
            PAIR_WAIT,
            self.machine.pair(Opening::Respond, &mut *self.operator),
        ))
        .await;
        if let Ok(outcome) = outcome {
            report_pair(outcome);
        } else {
            println!("no pairing completed within five minutes");
            if self.operator.prompted {
                // A ceremony cut here leaves an attempt behind, and the next one is refused.
                println!(
                    "the symbols were shown, so an unfinished acquaintance is recorded for that peer: clear <the other machine's fingerprint> removes it"
                );
            }
        }
    }

    fn send(&self, peer: Fingerprint, text: &str) {
        match self.machine.send(&peer, text.as_bytes()) {
            Ok(envelope) => println!(
                "queued {}, message {} for {peer}",
                envelope.id(),
                envelope.count()
            ),
            Err(error) => say(&error),
        }
    }

    async fn offer(&self, peer: Fingerprint, name: TransferName) {
        // Hashing reads the whole file: it runs on a blocking thread, so the display keeps ticking.
        let files = Arc::clone(self.files);
        let hashing = name.clone();
        let measured = tokio::task::spawn_blocking(move || files.measure(&hashing)).await;
        let (length, digest) = match measured {
            Ok(Ok(measured)) => measured,
            Ok(Err(error)) => {
                println!("{error}");
                return;
            }
            Err(error) => {
                println!("hashing the file stopped: {error}");
                return;
            }
        };
        match self.machine.offer(&peer, name, length, digest) {
            Ok(transfer) => {
                println!(
                    "offering {} ({length} bytes) to {peer}",
                    transfer.name().as_str()
                );
                started(self.sending).push(transfer);
            }
            Err(error) => say(&error),
        }
    }

    fn grant(&self, peer: Fingerprint, capability: Capability) {
        let Some(pair) = self.pair_of(peer) else {
            return;
        };
        match self
            .machine
            .rights()
            .grant(&pair, capability, self.person.clone(), None)
        {
            Ok(_) => println!("granted {capability} to {peer}"),
            Err(error) => say(&error),
        }
    }

    fn withdraw(&self, peer: Fingerprint, capability: Capability) {
        let Some(pair) = self.pair_of(peer) else {
            return;
        };
        match self
            .machine
            .rights()
            .withdraw(&pair, capability, self.person.clone())
        {
            Ok(_) => println!("withdrew {capability} from {peer}"),
            Err(error) => say(&error),
        }
    }

    fn clear(&self, peer: Fingerprint) {
        match self
            .machine
            .rights()
            .clear_attempt_lock(&peer, self.person.clone())
        {
            // The call also succeeds when there was nothing to clear, so the answer says nothing.
            Ok(()) => println!("the pairing lock for {peer} is clear"),
            Err(error) => say(&error),
        }
    }

    fn reconnect(&self) {
        self.machine.network_changed();
        println!("reported a network change: every live connection ends and is dialled again");
    }

    fn peers(&self) {
        finish_transfers(self.sending);
        let state = self.machine.state();
        let shown = shown_peers(self.machine, &state);
        let mut text = String::new();
        for each in &shown {
            text.push_str(&console::peer_detail(
                &each.peer,
                each.state(),
                each.refusal(),
                self.machine.rights(),
            ));
        }
        for transfer in started(self.sending).iter() {
            text.push_str(&console::transfer(
                "sending",
                transfer.name(),
                &transfer.state(),
            ));
            text.push('\n');
        }
        for each in incoming(self.machine, &shown) {
            text.push_str(&console::transfer("receiving", &each.name, &each.state));
            text.push('\n');
        }
        print!("{text}");
    }

    fn pair_of(&self, peer: Fingerprint) -> Option<Pair> {
        match self.machine.rights().bound_pair(&peer) {
            Ok(Some(pair)) => Some(pair),
            Ok(None) => {
                println!("this machine has no pair with {peer} to act on");
                None
            }
            Err(error) => {
                say(&error);
                None
            }
        }
    }
}

fn report_pair(outcome: Result<Outcome, PairError>) {
    match outcome {
        Ok(outcome) => println!("{}", console::outcome(&outcome)),
        Err(error) => {
            say(&error);
            if let PairError::Closed { peer } = &error {
                println!(
                    "three mismatches have closed this pair here; run clear {peer} to allow another attempt"
                );
            }
        }
    }
}

async fn tick(machine: Arc<Machine>, sending: Arc<Mutex<Vec<Transfer>>>, mut printed: String) {
    let mut ticks = tokio::time::interval(TICK);
    let running: Arc<Mutex<BTreeSet<Fingerprint>>> = Arc::new(Mutex::new(BTreeSet::new()));
    let mut rows: Option<u64> = None;
    let mut round: u32 = 0;
    loop {
        ticks.tick().await;
        round = round.wrapping_add(1);
        finish_transfers(&sending);
        let state = machine.state();
        let shown = shown_peers(&machine, &state);
        start_loops(&shown, &running);
        let block = status_block(&machine, &state, &shown, &sending);
        if block != printed {
            print!("{block}");
            printed = block;
        }
        if round.is_multiple_of(AUDIT_EVERY) {
            tail_audit(&machine, &mut rows);
        }
    }
}

fn status_once(machine: &Machine, sending: &Mutex<Vec<Transfer>>) -> String {
    let state = machine.state();
    let shown = shown_peers(machine, &state);
    status_block(machine, &state, &shown, sending)
}

fn shown_peers(machine: &Machine, state: &MachineState) -> Vec<Shown> {
    state
        .peers
        .iter()
        .map(|peer| Shown {
            peer: peer.clone(),
            resolved: machine.peer(&peer.peer).map(|runner| {
                let state = runner.state();
                (runner, state)
            }),
        })
        .collect()
}

fn loops(set: &Mutex<BTreeSet<Fingerprint>>) -> MutexGuard<'_, BTreeSet<Fingerprint>> {
    set.lock().expect("the running loops are not poisoned")
}

fn start_loops(shown: &[Shown], running: &Arc<Mutex<BTreeSet<Fingerprint>>>) {
    for shown in shown {
        let Ok((peer, Some(state))) = &shown.resolved else {
            continue;
        };
        // A loop that ended on a decision is `Stopped`, and the library re-derives `Idle` only when
        // the cause no longer holds.
        if !matches!(state.recovery, Recovery::Idle) {
            continue;
        }
        let id = shown.peer.peer;
        {
            let mut running = loops(running);
            if !running.insert(id) {
                continue;
            }
        }
        println!("peer {id}: loop started");
        let set = Arc::clone(running);
        let peer = Arc::clone(peer);
        tokio::spawn(async move {
            match peer.run().await {
                Some(refusal) => println!("peer {id}: loop ended: {}", console::escaped(refusal)),
                None => println!(
                    "peer {id}: loop ended: the machine is gone or another runner holds this peer"
                ),
            }
            loops(&set).remove(&id);
        });
    }
}

fn started(list: &Mutex<Vec<Transfer>>) -> MutexGuard<'_, Vec<Transfer>> {
    list.lock().expect("the sending list is not poisoned")
}

fn finish_transfers(sending: &Mutex<Vec<Transfer>>) {
    let mut sending = started(sending);
    let mut index = 0;
    while index < sending.len() {
        let state = sending[index].state();
        if !state.is_over() {
            index += 1;
            continue;
        }
        let transfer = sending.remove(index);
        println!("{}", console::transfer("sending", transfer.name(), &state));
    }
}

fn incoming(machine: &Machine, shown: &[Shown]) -> Vec<Incoming> {
    shown
        .iter()
        .flat_map(|each| machine.transfers().incoming(&each.peer.peer))
        .collect()
}

fn status_block(
    machine: &Machine,
    state: &MachineState,
    shown: &[Shown],
    sending: &Mutex<Vec<Transfer>>,
) -> String {
    let mut lines = Vec::new();
    if let Some(registration) = &state.registration {
        lines.push(console::beacon_line(registration));
    }
    // A peer's live connection address is deliberately not shown: the library exposes none.
    for each in shown {
        lines.push(console::peer_line(&each.peer, each.state()));
        if let Some(refusal) = each.refusal() {
            lines.push(console::trouble_line(Some(each.peer.peer), refusal));
        }
    }
    for transfer in started(sending).iter() {
        let state = transfer.state();
        if console::moving(&state) {
            lines.push(console::transfer("sending", transfer.name(), &state));
        }
    }
    for each in incoming(machine, shown) {
        if console::moving(&each.state) {
            lines.push(console::transfer("receiving", &each.name, &each.state));
        }
    }
    for trouble in [state.trouble.as_ref(), state.unread.as_ref()]
        .into_iter()
        .flatten()
    {
        lines.push(console::trouble_line(None, trouble));
    }
    for each in shown {
        if let Some(trouble) = &each.peer.trouble {
            lines.push(console::trouble_line(Some(each.peer.peer), trouble));
        }
        if let Some(state) = each.state() {
            if let Some(trouble) = &state.trouble {
                lines.push(console::trouble_line(Some(each.peer.peer), trouble));
            }
            if let Some(last) = &state.last {
                lines.push(console::last_line(each.peer.peer, last));
            }
        }
    }
    let mut text = lines.join("\n");
    text.push('\n');
    text
}

/// `rows` is the total-ever count of audit rows already accounted for — printed plus the baseline
/// the first tick deliberately skips — so compaction cannot make a row print twice or vanish.
fn tail_audit(machine: &Machine, rows: &mut Option<u64>) {
    let audit = machine.audit();
    let Ok(before) = audit.removed() else {
        return;
    };
    let read = || match audit.entries() {
        Ok(entries) => Some(entries),
        Err(error) => {
            println!(
                "audit: the log could not be read: {}",
                console::escaped(error)
            );
            None
        }
    };
    let Some(mut entries) = read() else {
        return;
    };
    let Ok(mut removed) = audit.removed() else {
        return;
    };
    if before != removed {
        // Compaction landed between the two reads; one fresh snapshot is accepted as it stands.
        let Some(fresh) = read() else {
            return;
        };
        let Ok(after) = audit.removed() else {
            return;
        };
        entries = fresh;
        removed = after;
    }
    let removed = removed.person + removed.peer;
    let total = removed + entries.len() as u64;
    let start = match *rows {
        Some(already) if already <= total => already.saturating_sub(removed),
        Some(_) => entries.len() as u64,
        None => entries.len().saturating_sub(AUDIT_FIRST_ROWS) as u64,
    };
    let start = usize::try_from(start)
        .unwrap_or(usize::MAX)
        .min(entries.len());
    for entry in &entries[start..] {
        if let Some(line) = console::audit_line(entry) {
            println!("{line}");
        }
    }
    *rows = Some(total);
}
