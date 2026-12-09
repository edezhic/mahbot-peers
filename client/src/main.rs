//! The client an operator runs on two machines to exercise the library against a real beacon.
//!
//! It pairs, sends messages, offers files, grants and withdraws rights, and shows which route a
//! pair's live connection takes — direct, or carried by the beacon — so two people can watch the
//! whole of what the library does without a product around it.
//!
//! This file is the process entry point, and it is exempt from exactly the three source-scan
//! invariants that bind an entry point: a real socket, the command line and the wall clock.
//! `harness/src/invariants.rs` states the reason.
//!
//! The client is not a product: it hosts no assistant of its own, shows no screen, declares no
//! tools and runs no actions. Its two labels — account `client` and instance `manual-test` — decide
//! nothing; the assistant label is the operator's, and it is what names the pair.
//!
//! The storage root, the receive directory and the send directory are the operator's to create:
//! this client only names the one that is missing, and the library refuses a root that is not
//! private. A tool that created them silently would hide that refusal from the person who has to
//! act on it.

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
    Account, BeaconConfig, Binding, Capability, Comparison, Directory, Incoming, Instance, Label,
    Machine, MachineConfig, MachineState, Moment, NoFloor, Opening, Outcome, Pair, PairError,
    PairedPeer, PeerState, Person, PersonName, Recovery, Source, Timestamp, Transfer, TransferName,
    Unfinished,
};
use quinn::{Runtime, TokioRuntime};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::sync::mpsc;
use tokio::sync::mpsc::UnboundedReceiver;

/// How often the display, the peer loops and the transfers are looked at.
const TICK: Duration = Duration::from_secs(2);

/// How many of the log's last entries the first read prints.
const AUDIT_FIRST_ROWS: usize = 20;

/// How many ticks pass between two reads of the audit log: the whole log is capped at 16 MiB, so
/// it is polled far less often than the state, which is small and cheap.
const AUDIT_EVERY: u32 = 5;

/// How long `wait` answers a pairing another machine starts.
const PAIR_WAIT: Duration = Duration::from_secs(300);

/// How long the fetch of the published document waits before it says the host is not answering:
/// without it the default mode would hang forever on a machine with no route to the host.
const DOCUMENT_TIMEOUT: Duration = Duration::from_secs(20);

/// The socket's send and receive buffers, set before the bind because `std` has no way to set
/// either and a real path across a network needs them sized.
const SOCKET_BUFFER: usize = 4 * 1024 * 1024;

/// The command line, as the operator wrote it.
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
    // Before anything is opened, so a missing directory is reported before a socket is bound.
    if let Err(error) = check_directories(&invocation) {
        return fail(error);
    }
    // A mistake the operator can mend without the network — a port this machine cannot bind, a
    // receive directory the library will refuse — is settled before the fetch, so it is reported
    // at once rather than after twenty seconds of waiting for a document.
    let socket = match bind(invocation.listen) {
        Ok(socket) => socket,
        Err(error) => return fail(error),
    };
    // A port of zero asks the system for one: what is declared to peers, and printed, must be the
    // port the socket actually holds.
    invocation.listen = match socket.local_addr() {
        Ok(address) => address,
        Err(error) => return fail(format!("the bound address could not be read: {error}")),
    };
    // `Unfinished::Keep` leaves an unfinished file in the receive directory's `.unfinished` place,
    // so the next offer of the same name resumes from where it stopped.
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

/// Say why the client cannot run, and answer the failure code.
fn fail(error: impl std::fmt::Display) -> ExitCode {
    eprintln!("{}", console::escaped(error));
    ExitCode::FAILURE
}

/// Print one line of the library's own words: a refusal's wording may be the far side's.
fn say(error: &impl std::fmt::Display) {
    println!("{}", console::escaped(error));
}

/// What the command line asked the client to do.
enum Arguments {
    /// Print the usage and leave.
    Help,
    /// Run with this invocation.
    Run(Invocation),
}

/// The one way this client runs: where its state is, where files land and come from, the label
/// that names the pair, the address it binds, and the beacon it was told about.
struct Invocation {
    root: PathBuf,
    receive: PathBuf,
    send: PathBuf,
    assistant: Label,
    listen: SocketAddr,
    beacon: Option<BeaconConfig>,
}

/// Read the command line.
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

/// The value of the argument that names `name`.
fn value(args: &mut impl Iterator<Item = String>, name: &str) -> Result<String, String> {
    args.next().ok_or_else(|| format!("{name} needs a value"))
}

/// Put `value` in `slot`, refusing a second one: every argument here is given at most once.
fn set<T>(slot: &mut Option<T>, value: T, name: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("{name} was given twice"));
    }
    *slot = Some(value);
    Ok(())
}

/// Check the three directories the operator names, before anything is opened.
fn check_directories(invocation: &Invocation) -> Result<(), String> {
    check_directory("storage root", &invocation.root)?;
    check_directory("receive directory", &invocation.receive)?;
    check_directory("send directory", &invocation.send)
}

/// One directory: it must exist and be a directory, and the repair is the operator's.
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

/// Where the beacon's address and fingerprint came from.
enum Origin {
    /// `--beacon` and `--pin`.
    CommandLine,
    /// The document the host publishes.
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

/// Where the beacon is, and where that answer came from.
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

/// Fetch and read the published document.
///
/// The crypto provider is named explicitly because the library builds every rustls configuration
/// with an explicit provider and installs no process default: the HTTP stack must not bring a
/// second provider into the build, and `rustls-no-provider` keeps `ring` out of it.
fn fetch_document() -> Result<document::Published, String> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(DOCUMENT_TIMEOUT))
        // A redirect is followed only while it stays on HTTPS: the document is pinned by the
        // address and key it carries, and fetching it in cleartext would defeat the pin.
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

/// Create, size and bind the socket the machine sends from.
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

/// The client's clock: the host's own, read once per call, in whole seconds.
struct Clock;

impl Moment for Clock {
    fn now(&self) -> Timestamp {
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        Timestamp::from_unix_seconds(seconds)
    }
}

/// The operator's lines, read once by one thread.
///
/// The pairing prompt and the command loop share one receiver, so the two never race over the
/// process's input: the command loop is not reading while a ceremony asks its person.
struct Operator {
    /// Each line as it was read, or the reason input ended: a line that is not valid text is not
    /// the operator quitting, and it must not be read as one.
    lines: UnboundedReceiver<Result<String, String>>,
    /// Whether the ceremony in flight has already shown this person the symbols.
    prompted: bool,
    /// A reason input ended that a ceremony met first, kept for the command loop to report.
    ended: Option<String>,
}

impl Operator {
    /// Start reading the process's standard input.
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

    /// The next line, `None` when the input ended, or the reason it is not text.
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
    async fn ask(&mut self, comparison: Comparison) -> bool {
        self.prompted = true;
        println!("compare these six symbols with the other operator: {comparison}");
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

/// Open the machine, print what it is, and run it beside the display and the command loop.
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
    // The first block is printed before the tick task starts, so an operator whose input is a pipe
    // sees the machine's state even if the commands are all there already.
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

/// One paired peer and the runner state the display read for it.
struct Shown {
    peer: PairedPeer,
    state: Option<PeerState>,
}

/// The operator's machine, seen through the few handles a command needs.
struct Client<'a> {
    machine: &'a Machine,
    operator: &'a mut Operator,
    sending: &'a Mutex<Vec<Transfer>>,
    files: &'a Arc<source::Files>,
    person: PersonName,
}

impl Client<'_> {
    /// Run one command, answering whether the client keeps going.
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

    /// Start a ceremony toward one machine.
    async fn pair(&mut self, peer: Fingerprint) {
        // Boxed because the ceremony's own future is large enough that clippy's `large_futures`
        // refuses to carry it through the command loop, which holds every command's future.
        let outcome = Box::pin(
            self.machine
                .pair(Opening::Initiate(peer), &mut *self.operator),
        )
        .await;
        report_pair(outcome);
    }

    /// Answer a ceremony another machine starts.
    async fn wait(&mut self) {
        println!("waiting for a machine to start a pairing, for five minutes");
        // The confirming side learns who is asking only when the ceremony ends, so nothing about
        // the peer is printed before it: there is nothing true to print.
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
                // The prompt is answered after the attempt is written, so a ceremony cut here
                // leaves one behind and the next attempt with that peer is refused.
                println!(
                    "the symbols were shown, so an unfinished acquaintance is recorded for that peer: clear <the other machine's fingerprint> removes it"
                );
            }
        }
    }

    /// Queue one message.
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

    /// Offer one file from the send directory.
    async fn offer(&self, peer: Fingerprint, name: TransferName) {
        // Hashing reads the whole file, which for the sizes this check offers is seconds of work:
        // it runs on a blocking thread, so the display keeps ticking while it runs, and the
        // command loop waits for this offer.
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

    /// Grant one capability to a pair this machine decided.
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

    /// Withdraw one capability from a pair this machine decided.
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

    /// Clear the pairing attempt lock, so a new ceremony with that machine may be tried.
    fn clear(&self, peer: Fingerprint) {
        match self
            .machine
            .rights()
            .clear_attempt_lock(&peer, self.person.clone())
        {
            // The answer is the postcondition: the call also succeeds when there was nothing to
            // clear, so it does not say a lock was taken away.
            Ok(()) => println!("the pairing lock for {peer} is clear"),
            Err(error) => say(&error),
        }
    }

    /// Report a network change.
    fn reconnect(&self) {
        self.machine.network_changed();
        println!("reported a network change: every live connection ends and is dialled again");
    }

    /// Print every peer, every right and every transfer still held.
    ///
    /// The whole listing is one write, so the display's periodic block cannot land between two of
    /// its lines: a peer's detail arrives whole or not at all.
    fn peers(&self) {
        // Report and drop a transfer that ended since the last tick, so this lists the running
        // ones, as the block does.
        finish_transfers(self.sending);
        let state = self.machine.state();
        let shown = shown_peers(self.machine, &state);
        let mut text = String::new();
        for each in &shown {
            text.push_str(&console::peer_detail(
                &each.peer,
                each.state.as_ref(),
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

    /// The pair this machine decided for `peer`, or the reason printed and `None`.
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

/// Print how a ceremony ended, and the one repair a pair three mismatches closed needs.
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

/// The display: a status block printed when it changes, the peer loops, the transfers and the
/// tail of the audit log.
async fn tick(machine: Arc<Machine>, sending: Arc<Mutex<Vec<Transfer>>>, mut printed: String) {
    let mut ticks = tokio::time::interval(TICK);
    let running: Arc<Mutex<BTreeSet<Fingerprint>>> = Arc::new(Mutex::new(BTreeSet::new()));
    let mut rows: Option<usize> = None;
    let mut round: u32 = 0;
    loop {
        ticks.tick().await;
        round = round.wrapping_add(1);
        finish_transfers(&sending);
        let state = machine.state();
        let shown = shown_peers(&machine, &state);
        start_loops(&machine, &shown, &running);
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

/// The block as it stands now, for the print before the tick task starts.
fn status_once(machine: &Machine, sending: &Mutex<Vec<Transfer>>) -> String {
    let state = machine.state();
    let shown = shown_peers(machine, &state);
    status_block(machine, &state, &shown, sending)
}

/// The paired peers, each with the state of its runner when this machine has one to ask.
fn shown_peers(machine: &Machine, state: &MachineState) -> Vec<Shown> {
    state
        .peers
        .iter()
        .map(|peer| Shown {
            peer: peer.clone(),
            state: shown_state(machine, peer),
        })
        .collect()
}

/// One peer's runner state, when the library hands out a runner for it.
fn shown_state(machine: &Machine, peer: &PairedPeer) -> Option<PeerState> {
    machine.peer(&peer.peer).ok()?.state()
}

/// The peers whose loop this client started, locked.
fn loops(set: &Mutex<BTreeSet<Fingerprint>>) -> MutexGuard<'_, BTreeSet<Fingerprint>> {
    set.lock().expect("the running loops are not poisoned")
}

/// Start the loop of every pair that has none, and report a loop that ends.
fn start_loops(
    machine: &Arc<Machine>,
    shown: &[Shown],
    running: &Arc<Mutex<BTreeSet<Fingerprint>>>,
) {
    for shown in shown {
        let Some(state) = &shown.state else { continue };
        // A loop that ended on a decision is `Stopped`, not `Idle`, so this client does not
        // restart it: the library re-derives `Idle` only when the cause no longer holds — a person
        // re-pairing, for one — and the loop starts again then.
        if !matches!(state.recovery, Recovery::Idle) {
            continue;
        }
        let id = shown.peer.peer;
        let Ok(peer) = machine.peer(&id) else {
            continue;
        };
        {
            let mut running = loops(running);
            if !running.insert(id) {
                continue;
            }
        }
        println!("peer {id}: loop started");
        let set = Arc::clone(running);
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

/// The transfers this client started, locked: the display, the command loop and the report of an
/// ended transfer read the same list.
fn started(list: &Mutex<Vec<Transfer>>) -> MutexGuard<'_, Vec<Transfer>> {
    list.lock().expect("the sending list is not poisoned")
}

/// Report every transfer that ended, once, and drop it from the list the display shows.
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

/// Every incoming transfer the library still holds, for each pair this machine has.
fn incoming(machine: &Machine, shown: &[Shown]) -> Vec<Incoming> {
    shown
        .iter()
        .flat_map(|each| machine.transfers().incoming(&each.peer.peer))
        .collect()
}

/// The status block, in the order the operator reads it.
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
        lines.push(console::peer_line(&each.peer, each.state.as_ref()));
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
        if let Some(state) = &each.state {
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

/// Print the audit rows written since the last read; on the first read, the log's last
/// [`AUDIT_FIRST_ROWS`] entries, because a refusal written while the client was starting is
/// exactly the row this display exists to make visible.
///
/// `rows` counts the rows at the tail already printed: the log appends at the tail, so a count
/// names them and a row is never printed twice. A compaction that gave rows away can only make the
/// next read show fewer.
fn tail_audit(machine: &Machine, rows: &mut Option<usize>) {
    let entries = match machine.audit().entries() {
        Ok(entries) => entries,
        Err(error) => {
            println!(
                "audit: the log could not be read: {}",
                console::escaped(error)
            );
            return;
        }
    };
    let already = match *rows {
        Some(count) => count.min(entries.len()),
        None => entries.len().saturating_sub(AUDIT_FIRST_ROWS),
    };
    for entry in &entries[already..] {
        if let Some(line) = console::audit_line(entry) {
            println!("{line}");
        }
    }
    *rows = Some(entries.len());
}
