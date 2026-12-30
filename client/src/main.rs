//! The client an operator runs on two machines to exercise the library against a real beacon: it
//! pairs, sends messages (with attachments when given an attachments directory), grants and
//! withdraws rights, and shows which route a pair takes. It is not a product: it supplies only a
//! label and runs no actions. The storage root and any attachments directory are the operator's to
//! create.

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

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mahbot_peers::identity::Fingerprint;
use mahbot_peers::peer::{
    BeaconConfig, Binding, Confirmation, FileStorage, INVITATION_LIFETIME, Invitation, Label,
    Machine, MachineConfig, MachineState, MessageFields, MessageOutcome, MessageProvider, Moment,
    NoFloor, Opening, Operation, Outcome, Outcomes, Pair, PairError, PairedPeer, Peer, PeerState,
    Person, PersonName, Recovery, Refusal, RightName, RightsConfig, Timestamp,
};
use quinn::{Runtime, TokioRuntime};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::sync::mpsc;
use tokio::sync::mpsc::UnboundedReceiver;

const TICK: Duration = Duration::from_secs(2);

/// The rights this client declares and the operations it maps to them. Receiving a message and a
/// message's attachments both use `write`; the other declared rights map operations this client
/// supplies no folder, executor or stream handler for, so the operator can name them and learn
/// that no operation needs them.
fn client_rights() -> Result<RightsConfig, String> {
    let name = |text: &str| RightName::new(text).map_err(|error| format!("`{text}`: {error}"));
    let write = name(console::RIGHT_WRITE)?;
    let take = name(console::RIGHT_TAKE_FILES)?;
    let work = name(console::RIGHT_WORK)?;
    let put = name(console::RIGHT_PUT_FILES)?;
    Ok(RightsConfig::new()
        .right(write.clone())
        .right(take.clone())
        .right(work.clone())
        .right(put.clone())
        .operation(Operation::ReceiveMessage, write.clone())
        .operation(Operation::ReceiveAttachments, write)
        .operation(Operation::RunAction, work)
        .operation(Operation::ListFolderNames, take.clone())
        .operation(Operation::ListFolder, take.clone())
        .operation(Operation::ReadFile, take.clone())
        .operation(Operation::FetchFile, take.clone())
        .operation(Operation::OpenStream, take)
        .operation(Operation::WriteFile, put.clone())
        .operation(Operation::ReplaceFile, put.clone())
        .operation(Operation::DeleteFile, put.clone())
        .operation(Operation::RenameFile, put))
}

/// Without it the default mode would hang forever on a machine with no route to the host.
const DOCUMENT_TIMEOUT: Duration = Duration::from_secs(20);

const SOCKET_BUFFER: usize = 4 * 1024 * 1024;

const USAGE: &str = "\
usage: mahbot-peers-client --root DIR --label LABEL --listen ADDR:PORT
                           [--attachments DIR]
                           [--beacon ADDR:PORT --pin FINGERPRINT] [--events FILE]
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
    if let Err(error) = install_events(invocation.events.as_deref()) {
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
    let (beacon, origin) = match resolve(&invocation) {
        Ok(resolved) => resolved,
        Err(error) => return fail(error),
    };
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(error) => return fail(format!("the runtime could not be built: {error}")),
    };
    match runtime.block_on(run(invocation, beacon, origin, socket)) {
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

/// Install the one subscriber: the library's events on the console and, when asked, appended to a
/// file. The library itself owns no destination.
fn install_events(path: Option<&Path>) -> Result<(), String> {
    use tracing_subscriber::filter::{LevelFilter, Targets};
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;

    let filter = Targets::new().with_target("mahbot_peers", LevelFilter::INFO);
    let console = tracing_subscriber::fmt::layer()
        .with_writer(std::io::stdout)
        .with_ansi(false)
        .fmt_fields(EscapedFields);
    let file = match path {
        Some(path) => {
            use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

            let file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(path)
                .map_err(|error| {
                    format!(
                        "the events file {} could not be opened: {error}",
                        path.display()
                    )
                })?;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|error| {
                    format!(
                        "the events file {} could not be made private: {error}",
                        path.display()
                    )
                })?;
            Some(
                tracing_subscriber::fmt::layer()
                    .with_writer(Mutex::new(file))
                    .with_ansi(false)
                    .fmt_fields(EscapedFields),
            )
        }
        None => None,
    };
    tracing_subscriber::registry()
        .with(filter)
        .with(console)
        .with(file)
        .try_init()
        .map_err(|error| format!("the events subscriber could not be installed: {error}"))
}

/// Format each event field with every control character escaped, so a far-side refusal's wording
/// cannot forge a line or move the cursor in the client's output.
struct EscapedFields;

impl<'writer> tracing_subscriber::fmt::FormatFields<'writer> for EscapedFields {
    fn format_fields<R: tracing_subscriber::field::RecordFields>(
        &self,
        writer: tracing_subscriber::fmt::format::Writer<'writer>,
        fields: R,
    ) -> std::fmt::Result {
        let mut visitor = EscapedVisitor {
            writer,
            first: true,
            result: Ok(()),
        };
        fields.record(&mut visitor);
        visitor.result
    }
}

struct EscapedVisitor<'writer> {
    writer: tracing_subscriber::fmt::format::Writer<'writer>,
    first: bool,
    result: std::fmt::Result,
}

impl EscapedVisitor<'_> {
    fn write(&mut self, field: &tracing::field::Field, value: &str) {
        if self.result.is_err() {
            return;
        }
        let pad = if self.first {
            self.first = false;
            ""
        } else {
            " "
        };
        self.result = write!(self.writer, "{pad}{}={value}", field.name());
    }
}

impl tracing::field::Visit for EscapedVisitor<'_> {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.write(field, &console::escaped(value));
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.write(field, &console::escaped(format_args!("{value:?}")));
    }
}

enum Arguments {
    Help,
    Run(Invocation),
}

struct Invocation {
    root: PathBuf,
    attachments: Option<PathBuf>,
    label: Label,
    listen: SocketAddr,
    beacon: Option<BeaconConfig>,
    events: Option<PathBuf>,
}

fn parse_args(mut args: impl Iterator<Item = String>) -> Result<Arguments, String> {
    let mut root = None;
    let mut attachments = None;
    let mut label = None;
    let mut listen = None;
    let mut beacon = None;
    let mut pin = None;
    let mut events = None;
    while let Some(argument) = args.next() {
        match argument.as_str() {
            "-h" | "--help" => return Ok(Arguments::Help),
            "--root" => {
                let text = value(&mut args, "--root")?;
                set(&mut root, PathBuf::from(text), "--root")?;
            }
            "--attachments" => {
                let text = value(&mut args, "--attachments")?;
                set(&mut attachments, PathBuf::from(text), "--attachments")?;
            }
            "--label" => {
                let text = value(&mut args, "--label")?;
                let parsed = Label::new(&text)
                    .map_err(|error| format!("--label is not a label: {error}"))?;
                set(&mut label, parsed, "--label")?;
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
            "--events" => {
                let text = value(&mut args, "--events")?;
                set(&mut events, PathBuf::from(text), "--events")?;
            }
            other => {
                return Err(format!("{other} is not an argument this client takes"));
            }
        }
    }
    let root = root.ok_or_else(|| "--root is missing".to_owned())?;
    let label = label.ok_or_else(|| "--label is missing".to_owned())?;
    let listen = listen.ok_or_else(|| "--listen is missing".to_owned())?;
    let beacon = match (beacon, pin) {
        (Some(address), Some(pinned)) => Some(BeaconConfig::new(address, pinned)),
        (None, None) => None,
        _ => return Err("--beacon and --pin are given together or not at all".to_owned()),
    };
    Ok(Arguments::Run(Invocation {
        root,
        attachments,
        label,
        listen,
        beacon,
        events,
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
    if let Some(dir) = &invocation.attachments {
        check_directory("attachments directory", dir)?;
    }
    Ok(())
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

fn resolve(invocation: &Invocation) -> Result<(BeaconConfig, &'static str), String> {
    if let Some(beacon) = invocation.beacon {
        return Ok((beacon, "the command line"));
    }
    let published = fetch_document()?;
    Ok((
        BeaconConfig::new(published.address, published.fingerprint),
        document::DOCUMENT_URL,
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

/// The console's message fields, kept in memory under the reference the client mints for each
/// queued message. The library reads them whenever it offers the message, so they stay until the
/// message reaches an outcome or the send fails; a message still queued after a restart has no
/// fields and is dropped with an outcome.
#[derive(Default)]
struct FieldsTable {
    next: u64,
    rows: BTreeMap<String, MessageFields>,
}

/// The [`MessageProvider`] over the console's in-memory fields table.
struct Provider {
    /// Distinguishes this run's references from an earlier run's, so a message left queued by a
    /// restart is never filled with a new message's fields.
    token: u128,
    table: Mutex<FieldsTable>,
}

impl Provider {
    fn new() -> Self {
        let token = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos());
        Self {
            token,
            table: Mutex::new(FieldsTable::default()),
        }
    }

    /// A fresh row reference for one message, without storing its fields yet.
    fn next_reference(&self) -> String {
        let mut table = self
            .table
            .lock()
            .expect("the message fields are not poisoned");
        table.next += 1;
        format!("row-{}-{}-{}", std::process::id(), self.token, table.next)
    }

    /// Store one message's fields under its reserved reference.
    fn keep(&self, reference: String, fields: MessageFields) {
        self.table
            .lock()
            .expect("the message fields are not poisoned")
            .rows
            .insert(reference, fields);
    }

    /// Forget a terminal message's fields.
    fn forget(&self, reference: &str) {
        self.table
            .lock()
            .expect("the message fields are not poisoned")
            .rows
            .remove(reference);
    }
}

impl MessageProvider for Provider {
    fn fields(&self, reference: &str) -> Option<MessageFields> {
        self.table
            .lock()
            .expect("the message fields are not poisoned")
            .rows
            .get(reference)
            .cloned()
    }
}

/// Prints each queued message's terminal outcome as the library reports it and forgets its
/// in-memory fields.
struct ConsoleOutcomes {
    provider: Arc<Provider>,
}

impl Outcomes for ConsoleOutcomes {
    fn outcome(&self, outcome: MessageOutcome) {
        println!("{}", console::message_outcome(&outcome));
        self.provider.forget(&outcome.reference);
    }
}

/// The pairing prompt and the command loop share one receiver, so the two never race over input.
struct Operator {
    /// A line that is not valid text is not the operator quitting, and must not be read as one.
    lines: UnboundedReceiver<Result<String, String>>,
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
        Self { lines, ended: None }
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
    origin: &'static str,
    socket: UdpSocket,
) -> Result<(), String> {
    let runtime = Arc::new(TokioRuntime) as Arc<dyn Runtime>;
    let socket = runtime
        .wrap_udp_socket(socket)
        .map_err(|error| format!("the socket could not be handed to the runtime: {error}"))?;
    let person = PersonName::new("operator")
        .map_err(|error| format!("the operator's name is not a label: {error}"))?;
    let binding = Binding::new(invocation.label.clone());
    let storage = FileStorage::open(invocation.root.clone())
        .map_err(|error| format!("the storage root could not be opened: {error}"))?;
    let provider = Arc::new(Provider::new());
    let message_provider: Arc<dyn MessageProvider> = provider.clone();
    let mut config = MachineConfig::new(
        Arc::new(storage),
        socket,
        Arc::clone(&runtime),
        Arc::new(Clock),
        Arc::new(NoFloor),
    )
    .beacon(beacon)
    .deliveries(Arc::new(console::Printer))
    .outcomes(Arc::new(ConsoleOutcomes {
        provider: Arc::clone(&provider),
    }))
    .provider(message_provider)
    .rights(client_rights()?)
    .binding(binding)
    .declared(vec![invocation.listen]);
    if let Some(dir) = &invocation.attachments {
        config = config.attachments(dir.clone());
    }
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
    println!("storage root {}", invocation.root.display());
    match &invocation.attachments {
        Some(dir) => println!("attachments directory {}", dir.display()),
        None => {
            println!("no attachments directory configured: messages with attachments are refused");
        }
    }
    println!("the pair's label is \"{}\"", invocation.label);
    println!("type `help` for the commands");

    let running = tokio::spawn(machine.clone().run());
    // The first block is printed before the tick task starts, so a piped operator still sees it.
    let printed = status_once(&machine);
    print!("{printed}");
    let display = tokio::spawn(tick(Arc::clone(&machine), printed));
    let mut operator = Operator::new();
    let outcome = {
        let mut client = Client {
            machine: &machine,
            provider: provider.as_ref(),
            operator: &mut operator,
            person,
        };
        loop {
            let line = match client.operator.line().await {
                Ok(Some(line)) => line,
                Ok(None) => break Ok(()),
                Err(reason) => break Err(reason),
            };
            match console::parse(&line) {
                Ok(Some(command)) => match client.run_command(command).await {
                    Ok(true) => {}
                    Ok(false) => break Ok(()),
                    Err(reason) => break Err(reason),
                },
                Ok(None) => {}
                Err(error) => println!("{error}"),
            }
        }
    };
    display.abort();
    running.abort();
    drop(machine);
    outcome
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

    /// Every distinct failure this peer shows: the record trouble the machine listed, the runner's
    /// own state, and the refusal `machine.peer` answered.
    fn trouble(&self) -> Option<String> {
        let failures: Vec<Refusal> = self
            .peer
            .trouble
            .iter()
            .chain(self.state().and_then(|state| state.trouble.as_ref()))
            .chain(self.resolved.as_ref().err())
            .cloned()
            .collect();
        Refusal::combine(&failures).map(|refusal| refusal.to_string())
    }
}

struct Client<'a> {
    machine: &'a Machine,
    provider: &'a Provider,
    operator: &'a mut Operator,
    person: PersonName,
}

impl Client<'_> {
    async fn run_command(&mut self, command: console::Command) -> Result<bool, String> {
        match command {
            console::Command::Help => console::help(),
            console::Command::Pair(peer) => self.pair(peer).await,
            console::Command::Wait => self.wait().await,
            console::Command::Send(peer, text, attachments) => {
                self.send(peer, &text, &attachments);
            }
            console::Command::SendMultiline(peer, attachments) => match self.multiline().await {
                Ok(Some(text)) => self.send(peer, &text, &attachments),
                Ok(None) => {
                    println!(
                        "the message text ended before a line with only `.`; nothing was sent"
                    );
                    return Ok(false);
                }
                Err(reason) => return Err(reason),
            },
            console::Command::Grant(peer, right) => self.grant(peer, &right),
            console::Command::Withdraw(peer, right) => self.withdraw(peer, &right),
            console::Command::Clear(peer) => self.clear(peer),
            console::Command::Reconnect => self.reconnect(),
            console::Command::Peers => self.peers(),
            console::Command::Quit => return Ok(false),
        }
        Ok(true)
    }

    /// Reads a multiline message text until a line that is exactly `.`; answers `Ok(None)` when the
    /// input ends first, and the caller then sends nothing.
    async fn multiline(&mut self) -> Result<Option<String>, String> {
        println!("enter the message text; a line with only `.` ends it");
        let mut continuation = console::Continuation::default();
        loop {
            match self.operator.line().await {
                Ok(Some(line)) => {
                    if let Some(text) = continuation.line(&line) {
                        return Ok(Some(text));
                    }
                }
                Ok(None) => return Ok(None),
                Err(reason) => return Err(reason),
            }
        }
    }

    async fn pair(&mut self, invitation: Invitation) {
        // Boxed because the ceremony's future is too large for clippy's `large_futures`.
        let outcome = Box::pin(
            self.machine
                .pair(Opening::Initiate(invitation), &mut *self.operator),
        )
        .await;
        self.finish_pair(outcome);
    }

    async fn wait(&mut self) {
        println!(
            "waiting for a machine to start a pairing, for {} minutes",
            INVITATION_LIFETIME.as_secs() / 60
        );
        let invitation = match self.machine.invitation().await {
            Ok(invitation) => invitation,
            Err(error) => {
                say(&error);
                return;
            }
        };
        println!("show this invitation to the other operator: {invitation}");
        // The library bounds the wait by the invitation's own lifetime; no second timer is needed.
        let outcome = Box::pin(
            self.machine
                .pair(Opening::Respond(invitation), &mut *self.operator),
        )
        .await;
        self.finish_pair(outcome);
    }

    /// Print the outcome and, when a new pair was made, apply this client's own default right:
    /// the library grants nothing on its own.
    fn finish_pair(&self, outcome: Result<Outcome, PairError>) {
        match outcome {
            Ok(outcome) => {
                println!("{}", console::outcome(&outcome));
                if let Outcome::Paired { peer, .. } = outcome {
                    self.grant_default(peer);
                }
            }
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

    fn grant_default(&self, peer: Fingerprint) {
        let Ok(right) = RightName::new(console::RIGHT_WRITE) else {
            return;
        };
        let Some(pair) = self.pair_of(peer) else {
            return;
        };
        match self
            .machine
            .rights()
            .grant(&pair, right, self.person.clone(), None)
        {
            Ok(_) => println!(
                "granted {} to {peer} (this client's default)",
                console::RIGHT_WRITE
            ),
            Err(error) => say(&error),
        }
    }

    fn send(&self, peer: Fingerprint, text: &str, attachments: &[PathBuf]) {
        let reference = self.provider.next_reference();
        self.provider.keep(
            reference.clone(),
            MessageFields {
                text: text.to_owned(),
                attachments: attachments.to_vec(),
                metadata: None,
            },
        );
        match self.machine.send(&peer, reference.clone()) {
            Ok(envelope) => println!(
                "queued {}, message {}, composed at {} for {peer}",
                envelope.wire_id(),
                envelope.count(),
                envelope.composed_at(),
            ),
            Err(error) => {
                self.provider.forget(&reference);
                say(&error);
            }
        }
    }

    fn grant(&self, peer: Fingerprint, right: &RightName) {
        let Some(pair) = self.pair_of(peer) else {
            return;
        };
        match self
            .machine
            .rights()
            .grant(&pair, right.clone(), self.person.clone(), None)
        {
            Ok(_) => println!("granted {right} to {peer}"),
            Err(error) => say(&error),
        }
    }

    fn withdraw(&self, peer: Fingerprint, right: &RightName) {
        let Some(pair) = self.pair_of(peer) else {
            return;
        };
        match self
            .machine
            .rights()
            .withdraw(&pair, right.clone(), self.person.clone())
        {
            Ok(_) => println!("withdrew {right} from {peer}"),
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
        let state = self.machine.state();
        let shown = shown_peers(self.machine, &state);
        let mut text = String::new();
        for each in &shown {
            let trouble = each.trouble();
            text.push_str(&console::peer_detail(
                &each.peer,
                each.state(),
                trouble.as_deref(),
                self.machine.rights(),
            ));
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

async fn tick(machine: Arc<Machine>, mut printed: String) {
    let mut ticks = tokio::time::interval(TICK);
    let running: Arc<Mutex<BTreeSet<Fingerprint>>> = Arc::new(Mutex::new(BTreeSet::new()));
    loop {
        ticks.tick().await;
        let state = machine.state();
        let shown = shown_peers(&machine, &state);
        start_loops(&shown, &running);
        let block = status_block(&state, &shown);
        if block != printed {
            print!("{block}");
            printed = block;
        }
    }
}

fn status_once(machine: &Machine) -> String {
    let state = machine.state();
    let shown = shown_peers(machine, &state);
    status_block(&state, &shown)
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
        // Run one runner per peer the machine answers for, not only when nothing is dialling: an
        // established connection reads `Connected` and still needs its runner. A stop refusal holds
        // while the projection reads `Stopped`; the library reports anything else once its cause is
        // gone.
        if matches!(state.recovery, Recovery::Stopped { .. }) {
            continue;
        }
        let id = shown.peer.peer;
        if !loops(running).insert(id) {
            continue;
        }
        println!("peer {id}: loop started");
        let set = Arc::clone(running);
        let peer = Arc::clone(peer);
        tokio::spawn(async move {
            match peer.run().await {
                Some(refusal) => println!("peer {id}: loop ended: {}", console::escaped(refusal)),
                None => println!("peer {id}: loop ended: the machine is gone"),
            }
            loops(&set).remove(&id);
        });
    }
}

fn status_block(state: &MachineState, shown: &[Shown]) -> String {
    let mut lines = Vec::new();
    if let Some(registration) = &state.registration {
        lines.push(console::beacon_line(registration));
    }
    // A peer's live connection address is deliberately not shown: the library exposes none.
    for each in shown {
        lines.push(console::peer_line(&each.peer, each.state()));
        if let Some(trouble) = each.trouble() {
            lines.push(console::trouble_line(Some(each.peer.peer), &trouble));
        }
    }
    let failures: Vec<Refusal> = state
        .trouble
        .iter()
        .chain(state.unread.iter())
        .cloned()
        .collect();
    if let Some(trouble) = Refusal::combine(&failures) {
        lines.push(console::trouble_line(None, trouble));
    }
    for each in shown {
        if let Some(last) = each.state().and_then(|state| state.last.as_ref()) {
            lines.push(console::last_line(each.peer.peer, last));
        }
    }
    let mut text = lines.join("\n");
    text.push('\n');
    text
}
