# mahbot-peers

The peer layer between mahbot instances: machines connect directly when they can and, when they
cannot, through the beacon, which forwards their own end-to-end encrypted connection and cannot read
it. They remember each other by key. This crate is the network half — keys, addresses,
byte counts, the messages one machine queues for another, the actions one asks another to run, the
tools one offers and lists, the bytes of a whole file in flight, and the frames of a screen one
machine shows another; the product knows people, accounts, rights, what a message means, what an
action or a tool runs, which directory receives a file and what happens to one left unfinished, how
to capture a screen and how to show one.

The seam is `mahbot_peers::peer`: one `Machine` built from the product's supplies and run, and
one `Peer` runner per peer a person paired. The public modules are `mahbot_peers::identity` and
`mahbot_peers::peer`, and `mahbot_peers::peer::paths` is the one public submodule; every other
module is private. The beacon is one of them: a host configures it through
`peer::BeaconConfig` and learns its state from `peer::Registration`, and the beacon's wire
protocol and client are not a surface a product programs against. Every public name has exactly
one public path — there are no root re-exports — so `Transport`, `TransportError`,
`AsyncUdpSocket`, `Runtime` and `TlsError` are `mahbot_peers::peer`'s.

## What the product can rely on

These rules are about the product that takes this crate, outside this workspace; this checkout
depends on its own members by path and builds the beacon server and the client itself, and that
breaks none of them.

- The product takes this crate as a published, versioned release — never a path dependency and
  never a git reference — because the product itself is published.
- Cryptography comes from the crate's existing provider, named in "Dependencies" below, and is
  never hand-rolled here.
- The crate adds no new system dependency, no external binary in the product's dependency tree,
  and no C toolchain beyond the one its crypto provider already needs.
- A `cargo audit` of the whole graph runs by hand before every tag and release of this crate and on
  any change to the lock file, and its result goes into the release notes.

## What you supply, and what the crate does not do

The library reads no ambient state, with two exceptions: the shipped file sink resolves the
directory it was given once, when it is opened, and the storage root is resolved once when the
machine judges it. It writes no process-wide value. `Machine::open` takes a `MachineConfig`, built in
one way: `MachineConfig::new(root, socket, runtime, moment, floor)` — the five supplies a machine
cannot run without: the storage root, the `peer::AsyncUdpSocket` and `peer::Runtime` the endpoint runs
over, the `Moment` every layer records from and the host's `Floor` — then a named method for each
capability the product may add: `.beacon(BeaconConfig::new(address, pinned))`, `.deliveries`,
`.executor`, `.tools(Catalogue)`, `.source`, `.sink`, `.capture`, `.frames`, `.watcher`,
`.declared(addresses)`, `.limits(Limits)`, `.transport(Transport)` and `.binding(binding)` — the
account, the instance and the assistant this machine's pairs are bound to. The fields are private,
so a field added later breaks nobody and no host can forget a mandatory supply; there is no struct
literal. An absent method means the default: no beacon, no delivery sink, no executor, an empty
catalogue, no source, sink, capture, frames or watcher, no declared address, `Limits::default()`,
`Transport::default()` and no binding. It opens no socket, builds no runtime and resolves no other
path or configuration.

The three configuration values are built and read the same way, and none has a public field:
`BeaconConfig::new(address, pinned)`, read with `address()` and `pinned()`;
`Limits::default().with_max_failures(n).with_attempt_lifetime(d)`, read with `max_failures()` and
`attempt_lifetime()`; and
`Transport::default().with_idle_timeout(d).with_keep_alive(Option<Duration>)`, read with
`idle_timeout()` and `keep_alive()`.

A machine may host no assistant of its own: it calls no `.binding(...)`. A finished ceremony then
leaves the pair unbound and invents no assistant, and the far side's claim is what names the pair,
read with `machine.claim(&peer)` until the product binds this machine to that assistant with
`machine.rights().bind`. On a machine with no binding the default is remembered per peer, so
renaming the far side's assistant earns no fresh default. A machine may also take no message — no
`.deliveries(...)` — and run no action — no `.executor(...)` — and the messages section says
what a peer sees and what the product must not claim about such a machine.

An absent capability is refused, not silently ignored: no delivery sink means no message is taken,
no executor means "work on me" is refused at grant and at use — and no tool can be listed or
invoked — with the answer that a person cannot help, no capture means this machine's screen cannot
be shown, and no sink means files cannot be taken. The executor is a supply like the others, not a
special case. The root, the socket, the runtime, the `Moment` and the `Floor` are the five supplies
`MachineConfig::new` takes; the beacon, the binding, the delivery sink, the executor, the
catalogue, the file `Source` and `Sink`, the screen's `Capture`, `Frames` and `Watcher` may each be
absent, and `Limits`, `Transport` and the declared addresses each start at their default.

It mints the machine's key only when the root has none, and never a second one. It never invents an
account name or label, and never executes a message, an action body or a file: an action goes to
the product's `Executor`, a file's bytes to its `Sink`, and a message body is opaque. It turns a
transfer's name into a path in exactly one place — the sink it ships,
`peer::Directory` — and that place accepts nothing but a bare file name; apart from that
sink the crate reads and writes no file of a transfer's. It never hashes a transferred file, except
that shipped sink, which hashes what it receives because the receiving machine is what verifies the
digest. The product runs the runners:
`Machine::run` once, and one `Peer::run` for each peer where `machine.peer` answers `Ok`; the
crate spawns only on the runtime it was handed, and a future the product stops stays stopped.
`Machine::open` is called inside that runtime too: the endpoint it builds spawns its driver there,
and a runtime that is not in context raises the way the transport library's own spawn does.

Every refusal is a typed value, never a log line a caller can continue past. `Refusal` is the one
vocabulary for a pair that is not working, and `Refusal::person_can_help` says whether a person's
act can change it: a pairing, a trust, a right, a record this machine will not use, a layer
decision and a beacon with no room are a person's to repair; the network, a beacon that cannot be
reached, a moment, another machine's bytes, a configuration the host passed, this machine's own
supplies and the host's floor are not. Every public failure type answers that same question, and
the answer a layer gives is the answer the `Refusal` it converts to gives — a fault of the moment
is the machine's to retry, not a person's to mend. The one type that does not is `FramingFault`,
the vocabulary a message or action frame and the files those layers keep are worded in: who mends
one is its carrier's question, so a frame's refusal answers false, because only the peer's build
changes bytes that arrived, and a file's answers true, because a person clears or repairs a file on
the machine they run. A step-only answer — a view or a transfer refused on the wire, a listing, an
action — answers it from its step: the coarsest answer that holds for every refusal the step
carries, so a host is never told a person cannot help when a person can.

Every public enum is `#[non_exhaustive]`, so a host's match always needs a wildcard and the compiler
never silently misses a future variant. A status is not a refusal: a view already running and a
transfer already under the same name are answers, not failures. `Refusal::Floor` prints "the floor
refused: …" and `RefusedReason::Rights` prints "the receiver refused the message". A key file's or a
storage root's refusal names the path, the fact and, where the rule appends one, a runnable command:
`identity::Insecurity` is the fact (with `fact()`, `remedy(path)` and `person_can_help()`),
`identity::Remedy` the command where one exists, and `identity::RootRefusal` the three together.

## One version

There is one version per protocol, and one rule for all of them: the version this build speaks is
read and anything else is refused, naming both, with no negotiation, no downgrade and no
compatibility path. The two sides of a pair run the same build of this crate.

The peer protocol has a single version. It travels in the exchange every connection opens with —
read before the connection is kept, so a peer of another version completes the handshake and is then
answered with `Refusal::Version { spoken, theirs }` instead of being adopted and misread, or reported
as a network that will not carry traffic. An address that answers with the peer's key and another
build is not a route to the peer: it is forgotten, exactly as an address that answers with another
key is, and a dial that reached the peer at another address is not refused. The version is
deliberately not in the TLS application-protocol name, where a mismatch fails before a byte is
exchanged and can name only one side, and not in a frame's leading byte: those are a frame's form,
and an answer's opening differs from its request's on purpose. A field tag a frame does not write is
refused with the frame, so nothing is tolerated inside a form either. The same number travels in the
two payloads a pair has the beacon relay — the ceremony's and the punch's — because those never
touch a connection; a ceremony flight under another version is `PairError::Version`, and a punch
payload of another version is dropped as an unrecognised payload, which is all a side channel can
be. The fact the exchange carries is versioned by that same number, so the exchange holds one
version and not a frame's and a payload's, and a claim kept in a record says which build's protocol
produced it.

The beacon protocol carries its own version in every frame. A beacon of another version is
`Registration::VersionMismatch { after, beacon, spoken }` — a fact about a service a person updates,
not `Registration::Unreachable`, which is a network that may come back — and a dial that meets it
answers `Refusal::BeaconVersion`. Retrying continues on the ordinary pacing, because the beacon can
be upgraded under it.

The durable formats — the key file, the peer record, the audit log, the message queue and the action
memory — each carry their own version, and the rule is the same one: the version this build writes
is read, anything else is refused naming the path and both versions, and the file is never
rewritten. A field a format does not write is refused like a version it does not write, so nothing
is tolerated inside a version either: a field this build always writes and the file lacks, a field
this build writes at most once and the file repeats — a list field may repeat — and an audit
capability byte outside the five are each refused, and the peer record's module lists the shapes the
record refuses beyond those. A file of another version is a person's to mend — running the build
that wrote it — exactly as a version disagreement on the wire is. A file at this version's number
but in a shape this build does not write is not another build's: it is damaged or hand-written, and
the repair is deleting the file the refusal names, not editing it. That repair costs what the file
held, and a person chooses it knowing the cost: a record so deleted is paired again, a log so
deleted loses its history, and deleting an action memory forgets which operation identifiers already
ran, so a caller repeating one from before would run a second time. Raising a version is the owner's
decision, made together with a migration, and never something a build does quietly; until then every
format stays where it is, and two numbers inside two formats stay retired: the screen answer's
status 3 and the audit's act code 8 are states this build no longer has, and neither number is
reused, because a new meaning for a number would silently change what a byte inside its format says.

A version disagreement on the wire is a person's to mend — run the same version on both machines,
or update the beacon — so `Refusal::Version`, `Refusal::BeaconVersion` and `PairError::Version`
answer `person_can_help` true, and their sentence names that act. The machine that holds the pair
writes a peer-protocol version disagreement to the audit log before it closes the connection that
answered with another build: one row for a dial, however many of its addresses answered with another
build and whether or not it reached the peer elsewhere, and one row for each connection that arrives
from another build, because an arrival is not a dial. A ceremony flight of another version is refused
before any pair exists, so it writes no row: the audit is the pair's. Three other disagreements
cannot be written there: the key file is refused before a log exists, the log cannot record its own
refusal, and the start-up prune of records precedes it. The beacon keeps no log by design.

## The storage root

One root is one machine. Everything this crate keeps durably of its own is under it:

- `identity.key` — the machine's post-quantum identity (`peer::paths::identity`).
- `peers/<64 hex>.record` — the durable peer records, and the one lock file
  `peers/lock` every record write holds across its read and publish.
- `audit.log` — the record of what happened, in two parts (`machine.audit()`), and
  `audit.lock`, the one lock file every write to it holds and every read that can: the log is
  replaced by a compaction, so a descriptor of it is not a lock a second writer can wait on.
- `messages/` — the queues one machine keeps for a peer, and the receipts of what that peer
  took (`machine.messages()`).
- `actions/` — the executed identifiers and unknown marks (`machine.actions()`).

All of them are private to the account the product runs as, and the five formats are permanent. A
root another account can write, or one that belongs to another account, is refused before anything
is created in it: the refusal names the path, the fact and, where the rule appends one, a runnable
command. The rule is "no account but the owner can create, remove or rename anything inside", and
the same rule judges the directory that holds the root and every directory this crate creates —
`peers/`, `messages/`, `actions/` and the file sink's unfinished place alike. The root itself must
belong to the account the machine runs as; the directory that holds it need not, because what a
holder owes is only that no other account may write in it. Reading by others is not a refusal,
because a read bit takes no pair away; the directory that holds the root may be sticky, since in a
sticky directory only an entry's own owner may remove or rename it, so a scratch root under `/tmp`
passes. Every file and directory is created with that protection rather than hardened after it —
the key file, the log, the records, the queues, the action memories and the sink's unfinished
files alike — so none is reachable by another account for an instant, Windows included.

A transfer, a view of a screen and a catalogue of tools are not a sixth, a seventh and an eighth:
none adds a format of its own under the root. A transfer and a view each leave an audit entry as
their authorisation, a view keeps nothing at all — no frame reaches the disk — and the catalogue
lives in memory for the process's life, so it is not written anywhere.

A received file is neither the crate's format nor under the root: the sink the product supplies
keeps it wherever the product says. The shipped `Directory` sink keeps it in the directory the
product named, and what a crash left in `.unfinished` beside it; neither is a sixth durable format
of this crate's. A product must not name the root itself: every file of this crate is already
there, so a received file named after one is refused rather than written, but nothing tells the
sink which directory it was given.

## The identity

A machine is one ML-DSA-44 key, and the unit of identity is the storage root: two roots are two
peers, even on one machine. `identity` states the key, the public key it presents and the
fingerprint derived from it.

The identity is post-quantum and nothing classical is preserved: the key is ML-DSA-44 — the
smallest standard parameter set — and the fingerprint is the SHA-256 digest of exactly the 1334
bytes the machine presents on a connection, rendered as 64 lowercase hex characters. The name and
the verified value are the same bytes, and the full public key travels wherever it has to be
verified: the beacon introduction, the pairing transcript and the peer record each carry it, and
each binds it to the name by that digest.

The key file's name, format, guarantees, typed refusals, one create and one rendering are
permanent, because a key is never rotated and never replaced. The format is this
crate's own container — a magic, a version, the 32-byte seed and the 1334-byte public key it must
expand to — so a damaged or altered file is refused rather than becoming a different machine: a
seed that no longer expands to the public key beside it is `KeyFileMalformed::Mismatched`; an empty
file is `KeyFileMalformed::Empty`, a container cut short `KeyFileMalformed::Truncated`, one whose
public key does not parse `KeyFileMalformed::DamagedKey`, one under another version
`KeyFileMalformed::Unsupported`, and bytes that are not this container — or this container with
bytes after it — `KeyFileMalformed::NotAKey`.
`identity::{KeyFileError, KeyFileMalformed}` are the typed refusals, and
`peer::paths::identity(root)` is the one public spelling for the key file's path; the module that
reads and mints it is crate-internal. The module publishes `Fingerprint`, `FINGERPRINT_LEN` and the
access refusal and its repair: `Insecurity` (a fact, with `fact()`, `Display` and
`person_can_help()`), `Remedy` (a displayable command, where one exists) and `RootRefusal` (with
`path()`, `reason()`, `remedy()` and `person_can_help()`). The machinery behind them — objects,
accounts, entries, access lists and the rule functions — is crate-internal. A copy of a root is
the same machine, so a peer that presents this machine's own key is refused as a clone — compared
by the key's own bytes, never by the digest; deleting the root is the only deliberate way to become
a new machine.

The crate wipes its own copies of key material when it is done with them: the identity's seed when
it goes away, the buffers a key file is read into and written out of, and the PKCS-8 copy handed to
the TLS provider. The key that seed expands to belongs to `aws-lc-rs`, which frees it when the last
reference to it drops, and is not this crate's to wipe.

## The machine runner

The endpoint is TLS 1.3 with raw public keys, the peer's public key in place of a certificate
chain and its digest as the name; the machine builds it over the socket and runtime
`MachineConfig::new` was handed, with the idle timeout and keep-alive `Transport` carries. The key
exchange is the hybrid X25519MLKEM768 and it is the only one offered, so there is no classical path
to fall back to, and ML-DSA-44 is the only signature scheme verified.

`Machine::open` checks everything that reads nothing but the configuration first, before anything is
written: the declared catalogue of tools — a catalogue that breaks a rule fails the start — the
`Limits`, which allow at least one failed comparison and an attempt lifetime of at least one
second, the `Transport`, and the storage root with the directory that holds it, judged at the
start of the key step. A machine refused for one of them leaves no key, no log and no directory
behind. Then it mints or loads the identity, opens the record store, the log, the rights, the
message, action, tools, transfer and screen layers and the inbox over them, builds the endpoint and
the connection manager, and prunes expired pairing attempts and ends lapsed rights at start-up. A
missing root is refused, not created. It builds the
beacon registration stopped: the registration belongs to `Machine::run`, so a machine that is not
running is not findable. `Machine::peer` is what hands out one runner per paired peer. The machine
runner's own cadence prunes expired attempts, expires lapsed rights, sweeps every peer's message
queue and every listed peer's action memory, including a peer whose runner has ended, and ends
every transfer that has waited out its pair; a product has no call for any of them.

`Machine::run` takes `self: &Arc<Self>` and returns a `'static`, `Send` future that is the accept
loop and the cadence that prunes expired attempts, expires lapsed rights, sweeps every peer's
message queue and every listed peer's action memory, and ends every transfer that has waited out
its pair. It is single-shot: a second concurrent call answers at once and starts no second accept
loop or cadence. The future holds only a weak reference, so dropping the product's `Arc<Machine>`
closes the endpoint and stops the beacon registration, and this future then ends; it also ends
when the endpoint closes for any other reason. The registration belongs to the future: it is kept
while the runner runs and stopped when the runner ends, however it ends — a closed endpoint or a
product that drops the future — so a machine nothing is accepting for is never left looking
findable at the beacon. A later run registers again.

The addresses the product knows this machine has arrive in the list it passes to `.declared(...)`;
nothing here reads an interface. `machine.network_changed()` tells the machine runner the network
changed; the runner re-registers at the beacon and starts a fresh recovery episode for the
affected pairs, without counting a strike.

Each paired peer gets its runner from `machine.peer(&fingerprint)`: the same peer answers the same
`Arc<Peer>` until it is dropped, and `Refusal::NotPaired`, `TrustWithdrawn`, `Closed`, `RecordUnusable`
or `Momentary` when the record says the peer has none. `Arc<Peer>::run` runs the keeper and the
reading service in a `Send` future, ends with `Some(reason)` on the decision that ended it or `None`
when there is nothing to report about the peer — the machine was dropped, or this runner was
already running — and retries a fault of the moment inside itself. A peer runner is single-shot: a
second concurrent call on the same runner answers `None`. A runner ended by a withdrawal or a
closure stays ended until the product asks for it again. A peer that refuses this machine's key
does not end the runner: an address taken over by another machine can change, so it is a dial
outcome the recovery policy retries, not a decision about the pair.

`machine.claim(&peer)` is the far side's claim, read fresh: `None` when none has arrived, and the
fact the peer's machine last sent when one has. It names the pair for this machine's own person and
grants nothing; what it allows is this machine's decision, never the far side's word. A claim on
file always reads — it is decoded and re-encoded into this build's bytes before it is stored — so
the only other answer is the record's own read fault. A claim that could not be written when it
arrived is carried again by the peer's next connection.

## What the product calls, runs and shows

Time is the machine's: it is given one clock, the `Moment` in `MachineConfig::new`, and stamps
everything from it. No public call takes a moment — `machine.send(peer, body)`,
`machine.rights().grant(pair, capability, person, term)` and every other act read the machine's
clock — and no public shape carries an instant from the runtime: `Recovery::Waiting { after, .. }`
and `Recovery::Exhausted { after, .. }` carry a `Duration` to wait, and so do
`Registration::Unreachable { after, .. }`, `Registration::VersionMismatch { after, .. }` and
`Registration::Full { after, .. }`.
`Binding::new(account, instance, assistant)` takes no
moment either: the machine stamps the decision when it records the binding.

A person's acts are on `machine.rights()`: `grant`, `withdraw`, `withdraw_trust`, `restore_trust`,
`clear_attempt_lock` and `bind`. `grant` names the person it was taken by — a `PersonName` — because
a right is written only by a person on this machine or by the default's own moment, and there is no
other authority a caller could name. The ceremony (`machine.pair`) binds the peer to the machine's
binding when it has one, and issues the default; `machine.rights().bind`
is the act that moves a peer to another assistant, which is a new pair — a person's on a machine
that hosts one, and the product's on a machine binding itself to the assistant a claim names.
Rights whose term passed are marked ended by the machine runner's own cadence, and a product has no
call for it. `withdraw_trust` is the person's act that stops contact with a peer: the peer runner's
keeper sees the withdrawal, closes the live connection and ends, with no second call from the
product. Withdrawing a *right* is narrower — it stops what the peer may do here, and never what this
machine may send, because a row is an inbound grant. `machine.rights().rights(&pair)` is every row
on file for the pair, `machine.rights().live(&pair)` is what is live here, and
`machine.rights().standing(&right)` answers where one row stands now.

- `machine.pair(opening, person)` runs a ceremony and, on success, binds the peer and issues the
  default, so the pair can speak with no second call — on a machine that has a binding. One that
  has none pairs the peer unbound, and `machine.claim` is how its product learns which assistant
  to bind to. The machine runner must be running: a ceremony rides the machine's beacon
  registration, and the registration belongs to the run.
- `machine.send(peer, body)`, `machine.request(peer, id, body)`,
  `machine.invoke(peer, id, name, body)`, `machine.list_tools(peer)`,
  `machine.offer(peer, name, length, digest)` and `machine.view(peer, want)` are the message,
  command, tool, tool-listing, file and screen entries. There is no action kind on the surface:
  `request` is a command, `invoke` names a tool.
- `machine.audit().entries()` reads the log, `machine.audit().removed()` says how many entries each
  of its parts has given way, and `machine.claim(peer)` is the far side's claim.
- `machine.identity()` is this machine's own `Fingerprint`, a cheap read; `MachineState` is about
  peers and trouble and does not repeat it.
- `peer::paths::{records, record, record_lock, audit, audit_lock, messages, message_queue,
  message_lock, actions, action_memory, action_lock, identity}` names what the crate owns on a root
  without opening it, for a backup or a repair.

Run `Machine::run` once, and `Peer::run` once for each peer where `machine.peer(&peer)` answers
`Ok` — not once per entry of `machine.state().peers`, because that list also carries withdrawn and
closed peers, whose `machine.peer` answers `Err`. For those peers, show the `Refusal` that
`machine.peer` answered instead of running anything. Spawn both on the runtime the product
supplied. `Peer::run` returns `Option<Refusal>`: `None` is nothing to report about the peer — the
machine was dropped, or this runner was already running — and `Some(reason)` is the decision that
ended it. No task dials a peer outside the runner the product started, and a pair whose runner has
ended is dialled again only when the product runs it again; restarting is the product's decision.

`machine.state()` gives an optional `Registration` (`Idle` — not registered, whether because the
runner is not running or because no dial has answered yet — `Registered`, `Renewing`,
`Unreachable { after, dials, last }`, `Full { after, dials }` when the beacon answered that it has no
room, or `VersionMismatch { after, beacon, spoken }` when the beacon answered that it is another
build), `Vec<PairedPeer>` and two faults of its own, `trouble`
and `unread`. Each `PairedPeer` carries the peer, the assistant it is bound to when this machine
has bound one, and its own `trouble` — why this machine could not read that peer's record — so one
unreadable record is shown beside the peer it belongs to instead of hiding the rest. The machine's
`trouble` is what its own work could not do — the start-up prune or rights expiry, or a cadence
round's attempt prune, rights expiry, message sweep or action-memory sweep — and its `unread` is
what the read itself could not do: a records directory that could not be listed, which is why
`peers` is then empty. Both are in the same `Refusal` vocabulary and may be `Refusal::Momentary` (a
fault the runner retries); each is `None` when its own work succeeded. `peer.state()` gives
`Some(PeerState)` — `peer`, `route`, `recovery`, `last`, `rights`, `live_rights`, `waiting` and
`trouble` — read now, or `None` once the machine is dropped. Its `rights` is every row on file for
the peer, the record's own answer — wider than `machine.rights().rights(&pair)`, because a machine
that rebound the peer keeps the rows of the pair it left and this is the read that reaches them;
`live_rights` is the subset that is live here —
a standing of live and a capability this machine can serve — so a row granted on a machine that
has since lost the supply, one a person withdrew and one a term ended are on file and not live.
Its `trouble` is what this machine could not read or find for the peer at that instant — a record
or a queue it could not read, or `NotPaired` when the record has gone — in that same vocabulary.
`waiting` is how many messages the queue holds for the peer, one read of the queue and not a list it
builds; the queue's own state — empty, waiting for a pair, untrusted, throttled or ready — is
`machine.messages().state(&peer)`'s answer, and the snapshot does not repeat it.
Both are true at the instant they are read: the registration while a re-registration is in flight,
and the last refusal the pair met — a tunnel's stops counting once a direct path carries the pair,
because it is then not what is wrong now. A machine that hosts no assistant must not be presented
as paired to one until the product has bound it.

The layer handles (`Messages`, `Actions`, `Transfers`, `Views`, `Rights` and `AuditLog`)
are public and obtained from the machine. Their constructors are crate-internal, so the seam is
the only way in.

## The client

The workspace carries one client program, the member `client` (`mahbot-peers-client`): the program
an operator runs on two machines to reach a working pair over a real network. Together with the
beacon server's binary it is everything here that runs — nothing else in this repository is a
program. It is not a product — it hosts no assistant of its own, shows no screen, declares no tools
and runs no actions — and it is macOS and Linux only; Windows is not supported, and the crate
refuses to compile there.

```sh
cargo build -p mahbot-peers-client   # add --release for a real path
```

A clean machine needs Rust 1.99.1 (`rustup` installs it from `rust-toolchain.toml`), a C compiler
and CMake: `aws-lc-rs` builds AWS-LC from source, and the client's HTTPS stack adds nothing else.
On macOS the Xcode command line tools provide the compiler and `brew install cmake` the rest; on
Debian/Ubuntu `sudo apt install build-essential cmake`; on Fedora `sudo dnf install gcc make cmake`.

```sh
mahbot-peers-client --root DIR --receive DIR --send DIR --assistant LABEL --listen ADDR:PORT
                    [--beacon ADDR:PORT --pin FINGERPRINT]
```

- `--root DIR` is the machine's storage root: it must already exist, be owned by the account that
  runs the client, and not be writable by group or others — `0700` and `0755` both pass, `0777` is
  refused. The client creates none of the three directories and says which one is missing; a root
  that exists but another account may write is the library's own refusal at `Machine::open`.
- `--receive DIR` is where received files land and `--send DIR` is where the files it offers are
  read from; both must already exist, and the receive directory is held to the root's rule — the
  library's sink refuses one that group or others may write, when the client opens it before the
  machine does.
- `--assistant LABEL` is the assistant label that names the pair. Both machines must be given the
  same label: each side shows its own, it is not echoed from the far side, so two different labels
  leave the two operators reading different assistant names for the same pair. The label names the
  pair — the name the record keeps for it — and no program on either machine is that assistant.
- `--listen ADDR:PORT` is the address and port the client binds and declares to peers; a port of
  zero asks the system for one, and the client prints and declares the port it got. A wildcard
  address (`0.0.0.0`, `::`) is refused: it declares nothing. Declaring is what lets a peer's
  private candidate be dialled at all — the candidate filter refuses one unless this machine
  declared its own address in the same block — and it is how a pair in one local network connects
  without asking a router for the hairpin.
- `--beacon ADDR:PORT` with `--pin FINGERPRINT` is a beacon given on the command line, for one the
  operator runs himself or one with no site in front of it. Both or neither. A wildcard address
  and port zero are refused here too: neither is a dial target.
- With neither, the client fetches `https://mahbot.com/beacon.json` over HTTPS and takes the
  address and the pinned fingerprint from it; that URL is the only constant it carries, and a
  redirect is followed only while it stays on HTTPS.

The three directories are the operator's to create, and the client only says what to create: a
missing one is reported as a fact and the process exits 1, e.g. `the storage root /tmp/a does not
exist; create it with: install -d -m 700 /tmp/a`. A tool that created one silently would hide the
refusal from the person who has to act on it. In the default mode a document the host has not
published is reported the same way rather than waited out: `the host publishes no beacon document
yet: https://mahbot.com/beacon.json answered 404, so the deploy has not published it`; another
status, an unreadable response, a document this client cannot read and a host that does not answer
within twenty seconds (`… did not answer within 20s: the host or this machine's network is not
answering`) each get their own sentence. A document naming a wildcard address or port zero is
refused too: it would pin a dial target that goes nowhere. The client binds its socket and opens
the receive directory before that fetch, so a mistake the operator can mend without the network — a
port the machine cannot bind, a receive directory group or others may write in — is reported at once
instead of after the wait.

At start it prints:

```
this machine is <64 hex>
beacon <ADDR:PORT> pinned to <64 hex>, from https://mahbot.com/beacon.json
listening on <ADDR:PORT> and declaring it to peers
storage root <DIR>, receiving into <DIR>, offering from <DIR>
the pair's assistant label is "<LABEL>"
type `help` for the commands
```

In the second mode the second line ends `, from the command line` in place of the URL. While it
runs, every two seconds, it prints a status block when the block has changed:

```
beacon   registered with the beacon
peer     <64 hex>  assistant "work"  route direct  connected  queued 0  rights write to me, put files on me
transfer sending <name>  <moved> of <total> bytes
transfer receiving <name>  <moved> of <total> bytes
trouble  <wording>
last     <64 hex>: <the last refusal's wording>
```

`beacon` is `peer::Registration`'s own wording — `not registered with the beacon`, `registered with
the beacon`, `registering again after this machine's network changed`, `the beacon is not reachable
(<cause>)`, `the beacon speaks …`, `the beacon is full: it has no room for another machine` — and
the two that count dials append `; N of this episode's 6 dials have failed` or `; this episode's 6
dials are used up`. `route` is `direct`, `via the beacon` or `none`; the recovery words are `no loop
running`, `connected`, `dialling, dial N`, `waiting Ns, dial N`, `episode used up, one dial in Ns`
and `stopped: <cause>`. `rights` lists the live capabilities, or `none`; `queued` is how many
messages wait for that peer; `last` is `PeerState.last`; `trouble` is a fault this machine could
not read or do. The live connection's remote address is deliberately not shown: the library
exposes none.

It also prints `message from <64 hex>: <text>` for every message a peer delivers as it arrives; the
audit log's own rows, read every ten seconds — on the first read the tail of what the log already
holds (its last twenty entries), then every row written since — as `audit <moment> refused
<capability> for <64 hex>: <wording>`, `audit <moment> withdrew <capability> for <64 hex>, by
<person>` and `audit <moment> dropped message <count> to <64 hex>: <reason>` — a right withdrawn or
never granted, and a message the receiver refused, so a refusal that exists only in the log is
visible rather than silent; and `peer <64 hex>: loop started`, `peer <64 hex>: loop ended:
<refusal>`, and `transfer sending <name>  finished, <bytes> bytes` (or `failed: <failure>`,
`stopped`, `already running on the other machine`) when a transfer this client started ends. Every
word a far side can write — a message body, a refusal's wording, the beacon's own words in a
`beacon` line, an audit row's refusal — is escaped before it is printed, so nothing a peer wrote can
forge a line or move the cursor.

A ceremony holds the prompt while it runs. `pair` waits up to thirty seconds for each flight, and
your answer is then awaited against what is left of the attempt — fifteen minutes from its start;
`wait` puts its five minutes around the whole ceremony, the answer included, so answer inside
them. While the symbols are being compared the next line typed is the answer to `do they match?
[y/N]`, not a command: `y` or `yes` accepts, anything else refuses. Ctrl-C leaves at any time. A
line the terminal delivers that is not valid text is reported as that and ends the client with a
failure status; it is not read as a quit.

The commands are `help`, `pair`, `wait`, `send`, `offer`, `grant`, `withdraw`, `clear`,
`reconnect`, `peers` and `quit`, over the capabilities `write`, `take-files`, `work`, `see-screen`
and `put-files`; `help` prints the exact list and each argument.

`pair` shows six symbols to compare with the other operator and asks `do they match? [y/N]`; a
mismatch answers `the symbols for <64 hex> did not match, so nothing was paired` (or, when the far
side said no, `the other operator said the symbols for <64 hex> did not match, so nothing was
paired`), and the third one closes the pair on that machine: the mismatch line is all that third
answer prints, and a later `pair` with that machine is refused with `the pair with <64 hex> is
closed on this machine until a person clears it` and `three mismatches have closed this pair here;
run clear <64 hex> to allow another attempt`, which is the operator's cue. `wait` answers a pairing
another machine starts, for five minutes, and the confirming side is shown the six symbols and
nothing else: it does not learn who is asking before it answers, and learns it when the ceremony
ends. A `wait` whose attempt lock is closed never starts a ceremony, so it waits out its five
minutes and ends with `no pairing completed within five minutes`; one cut off after the symbols
were shown leaves an unfinished acquaintance recorded for that peer, which refuses the next
ceremony with it — `an unfinished acquaintance with <64 hex> is recorded until <moment>` — until it
expires or a person runs `clear <the other machine's fingerprint>`. `send` answers `queued <32 hex>,
message <count> for <64 hex>`, `offer` answers `offering <name> (<bytes> bytes) to <64 hex>`, and
`grant` and `withdraw` answer `granted <capability> to <64 hex>` and `withdrew <capability> from
<64 hex>`, or the library's own refusal — `the machine has no supply for work on me: a person's act
cannot change it` for `work` and `see-screen`, which the client does not serve. `peers` prints, for
each pair, the same `peer` line the status block shows and then one `right <standing>: <capability>`
row per right, the last refusal and any trouble; then every transfer this client started that is
still running — a finished one is reported once, when it ends — and every incoming transfer the
library still holds. The whole listing is one write, so the periodic block never lands inside it.

The client starts a peer's loop by itself as soon as a pair exists and its recovery reads `no loop
running`, and it never restarts a loop that ended on a decision: such a pair reads `stopped:
<cause>` until the library itself finds the cause gone — a person re-pairing is one way — and only
then does the client start the loop again. `clear` is not that act: it clears the pairing attempt
lock — the three mismatches, or the unfinished acquaintance a cut `wait` leaves — so a new ceremony
may be tried. Pairing grants only `write`, so a file offer is refused until the receiving machine
grants the file right — on that machine, `grant <the other machine's fingerprint> put-files`.
Received files land in `--receive`; an unfinished one stays in that directory's `.unfinished`
place, because the client chose `Unfinished::Keep`, so the next offer of the same name resumes
from where it stopped — step 6 of the two-host check records a run that interrupted a transfer and
watched that resume. The client prints no line when a *received* file completes — the library's
shipped directory sink reports no completion to its product — so a received file appears only if
you ask with `peers`, while the library still holds the transfer; a file this client sent is
reported, once, as `transfer sending … finished`.

## The two-host check

This is the acceptance procedure for a pair on a real network: two machines, a beacon you can stop,
and the client on each. It is written for two people, because the pairing compares symbols by voice;
the pairing recorded here was confirmed by one person comparing both sides (step 4).

Every step that claims what a pair does ends with its mark. **Observed on two machines** lists what was
read on the screen, and only that: where a step says more than its mark lists, the rest was not read.
**Not run** — in full, or in the shape the step gives where its mark says **as written** or **not
used** — means the step was not carried out, so what it says is the design as the modules state it,
and this check is where it would be observed. Steps 1 to 3 prepare the machines and step 12 says what
the check cannot show; neither is a record of what a run read.

1. **Prepare both machines.** Create the storage root, the receive directory and the send directory
   on each, build the client, and note the machine's own address — `--listen` needs a literal
   address, and `ipconfig getifaddr en0` on macOS or `ip -4 addr show` (or `hostname -I`) on Linux
   prints it:

   ```sh
   install -d -m 700 /tmp/a-root /tmp/a-files /tmp/a-send
   cargo build --release -p mahbot-peers-client
   ipconfig getifaddr en0        # macOS; on Linux: ip -4 addr show, or hostname -I
   ```

   If the address changes — a new network, a new lease — the client must be restarted with the new
   one: it binds and declares exactly what it was given.

2. **Start a beacon you can stop.** From this repository on one of the two machines (or a third
   host):

   ```sh
   cargo build --release -p mahbot-beacon-server
   install -d -m 700 /tmp/beacon-root
   ./target/release/mahbot-beacon-server --listen 0.0.0.0:4433 --root /tmp/beacon-root
   ```

   It prints `memory …`, `share …`, `serving N connections`, `identity <64 hex>` and `listening on
   <addr>`; the `identity` line is the fingerprint both clients pin. The production beacon is not
   the operator's to stop, which is why this run uses one started from the repository.

3. **Start the client on each machine**, with a beacon you started yourself. On A, whose address is
   192.168.1.20 and whose peer port is 4434:

   ```sh
   ./target/release/mahbot-peers-client --root /tmp/a-root --receive /tmp/a-files --send /tmp/a-send \
       --assistant work --listen 192.168.1.20:4434 --beacon 192.168.1.20:4433 --pin <identity>
   ```

   and on B with its own root, directories, address and port (4435) and the same `--assistant
   work`. Each prints `this machine is <64 hex>`; each operator reads the other's fingerprint out
   loud or over the wire.

4. **Pair.** On B type `wait`; on A type `pair <B's fingerprint>`. Both show six symbols; compare
   them by voice, then answer `y` on both. The confirming side learns who asked only when the
   ceremony ends, so compare the symbols first and then check the fingerprint the other operator
   reads out against the one in the pairing line. Both blocks then show `assistant "work"`, `route
   direct` (or `route via the beacon` where the punch cannot work) and `rights write to me`.

   A mismatch is one of three allowed failures and can be retried: answer `n` on one side, and the
   line names the fingerprint — `the symbols for <64 hex> did not match, so nothing was paired`.
   The side whose person said no counts the failure; the other counts nothing and reads `the other
   operator said the symbols for <64 hex> did not match, so nothing was paired`, and can start
   again at once. A genuine mismatch is one both operators see — the six symbols are the same on
   both machines — so if both answer `n` three times, both records count three failures and both
   close. The third mismatch prints only the mismatch line; a `pair` with a closed machine is
   refused at once with `the pair with <64 hex> is closed on this machine until a person clears it`
   and `three mismatches have closed this pair here; run clear <64 hex> to allow another attempt`.
   Each side so closed runs `clear <the other machine's fingerprint>` and pairs again.

   **Not run as written:** the ceremony was confirmed by one person comparing both sides, not by two
   operators comparing the symbols by voice.

5. **Messages.** `send <B's fingerprint> hello` on A; B prints `message from <A's fingerprint>:
   hello`. To see a refusal: on B `withdraw <A's fingerprint> write`, then send again from A — B's
   log line `audit … refused write to me for <A>: …` and A's `audit … dropped message … to <B>:
   the receiver refused the message` are what a refused message looks like, and `grant <A's
   fingerprint> write` on B restores it.

   **Observed on two machines:** messages travelled in both directions, as step 8's reading below
   shows.

6. **Files.** From A: `offer <B's fingerprint> notes.txt` (the file must be in A's `--send`
   directory). It is refused until B grants the file right: on B `grant <A's fingerprint>
   put-files`, then offer again. The file appears in B's `--receive` directory, and the digest the
   receiver verifies is the one A computed over the file. While bytes move, both blocks carry
   `transfer sending` and `transfer receiving` with the byte count — the block is reprinted every
   two seconds, so use a file big enough to still be moving when it is next printed (a few hundred
   megabytes over a LAN, anything over a slow link); a small file can finish between ticks. When a
   transfer A started ends, A prints one `transfer sending … finished, <bytes> bytes` line.

   **Observed on two machines:** a ninety-six mebibyte transfer whose sender was killed before it
   finished left an unfinished file of 39 028 764 bytes; after a restart, a new offer of the same
   name continued from that point, and the final digest matched. Alongside it: without restarting
   the sender, the same transfer resumed by itself once connectivity returned, and three separate
   files arrived with digests that matched.

7. **Watch the route.** `route direct` means the connection is straight between the machines;
   `route via the beacon` means the beacon carries it. A direct path needs a topology where the
   punch can work; where it cannot, the pair is carried, and that is not a failure.

   **Observed on two machines:** the pair was carried, as step 8's reading below shows.

8. **Force the carried route — block by port, not by host.** Block what the client sends from its
   own peer port to everything but the beacon's port: the beacon stays reachable, and every direct
   dial the pair makes is dropped. A host-to-host block would kill the beacon too, and the carried
   route could never be shown. The rule names the client's port and no address, because the pair
   dials whatever address the beacon observed, which on two home networks is a router's translation
   rather than either machine's own.

   Linux, on each machine:

   ```sh
   sudo iptables -I OUTPUT 1 -p udp --sport 4434 -j DROP
   sudo iptables -I OUTPUT 1 -p udp --sport 4434 --dport 4433 -j ACCEPT
   ```

   macOS, on each machine — write a rule file, enable the packet filter if it is off, and load it:

   ```sh
   sudo sh -c 'printf "pass out quick proto udp from any port 4434 to any port 4433\nblock drop out quick proto udp from any port 4434\n" > /tmp/mahbot-block.pf'
   sudo pfctl -e
   sudo pfctl -f /tmp/mahbot-block.pf
   ```

   with the client's peer port in place of `4434` and the beacon's in place of `4433`. Restore the
   machine's own rules afterwards — `sudo iptables -D OUTPUT -p udp --sport 4434 -j DROP` and the
   same for the accept rule, or `sudo pfctl -f /etc/pf.conf` (`pfctl -d` turns the filter off again
   if it was off before).

   **Not used:** the macOS recipe was not used in the runs this section records.

   Then type `reconnect` on either client: it ends the live connection at once and dials again.

   **Observed on two machines:** with the block in place on the far host's client port, both sides
   read the pair as carried by the beacon and connected, and messages travelled in both directions.
   When the connection had to be made again, the `peer` line read `route none`, `dialling, dial 1`
   and `queued 1`, and the queued message did not arrive.

9. **Stop the beacon and watch it recover.** Stop it with SIGTERM (`kill -TERM <pid>`; Ctrl-C sends
   SIGINT and is handled the same way). It prints `stopping: telling every connection the beacon
   is going away` and then `stopped`, and exits zero. Both clients show the registration gone
   (`the beacon is not reachable (…)`) and the carried pair loses its connection at once (`route
   none`); messages sent now queue (`queued 1`). Start the beacon again with the same command:
   both registrations come back, the pair is carried again, and the queued messages are offered
   and delivered. Nothing is restarted and no client is restarted.

   **Not run:** the beacon was not stopped and started again with a queue behind it.

10. **Lift the block.** Restore the machines' rules as step 8 says. The pair keeps working, still
    carried: a carried connection is not converted into a direct one while it lives. To see the
    direct route again the connection has to end and be dialled again — type `reconnect` on either
    client. Where the punch works on this topology the next dial punches through and the block
    reads `route direct`; where it cannot, the pair comes back carried, which is not a failure.

    **Observed on two machines:** after the block was lifted, the pair read as carried and connected
    again, and the queued message was delivered. Separately, a carried connection did not become a
    direct one on its own: the act that ends and re-establishes the connection returned a direct
    route.

11. **Confirming the published document** — a separate, shorter check. On a machine with internet
    access run the client with no `--beacon`/`--pin`; before it starts it prints `beacon <address>
    pinned to <fingerprint>, from https://mahbot.com/beacon.json`. Compare that address and
    fingerprint with what the beacon host's deploy published. While the host has published
    nothing, the client exits with the 404 sentence above instead of hanging — that is the check
    that the deploy has not run; a host that does not answer is reported the same way after twenty
    seconds.

    **Not run:** the published document was not read from the client.

12. **What this does not claim.** The library carries beacon traffic and peer traffic on one
    socket, so a per-socket view — an `ss` or `netstat` listing — proves nothing about which route
    is in use. The route the client prints is the library's own report, and that is the method;
    nothing here measures a real router's behaviour beyond what the block shows.

## The peer record and the pair

A peer record has two levels, the machine's and the connection's, in one file
per peer under `peers/`. Its format is versioned and exact, and the record's own module states
it and the rules every write keeps.

The record keeps the addresses a handshake proved, each with the moment it last did, and the ones
that answered with another machine's key or with the peer's key and another build, which are not
offered to a dial while held as disproved, though a fresh statement from the beacon, the caller or
the peer is new knowledge and is tried once more. The record's module states the tags, the rules that
keep them disjoint, which fact is newer and what reads them.

A record this build did not write is refused, naming the file; the record's module lists what it
refuses and the repair.

Every write takes `peers/lock` (`peer::paths::record_lock`), so a second process on one root cannot
lose a record. A person's act, the ceremony and the default a pair comes into being with try it for
a bounded time and answer `RecordError::Busy` if another writer holds it longer than a publish
takes; every other write — a claim, the runner's prune, an ending, a proof, a disproof — answers
`Busy` at once. An act that finds, under the lock, that another process withdrew the pair's trust
while it was reading is refused with `RecordError::TrustWithdrawn`: the record was not written. An
act that finds the record gone, or with no pairing moment because the runner has since written a
stranger's, is refused with `RecordError::Unpaired`, which names the fact it would have written —
a right, a default, a binding or a withdrawal — and that fact was not written. What the entry such
a refused act already wrote stands for is the audit log's *Why written before*, as it is for an act
a crash cut short. `RecordError::deferrable` is the one rule for what a retry may outlast.

A finished ceremony binds the peer to the assistant in the machine's binding when it has one and
issues the pair's default; a machine that hosts no assistant binds nothing, and its pair is
named by the far side's claim until a product binds it to that assistant with `Rights::bind`.
`Rights::bind` is the act that moves the machine to another assistant, which is a new pair,
and the other side keeps a `Claim` that grants nothing.

## The acquaintance ceremony

Two people make two machines acquainted by comparing six symbols. `machine.pair(opening, person)`
runs it: `Opening` is `Initiate(fingerprint)` or `Respond`, `Person` answers the comparison, and
`Outcome` says how it ended — a pairing names the peer whose key the symbols attested, and that
key is what the record keeps, with `Role` saying which side of it this machine was.
`Comparison`, `PairError` and `COMPARISON_SYMBOLS` are the rest; the
ceremony is commit-then-reveal over the beacon flights, bounded by `Limits`, and the
six symbols derive from both machines' full public keys and both fresh values, so the comparison a
person makes is over the keys the connections will verify. A flight's bytes are this build's
exactly: the paired flag and the confirmation bit accept the two values this build writes and are
refused at any other, so what a person compares and confirms is never guessed from a byte this build
never sends. A flight from another build is recognised by its shape and answered as a version
disagreement — but only when it is written the way this build writes one, flags and confirmation
included, which is how a person learns the two machines differ rather than waiting out a timeout;
anything else is an unrecognised payload and is dropped.

## Rights

A right is `(peer, assistant, capability, term, issuer, withdrawn)`. The five capabilities and
the closed list are `Capability`'s — `Capability::ALL` is the list, for a product rendering them —
including what "see the screen" covers; four are served
today, each by one supply the product may wire: write to me by the delivery sink, put files on me
by the file sink, see the screen by the capture, and work on me by the executor.
"Take files from me" is served by nothing and stays inert. A machine cannot serve what it was not
given somewhere to carry out: a grant is refused (`RightsError::NotSupplied`), and a row granted
earlier — on a machine that had the supply then — is refused at use with `Refusal::NotSupplied`,
recorded, so a machine with no delivery sink never reports a live "write to me" and issues no
default for it. This is the crate reading its own configuration; a peer's claim still grants
nothing.

`machine.rights()` is the handle and `Rights` the contract: the order of its questions, who
may write a right, the default a pair comes into being with, what withdrawal and return do, and
what the audit records. The floor is yours: `Floor` is one of the five supplies `MachineConfig::new`
takes, is asked once the right the question names is on file and live, and can only refuse. It is
asked without the machine's act lock, so a floor that blocks
delays only its own caller and not every peer's decision; one that panics is answered as
`Refusal::FloorBroken` — a refusal no person can help — and the pair's service survives it; and
a withdrawal, a vanished record or a rebind that lands while the floor is asked wins over the
floor's answer, because the record is read again before the answer is used.

`machine.audit()` is the private log, `machine.audit().entries()` reads it, and
`machine.audit().removed()` says how many entries each part has given way. `AuditLog` states
what is recorded, the ordering, the torn tail and the bytes. Its act codes and refusal codes are
closed sets — one per act and one per refusal fact — and the log keeps them as bytes. The codes are
numbered and a retired one is never reused: act code 8 named a write refused for attributing it to a
peer, a state this build no longer has (a grant names the person who took it), and it stays unused,
as do the two field tags that act carried, `0x0d` and `0x0e`. An entry naming a capability byte
outside the five is refused as a whole, naming the file — a log is either this build's or it is not,
and deleting it discards the history it holds.

The log is one file in two parts, each with its own byte budget inside the file's cap: the person's
part is one mebibyte and holds only the acts a person took, and only another of the person's own
acts can push one out; the peer-driven part is the rest and holds everything else — what a peer's
behaviour caused and what the machine did on its own. A part with
no room for the entry being written makes room, and the one rewrite a compaction makes is what pays
for it, holding the log's lock against every other decision while the whole file is read, written
and flushed: the peer-driven part charges the peer whose behaviour caused the overflow first, out
of its own history, and stops once a quarter of the part is free, so a peer holding a quarter or
more pays one rewrite per quarter, a peer holding less pays one rewrite per its own history's worth
of entries — that history is the room the part is left with — and whatever the entry still needs
after that comes from the oldest of the part, only as far as the entry needs: a peer holding
nothing pays one rewrite per entry it writes, and an entry with no peer to charge frees a quarter of
its part. So a peer that floods spends its own history first, and another peer's activity pays only
what the flood cannot. A log over the cap its header states is brought back under it by the next
append, the part over its budget giving way a quarter of it, whatever part that append belongs to.
What gave way is counted in the file's header, where no eviction can reach it, so `removed()`
still answers after the flood that caused it. The log can never jam: no peer and no amount of
ordinary work can make an action, a transfer or a view unrecordable. The peer-driven part is a
record of recent activity, and how far back it reaches depends on how busy the machine is. Reading
always works for a log this build wrote, whatever its size, and whatever state the lock file beside
it is in; a corrupt, foreign or reachable log is still refused; and a missing log is an empty one —
a person may remove `audit.log` while the machine runs, and the next append creates it again. A
write keeps the rule: a lock file another account can reach is refused, with the file named and the
repair that platform's rule appends — `chmod 600` on unix, an `icacls` command on Windows — because
an account that can open it can hold the lock and stall every decision.

## What closes

The seam is the only documented way in. Not on the public surface: `Connections`,
`Traffic`, `Started`, `Vanish`, `Inbox`, `Presence`, `Flights`, `ConnectFailure`,
`StopCause`, `NotTrustedCause`, the recovery constants (`RECOVERY_FIRST_GAP`, `RECOVERY_DIALS`,
`RECOVERY_RECHECK`, `RECOVERY_FORGET`), the dial and accept bounds (`DIAL_BUDGET`, `VANISH_BOUND`,
`ACCEPT_IN_FLIGHT`, `ADDRESS_FRESH`), `Beacon`, `Session`, `Tunnel`, the `tls` and `net` internals,
the whole of `identity::keyfile` (including `load_or_create` and `file_in`),
`identity::access`'s rule machinery (objects, accounts, entries, access lists and the rule
functions; what a host is shown is `identity::{Insecurity, Remedy, RootRefusal}`), `PeerId`, and the
`tunnel` module with its bounds and its socket (`Tunnelled`,
`Socket`, `Unavailable`, `STAGE_BUDGET`, `PAIR_BUDGET`, `RETRY`, `TUNNEL_PEER`). The message
layer's wire types and their encode and decode helpers are closed too: no public signature names
them, and only this crate's message layer and the rig build or read a raw frame. `ActionAnswer` is
public because `Machine::request` and `Machine::invoke` return it; the wire form it is read from is
crate-internal, and only this crate's own request loop and the rig read one.
The record's `Attempt`, a transfer's `Offering`
and an action's `ActionKind` are the layers' own and are not named by the seam either. The
ceremony's `pair::Ceremony`, `pair::Turn` and `pair::run` are not re-exported or named by the seam.

The layer handles carry no product's verbs: `Actions::request`, `Messages::send`,
`Transfers::send`, `Views::start` and `Rights::audit` are not public, and the verbs are
`Machine::{send, request, invoke, list_tools, offer, view, audit, claim, identity}`. Declared
addresses arrive in `.declared(...)`, and a peer's state is `Peer::state() -> Option<PeerState>`.

`PeerId` is the fingerprint under its internal spelling: internal, left only in durable file
names and on the wire, while the product names a peer with `Fingerprint` and only with it, 64
lowercase hex characters.

### What stays public, and why

`Transport` is public because the builder's `.transport(…)` takes one, and a product may tune the idle
timeout and the keep-alive with `Transport::default().with_idle_timeout(…)` and
`.with_keep_alive(…)`; the endpoint is not, because the endpoint is the machine's.
`AsyncUdpSocket` and `Runtime` are public because `MachineConfig::new` takes them: a product names
its machine's socket and runtime through this crate. `Identity` and the record store are not
reachable from the published crate.
`Rights::rights` is a fresh read of one pair's rows, `Rights::live` the rows live here now and
`Rights::standing` where one row stands, and `Rights::bound_pair`
is the pair a person's act names, so all are the seam's own vocabulary; `Machine::claim` is the
far side's fact, read so a product on a machine that hosts no assistant can bind on it.
`Timestamp::plus` moves a moment forward by a span, which a product showing a term's end acts on.
`Recovery` is the seam's projection of the internal pacing, and it carries the dial's own failure —
a `Refusal` — for the layers that show it. `Route` and `PeerState.route` are the seam's projection
of how the pair's live connection is carried, and `TunnelReason` names why the beacon would not
carry it; the tunnel module itself, its budgets and its socket stay internal, and the rig reaches
them through `internals`. `Rights::decide`, `Question`, `Decision`, `Speaker`,
`on_acquaintance` and `end_expired` are closed: the seam's layers and the machine runner own them,
and a product that asked would be deciding for the pair. The layer handles (`Messages`, `Actions`,
`Transfers`, `Views`, `Rights`, `AuditLog`) are public but their constructors are crate-internal, so
the machine runner is the only way in. `Messages::sweep` and `Actions::sweep` stay public as a repair
tool's manual sweep — the machine runner's cadence already performs both, so a product that never
calls them loses nothing. `Step` is the audit log's step numbering, one per step; a step-only
answer (a view or transfer refusal, a listing, an action) asks it whether a person can help, and
`Refusal::person_can_help` is the precise answer for a refusal the layer holds. A product never
reads a step from a refusal: the wire carries the step, and the refusal answers the question
itself.
The one two-phase
attach is `Connections::attach_rights`, used by both the machine runner and the rig, and it is not
on the published surface either. `internals` is the rig's one mechanism, behind a non-default feature,
enabled by the harness, the beacon library and the beacon server, and not a product surface. The
consumer build keeps dead-code detection everywhere except the modules whose items the rig alone
calls (`beacon`, `beacon/wire`, `net`, `peer/audit`, `peer/connect`,
`peer/pair`, `peer/record`, `peer/rights`, `tls`): their
`cfg_attr(not(feature = "internals"), allow(dead_code))` is what lets one source compile as the
published crate and as the rig's view, and it is the one place the shipped build does not flag an
item nobody calls. The identity access rule is the exception: it carries no blanket allow, and
each platform's rules are compiled only with that platform
(`#[cfg(any(<platform>, feature = "internals"))]`), so the consumer build compiles the rules its
own reader calls and the rig compiles every platform's.

The surface holds what a product acts on. A type is public when a public signature names it, a
constant when a host acts on it, and a method when the product calls it — and "the product" is
this seam and what this README documents for it, not this crate's own callers, so a documented read
stays public even where nothing in this tree calls it. A few public methods are here that rule would
not keep, and they stay: `Capability::as_byte` and `Capability::from_byte`, because a capability and
the byte a record keeps of it are one value and this crate's own readers and writers are the only
callers of the pair; the codecs of a value a product receives and keeps — an identifier's bytes and
its hex, a digest's bytes and a digest from bytes, a moment's whole seconds, and the fact's own pair
of `Fact::encode` and `Fact::decode`, which only this crate and the rig call; and
`Messages::pending` with `Transfers::incoming`, `Transfers::stop_incoming` and `Actions::unknown`,
which a repair tool reads where a runner no longer serves the pair. None of them is a second way to
do a product's work.

In `peer` the constants a host acts on — a bound it must plan around, a size it may fill, a window
it may spend — are `MAX_BODY_BYTES`, `MAX_QUEUE`, `MAX_ACTION_BODY_BYTES`, `MAX_RESULT_BYTES`,
`ACTION_ID_BYTES`, `MAX_TOOL_NAME_BYTES`, `MAX_CATALOGUE_BYTES`, `MAX_LABEL_BYTES`,
`MAX_TRANSFER_BYTES`, `MAX_RUNNING_TRANSFERS`, `MAX_UNFINISHED_BYTES`, `MAX_FRAME_BYTES`,
`MIN_INTERVAL`, `MAX_INTERVAL`, `MIN_THROTTLE_WAIT`, `COMPARISON_SYMBOLS` and
`MIN_ATTEMPT_LIFETIME`; in `identity` it is `FINGERPRINT_LEN`. A per-window rate, a retention
window, a chunk size and a storage format's internal layout stay internal: a caller never sizes a
record, a log, a queue's fields, an action memory's or a transfer's frame by hand.

## Recovery

Recovery is the peer runner's, not a schedule the product keeps. `PeerState.recovery` is a
`Recovery`: `Idle` when nothing is dialling — the runner has not been started, a runner the
product started was cancelled, or a stop's cause a person has since removed; `Connected`;
`Dialling { dial }`; `Waiting { after, dial, last }`;
`Exhausted { after, dials, last }` once an episode is used up and the pair is dialled once a
re-check; or `Stopped { cause }`, a stop that still holds and that nothing dials past by itself.
Both waits are a `Duration` to the next dial, never an instant, and the state's `last` is what the
last dial met — empty once the peer's own connection has disproved it. `PeerState.last` is wider:
it is the last refusal the pair met, a connection that arrived included while the pair held no
connection of its own, which is why a version refusal from an arrival is there and not in the state.

The dial order is: the caller's hint, then every address the record proved recently, then the
beacon — and, at the beacon, the punch that lets two machines behind network address translation
meet. When every direct address has failed, the last stage of the same dial asks the beacon to carry
the pair's own connection: the tunnel. One dial, that stage included, has a fixed budget. One punch
is bounded by the number of candidates a peer may offer, a re-arm has a least time between two of
them, and a coordination payload from the peer brings the next dial forward.

`Refusal::Momentary` is the one answer the runner retries inside itself. A beacon that already
carries the pair answers it too, but that answer is a status: the recovery policy paces it and
counts nothing against the pair, as it does for a fault on this machine. Every other dial outcome —
`WrongKey`, `NoPath`, `Lost`, `BeaconUnreachable`, `BeaconFull`, `BeaconVersion`, `TunnelLost`,
`Tunnel` — is retried by the recovery policy and does not end the runner either; the product shows it
as the last refusal.

A version disagreement (`Version`) ends the episode rather than being paced a dial at a time: the
repair is a person's — running the same version on both sides — so the pair waits the re-check, and
the state names both versions and the act that mends it. Nothing is stopped by it: the updated
peer's own connection is adopted like any other and the state clears with it, so a product never
restarts a runner because a peer was upgraded. A pair left with no address at all by that rule is
not `Nowhere` either — the peer is still there, and its own connection re-opens the pair.

The runner ends on a decision: a pair a person stopped, a record that has gone or cannot be read, a peer
with nowhere to dial at all (`Nowhere`: no beacon configured, no address remembered, and no version
refusal on file — see above), or a frame the reading service must refuse. A pair with a usable beacon
is never out of ways to reach the peer by itself: its addresses may all be disproved and the beacon
may know nothing today, and the tunnel is still there to ask for tomorrow. The product shows that
reason and, where `person_can_help` is true, waits for the person. A refusal's text may have been
written by the far side, so nothing decides trust or a retry from it.

## Presence at the beacon

The machine runner owns the machine's one registration at the beacon: it registers when the run
starts, stays registered while the run lasts, takes the beacon up again after an outage, and is the
one reader of what the beacon pushes. When the run ends the registration is stopped, and the state
reads `Idle` — not registered — so a machine nothing is accepting for is not shown as findable.
The product does not build or hold a registration. `MachineState.registration` is what a person is
shown: `Idle`, `Registered`, `Renewing`, `Unreachable { after, dials, last }`,
`VersionMismatch { after, beacon, spoken }` — a beacon that answered that it speaks another
version of its protocol, which a person fixes by updating the beacon rather than the network —
or `Full { after, dials }`, a beacon that answered that it has no room for another machine, which
a person fixes by giving it a machine with more memory and which the pacing keeps retrying — where
`after` is a `Duration` to the next try.
`machine.network_changed()` tells the machine runner the network changed; the runner re-registers
and reports `Renewing` until the beacon answers.

The beacon is the introduction and address service and, when no direct path exists, the carrier of
the pair's own encrypted connection; the client half is crate-internal and its wire set is closed.
It sees the candidate list a punch relays, private local addresses included, and the sender's public
key, because an introduction is signed and not encrypted. What it cannot do is forge or alter one:
the signature covers the key, the addressee's name and the payload, and the receiving machine checks
all of them from what the beacon relays. The beacon is the owner's service, not the product's: the
product neither builds, ships nor runs it, and pins only its address and identity in a
`BeaconConfig` — `BeaconConfig::new(address, pinned)`, with no field to set;
without one `machine.pair` answers `PairError::NoBeacon` and no tunnel is possible. The library in
`beacon/` is the server half.

## The tunnel

A pair connects directly whenever it can. The tunnel is the last stage of one dial: after the hint,
the addresses the record proved, the punch and the beacon's lookup have all failed, the machine asks
the beacon to carry the pair's own connection. A pair with a working direct path never reaches it,
and the tunnel is never dialled first.

The beacon carries and does not terminate. What travels through it is the pair's own QUIC connection
with TLS 1.3 and raw public keys, end to end: the same key check, refusals, rights, floor and audit
entries a direct connection produces, because the beacon is not a party to that connection. The
guarantee is confidentiality and unforgeability — the beacon cannot read the traffic and cannot
forge or impersonate a frame in it — not literal immutability: it can drop, delay or corrupt
what it forwards, and such a connection then fails or stalls honestly. Both machines must ask: the
beacon pairs two streams only while both have signed a request naming the other, and it verifies
both signatures before carrying a byte.

`PeerState.route` is how a product shows it. `Some(Route::Direct)` is a connection straight
between the machines, `Some(Route::Beacon)` is one carried through the beacon, and `None` is no live
connection. A tunnelled pair is slower because the beacon's link is in the path, and it stops when
the beacon does.

The tunnel is the fallback, and a live direct connection always wins. A tunnel that completes while
a direct connection is live is dropped, and a direct connection that arrives while a tunnel carries
the pair replaces it: the tunnel's connection is closed rather than converted, and the pair continues
direct. Nothing tries to migrate a live tunnel into a direct one — a connection cannot be moved —
and the next attempt after one ends starts with the direct path again. The tunnel teaches the record
no address: the endpoints it reports are placeholders, never dialled and never remembered.

When the beacon goes away the pair's connection ends and the state names it:
`Refusal::TunnelLost { cause }` for a connection the beacon was carrying — the beacon went away,
or the place it held for the pair ran out — or `Refusal::BeaconUnreachable { cause }` when the
beacon could not be asked. Recovery retries it; it is not a permanent stop, and a pair that has a
direct path keeps working through a beacon outage. With no beacon configured there is no tunnel at
all.

`Refusal::Tunnel { reason }` is the beacon's answer when it will not carry the pair, and
`TunnelReason` says why: `NotAsked` (the peer was not asking at the same moment), `AtCapacity` (the
beacon had no room — as many connections, carried tunnels or waiting requests as its share of the
host's memory allows, in all or from this machine alone), `Refused` (it would not accept this
machine's consent) or `WrongPeer` (the beacon paired this machine with another machine, and the
tunnel's own handshake proved a key that is not the peer's — the same check a direct address gets).
A beacon that already carries this pair's tunnel is not one of these: nothing was refused and no
place was missing, so the attempt had nothing to pair with and the answer is `Refusal::Momentary`,
whose words name the fact.
`Refusal::person_can_help` is false for every tunnel refusal but the capacity one: a person's act
does not make the peer ask, make the beacon accept this machine's consent or make it pair the right
machine, while a beacon with no room is a person's to enlarge, exactly as `Refusal::BeaconFull` is.

The beacon paces each tunnel at a rate per direction and ends it at a quota per direction. The quota
is several maximal transfers — four times the largest file the transfer layer allows — so a 1 GiB
file goes through slowly rather than being refused for being large; a pair that wants more opens a
fresh tunnel on its next attempt, with a fresh quota. A carried place is freed in exactly three
ways: either machine's connection to the beacon ends, a direction passes the quota, or the tunnel
carries nothing for five minutes. The last is what makes a place cost something,
because the pair's keep-alives are a few hundred bytes every ten seconds and never pay for it; every
64 KiB chunk a tunnel carries buys another hold, so a pair that
is moving bytes keeps its place and one that is not spends it. The hold outlasts the peer layer's
own stall bound, so a transfer that is stalled — a sink answering "not now", a source that has
produced nothing for the whole of its bound — is never charged away underneath itself. The stall
bound is a bound on no progress at all, not on a chunk per hold, so a transfer that is merely slow —
moving less than a chunk per hold, below about 218 bytes a second — does spend its place. A pair
that loses its place sees the tunnel lost and is dialled again by the recovery it already has, and a
transfer resumes from the offset the receiving machine states, so what it loses is time rather than
bytes.
Waiting requests are bounded in all and per asking machine, and carried places at a sixty-fourth of
the connections the beacon serves, never less than one and at most sixteen, for each identity a
place joins — the side that asked first as much as the one that asked second — so one machine
cannot take the fallback from everyone; a request whose machine has gone is dropped rather than
paired, so a peer is never handed streams nobody will answer. The share is per identity, not per
machine: a party that mints enough identities can still take every carried place, and what the
share stops is one machine doing it alone with the one key it has. A tunnel that reaches the quota
ends like a beacon that went away, with the limit named in `Refusal::TunnelLost`'s cause, and the
pair is not stopped.

Whichever end of a tunnel goes first closes the other: a beacon that is stopped closes the pair's
connection at once rather than at the transport's idle timeout (one that dies without a close
leaves the pair its own bound), and the pair's connection ending
closes the beacon's, so the beacon frees the pair's slot instead of holding it until its own
keep-alive stops. Only the beacon's own failure is named as one: a pair that closes its own
connection sees what happened to that connection, and a machine that goes away takes its tunnels
with it. Nothing about the tunnel is remembered on disk either side.

The internal dial outcome `NoDirectPath` — shown as `Refusal::NoPath` — means exactly what its
name says: there was neither a direct path nor a usable beacon. A beacon that refused answers
`Refusal::Tunnel { reason }`, one that could not be asked answers
`Refusal::BeaconUnreachable`, one that speaks another version of its own protocol answers
`Refusal::BeaconVersion`, and one that already carries the pair answers `Refusal::Momentary`. There
is no separate opt-out switch: the beacon is either configured with `.beacon(...)` or it is not.

## Messages

A body is opaque: escape it, and take the author from `Delivery::sender`, the connection's
attested peer — never from anything in the body. Store durably inside `Deliveries::deliver` and
deduplicate on the identifier. Do not re-send after a restart: the queue is durable.
`machine.send` is the enqueue, `machine.messages()` the handle, and `Messages` the contract.

`machine.send` answers the message's `Envelope`: keep its identifier, because it is the only key a
receipt can be joined to the body the product keeps, and keep your own copy of anything you must
show for longer than the queue keeps its receipts and the seven days it remembers a taken
identifier. `machine.messages().receipts(&peer)` answers what this machine sent that the far side
took, newest last; `Messages` states what a receipt is, when one is written and what its moment
means.

`Deliveries` is optional and the two answers are different. A `deliver` that answers `false` is
"not now": the crate keeps the message and offers it again. A machine built with no `Deliveries` at
all cannot take one ever: `Deliveries` states what it answers instead and what a peer then does.
Sending needs no such supply, so a machine that can take no message still composes and offers them.

A pair is named by this machine's binding or by the far side's claim, and
`QueueState::WaitingForPair` states the one case a message waits in. `machine.messages().state(&peer)`
is that state's read, and the `waiting` count beside it in `PeerState` is the same queue's depth, so
a product that shows both reads the state from the queue and the depth from the snapshot. A pair of
two machines that each host no assistant stays unnamed, which is not a product configuration: the
machine that hosts the assistants is the one whose binding names them.

The peer runner reads the pair's connection and hands each frame to its layer. A fault of the
moment is retried inside the runner; a decision — bad bytes, a pair not paired, withdrawn or
closed — ends it with a `Refusal`.

At most once is the caller's: remember an operation's identifier before asking, and never reuse it
for a different operation. `machine.request(peer, id, body)` is the ask for a command,
`machine.invoke(peer, id, name, body)` the ask for a tool, `machine.actions()` the handle, and
`Actions` the contract; the ask is bounded at the record read plus one dial. The executor is told
once what to run: the `Execution` it is handed carries the `peer`, the `pair`, the `id`, the `body`
and `tool: Option<String>` — the name to run when the call names a tool, `None` when it is a
command.

## Tools

A machine declares the tools it offers with `.tools(Catalogue)`, in declaration order; a catalogue
that breaks a rule fails `Machine::open` before anything is written.
`machine.list_tools` is the read that asks a peer for its catalogue and `machine.invoke` the action
that asks it to run one by name; `Catalogue` is the declaration, `Listing` the closed answer set,
`ToolError` the declaration rules a broken catalogue breaks, and `Machine::invoke` the action's
guarantees and the bounds a product plans around.

Both verbs are covered by `Capability::WORK`: pairing alone is not enough, and the host's floor is
asked with the pair and the capability only. A listing is a read — no action, journal entry or
audit row of its own, though a refused listing is recorded as a refusal (except when the pair's
record is gone, so there is no pair to record against) — and it dials like an action, spends a
recovery dial when the pair is down, and a catalogue answer counts as the pair
using its connection where a refusal, a not-ready, a slow-down or an answer that never came does
not. `Machine::list_tools` states that rule for a listing, and how a connection is measured is the
connection manager's own. A tool call keeps every action guarantee; an undeclared name is answered
`ActionAnswer::NoSuchTool` before anything runs, and an authorised call leaves `Act::ToolExecuted`
naming the tool, the pair and the right, never the body. What a tool does is the product's
responsibility: the library authorises acting, hands the body over and never looks inside it.

## Files

A whole file moves over the pair's own connection, and the direction is one: a machine offers a
file and it lands on the peer. Nothing fetches. The product supplies a `Source` and, at offer time,
the length and the SHA-256 the file must have; `machine.offer` is the offer, `machine.transfers()`
the handle, and `Transfers` states what each must answer. A file is at most
`MAX_TRANSFER_BYTES`, one gibibyte, enforced on both sides before a byte moves.

A transfer's name is never a path. A separator, a bare `.` or `..`, a NUL or another control
character, or a drive designator is refused when the offer is made, so a product cannot offer a
file whose name holds one whatever sink it uses, and an offer that arrives with such a name is
refused when it is received, before the name is used. A peer may start at most six transfers a
minute, and a resume has its own rate in the same window — it is what makes this machine reread the
record, re-check the binding and walk the sink's unfinished place — and still does not spend a
start. A transfer under a name that is already running on the receiving machine is answered
`TransferState::AlreadyRunning`, a terminal state rather than a `TransferFailure`: nothing is wrong,
and the offer has nothing to do.

Receiving needs a `Sink`. `peer::Directory` is the one this crate ships: a product names
one directory and received files land there, private to the account, under a name that is one bare
file name and never over a file that is already there. The product chooses once what becomes of a
file left unfinished — keep it, so a later offer resumes from where it stopped, or remove it,
which is the default — and a keeping sink's unfinished place is bounded at `MAX_UNFINISHED_BYTES`,
four gibibytes: an offer whose file would take it past that is refused as
`TransferLimit::Unfinished`, a typed refusal a person acts on by clearing the place, and nothing
already kept is evicted to make room. A product with its own storage writes its own `Sink`, and
`Sink` states what it must answer: its `held`, `write` and `assembled`, and `ended`,
which says how every transfer it wrote into ended. A `Held` is four fields and no constructor: its
`taken` says the final name is already kept here with content the sink cannot vouch for — answered
`conflict`, never "already complete" — its `full` says the place cannot take the file, and its
`bytes` and `toward` are what a partial file holds and the digest it was assembling toward — a
shape only the sink knows, which a constructor could not express.

A panicking `Source` is answered as `TransferFailure::SourceUnreadable` and a panicking `Sink` as
`TransferFailure::StoreFailed`, neither taking the machine's loop down. A machine with no sink
cannot serve `PUT_FILES`: the grant is refused, and the machine leaves the transfer layer out of
its inbox, so an offer it receives is answered as a message this build cannot read rather than by
a layer that could not store it.

## The screen

A view is a live picture of one machine's screen, shown on another, and nothing of it is stored.
The crate cannot capture, so the watched machine's product supplies a `Capture` and the viewer's a
`Frames` sink, and a frame is opaque bytes in the product's own format: decode them as untrusted
input, exactly as a message body. `machine.view(peer, Want { bytes, every })` is the viewer's ask
and answers `Result<ViewStart, ViewRefusal>`: `ViewStart` is `Started(View)` or `AlreadyRunning`, so
a view already running for this pair in this direction is a status, not a refusal.
`View::applied()` is the size and pace the watched machine applied, and `View::stop()` its end;
`machine.views()` is the screen layer as the product holds it. `running()` lists every view this
machine runs, in either direction — one it started, and one a peer runs on its screen.
`stop(peer, person)` ends the view of this machine's screen that a peer runs, and the `Watcher`
supplied with `.watcher(...)` is told when a view of this machine's screen starts and ends.

The two notices are not a matched pair, and a product must not treat them as one. Three things can
make the two notices hard to line up:

- A view is listed in `running()` before `started` is called for it, so a stop taken in that window
  ends the view first: the `ended` arrives before you have been told that view had started, and the
  `started` that follows is the start of a view that is already over.
- A view's state changes before its notice goes out, so a stop followed at once by a fresh start
  can deliver the new view's `started` before the old view's `ended`.
- `ended` names the peer rather than the view, so nothing in it says which view ended.

Treat an `ended` you are given for a view you have not been told started as the end of that view,
and when the notices disagree, believe `machine.views().running()`. `Views` is the contract:
the clamp, the one-frame gate that keeps a view from starving the pair, every refusal and outcome
class, the audit entry, and the five-second round within which a withdrawal, an expiry or a rebind
ends a view — a frame already in flight may still arrive after it, and the product discards it.

The right is the watched machine's and the library decides it there, in the order every decision
takes — authenticate, right, the floor — and the viewer asks no local rights question and cannot
answer one for the far side. The right is `Capability::SEE_SCREEN`, whose own doc states what it covers
and that this build serves watching only; a machine with no capture supply cannot grant it, in the
same way a machine with no file sink cannot grant "put files on me" — the grant is refused, and a
row granted earlier is refused at use with a recorded `Refusal::NotSupplied`, which the viewer reads
as a refusal at the floor step. A watched machine with no screen tells the viewer so in its answer,
which is a status and not a refusal of the viewer's right; the answer's statuses are a closed
numbered set, and the number that once named a machine not serving the screen went with that state
and is never reused.

## Two processes on one root

A self-update can leave two processes on one root, so the promise is about what is written, not
what is live. Nothing durable is lost or corrupted: the record lock, the log's lock file and each
queue's or memory's lock keep every write whole, a pairing is never dropped, an action never runs
twice, a message is never delivered twice or lost from the queue, and the key is never replaced.

Not promised: that a live connection survives, that the machine is continuously findable, that the
two do not displace each other's beacon registration, or that both accept at once. The connection
is re-dialled by whichever process ends up running; restarting a runner is the product's decision,
not a step it must remember.

## The beacon server

`beacon/` is the server library (`mahbot-beacon`, `publish = false`) and `beacon-server/` its
process entry point (`mahbot-beacon-server`). Neither is published. The entry point is a service
for the owner's Unix host: it is built for that host and runs there and nowhere else — the crate
refuses to compile for a target that is not unix — while the library under it keeps the
cross-platform promise. Its unit, its directories and its deploy are "The beacon's host" below, and
the unit's `ExecStart` is the one place the command it is started with lives.

The key is the beacon's identity and lives there as `identity.key` — the same name, format and
privacy rule as a machine's, its directory judged the way a storage root is before the key is read
or created. It is created once and never replaced. It is printed at start as a
fingerprint — 64 lowercase hex characters, the digest of its post-quantum public key — and that
is the key the product pins. A key file that is not this build's is refused; deleting the root and
starting the server once is how it becomes a new beacon — the same deliberate act that makes any
new machine, and it breaks every pin the product holds. The root is outside the deployed directory
on purpose — "The beacon's host" says what the deploy does with it and what the credential that
runs it can do. A local run with a root of its own is a different beacon with a different
fingerprint: it is for trying the process out, never for the host. Keep any root out of the
checkout: `.gitignore` covers `*.key` as a second line of defence.

The server also carries tunnels. Its state stays in memory: one map of registrations, one of tunnel
requests waiting for their peer, one of the tunnels it carries, and — beside the registry rather
than in it — the streams of the requests still waiting, which are the server's and not a fact
about a pair. The bounds on those — the consent window, the caps on carried tunnels and on waiting
requests (a tunnel takes two connections, a request one), the hold a carried place is charged for,
and the per-direction rate and quota — are `beacon/src/core.rs`'s and `beacon/src/server.rs`'s to
state, and the count they sit inside is `beacon/src/capacity.rs`'s. It never holds the bytes it
forwards: it copies one direction each way, paced, and frees a pair's slot when either machine's
connection to it ends, when a direction passes its quota, or when the tunnel carries nothing for
the hold. The beacon's protocol version is its own and travels in every frame: a client that
speaks another one is answered with that fact, and never reads a body it does not know. An
introduction push carries the sender's 1334-byte public key beside a 2420-byte signature.

What it costs in memory is a rule about the machine rather than a number: the library reads no
machine of its own, so the program that hosts the beacon tells it the machine's total, and the
beacon keeps a quarter of that (`beacon/src/capacity.rs`), leaving the rest to the operating system
and whatever else runs on the host. Each admitted connection is charged one window in each
direction — the receive window it advertises and the send window its server bounds itself to, so
the transport's own send default cannot make one connection hold more than the books say — and
each carried tunnel adds its two copy buffers. The fixed ceiling survives as a ceiling: the smaller
of the memory-derived figure and an explicitly set limit wins, and on a half-gigabyte host the share
is 128 MiB and the beacon serves 62 connections. Waiting tunnel requests and carried tunnels are
limited by the connections they consume rather than by a second counter, and the per-identity
shares are proportions of the served count, never less than one, so one machine cannot take half of
a small host.

When the next admission would go past the share the beacon refuses it and keeps everything already
admitted: the connection is closed saying so — past a small bound of simultaneous refusals the
transport refuses it outright, which a peer can only read as gone — and a machine reads the close as
`peer::Registration::Full` in its registration state and as `peer::Refusal::BeaconFull` in a dial
that needed the beacon, while waiting and tunnel requests keep their `TunnelReason::AtCapacity`.
Because a place can come free the pacing keeps retrying, and a person's act is a beacon on a
machine with more memory; a share too small to hold one connection is a refusal to start. No frame
carries any of this: a peer that is turned away learns it from the transport's close, which is not
part of any frame. How the figure is read — the kernel, the stated default, `--memory` for a host
held below its machine's total — is `beacon-server/src/main.rs`'s, which prints the memory, the
share and the count it serves. A host that shares its memory with something else is a host for a
fleet of a handful of machines; a fleet of hundreds needs one with more memory than that.

A restart is announced, so what it costs is the far side's next attempt rather than its next timer.
Its memory is the process, so a restart loses every registration and every tunnel — that is the
design, and nothing here keeps them. Asked to stop (`SIGTERM`, `SIGINT`, Ctrl-C), the server closes
every connection and waits, at most `SHUTDOWN_BOUND`, for the transport to finish with them.

What follows is the library's existing recovery. A registered machine that was connected learns of
the stop at once: the close ends its session wait, and the next round dials rather than using a
connection that has gone, so the first dial is made immediately and its failure — one request
bound later — is what names the beacon gone, where the refresh a third of the lifetime away would
have taken far longer. A registration comes back at the end of whatever gap the return falls in:
within a couple of seconds if it lands in the first, up to sixteen after a run of failures, and at
the slow re-check of about a minute once the episode is spent.

A pair carried through the beacon loses the tunnel with that close and is carried again by its
keeper's next dial, which spends the direct stages before the fallback — the punch's five-second
candidate dial is most of it — so within six seconds of the beacon's return rather than the minute
the slow re-check would take. A direct pair is untouched, because the beacon is not in its path. A
machine that was not connected when the beacon went away is told nothing and behaves exactly as it
always has, learning at its next refresh or its next dial, and an outage longer than one recovery
episode is re-checked on the existing cadence rather than at once.

A second stop signal ends the process without waiting for the transport: a shutdown that will not
finish must not become one the service manager has to kill. The exit status carries the outcome —
zero when the transport drained within the bound, non-zero when the drain was abandoned or a second
signal forced the exit — so a service manager can tell an orderly stop from a cut-short one.

## The beacon's host

The beacon runs on the host that serves the owner's landing site: Ubuntu 24.04 on x86-64, one
virtual core, half a gigabyte of memory, address 178.62.30.96. The landing site is a second,
independent service on it, and the two share one directory — `/var/lib/mahbot-peers`, which holds
the beacon's published address and identity and which the site only reads — and nothing else: no
account and no port. The beacon binds UDP 4433 and never 443, because the landing's Caddy very
likely holds UDP 443 for HTTP/3.

Two files in `deploy/` describe the host, and both are the repository's rather than whoever typed
them last: `mahbot-beacon.service`, the systemd unit, and `beacon-deploy.sh`, the script that
installs and verifies it. A third, `beacon-deploy.test.sh`, runs the paths that decide what the host
is left holding against stubs of the host's tools, and is one of the gates. What the host ends up
holding:

```sh
/opt/mahbot-beacon/bin/mahbot-beacon-server            # the binary, the deploy account's
/opt/mahbot-beacon/bin/mahbot-beacon-server.previous   # the one before it
/opt/mahbot-beacon/mahbot-beacon.service               # the unit as the deploy shipped it
/opt/mahbot-beacon/mahbot-beacon.service.previous      # the unit before that one
/etc/systemd/system/mahbot-beacon.service              # what root runs, installed by the deploy
/var/lib/mahbot-beacon/identity.key                    # the key, the service account's
/var/lib/mahbot-peers/beacon.json                      # the published address and identity, read by the site
```

The key root is outside the deployed directory and belongs to `mahbot-beacon`, the account the
service runs as, mode 0700. The deploy script checks the key root and its parent but never writes
either, so the script itself cannot replace the key; a restart against a keyless root mints a
new key and breaks the pin. The deploy key is not so limited — "What the admin does" below states
what it can do.

Deleting the key root by hand is the deliberate act that makes a new beacon — the same act as
deleting a machine's `identity.key` — and it breaks every pin the product holds. The deploy will
refuse to carry that change, so the recovery is a host act: stop the unit and start it again;
`StateDirectory=` recreates a missing key root owned by `mahbot-beacon` at 0700, and the beacon
mints a key if there is none and prints the new identity:

```sh
systemctl stop mahbot-beacon
systemctl reset-failed mahbot-beacon
systemctl start mahbot-beacon
```

Read the `identity` line the beacon printed at its last start with the command under "Reading the
fingerprint". Once the journal holds it, re-run the failed deploy as step 8 says: the deploy
compares against the new line, succeeds, and publishes that identity in the document. A push is
not part of the recovery.

The unit runs as `mahbot-beacon` and never as a dynamic user, whose uid is chosen per start and could
not own a key root the admin creates beforehand; the admin enables it, and that is what makes it
start at boot; it restarts the beacon when it exits in failure and gives up rather than looping, so a
binary that cannot start leaves a failed unit rather than a restart loop; and it sends both streams
to the journal, so the identity printed at start is readable long after. No memory limit belongs
in it — the beacon sizes itself, as "The beacon server" above says — and the one figure an
operator may pass is `--memory`, for a host held below its machine's total. Hardening leaves the
process little writable beyond the key root and a private `/tmp`.

A push to `main` runs the gates, and the deploy runs only when they all pass and the push changed
one of the paths the workflow watches — `src/`, `beacon/`, `beacon-server/`, the root `Cargo.toml`
and `Cargo.lock`, the compiler pin, the unit that runs it, or the deploy script that installs it
and publishes the document. A deploy is not free: it drops every registration and every carried
tunnel, because the beacon's state is its process and it comes back without them. A push whose
`before` commit cannot be resolved — the first push of a branch, say — counts as having changed the
beacon, because there is nothing to compare against. The commit that introduced this workflow
changed `beacon-server/` and `Cargo.toml` too, so it was such a push and its deploy ran as soon as
the gates passed. The workflow is read from the commit being pushed, so a change to it takes
effect at once; the script is shipped by every deploy, and a change to the script alone is itself
one of those paths, so it deploys. The deploy says what it installs, what it sees and what it
publishes, and names the fact it observed when it stops; the message is the one to read.

Reading the fingerprint — the one the product pins. The document carries it; the deploy prints it
too, as `the beacon is up on UDP 4433: identity <fp>`. A refusal for want of an identity line has a
named fix: restart the unit, which prints one, and deploy again. The line to read is:

```sh
journalctl -u mahbot-beacon -o cat | grep '^identity ' | tail -n 1
```

Checking that it answers — the unit and the two lines the beacon prints, and nothing in the beacon
exists for this. `listening on` is printed only after the port is bound, so it is the beacon's own
word about its socket:

```sh
systemctl is-active mahbot-beacon
journalctl -u mahbot-beacon -o cat | grep -E '^(identity|listening on) ' | tail -n 2
```

Going back to the previous binary. The host has no checkout, so the script is copied to it and run
as the deploy account, the account the sudo rule belongs to — the same shape the workflow uses. The
block is a subshell: the staging directory goes when the rollback ends rather than when an
interactive shell does, and the block's status is the rollback's own:

```sh
(
  set -e
  staging=$(ssh beacon-deploy@178.62.30.96 'mktemp -d "$HOME/deploy.XXXXXXXX"')
  trap 'ssh beacon-deploy@178.62.30.96 "rm -rf $staging" || true' EXIT
  scp deploy/beacon-deploy.sh "beacon-deploy@178.62.30.96:$staging/"
  ssh beacon-deploy@178.62.30.96 "bash $staging/beacon-deploy.sh --rollback"
)
```

One previous binary is kept, and a `--rollback` with none says so and touches nothing. Roll back
only while no deploy is running — a person and the pipeline write the same files, and nothing on
the host serialises them.

### The document the site serves

A client that wants to reach the beacon needs two facts: where it is and which key it presents.
The host publishes them in a small document the landing site hands out, so a client learns them
without being rebuilt. The site serves it at `https://mahbot.com/beacon.json`, with no caching,
and answers 404 until it exists; the client reads that one URL and nothing else. It lives at
`/var/lib/mahbot-peers/beacon.json` and holds exactly two fields and nothing else:

```json
{"address":"178.62.30.96:4433","fingerprint":"<64 lowercase hex>"}
```

`address` is the literal IPv4 address and port the unit starts the beacon on, taken from that one
`--listen` argument, and `fingerprint` is the identity the deploy read back from the beacon's own
`identity` line after the restart. The deploy writes it only after that proof, as the deploy
account, into the directory the admin created for it: a complete file beside the destination and
one rename, so a reader never sees a half-written document. The file is mode 0644 and the
directory 0755, so any account on the host can read it and no one else can write it. It is not
the key root: `/var/lib/mahbot-beacon` is the service account's and 0700. It carries no version
field, unlike the crate's own durable formats, because it is a hand-out read by the site and by
the client — which fetches it over HTTPS and pins what it names — and is not one of the formats
the library reads or writes. A deploy that fails, rolls back, or stops the service
leaves the document exactly as it was.

The address changes only when the beacon moves: the unit's `--listen` is the one place the
published address is written, and editing that line means editing the site at the same time — the
deploy publishes what it says, so a successful deploy cannot leave a document naming an address the
running service was not started with. A key that is deliberately re-created is published on the
next deploy, never by itself; until then the document holds the identity the last verified deploy
proved. Removing the beacon is a person's act: delete `/var/lib/mahbot-peers` and the site serves
nothing rather than a stale address, and a publishing deploy then refuses, naming the path, until
the admin creates it again. A rollback writes nothing and works without the directory.

The document is a claim, not a proof of reachability: the deploy proves the port is bound on the
host and that the beacon came back as that identity, not that the address answers from outside.
Reachability is step 7's firewall and the person's check.

### What the admin does, and what the workflow reads

The repository installs the unit and the binary and, on a deploy that proved the beacon came up,
writes the document. The deploy script creates no account and no directory: the staging directory
the workflow makes is removed when the deploy ends, and the document's directory is the admin's,
created in step 5. The key root is the admin's, and `StateDirectory=` is what keeps it writable
under the unit's hardening. The credential the repository holds is the deploy key, and it is not a
narrow one: the account it acts as owns the binary the unit starts as `mahbot-beacon` and the unit
file the sudo rule installs as root, so it can run code as `mahbot-beacon` or as root, and the
journal group it is in reads every service's journal, the landing's included. It is a
root-equivalent credential on that host and has to be held as one; the two services' separation is
not a boundary around the deploy.

A missing account, directory, sudo rule, journal group or key root is named before anything is
installed, and so is a journal this account cannot read. A closed UDP port is the one thing it
cannot see, which is why step 7 is the admin's.

Do these in order, once, before the first push that changes a beacon input. The push that
introduced this workflow was one of those, so its deploy has already run; a host prepared
afterwards finishes the acts and re-runs that deploy (step 8).

1. **Make the deploy key pair**, on the administrator's machine. The workflow's `ssh` runs with
   `BatchMode=yes`, so the key cannot have a passphrase:
   `ssh-keygen -t ed25519 -N '' -C beacon-deploy-ci -f ~/beacon-deploy-ci`. The private file
   `~/beacon-deploy-ci` is the `BEACON_DEPLOY_KEY` secret; the public file `~/beacon-deploy-ci.pub`
   goes into the deploy account's `authorized_keys` in step 5. It is public and may be copied to
   the host; the private file is not, and it is generated outside the checkout.

2. **Connect the repository to the CI service**, `github.com/edezhic/mahbot-peers`, with Actions
   enabled — that is what runs `.github/workflows/gates.yml` — and set the four names in
   **Settings → Secrets and variables → Actions**, two on the **Variables** tab and two on the
   **Secrets** tab:

   ```sh
   BEACON_HOST         178.62.30.96                  # variable
   BEACON_USER         beacon-deploy                 # variable
   BEACON_DEPLOY_KEY   # secret: the private key from step 1, whole
   BEACON_KNOWN_HOSTS  # secret: the output of ssh-keyscan -t ed25519 178.62.30.96
   ```

   `BEACON_HOST` is a bare address or name, never `host:port`: the workflow passes no `-p`, so SSH
   uses port 22.

3. **Create the service account**, a system account with no login and a group of its own, which the
   unit's `Group=` names:
   `useradd --system --user-group --no-create-home --shell /usr/sbin/nologin mahbot-beacon`.

4. **Create the key root**, owned by it and closed to everyone else:
   `install -d -o mahbot-beacon -g mahbot-beacon -m 0700 /var/lib/mahbot-beacon`. The mode is
   stated rather than left to the tool — a reader should not have to know what `install -d` would
   have chosen — and it matches the unit's `StateDirectoryMode=0700`.

5. **Create the deploy account and its directories.** `beacon-deploy` has a home and a shell,
   because `ssh` and `scp` need both, and owns `/opt/mahbot-beacon` and `/var/lib/mahbot-peers`,
   and nothing else outside its home:

   ```sh
   useradd --create-home --user-group --shell /bin/sh beacon-deploy
   install -d -o beacon-deploy -g beacon-deploy -m 0755 /opt/mahbot-beacon /opt/mahbot-beacon/bin
   install -d -o beacon-deploy -g beacon-deploy -m 0755 /var/lib/mahbot-peers
   usermod -aG systemd-journal beacon-deploy
   ```

   The 0755 is what lets `mahbot-beacon`, a different account, search `/opt/mahbot-beacon` and run
   the binary in it, and what lets the site read the document in `/var/lib/mahbot-peers`. The deploy
   refuses, naming the path, when that directory is absent, not writable by `beacon-deploy`, writable
   by anyone else, or closed to others. `usermod` puts the account in `systemd-journal`, which is
   what lets the deploy read the journal.

   Its home is 0750 — `useradd` sets that on Ubuntu 24.04 — and sshd's `StrictModes` accepts it
   because it is not writable by group or others. Its `~/.ssh` must be 0700 and `authorized_keys`
   0600, both owned by `beacon-deploy`; `StrictModes` refuses the key if any of them is owned by
   anyone but `beacon-deploy` or root, or writable by group or others, and the `stat` below checks
   the modes. Copy both public keys to the host's `/root/`, the CI key from step 1 as
   `beacon-deploy-ci.pub` and the operator's own key as `id_ed25519.pub`, whatever its name on the
   administrator's machine: `scp ~/beacon-deploy-ci.pub root@178.62.30.96:/root/` and
   `scp ~/.ssh/id_ed25519.pub root@178.62.30.96:/root/id_ed25519.pub`, substituting the operator's
   key in the second; or through the administrator's own account and `sudo`, keeping those two
   names. The operator's key is the one the rollback recipe above needs. Then run as root:

   ```sh
   install -d -m 0700 -o beacon-deploy -g beacon-deploy /home/beacon-deploy/.ssh
   install -m 0600 -o beacon-deploy -g beacon-deploy /root/beacon-deploy-ci.pub /home/beacon-deploy/.ssh/authorized_keys
   cat /root/id_ed25519.pub >> /home/beacon-deploy/.ssh/authorized_keys
   stat -c '%a %U %G' /home/beacon-deploy /home/beacon-deploy/.ssh /home/beacon-deploy/.ssh/authorized_keys
   ```

   The first line must name `beacon-deploy` as owner and group and show no group or other write —
   `750` on Ubuntu 24.04; the last two must be `700` and `600`. The operator's key is appended,
   never installed: a second `install` would overwrite the CI key, and it authenticates as the same
   account, so it carries the same power — "What the admin does" above states what that is.

6. **Install the sudo rule** in `/etc/sudoers.d/beacon-deploy`, mode 0440 owned by root: the seven
   commands below and nothing else.

   ```sh
   cat > /etc/sudoers.d/beacon-deploy <<'EOF'
   beacon-deploy ALL=(root) NOPASSWD: /usr/bin/install -m 0644 -o root -g root /opt/mahbot-beacon/mahbot-beacon.service /etc/systemd/system/mahbot-beacon.service.new, /usr/bin/mv -f /etc/systemd/system/mahbot-beacon.service.new /etc/systemd/system/mahbot-beacon.service, /usr/bin/rm -f /etc/systemd/system/mahbot-beacon.service, /usr/bin/systemctl daemon-reload, /usr/bin/systemctl reset-failed mahbot-beacon, /usr/bin/systemctl restart mahbot-beacon, /usr/bin/systemctl stop mahbot-beacon
   EOF
   chown root:root /etc/sudoers.d/beacon-deploy
   chmod 0440 /etc/sudoers.d/beacon-deploy
   visudo -cf /etc/sudoers.d/beacon-deploy
   stat -c '%a %U %G' /etc/sudoers.d/beacon-deploy
   ```

   `visudo -cf` proves the syntax and not the mode: sudo ignores a drop-in that root does not own
   or that anyone can write — world-writable, or group-writable by a group other than root — and
   logs the skip rather than failing at the terminal, so the deploy's own `sudo -n -l` probe is
   where a wrong file surfaces. The `chmod` and the `stat` are the mode's proof; the last line must
   print `440 root root`.

   In the rule, two commands put the unit in place — a complete file, then one rename, so systemd
   never reads a half written one — one removes it, and the rest reload the manager, clear the
   unit's failed state, restart it and stop it. Installing a unit is installing the service's
   definition, and the source file it installs is the account's own: the pinned arguments do not
   pin its contents.

7. **Open the firewall.** The beacon takes inbound UDP 4433 from anywhere, because clients reach it
   directly. The deploy takes inbound TCP 22 from a GitHub-hosted runner, whose addresses are not
   fixed: GitHub publishes them at `https://api.github.com/meta` under `actions`. Allow 22 from
   those ranges and from the administrator's own address, which the rollback recipe above logs in
   from. Ubuntu 24.04's sshd enables the SFTP subsystem the deploy's `scp` uses by default; a host
   that has removed it refuses the deploy. Nothing else is opened for the beacon.

8. **Let the first deploy run, then enable the unit.** The unit file is installed by that deploy,
   and only the admin can make it start at boot: `systemctl enable mahbot-beacon`. The first start
   mints the key, and that deploy publishes its address and identity in
   `/var/lib/mahbot-peers/beacon.json` — the fingerprint a client pins is learned from there, or
   from the `identity` line under "Reading the fingerprint" — and every later deploy is verified
   against the identity the journal holds.

   A first deploy that failed — the host was not ready, or the unit could not start — is retried by
   re-running the failed jobs of that run, which reuses the change detection already computed and
   deploys again. A fresh push is not the retry: a push that touches no beacon input computes
   `beacon=false` and deploys nothing. A fix to `deploy/beacon-deploy.sh` alone is a deploy of its
   own, since the script is one of the watched paths. A first deploy has no previous binary, so
   `--rollback` is not the way back from it; the retry is the re-run.

## Building and testing

The crate declares 1.99.1 as its minimum Rust version (`rust-version` in its manifest). This
repository pins the same compiler in `rust-toolchain.toml` for every build in this checkout.
The workspace is the published library, the harness, the beacon library, the beacon server's binary,
the client and a Windows type-check crate. The workspace gates are:

```sh
cargo fmt --all -- --check
cargo test
cargo test -p mahbot-peers-harness --test summary -- --ignored   # the slow run: the only verdict for what it alone witnesses
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace
cargo package --offline -p mahbot-peers   # needs a committed tree
cargo build -p mahbot-beacon-server
cargo build -p mahbot-peers-client
bash deploy/beacon-deploy.test.sh   # the deploy's paths that decide what the host holds, against stubs of its tools
```

`.github/workflows/gates.yml` runs that list and the gates below it on a push to `main` and on
every pull request, each as its own invocation: `cargo test` at the workspace root and never
`--workspace`, the packaging check after a build in the same job so it never meets a cold registry,
and a cache per job — except the test and slow jobs, which compile the same thing and share one. The
packaging check also reads the tarball's file list back, so the published crate is proven to carry
no directory but its own `src/` — not `.github/`, `deploy/` or any member. The workflow's runner
image is the host's own release, so the binary links against the libc of the host's release rather
than a newer one. It is a second opinion, not a replacement: the macOS-only cases — the extended
ACL and the root access list — are unproducible there, so the local gate is still the one that sees
them. A run that fails deploys nothing.

`cargo test` is the standard run: at the workspace root, on a warm build, with nothing else
running, it finishes in well under two minutes. It holds every recorded case that answers in a
moment and runs them in parallel. Every case is bounded — the runner abandons one that never
answers, at the bound `harness/src/inventory.rs` sets, and fails the run with that case's name —
so a case that gets stuck costs a bound and a message rather than the whole round. A case that
costs more than that per-case budget is named the same way.

A case whose cost is work at the size of what it proves — a screen driven through its lifecycle,
a log filled to its cap and a torn tail cut before the cap is judged, a hundred mebibytes moved
or a resume counted, minutes of virtual time walked through the keeper, the dial and the ceremony
— is not in the standard run. It is still recorded in the inventory and still witnessed; it
belongs to the slow run, which is started on purpose:

```sh
cargo test -p mahbot-peers-harness --test summary -- --ignored
```

That run is not decoration: for some capabilities it is the only verdict there is, and a green
`cargo test` says nothing at all about them. Which ones is not a list to keep in prose —
`harness/tests/costs.rs` prints the set and its size, and what each standard case costs beside it:

```sh
cargo test -p mahbot-peers-harness --test costs -- --ignored --nocapture
```

`the_split_is_the_one_argued_here` in `harness/tests/summary.rs` holds the standard run to at least
three quarters of the cases and to its own ceiling, and each run to a ceiling that leaves room for
the next case that earns its place; run the slow command before trusting a change to anything the
listing names.

That is the whole difference between the two commands: `--ignored` runs the slow cases and the
standard run skips them (`--include-ignored` runs both in one go, and the measurement above with
them). Put a new case whose cost is work there rather than in the standard run. The work is a
durability flush on every durable write, a full device flush on macOS, the files and directories
every case creates and removes, a record re-read on every state poll, and a log walked end to end at
its cap. None of it is fixed by weakening the library's durability; the lever is how many
flush-paying cases the standard run holds.

`harness`, `beacon` and `beacon-server` enable `mahbot-peers/internals`, and `harness` and `beacon`
are default workspace members, so `cargo test`, `cargo clippy --workspace` and `cargo doc
--workspace` compile and document the rig's view, not a consumer's. The beacon server and the
client are deliberately not default members: each enables quinn's tokio runtime, and building one
in the same invocation would give the harness's tokio a `time` feature it is written without. The
consumer-view gate is its own invocation, beside them:

```sh
cargo check -p mahbot-peers
cargo clippy -p mahbot-peers --lib -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps -p mahbot-peers
```

These see the default feature set only; a consumer build must not enable `internals`.

`windows-check` type-checks and lints the Windows reader for both Windows targets on a host that
is not Windows:

```sh
rustup target add x86_64-pc-windows-msvc x86_64-pc-windows-gnu
cargo check  -p mahbot-peers-windows-check --target x86_64-pc-windows-msvc
cargo clippy -p mahbot-peers-windows-check --target x86_64-pc-windows-msvc -- -D warnings
cargo check  -p mahbot-peers-windows-check --target x86_64-pc-windows-gnu
cargo clippy -p mahbot-peers-windows-check --target x86_64-pc-windows-gnu -- -D warnings
```

The standard run needs no external host and no service. A case never waits for wall time to pass:
the rig's time is a value a case moves, and the only real time the harness spends is
the runner's bound on a case that does not answer. The run keeps no process-global state, so it
runs in parallel.

The beacon's stop signal is the one thing no case reaches — the suite starts no process and sends no
signal — so the handler itself is the operator's check: `library.beacon.stop_signal` in
`harness/src/inventory.rs` is that procedure, on the same two hosts as the direct/tunnel one, with
the beacon stopped by SIGTERM and started again — step 9 of `## The two-host check`, which has not
been run. What a stop does to a client is not left to that: the close and the bounded wait are
`library.beacon.orderly_shutdown`, and the presence, the re-registration after the return and the
carried pair each have a recorded case.

## Dependencies

`quinn` 0.11 over `rustls` 0.23 with the `aws-lc-rs` provider, the one rustls ships that has both
the hybrid X25519MLKEM768 exchange and the ML-DSA signature scheme. It compiles C for its target;
the documented Windows gate is a crate with no dependency on the library, so a cross-target check
of the crypto is not one of the gates. `quinn`'s `AsyncUdpSocket` and
`Runtime` are re-exported as `peer::AsyncUdpSocket` and `peer::Runtime`, so a product names its
machine's socket and runtime through this crate rather than adding `quinn` to name them; it still
needs a runtime implementation — `quinn`'s tokio runtime, for one — and therefore still depends
on that crate for the implementation, not to name the types. No runtime feature is enabled on `quinn`
in the library, the harness or the beacon library: the library is handed a runtime and a socket by
its caller, so it adds no executor, socket or timer driver to a consumer's graph. Only the beacon
server's binary and the client enable `quinn/runtime-tokio`. (`quinn` still depends on
`tokio` for synchronization; what is absent is the runtime.) In this crate, four dependencies are
the private files': `tempfile`, `zeroize`, `libc` on unix and `windows-sys` on Windows — the beacon
server's entry point adds `libc` on macOS for the machine's memory figure. `zeroize` wipes this
crate's own copies of key material — the identity's seed, the key file's read and encode buffers
and the PKCS-8 copy handed to the TLS provider — and is already in the graph through
`rustls-pki-types`, so it names a version that is there rather than adding a crate. The identity's
scheme, the digests that name a machine and the randomness a key, a nonce and a message id come
from are all `aws-lc-rs`, so one C crypto library is in a consumer's graph. The tunnel adds no
dependency: it is the same `quinn` endpoint running over a stream the beacon paired, on the same
`quinn`/`rustls` line. The client is the only crate here that carries an HTTPS stack — its `ureq`
with `rustls-no-provider` and the library's own `aws-lc-rs` provider, so no second crypto provider
enters the build, plus `serde_json` for the one small document it reads — and it is not in the
published crate's dependency tree.

## How this repository proves itself

Every capability is a recorded case or a declared unproducible with its reason and procedure, and
every row of the internal dial outcome table is a recorded case or a declared gap. The inventory
pairs every capability with its case and every case with its capability; how many there are is what
`harness/tests/summary.rs` counts, and the ceilings it pins are where growth is a decision about the
run's cost. `harness/` is that rig, and is never published. `harness/src/witnesses/seam.rs` is
product-only: the file itself never names `mahbot_peers::internals`, and the inventory refuses that
file if its text names the mechanism as code — `seam_rig.rs` is where states a consumer cannot
arrange are driven. The rig's shared fixtures — its machine handle, beacon and record helpers — are
built on that mechanism, so every case reaches closed items through them, the seam file included;
the rule is one fact about that one file rather than a mark per case, because a mark would be `Rig`
for almost every case and prove nothing. What proves the closure instead is the consumer-view gate:
`cargo check`, `cargo clippy` and `cargo doc` for `mahbot-peers` alone, with `internals` off, which
is the build the published crate has. The check also refuses a procedure that names a non-public
item, so an operator's steps stay things a consumer can call.

Nothing in the suite was measured on a real network: it opens no socket and starts no process, so
the topology, the translation model and the dial order are simulated there and what a real router
does is not observed. The real-network procedure is `## The two-host check` above, whose steps say
which of them were run on two machines; `library.peer.connect.real_network` in
`harness/src/inventory.rs` is its recorded statement, and the inventory still declares it
unproducible. The route is read from `PeerState.route` as the client prints it: a per-socket listing
proves nothing, because the library carries both kinds of traffic — the beacon's and the pair's — on
one socket. Because the tunnel is the last stage of a dial, a pair that can meet directly never uses
it; a pair that cannot shows the tunnel instead.
