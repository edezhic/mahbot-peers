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
one `Peer` runner per peer a person paired. The public modules are `identity` and `peer`;
`Transport` and `TransportError` are re-exported at the root for `MachineConfig`.

## What you supply, and what the crate does not do

The library reads no ambient state, with one exception: the shipped file sink resolves the
directory it was given once, when it is opened. `Machine::open` takes a `MachineConfig`: the
storage root, the `quinn::AsyncUdpSocket` and `quinn::Runtime` the endpoint runs over, an optional
`BeaconConfig { address, pinned }`, the `Moment` every layer records from, the optional
`Deliveries` inbound messages go to and the `Executor` inbound actions go to, the `Catalogue` of
tools this machine offers, an optional `Source` and `Sink` for files, an optional `Capture` for
this machine's screen and `Frames` for a watched peer's, an optional `Watcher` told when a view of
this machine's screen starts and ends, the host's `Floor`, the addresses the product knows this
machine has, the record's `Limits`, the `Transport`, and an optional `MachineConfig::binding` —
the account, the instance and the assistant this machine's pairs are bound to. It opens no socket,
builds no runtime and resolves no other path or configuration.

A machine may host no assistant of its own. `MachineConfig::binding` is then `None`: a finished
ceremony leaves the pair unbound and invents no assistant, and the far side's claim is what names
the pair, read with `machine.claim(&peer)` until the product binds this machine to that assistant
with `machine.rights().bind`. A machine may also take no message: `MachineConfig::deliveries` is
then `None`, and the messages section says what a peer sees and what the product must not claim
about such a machine. The root, the socket, the runtime, the `Moment`, the `Executor`, the `Floor`,
the `Catalogue`, the `Limits`, the `Transport` and the declared addresses are required whatever the
product hosts; the beacon, the binding, the delivery sink, the file `Source` and `Sink`, the
screen's `Capture`, `Frames` and `Watcher` may each be absent.

It mints the machine's key only when the root has none, and never a second one. It never invents an
account name or label, and never executes a message, an action body or a file: an action goes to
the product's `Executor`, a file's bytes to its `Sink`, and a message body is opaque. It turns a
transfer's name into a path in exactly one place — the sink it ships,
`peer::transfer::Directory` — and that place accepts nothing but a bare file name; apart from that
sink the crate reads and writes no file of a transfer's. It never hashes a transferred file, except
that shipped sink, which hashes what it receives because the receiving machine is what verifies the
digest. The product runs the runners:
`Machine::run` once, and one `Peer::run` for each peer where `machine.peer` answers `Ok`; the
crate spawns only on the runtime it was handed, and a future the product stops stays stopped.

Every refusal is a typed value, never a log line a caller can continue past. `Refusal` is the one
vocabulary for a pair that is not working, and `Refusal::person_can_help` says whether a person's
act can change it. A key file's or a storage root's refusal names the path, the fact and, where
the rule appends one, a runnable command; `identity::access` is the exact wording table.

## The storage root

One root is one machine. Everything this crate keeps durably of its own is under it:

- `identity.key` — the machine's post-quantum identity (`peer::paths::identity`).
- `peers/<64 hex>.record` — the durable peer records, and the one lock file
  `peers/lock` every record write holds across its read and publish.
- `audit.log` — the append-only record of what happened (`peer::audit`).
- `messages/` — the queues one machine keeps for a peer, and the receipts of what that peer
  took (`peer::messages`).
- `actions/` — the executed identifiers and unknown marks (`peer::actions`).

All five are private to the account the product runs as, and the five formats are permanent. A
transfer, a view of a screen and a catalogue of tools are not a sixth, a seventh and an eighth:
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

The key file's name, format, guarantees, typed refusals, one create and one rendering are a
permanent contract, because a key is never rotated and there is no migration. The format is this
crate's own container — a magic, a version, the 32-byte seed and the 1334-byte public key it must
expand to — so a damaged or altered file is refused rather than becoming a different machine: a
seed that no longer expands to the public key beside it is `Malformed::Mismatched`, and a key file
of the classical build is refused as `Malformed::Superseded`.
`identity::{KeyFileError, Malformed}` are the typed refusals, and `peer::paths::identity(root)` is
the one public spelling for the key file's path; the module that reads and mints it is
crate-internal. A copy of a root is the same machine, so a peer that presents this machine's own
key is refused as a clone — compared by the key's own bytes, never by the digest; deleting the
root is the only deliberate way to become a new machine.

## The machine runner

The endpoint is TLS 1.3 with raw public keys, the peer's public key in place of a certificate
chain and its digest as the name; `Transport` builds it over the socket and runtime in
`MachineConfig`. The key exchange is the hybrid X25519MLKEM768 and it is the only one offered, so
there is no classical path to fall back to, and ML-DSA-44 is the only signature scheme verified.

`Machine::open` checks the declared catalogue of tools first — a catalogue that breaks a rule fails
the start before anything is written — then mints or loads the identity, opens the record store, the
log, the rights, the message, action, tools, transfer and screen layers and the inbox over them,
builds the endpoint and the connection manager, and prunes expired pairing attempts and ends lapsed
rights at start-up. A missing root is refused, not created. It builds the beacon registration
stopped: the registration belongs to `Machine::run`, so a machine that is not running is not
findable. `Machine::peer` is what hands out one runner per paired peer. The machine runner's own
cadence prunes expired attempts, expires lapsed rights, sweeps every peer's message queue and
every listed peer's action memory, including a peer whose runner has ended, and ends every
transfer that has waited out its pair; a product has no call for any of them.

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

The addresses the product knows this machine has arrive in `MachineConfig.declared`; nothing here
reads an interface. `machine.network_changed()` tells the machine runner the network changed; the
runner re-registers at the beacon and starts a fresh recovery episode for the affected pairs,
without counting a strike.

Each paired peer gets its runner from `machine.peer(&fingerprint)`: the same peer answers the same
`Arc<Peer>` until it is dropped, and `Refusal::NotPaired`, `TrustWithdrawn`, `Closed`, `Unreadable`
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
file always reads — it is decoded before it is stored — so the only other answer is the record's
own read fault. A claim that could not be written when it arrived is carried again by the peer's
next connection; `peer::connect` states the mechanism.

## What the product calls, runs and shows

A person's acts are on `machine.rights()`: `grant`, `withdraw`, `withdraw_trust`, `restore_trust`,
`clear_attempt_lock` and `bind`. The ceremony (`machine.pair`) binds the peer to
`MachineConfig.binding` when the machine has one, and issues the default; `machine.rights().bind`
is the act that moves a peer to another assistant, which is a new pair — a person's on a machine
that hosts one, and the product's on a machine binding itself to the assistant a claim names.
Rights whose term passed are marked ended by the machine runner's own cadence, and a product has no
call for it. `withdraw_trust` is the person's act; the peer runner's keeper sees the withdrawal,
closes the live connection and ends, with no second call from the product.

- `machine.pair(opening, person)` runs a ceremony and, on success, binds the peer and issues the
  default, so the pair can speak with no second call — on a machine that has a binding. One that
  has none pairs the peer unbound, and `machine.claim` is how its product learns which assistant
  to bind to. The machine runner must be running: a ceremony rides the machine's beacon
  registration, and the registration belongs to the run.
- `machine.send(peer, composed_at, body)`, `machine.request(peer, id, kind, body)`,
  `machine.invoke(peer, id, name, body)`, `machine.list_tools(peer)`,
  `machine.offer(peer, name, length, digest)` and `machine.view(peer, want)` are the message,
  action, tool, tool-listing, file and screen entries.
- `machine.audit().entries()` reads the log, and `machine.claim(peer)` the far side's claim.
- `peer::paths::{records, record, record_lock, audit, messages, message_queue, message_lock,
  actions, action_memory, action_lock, identity}` names what the crate owns on a root without
  opening it, for a backup or a repair.

Run `Machine::run` once, and `Peer::run` once for each peer where `machine.peer(&peer)` answers
`Ok` — not once per entry of `machine.state().peers`, because that list also carries withdrawn and
closed peers, whose `machine.peer` answers `Err`. For those peers, show the `Refusal` that
`machine.peer` answered instead of running anything. Spawn both on the runtime the product
supplied. `Peer::run` returns `Option<Refusal>`: `None` is nothing to report about the peer — the
machine was dropped, or this runner was already running — and `Some(reason)` is the decision that
ended it. No task dials a peer outside the runner the product started, and a pair whose runner has
ended is dialled again only when the product runs it again; restarting is the product's decision.

`machine.state()` gives the identity, an optional `Registration` (`Idle` — not registered, whether
because the runner is not running or because no dial has answered yet — `Registered`, `Renewing`,
`Unreachable { retry_at, dials, last }`), `Vec<PairedPeer>` and two faults of its own, `trouble`
and `unread`. Each `PairedPeer` carries the peer, the assistant it is bound to when this machine
has bound one, and its own `trouble` — why this machine could not read that peer's record — so one
unreadable record is shown beside the peer it belongs to instead of hiding the rest. The machine's
`trouble` is what its own work could not do — the start-up prune or rights expiry, or a cadence
round's attempt prune, rights expiry, message sweep or action-memory sweep — and its `unread` is
what the read itself could not do: a records directory that could not be listed, which is why
`peers` is then empty. Both are in the same `Refusal` vocabulary and may be `Refusal::Momentary` (a
fault the runner retries); each is `None` when its own work succeeded. `peer.state()` gives
`Some(PeerState)` — `link`, `route`, `recovery`, `last`, `rights`, `queued`, `waiting` and
`trouble` — read
now, or `None` once the machine is dropped. Its `trouble` is what this machine could not read or
find for the peer at that instant — a record or a queue it could not read, or `NotPaired` when the
record has gone — in that same vocabulary. Both are true at the instant they are read: the
registration while a re-registration is in flight, and the last refusal the pair met — a tunnel's
stops counting once a direct path carries the pair, because it is then not what is wrong now. A
machine that hosts no assistant must not be presented as paired to one until the product has bound
it.

The layer handles (`Messages`, `Actions`, `Transfers`, `Views`, `Rights` and `AuditLog`)
are public and obtained from the machine. Their constructors are crate-internal, so the seam is
the only way in.

## The peer record and the pair

A peer record has two levels, the machine's and the connection's (`peer::access`), in one file
per peer under `peers/`. Its format is additive and versioned, and the record's own module states
it and the rules every write keeps.

The record keeps the addresses a handshake proved, each with the moment it last did, and the ones
that answered with another machine's key, which are not offered to a dial while held as disproved,
though a fresh statement from the beacon, the caller or the peer is new knowledge and is tried
once more. The record's module states the tags, the rules that keep them disjoint, which fact is
newer and what reads them.

Every write takes `peers/lock` (`peer::paths::record_lock`), so a second process on one root
cannot lose a record. A person's act and the ceremony try it for a bounded time; every other write
— a claim, the runner's prune, an ending, a proof, a disproof — answers `RecordError::Busy` at
once. `RecordError::deferrable` is the one rule for what a retry may outlast.

A finished ceremony binds the peer to the assistant in `MachineConfig.binding` when the machine has
one and issues the pair's default; a machine that hosts no assistant binds nothing, and its pair is
named by the far side's claim until a product binds it to that assistant with `Rights::bind`.
`Rights::bind` remains the act that moves the machine to another assistant, which is a new pair,
and the other side keeps a `Claim` that grants nothing.

## The acquaintance ceremony

Two people make two machines acquainted by comparing six symbols. `machine.pair(opening, person)`
runs it: `Opening` is `Initiate(fingerprint)` or `Respond`, `Person` answers the comparison, and
`Outcome` says how it ended — a pairing names the peer whose key the symbols attested, and that
key is what the record keeps. `Comparison`, `Role`, `PairError` and `COMPARISON_SYMBOLS` are
the rest; commit-then-reveal, `Limits` and the beacon flights are unchanged, while the six symbols
now derive from both machines' full public keys and both fresh values, so the comparison a person
makes is over the keys the connections will verify.

## Rights

A right is `(peer, assistant, capability, term, issuer, withdrawn)`. The five capabilities and
the closed list are `peer::access`'s, including what "see the screen" covers; four are served today
— write to me, work on me, put files on me and see the screen.

`machine.rights()` is the handle and `peer::rights` the contract: the order of its questions, who
may write a right, the default a pair comes into being with, what withdrawal and return do, and
what the audit records. The floor is yours: `Floor` is in `MachineConfig`, is asked after a right
exists, and can only refuse.

`machine.audit()` is the private append-only log, and `machine.audit().entries()` reads it;
`peer::audit` states what is recorded, the ordering, the torn tail, the cap and the room a person
keeps below it. Its refusal codes are a frozen on-disk format: the one vocabulary changes names,
never those bytes.

## What closes

The seam is the only documented way in. Gone from the public surface: `Connections` and
`ManagerError`, `Traffic`, `Started`, `Vanish`, `Inbox`, `Presence`, `Flights`, `ConnectFailure`,
`StopCause`, `NotTrustedCause`, the recovery constants (`RECOVERY_FIRST_GAP`, `RECOVERY_DIALS`,
`RECOVERY_RECHECK`, `RECOVERY_FORGET`), the dial and accept bounds (`DIAL_BUDGET`, `VANISH_BOUND`,
`ACCEPT_IN_FLIGHT`, `ADDRESS_FRESH`), `Beacon`, `Session`, `Tunnel`, the `tls` and `net` internals,
the whole of `identity::keyfile` (including `load_or_create` and `file_in`), `PeerId`, and the
`tunnel` module with its bounds and its socket (`Tunnelled`, `Socket`, `Unavailable`,
`STAGE_BUDGET`, `PAIR_BUDGET`, `RETRY`, `TUNNEL_PEER`). The
ceremony's `pair::Ceremony`, `pair::Turn` and `pair::run` are no longer re-exported or named by the
seam.

The layer handles no longer carry the product's verbs: `Actions::request`, `Messages::send`,
`Transfers::send`, `Views::start` and `Rights::audit` are gone, and the verbs are
`Machine::{send, request, invoke, list_tools, offer, view, audit, claim}`. `Machine::declare` and
`Machine::peer_state` are gone too: declared addresses arrive in `MachineConfig.declared`, and a
peer's state is `Peer::state() -> Option<PeerState>`.

`PeerId` is the fingerprint under its internal spelling: internal now, left only in durable file
names and on the wire, while the product names a peer with `Fingerprint` and only with it, 64
lowercase hex characters.

### What stays public, and why

`Transport` is public because it is in `MachineConfig`, and a product may tune the idle timeout
and the keep-alive. `Rights::rights` is a fresh read of one pair's rows, and `Rights::bound_pair`
is the pair a person's act names, so both are the seam's own vocabulary; `Machine::claim` is the
far side's fact, read so a product on a machine that hosts no assistant can bind on it. `Recovery`
is the seam's projection of the internal pacing, and it carries the dial's own failure — a
`Refusal` — for the layers that show it. `Route` and `PeerState.route` are the seam's projection
of how the pair's live connection is carried, and `TunnelReason` names why the beacon would not
carry it or stopped; the tunnel module itself, its budgets and its socket stay internal, and the rig
reaches them through `internals`. `Rights::decide`, `Question`, `Decision`, `Speaker`,
`on_acquaintance` and `end_expired` are closed: the seam's layers and the machine runner own them,
and a product that asked would be deciding for the pair. The layer handles (`Messages`, `Actions`,
`Transfers`, `Views`, `Rights`, `AuditLog`) are public but their constructors are crate-internal, so
the machine runner is the only way in. `Messages::sweep` and `Actions::sweep` stay public as a repair
tool's manual sweep — the machine runner's cadence already performs both, so a product that never
calls them loses nothing. `Refusal::Step` and `Refusal::step` are the audit log's frozen step
numbering, not a product decision: a refusal read back from the log carries it. The one two-phase
attach is `Connections::attach_rights`, used by both the machine runner and the rig, and it is not
on the published surface either. `internals` is the rig's one mechanism, behind a non-default feature,
enabled by the harness, the beacon library and the beacon server, and not a product surface. The
consumer build keeps dead-code detection everywhere except the eight modules whose items the rig
alone calls (`beacon`, `beacon/wire`, `net`, `peer/connect`, `peer/pair`, `peer/record`,
`peer/rights`, `tls`): their
`cfg_attr(not(feature = "internals"), allow(dead_code))` is what lets one source compile as the
published crate and as the rig's view, and it is the one place the shipped build does not flag an
item nobody calls.

## Recovery

Recovery is the peer runner's, not a schedule the product keeps. `PeerState.recovery` is a
`Recovery`: `Idle` when nothing is dialling — the runner has not been started, a runner the
product started was cancelled, or a stop's cause a person has since removed; `Connected`;
`Dialling { dial }`; `Waiting { until, dial, last }`;
`Exhausted { until, dials, last }` once an episode is used up and the pair is dialled once a
re-check; or `Stopped { cause }`, a stop that still holds and that nothing dials past by itself.

The dial order is: the caller's hint, then every address the record proved recently, then the
beacon — and, at the beacon, the punch that lets two machines behind network address translation
meet. When every direct address has failed, the last stage of the same dial asks the beacon to carry
the pair's own connection: the tunnel. `DIAL_BUDGET` bounds one dial including that stage.
`MAX_CANDIDATES` bounds one punch, `PUNCH_REARM` is the least time between two re-arms, and a
coordination payload from the peer brings the next dial forward.

`Refusal::Momentary` is the one answer the runner retries inside itself. A dial outcome —
`WrongKey`, `NoPath`, `Lost`, `BeaconUnreachable`, `TunnelLost`, `Tunnel` — is
retried by the recovery policy and does not end the runner either; the product shows it as the last
refusal. The runner
ends on a decision: a pair a person stopped, a record that has gone or cannot be read, a peer with
nowhere to dial at all (`Nowhere`: no beacon configured and no address remembered), or a frame the
reading service must refuse. A pair with a usable beacon is never out of ways to reach the peer by
itself: its addresses may all be disproved and the beacon may know nothing today, and the tunnel is
still there to ask for tomorrow. The product shows
that reason and, where `person_can_help` is true, waits for the person. A refusal's text may have
been written by the far side, so nothing decides trust
or a retry from it. `Refusal::Untrusted` is only the audit log's frozen code 2 read back: that code
is written for `NotPaired`, `Closed`, `TrustWithdrawn` and `Unreadable` alike, so a log this build
wrote reads back as `Untrusted`, and nothing this build decides live produces it.

## Presence at the beacon

The machine runner owns the machine's one registration at the beacon: it registers when the run
starts, stays registered while the run lasts, takes the beacon up again after an outage, and is the
one reader of what the beacon pushes. When the run ends the registration is stopped, and the state
reads `Idle` — not registered — so a machine nothing is accepting for is not shown as findable.
The product does not build or hold one. `MachineState.registration` is what a person is
shown: `Idle`, `Registered`, `Renewing`, or `Unreachable { retry_at, dials, last }`.
`machine.network_changed()` tells the machine runner the network changed; the runner re-registers
and reports `Renewing` until the beacon answers.

The beacon is the introduction and address service and, when no direct path exists, the carrier of
the pair's own encrypted connection; the client half is crate-internal and its wire set is closed.
It sees the candidate list a punch relays, private local addresses included, and the sender's public
key, because an introduction is signed and not encrypted. What it cannot do is forge or alter one:
the signature covers the key, the addressee's name and the payload, and the receiving machine checks
all of them from what the beacon relays. The product pins its address and key in `BeaconConfig`;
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
direct. Nothing tries to migrate a live tunnel into a direct one — a connection cannot be moved — and
the next attempt after one ends starts with the direct path again. The tunnel teaches the record no
address: the endpoints it reports are placeholders, never dialled and never remembered.

When the beacon goes away the pair's connection ends and the state names it:
`Refusal::TunnelLost { cause }` for a connection the beacon was carrying, or
`Refusal::BeaconUnreachable { cause }` when the beacon could not be asked. Recovery retries it; it
is not a permanent stop, and a pair that has a direct path keeps working through a beacon outage.
With no beacon configured there is no tunnel at all.

`Refusal::Tunnel { reason }` is the beacon's answer when it will not carry the pair, and
`TunnelReason` says why: `NotAsked` (the peer was not asking at the same moment), `AtCapacity` (the
beacon was carrying or holding as many as it allows — in all, or, for its waiting requests, from
this machine alone), `Carried` (it already carries this pair's tunnel, so a second request had
nothing to pair with), `Refused` (it would not accept this machine's consent) or `WrongPeer` (the
beacon paired this machine with another machine, and the tunnel's own handshake proved a key that is
not the peer's — the same check a direct address gets). `Refusal::person_can_help`
is false for every tunnel refusal: a person's act does not make the beacon reachable, make the peer
ask, or enlarge the beacon's capacity.

The beacon paces each tunnel at a rate per direction and ends it at a quota per direction. The quota
is several maximal transfers — four times the largest file the transfer layer allows — so a 1 GiB
file goes through slowly rather than being refused for being large; a pair that wants more opens a
fresh tunnel on its next attempt, with a fresh quota. Waiting requests are bounded in all and per
asking machine, so one machine cannot take the fallback from everyone, and a request whose machine
has gone is dropped rather than paired, so a peer is never handed streams nobody will answer. A
tunnel that reaches the quota ends like a beacon that went away, with the limit named in
`Refusal::TunnelLost`'s cause, and the pair is not stopped.

Whichever end of a tunnel goes first closes the other: the beacon going away closes the pair's
connection at once rather than at the transport's idle timeout, and the pair's connection ending
closes the beacon's, so the beacon frees the pair's slot instead of holding it until its own
keep-alive stops. Only the beacon's own failure is named as one: a pair that closes its own
connection sees what happened to that connection, and a machine that goes away takes its tunnels
with it. Nothing about the tunnel is remembered on disk either side.

The internal dial outcome `NoDirectPath` — shown as `Refusal::NoPath` — now means exactly what
its name says: there was neither a direct path nor a usable beacon. A beacon that refused answers
`Refusal::Tunnel { reason }`, and one that could not be asked answers
`Refusal::BeaconUnreachable`. There is no separate opt-out switch: the beacon is either configured
in `MachineConfig` or it is not.

## Messages

A body is opaque: escape it, and take the author from `Delivery::sender`, the connection's
attested peer — never from anything in the body. Store durably inside `Deliveries::deliver` and
deduplicate on the identifier. Do not re-send after a restart: the queue is durable.
`machine.send` is the enqueue, `machine.messages()` the handle, and `peer::messages` the contract.

`machine.send` answers the message's `Envelope`: keep its identifier, because it is the only key a
receipt can be joined to the body the product keeps, and keep your own copy of anything you must
show for longer than `MAX_RECEIPTS` and `TAKEN_RETENTION` allow. `machine.messages().receipts(&peer)`
answers what this machine sent that the far side took, newest last; `peer::messages` states what a
receipt is, when one is written and what its moment means.

`Deliveries` is optional and the two answers are different. A `deliver` that answers `false` is
"not now": the crate keeps the message and offers it again. A machine built with no `Deliveries` at
all cannot take one ever: `peer::messages` states what it answers instead and what a peer then does.

A pair is named by this machine's binding or by the far side's claim, and
`QueueState::WaitingForPair` states the one case a message waits in. A pair of two machines that each
host no assistant stays unnamed, which is not a product configuration: the machine that hosts the
assistants is the one whose binding names them.

The peer runner reads the pair's connection and hands each frame to its layer. A fault of the
moment is retried inside the runner; a decision — bad bytes, a pair not paired, withdrawn or
closed — ends it with a `Refusal`.

At most once is the caller's: remember an operation's identifier before asking, and never reuse it
for a different operation. `machine.request` is the ask, `machine.actions()` the handle, and
`peer::actions` the contract; `ACTION_BUDGET` is the record read plus one dial.

## Tools

A machine declares the tools it offers in `MachineConfig.tools`, a `Catalogue` in declaration
order; a catalogue that breaks a rule fails `Machine::open` before anything is written.
`machine.list_tools` is the read that asks a peer for its catalogue and `machine.invoke` the action
that asks it to run one by name, and `peer::tools` states the declaration rules, the closed
answers, the bounds and the right.

Both verbs are covered by `Capability::WORK`: pairing alone is not enough, and the host's floor is
asked with the pair and the capability only. A listing is a read — no action, journal entry or
audit row of its own, though a refused listing is recorded as a refusal (except when the pair's
record is gone, so there is no pair to record against) — and it dials like an action, spends a
recovery dial when the pair is down, and a catalogue answer counts as the pair
using its connection where a refusal, a not-ready, a slow-down or an answer that never came does
not. `peer::tools` states that rule for a listing, and how a connection is measured is the
connection manager's own. A tool call keeps every action guarantee; an undeclared name is answered
`ActionAnswer::NoSuchTool` before anything runs, and an authorised call leaves `Act::ToolExecuted`
naming the tool, the pair and the right, never the body. What a tool does is the product's
responsibility: the library authorises acting, hands the body over and never looks inside it.

## Files

A whole file moves over the pair's own connection, and the direction is one: a machine offers a
file and it lands on the peer. Nothing fetches. The product supplies a `Source` and, at offer time,
the length and the SHA-256 the file must have; `machine.offer` is the offer, `machine.transfers()`
the handle, and `peer::transfer` states what each must answer. A file is at most
`MAX_TRANSFER_BYTES`, one gibibyte, enforced on both sides before a byte moves.

Receiving needs a `Sink`. `peer::transfer::Directory` is the one this crate ships: a product names
one directory and received files land there, private to the account, under a name that is one bare
file name and never over a file that is already there. The product chooses once what becomes of a
file left unfinished — keep it, so a later offer resumes from where it stopped, or remove it,
which is the default. A product with its own storage writes its own `Sink`, and `peer::transfer`
states what it must answer, including how every transfer it wrote into ended. A transfer layer
opened with no sink refuses `PUT_FILES` at its own floor, and a machine built with no sink leaves
that layer out of its inbox, so an offer it receives is answered as a message this build cannot
read. A product with no sink must not grant `Capability::PUT_FILES`.

## The screen

A view is a live picture of one machine's screen, shown on another, and nothing of it is stored.
The crate cannot capture, so the watched machine's product supplies a `Capture` and the viewer's a
`Frames` sink, and a frame is opaque bytes in the product's own format: decode them as untrusted
input, exactly as a message body. `machine.view(peer, Want { bytes, every })` is the viewer's ask,
`View::applied()` the size and pace the watched machine applied, and `View::stop()` its end;
`machine.views()` is the screen layer as the product holds it. `running()` lists every view this
machine runs, in either direction — one it started, and one a peer runs on its screen.
`stop(peer, person)` ends the view of this machine's screen that a peer runs, and the `Watcher`
supplied in `MachineConfig` is told when a view of this machine's screen starts and ends.

The two notices are not a matched pair, and a product must not treat them as one. Three things can
make the two notices hard to line up:

- A view is listed in `running()` before `started` is called for it, so a stop taken in that window
  ends the view first: the `ended` arrives before you have been told that view had started, and the
  `started` that follows is the start of a view that is already over.
- A view's state changes before its notice goes out, so a stop followed at once by a fresh start
  can deliver the new view's `started` before the old view's `ended`.
- `ended` names the peer rather than the view, so nothing in it says which view ended.

Treat an `ended` you are given for a view you have not been told started as the end of that view,
and when the notices disagree, believe `machine.views().running()`. `peer::screen` is the contract:
the clamp, the one-frame gate that keeps a view from starving the pair, every refusal and outcome
class, the audit entry, and the five-second round within which a withdrawal, an expiry or a rebind
ends a view — a frame already in flight may still arrive after it, and the product discards it.

The right is the watched machine's and the library decides it there, in the plan's order; the
viewer asks no local rights question and cannot answer one for the far side. The right is
`Capability::SEE_SCREEN`, and because that one capability covers watching and acting — a grant made
now also covers input that ships later — a machine with no capture supply must not grant it, in the
same way a machine with no file sink must not grant "put files on me".

## Two processes on one root

A self-update can leave two processes on one root, so the promise is about what is written, not
what is live. Nothing durable is lost or corrupted: the record lock and each queue's or memory's
lock keep every write whole, a pairing is never dropped, an action never runs twice, a message is
never delivered twice or lost from the queue, and the key is never replaced.

Not promised: that a live connection survives, that the machine is continuously findable, that the
two do not displace each other's beacon registration, or that both accept at once. The connection
is re-dialled by whichever process ends up running; restarting a runner is the product's decision,
not a step it must remember.

## The beacon server

`beacon/` is the server library (`mahbot-beacon`, `publish = false`) and `beacon-server/` its
process entry point (`mahbot-beacon-server`). Neither is published; the owner runs:

```sh
cargo build -p mahbot-beacon-server
mkdir -p "$HOME/.mahbot-beacon"
target/debug/mahbot-beacon-server \
  --listen 0.0.0.0:4433 --root "$HOME/.mahbot-beacon"
```

The key is the beacon's identity and lives there as `identity.key` — the same name, format and
privacy rule as a machine's, created once and never replaced. It is printed at start as a
fingerprint — 64 lowercase hex characters, the digest of its post-quantum public key — and that
is the key the product pins. A beacon root written by the classical build is refused, so it is
re-created rather than migrated: delete it and start the server once. Keep the directory out of
the checkout: `.gitignore` covers `*.key` as a second line of defence.

The server also carries tunnels. Its state stays in memory: one map of registrations, one of tunnel
requests waiting for their peer, one of the tunnels it carries, and — beside the registry rather than
in it — the streams of the requests still waiting, which are the server's and not a fact about a
pair. The bounds on those — the consent
window, the carried and waiting caps, and the per-direction rate and quota — are `beacon/src/core.rs`'s
and `beacon/src/server.rs`'s to state, and this file does not restate their values. It never holds
the bytes it forwards: it copies one direction each way, paced, and frees a pair's slot when neither
direction is moving any more. The beacon speaks protocol version 3: an introduction push carries
the sender's 1334-byte public key beside a 2420-byte signature.

## What 0.1.0 contains

The identity and every connection are post-quantum in this release, with nothing classical
preserved. The cryptography comes from `aws-lc-rs`.

This release cuts the public seam to one machine runner and one runner per paired peer, a
breaking change: the pieces a product used to wire by hand are no longer the surface.

New on the seam: `peer::Machine`/`MachineConfig`, `MachineError`, `MachineState`, `PairedPeer`,
`peer::Peer`, `PeerState`, `Link`, `Recovery`, `BeaconConfig`, `peer::runner`, `peer::refusal`,
`peer::paths`, `peer::tools`, and `identity::{KeyFileError, Malformed}`. `Machine::open` owns the
identity, the endpoint and the layers, and prunes expired attempts and ends lapsed rights at
start-up; `Machine::peer` hands each paired peer its runner. `Machine::run` owns the beacon
registration and is the accept loop and the cadence that prunes expired attempts, expires lapsed
rights, sweeps every peer's message queue and every listed peer's action memory, and ends every
transfer that has waited out its pair; `Machine::pair` binds and issues the default when the
machine has a binding; `Machine::claim` reads the far side's claim; `Machine::network_changed`
tells the machine runner, which re-registers and restarts affected pairs; a withdrawal makes the
peer runner's keeper close the live connection and end within one keeper round after
`withdraw_trust`.

Two `MachineConfig` fields are optional, which is a source break for every config literal outside
this workspace: `binding` (`None` on a machine that hosts no assistant, which then pairs without
inventing one) and `deliveries` (`None` on a machine that takes no message, which then refuses
"write to me" at its own floor so a peer drops the message once). `Machine::claim(&peer)` is new:
`Ok(None)` until a claim arrives, and the claim itself after that, with the record's own read fault
as the only other answer. `QueueState::WaitingForBinding` is renamed `QueueState::WaitingForPair`,
because the state means no pair has a name yet: neither a binding nor a claim has arrived, which on
a machine with no binding may last for ever. `QueueState::WaitingForPair` states the one case a
message waits in. Three refusal strings follow the floor's widened meaning, because a floor refusal
is now also this machine's own configuration refusing a capability it was not given:
`Refusal::Floor` prints "the floor refused: …", `Step::Floor` prints "the floor", and
`RefusedReason::Rights` prints "the receiver refused the message".

The product's verbs are `Machine::{send, request, invoke, list_tools, offer, view, audit, claim}`,
and a peer's state is `Peer::state() -> Option<PeerState>`. The layer handles (`Messages`, `Actions`,
`Transfers`, `Views`, `Rights`, `AuditLog`) are public, but `Actions::request`,
`Messages::send`, `Transfers::send`, `Views::start` and `Rights::audit` are not:
the machine's verbs are the way in. `Machine::declare`,
`Machine::identity` and `Machine::peer_state` are gone; declared addresses arrive in
`MachineConfig.declared`, the identity is `MachineState.identity`, and `peer::paths::identity(root)`
is the one public spelling for the key file's path.

A view of a screen is new in this release: `peer::screen` with `Machine::view`,
`Machine::views`, `Want`, `View`, `Views`, `ViewState`, `ViewOutcome`, `ViewRefusal`, `Capture`,
`Available`, `Captured`, `Frames`, `Taken`, `Direction`, `Running`, `Watcher` and the bounds a
product plans around (`MAX_FRAME_BYTES`, `MIN_INTERVAL`, `MAX_INTERVAL`, `SCREEN_STALL`,
`SCREEN_SILENCE`, `SCREEN_START_BUDGET`, `MAX_SCREEN_STARTS`, `SCREEN_START_WINDOW`). It
serves `Capability::SEE_SCREEN`, which was inert before, and it adds `Act::ScreenAllowed` and
`Act::ScreenStopped` to the log's closed act set. Nothing of a picture is written to the root.

A catalogue of tools is new in this release: `peer::tools` with `Machine::list_tools` and
`Machine::invoke`, `Catalogue`, `Tool`, `Listing`, `ToolError`,
`ToolNameError`, and the bounds a product plans around (`MAX_TOOL_NAME_BYTES`,
`MAX_CATALOGUE_BYTES`, `LISTING_BUDGET`, `LISTING_WINDOW`, `MAX_LISTINGS_PER_WINDOW`). It serves
`Capability::WORK`, which now covers acting and enumerating, and it adds `ActionKind::TOOL`,
`ActionAnswer::NoSuchTool`, `Execution.tool`, `Act::ToolExecuted` and `Act::ListingRefused`. The
catalogue is declared in `MachineConfig.tools` and is not written to the root.

A receipt of a sent message is new in this release: `peer::messages` with
`Messages::receipts(&peer)`, `Receipt`, `Receipt::id` and `Receipt::recorded_at`, and
`MAX_RECEIPTS`. It lives in the queue file, so the root gains no new format and the wire still
carries no moment; `peer::messages` states what a receipt is and what its moment means.

`Refusal` replaces the layer-specific `NotPaired`, `Withdrawn` and `Closed` spellings and the two
wrong-key shapes; `Refusal::person_can_help` is the one answer to whether a person can change it.
`Refusal::Untrusted` is only the audit log's frozen code 2 read back, not a live decision.
`Fingerprint` is the one name the product names a peer with — the SHA-256 digest of the peer's
public key as 64 lowercase hex characters — and `PeerId`, `PublicKey` and the private half are
internal.

`Transport` is still `pub` because `MachineConfig` carries it, but `Transport::endpoint` is not:
the endpoint is the machine's. Every layer constructor is crate-internal, and the published surface
has no `*_for_rig` constructor; `identity::keyfile` is crate-internal, so `keyfile::file_in` is too,
and `peer::paths::identity(root)` is the one public spelling for the key file's path. `Identity`,
`PeerId`, the record store and the ceremony's state machine are not reachable from the published
crate. `internals` is the non-default feature the workspace's own unshipped crates and rig enable,
not part of a default build and not a product surface.

The two runners answer what a product needs to show. `Peer::run` returns `Option<Refusal>`: `None`
is nothing to report about the peer — the machine was dropped, or this runner was already running
— and `Some(reason)` is the decision that ended it. `Peer::state` returns `Option<PeerState>`,
`None` once the machine is gone.

The states carry four fault slots in one vocabulary: `PairedPeer::trouble` is why one peer's record
could not be read, `MachineState.trouble` is what the machine's own start-up work or cadence could
not do, `MachineState.unread` is what the state read itself could not do, and `PeerState.trouble`
is what this machine could not read or find for that peer. Each may be `Refusal::Momentary` (a
fault the runner retries) or a decision, and each is `None` when its own work succeeded.
`Recovery::Idle` says nothing is dialling: the runner has not been started, a runner the product
started was cancelled, or a stop's cause a person has since removed; `Recovery::Stopped { cause }`
is a stop that still holds.

A file sink is new in this release: `peer::transfer::Directory`, with `Unfinished`, `SinkError`,
`UNFINISHED_DIR` and `MAX_PUBLISHED_NAMES`, receives offered files into one directory the product
names. `Sink` gained a required `ended`, and `Held` gained `taken`, so both are source breaks in
this unpublished crate; `TransferOutcome`, `Settled`, `TransferFailure::TooLarge`,
`TransferError::TooLarge` and `MAX_TRANSFER_BYTES` are new, and a machine's cadence now ends a
transfer that waited out its pair. The old boundary — the product decides where a file lands —
is now: the product names the directory and chooses what happens to an unfinished file, and the
library writes there.

A fallback tunnel through the beacon is new in this release: `Route` (`Direct` and `Beacon`) with
`PeerState.route`, `TunnelReason` with `Refusal::Tunnel` and `Refusal::TunnelLost`, the beacon's
`Request::Tunnel`/`Response::Tunneled` at `PROTOCOL_VERSION` 3, and `DIAL_BUDGET` grown by the
tunnel stage's own bound. The `tunnel` module, its budgets and its socket are crate-internal; the
rig reaches them through `internals`. The beacon's server half gains the waiting requests, the
carried tunnels and the per-direction rate and quota that go with them.

## Building and testing

The crate declares 1.99.1 as its minimum Rust version (`rust-version` in its manifest). This
repository pins the same compiler in `rust-toolchain.toml` for every build in this checkout.
The workspace is the published library, the harness, the beacon library, the beacon server's binary
and a Windows type-check crate. The workspace gates are:

```sh
cargo test
cargo test -p mahbot-peers-harness --test summary -- --ignored   # the slow run: the only verdict for what it alone witnesses
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace
cargo package --offline -p mahbot-peers   # needs a committed tree
cargo build -p mahbot-beacon-server
```

`cargo test` is the standard run: at the workspace root, on a warm build, with nothing else
running, it finishes in well under two minutes. It holds every recorded case that answers in a
moment and runs them in parallel. Every case is bounded — the runner abandons one that never
answers, at the bound `harness/src/inventory.rs` sets, and fails the run with that case's name —
so a case that gets stuck costs a bound and a message rather than the whole round. A case that
costs more than that per-case budget is named the same way.

A case whose cost is work at the size of what it proves — a screen driven through its lifecycle,
a log filled to its cap and the room kept for a person, a hundred mebibytes moved or a resume
counted, minutes of virtual time walked through the keeper, the dial and the ceremony — is not in
the standard run. It is still recorded in the inventory and still witnessed; it belongs to the
slow run, which is started on purpose:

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
--workspace` compile and document the rig's view, not a consumer's. Run the consumer-view gate by
hand alongside them:

```sh
cargo check -p mahbot-peers
cargo clippy -p mahbot-peers --lib -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps -p mahbot-peers
```

These see the default feature set only; a consumer build must not enable `internals`.

`windows-check` type-checks and lints the Windows reader for both Windows targets on a host that
is not Windows. The standard run needs no external host and no service. A case never waits for wall
time to pass: the rig's time is a value a case moves, and the only real time the harness spends is
the runner's bound on a case that does not answer. The run keeps no process-global state, so it
runs in parallel.

## Dependencies

`quinn` 0.11 over `rustls` 0.23 with the `aws-lc-rs` provider, the one rustls ships that has both
the hybrid X25519MLKEM768 exchange and the ML-DSA signature scheme. It compiles C for its target;
the documented Windows gate is a crate with no dependency on the library, so a cross-target check
of the crypto is not one of the gates. `quinn`'s `AsyncUdpSocket` and
`Runtime` appear in `MachineConfig`, so a consumer must depend on the same `quinn` 0.11 line
rather than its own copy. No runtime feature is enabled on `quinn` in the library, the harness or
the beacon library: the library is handed a runtime and a socket by its caller, so it adds no
executor, socket or timer driver to a consumer's graph. Only the beacon server's binary enables
`quinn/runtime-tokio`. (`quinn` still depends on `tokio` for synchronization; what is absent is
the runtime.) Three dependencies are the private files': `tempfile`, `libc` on unix and
`windows-sys` on Windows, and the identity's scheme, the digests that name a machine and the
randomness a key, a nonce and a message id come from are all `aws-lc-rs`, so one C crypto library
is in a consumer's graph. The tunnel adds no dependency: it is the same `quinn` endpoint running
over a stream the beacon paired, on the same `quinn`/`rustls` line.

## How this repository proves itself

Every capability is a recorded case or a declared unproducible with its reason and procedure, and
every row of the internal dial outcome table is a recorded case or a declared gap. The inventory
pairs every capability with its case and every case with its capability; how many there are is what
`harness/tests/summary.rs` counts, and the ceilings it pins are where growth is a decision about the
run's cost. `harness/` is that rig, and is never published. `harness/src/witnesses/seam.rs` is product-only: the file itself
never names `mahbot_peers::internals`, and the inventory refuses that file if its text names the
mechanism as code — `seam_rig.rs` is where states a consumer cannot arrange are driven. The rig's
shared fixtures — its machine handle, beacon and record helpers — are built on that mechanism, so
every case reaches closed items through them, the seam file included; the rule is one fact about
that one file rather than a mark per case, because a mark would be `Rig` for almost every case and
prove nothing. What proves the closure instead is the consumer-view gate: `cargo check`, `cargo
clippy` and `cargo doc` for `mahbot-peers` alone, with `internals` off, which is the build the
published crate has. The check also refuses a procedure that names a non-public item, so an
operator's steps stay things a consumer can call.

Nothing here was measured on a real network: the suite opens no socket and starts no process, so
the topology, the translation model and the dial order are simulated and what a real router does
is not observed. The two-host procedure is `library.peer.connect.real_network` in
`harness/src/inventory.rs`: two hosts behind different home routers, one root each, a reachable
beacon, a six-symbol pairing, one dial and a keeper left running. On a direct pair, `ss -u` on each
host shows a UDP flow to the other host's address — beside the flow to the beacon that keeps the
registration alive — and the record then holds the punched address. A tunnelled pair shows no flow
between the two hosts at all: each side's only flow is to the beacon, which forwards the pair's own
connection, `PeerState.route` reads `Some(Route::Beacon)`, and the record learns no address from it.
Because the tunnel is the last stage of a dial, a pair that can meet directly never uses it; a pair
that cannot shows the tunnel instead.
