# mahbot-peers

The peer layer between mahbot instances: machines connect directly when they can and, when they
cannot, through the beacon, which forwards their own end-to-end encrypted connection and cannot read
it. The beacon knows a machine only by one-way handles that ratchet with time and derive from a secret,
never seeing a fingerprint, a key or a pairing flight: each pair has its own secret derived at
pairing, pairing goes by a one-time invitation that carries its own secret, a registration carries
key material sealed under the secret, every pairing flight and coordination payload is sealed
end-to-end to its recipient, and a tunnel is paired by two mutual handle requests.
They remember each other by key. This crate is the network half — keys, addresses, byte counts,
the durable records behind a host-supplied storage interface, the JSON message documents one
machine builds for another from product-supplied fields (with their attachments), the actions one
asks another to run, named folder operations over product-supplied folders, and raw byte streams.
The product knows people, accounts, rights, its own message rows and what a message's text,
metadata and attachments mean, what an action runs and which directory receives a file.

The seam is `mahbot_peers::peer`. `mahbot_peers::identity` and `mahbot_peers::peer` are the public
modules, and no public submodules remain; every other module is private, the beacon's included.
Every public name has exactly one public path — there are no root re-exports — so `Storage`,
`StorageError`, `StorageFinding`, `StorageGuard`, `FileStorage`, `FileStorageError`, `DirectoryError`,
`MAX_RECORD_VALUE_BYTES`, `Transport`, `TransportError`, `AsyncUdpSocket`, `Runtime` and `TlsError`
are `peer`'s.

## The seam

`Machine::open(MachineConfig) -> Result<Arc<Machine>, MachineError>` builds everything.
`MachineConfig::new(storage, socket, runtime, moment, floor)` takes the five supplies a machine
cannot run without — the `peer::Storage` its durable records live in, the `peer::AsyncUdpSocket`
and `peer::Runtime` the endpoint runs over, the `Moment` every layer records from and the host's
`Floor` — and a named method adds each supply the product may add: `.beacon`, `.deliveries`,
`.outcomes`, `.provider`, `.executor`, `.listings`, `.folder(name, folder)`, `.fetch_sink(name,
sink)`, `.streams`, `.rights(config)`, `.declared`, `.limits`, `.transport`, `.attachments(path)`
and `.binding`.
Folders and fetch destinations are fixed at open, each under a short printable ASCII label unique
per machine, at most 1024 of each; a duplicate name or more than the ceiling is a
`MachineError::Folders` the open call refuses. The fields are private, so a field added later breaks
nobody and no host can forget a mandatory supply; an absent method means the default, and
`BeaconConfig`, `Limits`, `Transport` and `RightsConfig` are built the same way with named methods.
The storage is the host's choice: `FileStorage::open(root)` or
`FileStorage::open_with_temp_dir(root, temp_dir)` is the library's file-backed implementation and
keeps the root's ownership and permission checks, temporary staging and sweep, its root lock and
old-layout refusal inside it, while a product-backed `Storage` keeps the records in its own
database and owns its own backup, repair and durability.

The `Storage` trait is synchronous and shared (`Send + Sync`): `read(key) -> Result<Option<Vec<u8>>, StorageError>`,
`write(key, value)`, `delete(key)` (durable and idempotent), `list(prefix)`, a default
`exclusive()` returning a `StorageGuard`, and a default `findings()` for non-fatal findings. A write
is atomic for its record and returns only once the value is durable; the library never trusts an
unconfirmed write, and no cross-record transaction is promised. The storage handed to the library
holds only the library's records: a product keeps its other data in its own tables and never
exposes it through this trait.

`list(prefix)` returns the complete set of keys present in the store under that prefix, with no
ordering and no paging. Normally those are only the keys the library wrote, but keys it did not
write — leftovers, damaged records, unknown keys — may be present in the store; they are returned
too and reported as unknown-key trouble. A machine state read lists the whole store (empty prefix)
and each record family on every call, and a per-peer state read lists that peer's families; record
validation is separate and reads bounded round-robin slices of the records on each round, not every
record on each state read. The record families are the identity record (once), one peer record per
pair, one message metadata record per pair, up to 1024 queued message references per pair, and 64
buckets each per pair for taken identifiers, executed actions and unknown actions — about 1218
records per pair. The number of pairs is not capped by the library, and unrecognised keys in the
store are unbounded, which is what the unknown-key trouble reports.

`exclusive()` opens the storage's exclusive section, a mutual-exclusion claim around one
store-level read-decide-write sequence (a high-level verb may run several such sequences; state
listings run outside any section). Dropping the guard ends the section; the guard is `'static`
(`StorageGuard::held` takes `Box<dyn Send + Sync>`) and may be dropped on a different thread from
the one that took it. The section excludes other acquirers of the same storage — another process on
the same root, another caller — not the library's own calls: the library performs reads, writes,
deletes and lists while the guard is alive, and those calls arrive inside the section and must not
be blocked by it. A store that hands every call to one worker thread treats them as re-entrant
calls inside the section rather than blocking that worker; calls from other library threads during
the section are the host's to serialize or reject as it sees fit, but must not deadlock. The
section is not a transaction: it carries no commit or rollback outcome, and a host must not defer
or buffer writes until the guard is dropped — each write is durable when it returns. The default
is a no-op guard (`StorageGuard::none()`), for a store that needs no cross-process exclusion; a
host storage with its own section returns `StorageGuard::held(...)`, and `FileStorage` holds its
root lock so a self-update overlap cannot interleave an operation. When a host storage supplies a
real section, a self-update overlap keeps every write whole and keeps one operation's
read-decide-write sequence from interleaving, so a pairing is not dropped, an action does not run
twice and no message is lost; one machine per root stays the documented rule. One storage belongs
to one running machine at a time; the library takes no lifetime lock over a host-supplied storage
or over a file-backed root, while it holds its own per-peer locks and the storage's exclusive
section around storage calls, and `FileStorage` keeps its root-directory ownership and permission
checks, its root lock and its temporary sweep internally.

### Threading and callbacks

The library starts no thread of its own: every task and the endpoint driver run on the `Runtime`
the host supplies. Every synchronous product callback — the clock, the storage, the message-field
provider, the delivery handler, the outcome callback, the floor, folder listings, folder, source
and sink operations, and the stream handler — runs inline on whatever thread happens to be doing
the library's work at that moment: the thread that called a public verb, a task the host's runtime
spawned, or the runtime's polling thread. Those traits are shared across threads, so a callback may
be called concurrently from several threads and must synchronize its own state. A callback must
not block the runtime that drives the machine; blocking on a worker thread of the host's own is
the documented pattern.

The `Executor::execute` and `Person::ask` callbacks return futures that the library polls on the
supplied runtime under its own deadlines (`EXECUTION_BUDGET` for an action, the attempt's remaining
time for a pairing); they must not block that runtime.

The storage and the clock are shared across threads, may be called concurrently, and are the only
product callbacks that may arrive while the library holds its own locks; `Moment::now` and storage
calls can also arrive from a path where the library is dropping its own state (a dropped pairing
flight records its outcome). A host worker serving the storage and the clock must serialize the
calls, outlive the library's teardown and never re-enter the machine. A host whose database is
async and single-threaded gives that database its own thread (or its own runtime) and lets the
callback block until that thread answers; a callback must never wait on the same single-threaded
runtime that drives the machine, because that runtime cannot make progress while the callback runs.
The other product callbacks — provider, outcomes, deliveries, floor, listings, folders, stream
handler, executor and pairing person — arrive without library locks held; the storage's exclusive
section still lets the library's own reads, writes, deletes and listings through.

A person's `Rights::forget` does not wait for a callback another thread already entered: work that
had already passed its check before the forget may finish the step it was in, including its
callback or outgoing frame, but writes nothing durable for the pair and does not disturb a pair
paired again afterwards.

Values never exceed `MAX_RECORD_VALUE_BYTES`, the 10 MiB ceiling a peer record already has
(`MAX_RECORD_BYTES`, 10 * 1024 * 1024 bytes) — the largest bound any durable record can reach. The
library's records stay smaller in practice: the identity record is about 5 KiB, a queued message
record holds only the product's reference, at most `MAX_REFERENCE_BYTES` (1024) bytes plus its
header, and the fullest taken, executed or unknown bucket is about 1.5 MiB; the wire message
document ceiling `MAX_DOCUMENT_BYTES` (about 25 MiB) is not a record bound. A write above the bound
is refused before it is written, and the library's readers treat a stored value above it as damage,
as an oversized peer record already is; a host store must accept values up to the bound and refuse
a larger one before writing it. A record value can hold the machine's identity secrets and the
product's message references, and the library does not encrypt it.

`StorageError` and `StorageFinding` carry the store's classification and a stable identity of its
own. A host builds a classified failure with `StorageError::classified(detail, retry,
person_can_help)` or one whose repeated sightings merge by a chosen identity with
`StorageError::identified(identity, detail, retry, person_can_help)` — the vocabulary is the
library's `Retry::{Now, After(wait), Later, Never}` plus `person_can_help`. A busy or locked backend
is retryable (`Retry::Now`, `Retry::After(wait)` or `Retry::Later`) and not a person's repair; a
full disk or a forbidden path is a person's repair with no automatic retry (`Retry::Never`); a
damaged host backend is a store failure the host owns, classified by the host with whatever retry
it knows and `person_can_help(false)`, because repairing the backend is not a person's repair of
durable state. `StorageFinding` has the same `classified` and `identified` builders, so a store's
non-fatal findings get the same classification and stable identity as its failures. The
unclassified constructors keep today's meaning: `StorageError::new` is retryable now and not a
person's repair, `StorageFinding::new` is never retryable and a person repairs it. A stable
identity is the host's own choice of a value that stays the same for the same backend condition
across paths and, if the host wants it to, across restarts; repeated sightings sharing an identity
merge by the library's existing rule for merged failures (the most conservative retry and the
existing person-can-help rule), and merging never crosses from a peer's trouble to machine trouble.
The classification reaches the same trouble and refusal surfaces where the library shows its own
file store's failures; `FileStorage` classifies its records-directory and record-file conditions
from the condition it met, so the same condition carries the same retry and person-can-help answer
on every surface. A record whose bytes the library cannot parse is not a store error — the
library's reader calls it damage, and a person repairs it by deleting that record, as distinct from
a damaged host backend, which is a store failure the host owns.

`Machine::run(self: &Arc<Self>)` is the accept loop and the 30-second cadence;
`Machine::peer(&Fingerprint) -> Result<Arc<Peer>, Refusal>` hands out one runner per paired peer, and
`Peer::run(self: Arc<Self>) -> impl Future<Output = Option<Refusal>> + Send` is that peer's keeper,
reading service and rights-projection pusher. Run one for each peer where `machine.peer(&peer)`
answers `Ok` — not once per entry of `machine.state().peers`, which also lists withdrawn and closed
peers whose `machine.peer` answers `Err`; show those `Refusal`s instead — and run it again after a
stop refusal whose named cause is gone: the machine answers `machine.peer` for the peer again and
`peer.state().recovery` is no longer `Stopped` (it reads `Idle` when nothing is dialling). A stop
refusal is a `Peer::run` ending on `TrustWithdrawn`, `Closed`, `NotPaired`, `RecordUnusable` or
`Nowhere`; do not restart a runner on every non-stopped projection, and a runner the product stopped
stays stopped. A live runner whose peer became untrusted or unreadable also answers `Err`, so an
`Err` does not mean the runner stopped; the same peer answers that runner again once it is trusted.
Spawn both on the runtime you supplied. The crate restarts nothing: a future you stop stays stopped.
A `Peer::run` started while another runner for the peer is still claimed waits for that runner to
finish and then runs; when its turn comes on a peer that is no longer eligible (withdrawn, closed,
unreadable), it returns that refusal. A stopping runner closes only the connection it was watching
— or, when the pair is no longer trusted or its record is unreadable, whatever connection is live
for the peer — leaving a connection a concurrent request adopted after the runner stopped watching
alone. The machine runner stays single-shot: a second concurrent `Machine::run` starts nothing.

A stop is re-evaluated when its cause is gone. A restored record, a restored trust, an address
learned for the peer or a network change can turn a stop into `Idle`; a record removed leaves the
peer unpaired (`trouble: NotPaired` and `machine.peer` answering `Err(NotPaired)`), a fact about the
pair and not a stop to wait out. A network change re-evaluates a pair stopped with nowhere to dial
and re-opens the stop only when the pair has somewhere to dial again (a beacon or a usable address
in the record); otherwise the stop stays. The crate starts no keeper and dials nothing on its own.

A person forgets a pair with `machine.rights().forget(&peer)`. The act needs only the fingerprint
and works from an open machine whether or not the pair's keeper is running. It ends that pair's
keeper with `Refusal::NotPaired`, closes the live connection and its streams with a neutral cause,
dials nothing further for it and sends the other machine no message or rights notice; the other
machine observes only the connection ending and a later approach from it is answered as from an
unknown peer. It drops the pair's queued messages, reporting each through `Outcomes` when supplied
— a record that already carries a recorded decision keeps and reports it, and the rest report
reason `forgotten` — and erases every durable record the library keeps
for that fingerprint — its peer record (label binding, rights, trust flags, claim, remembered and
disproved addresses, rendezvous ratchet and failure counters), its message metadata, queue and
taken-identifier buckets, and its action memory of executed and unknown identifiers. After a
successful return the machine holds nothing for the pair — none of those record families, no
cached peer view, recovery or connection state, pending attempt or held address fact, throttle or
attachment-retry entry, held-rights projection, trouble entry or rate window — and behaves as if
the peer had never been paired: pairing again with the same fingerprint starts fresh, while the
machine's identity, every other pair and the machine's own bookkeeping stay. Damaged records are erased by their raw bytes
without being read as records, orphan message and action records with no peer record are erased
too, and unrecognised keys that merely look peer-shaped are left in place and stay reported as
unknown-key trouble. A store failure is returned, not swallowed; the act is safe to repeat, so a
retry finishes a partial erase, and once nothing is left — including a second call after success —
it answers `RightsError::Refused(Refusal::NotPaired)`; a fingerprint the machine holds nothing for at
all still advances its generation (so any step already in flight for that fingerprint is refused)
and answers that same refusal. Once the act bumps the pair's generation,
every later step of the library for that fingerprint — a new operation, keeper round, dial, wait,
invitation or opening, address fact, queue or action write — is refused; work that had already
passed its check before the bump may finish the step it was in, including a product callback or
outgoing frame, but writes nothing durable for the pair and does not disturb a pair paired again
afterwards; work for other peers is not blocked. The act does not wait for callbacks already
entered and does not block on host work. A forget is not a rights change: no projection push is
sent, and delivered attachment files and temporary files left in the attachments folder remain the
product's cleanup. The act emits `forgotten` at `INFO`.

`PeerId` is the fingerprint under its internal spelling, left in durable record keys and inside the
sealed introduction's signed transcript, never on the beacon wire; name a peer with `Fingerprint`
and only with it. What the crate closes is reached by the rig, the beacon and its server through the
non-default `internals` feature, which a consumer build must never enable.

The verbs are `Machine::{send, request, stream, list_folders, list_folder, read_file, write_file,
replace_file, delete_file, rename_file, fetch, claim, identity, state, network_changed}` and, on
`machine.rights()`, the person's acts `grant`, `withdraw`, `withdraw_trust`, `restore_trust`,
`clear_attempt_lock`, `bind` and `forget`. `machine.invitation()` shows the machine's one-time invitation
while waiting to pair — the same one until it is consumed or expires — and
`machine.pair(opening, person)` runs the ceremony with `Opening::Initiate(invitation)` or
`Opening::Respond(invitation)`; it needs the runner running, because a ceremony rides the machine's
beacon registration. `machine.state()` and
`peer.state()` give the two state projections the product reads; the stateful layer handles are
public, but the machine runner is the only way in. Each damaged record is reported as its own
trouble naming its record key, and each host-store failure reaches the same surface: peer-owned
damage and store failures appear in that peer's own `trouble` (`PairedPeer.trouble` or
`PeerState.trouble`), while faults with no peer — an unrecognised record key (including a
malformed peer-record name), a `StorageFinding` from the storage's `findings()`, a store failure
naming no peer, or a root listing failure — appear in `MachineState.trouble`. `MachineState.unread`
reports a peer-family listing failure, the failure to list the peer records; with the file-backed
store an unreadable records directory is the same source failure for the root and peer-family
listings, so it is reported once on `unread` rather than in `trouble`. The repair of a
damaged record is deleting that record; one failure appears once, on its own surface.

`peer.state()` also carries `held_rights`: the rights the peer granted to this machine as the peer
last reported them. The projection belongs to the live connection — it is exchanged when the
connection is established beside the binding fact, pushed as the complete current projection only
when the granted set changes (a right granted or withdrawn, a term renewed, widened, shortened or
ended, a rebind, a restored or withdrawn trust) and never as a live term's remaining wait counts
down, and cleared when the connection ends — so a restarted machine starts empty and its next
connection brings the current state. Each entry names the granting pair's label, the right's name,
whether it stands live, withdrawn or ended, and for a live term the remaining wait the granting
machine measured, counted down on this machine's clock (a relative wait, not an instant).
Never-granted rights are not listed, a stored right whose name the granting product no longer
declares or that no supplied operation there needs is not reported as held, gone rights carry no
wait, and only the connection's pair appears. The projection is informational only: the granting
machine still checks every request against its own record, so a stale, missing or raced projection
grants nothing, and the library never pre-refuses a request on it. It lives in memory only, adds
no event and no durable format, and it is pushed as a `mahbot-peer-rights` frame on the pair's
connection. The exchange carries this projection beside the binding fact, and an exchange this
build cannot read is not adopted.

The product supplies each folder it exposes (`.folder(name, folder)`) and each named destination
fetched files land in (`.fetch_sink(name, sink)`); one implementation per name, and the library
never passes a folder name into an implementation. The library ships no folder or sink of its own
and performs no filesystem access for folders; the product is responsible for where received files
land, how they are published and how they are protected. The library knows nothing about
synchronisation, comparison or conflicts. File names are relative `FolderPath` values of ordinary
components, and the product's folder is the boundary that keeps symbolic links inside it. Every
folder operation names the folder it addresses; `list_folders` returns names only, under the right
the product mapped to listing the folder names, counts against the shared folder-operation start
window, and emits a folder-listing event with no folder name. An unknown folder name is refused as
`FolderError::UnknownFolder` after the right and the floor, with a refusal event naming the folder; an
unknown fetch destination is refused locally before the peer is reached.
A folder write, replace or fetch uses the shared file-move primitives (`Digest`, `Read`, `Held`,
`Stored`, `Settled`, `FileOutcome`, `MAX_FILE_BYTES`, `FILE_CHUNK`, `FILE_STALL` and `FILE_WAIT`),
keeps the one-gibibyte ceiling and the receiver's digest check, and a plain write never overwrites.
A byte stream is opened under the right the product mapped to opening a byte stream; its request
carries that right's name, the receiving product checks the name is one it declared and the pair
holds it, and after its answer frame the stream is raw bytes, keeps nothing, is bounded by QUIC's
flow control and runs at most 1024 live streams per peer per direction. Both sides count live
streams per peer per direction: the receiving side refuses above the ceiling and the opening side
refuses locally, each with `StreamError::TooManyStreams`; a stream is live until its last handle
drops, it is stopped or its connection is lost. The stream ends when its right is withdrawn. A peer
exposing neither a folder nor a byte-stream handler has no file-byte path.

## Rights

The rights are the product's. The library fixes neither their names nor their number: the product
declares the names it uses with `RightsConfig` and maps each guarded operation to one of them, and
hands the configuration to `.rights(config)`. A right's name is a `RightName`: a bounded printable
ASCII label of at most `MAX_RIGHT_NAME_BYTES` (64) bytes; a product declares at most `MAX_RIGHTS`
(64) names, the backstop ceiling that fits the wire. `RightsConfig` refuses a duplicate name, a
count over the ceiling and an operation mapped to a name it did not declare, and `Machine::open`
returns that `RightsConfigError` before creating anything. With no configuration no name is
declared and no operation is mapped, so every guarded operation is refused.

The guarded operations are `Operation::ReceiveMessage`, `ReceiveAttachments`, `RunAction`,
`ListFolderNames`, `ListFolder`, `ReadFile`, `FetchFile`, `WriteFile`, `ReplaceFile`, `DeleteFile`,
`RenameFile` and `OpenStream`. The library's own supplies decide which of them a machine can carry
out at all — deliveries for receiving a message, an attachments folder for receiving a message's
attachments, an executor for an action, folders for the folder operations, a stream handler for a
stream — and that supply check is per operation and comes before the right: an unsupplied operation
is `Refusal::NotSupplied { operation }`. An operation whose supply exists but which the product did
not map is `Refusal::Unmapped { operation }`, never left open. A name the product did not declare is
refused as `Refusal::UnknownRight { right }` or `RightsError::UnknownRight { right }` wherever it
appears — in a grant, in a withdraw, or in a byte stream's request. A stored right whose name the
product no longer declares unlocks nothing: it is still shown by `rights()` as the record holds it,
but it is not live and is not projected as held. A declared right that no supplied operation needs
is likewise not live and not projected as held, and granting it is refused as
`RightsError::NotSupplied { right }`.

A right belongs to a pair — the peer together with its label — so moving to another label inherits
nothing. A person grants it, withdraws it and sets a term through `machine.rights()`; a person's
grant records the person's name as its issuer. Trust can be withdrawn and restored; restoring trust
grants nothing by itself. A person's `forget(peer)` ends the pair instead of changing a right: it
erases the peer's record, queue and action memory, ends its keeper and closes its connection without
a wire message or a rights push, and keeps the identity and every other pair; a second call answers
`RightsError::Refused(Refusal::NotPaired)`. Every request is decided in one order: authenticate,
supply, right, floor, recheck. The floor is the host's policy, asked with the pair and the right's name, and can only
narrow what a right already gives. A live byte stream re-reads its right and ends when the right is
withdrawn, ended, rebound or the pair is gone.

Nothing is granted automatically. Pairing, binding, a claim arriving for an already-paired peer and
restoring trust all grant no right, and the pairing confirmation speaks of no grant. A product that
wants a default applies it itself by granting after pairing. `Machine::stream(peer)` opens a byte
stream under the product's `OpenStream` mapping and sends that right's name in the request; the
receiving product checks the name is one it declared and that the pair holds that right.

## Messages

The product keeps its own message rows. A message is queued by an opaque reference the product
chooses — UTF-8 text of at most `MAX_REFERENCE_BYTES` (1024) bytes that the library never
interprets — and the library reads the message's fields from the product's `MessageProvider` only
when the message is about to be offered, and again on every attempt; no message text, attachment
path or metadata is kept in the durable queue. `Machine::send(peer, reference)` reads the peer's
record first and refuses a peer with no paired record, an untrusted or a closed peer as
`MessageError::Refused`; it
refuses an over-long reference as `MessageError::Reference`, a machine with no configured provider
as `MessageError::NoProvider`, and a queue already holding `MAX_QUEUE` (1024) messages as
`MessageError::Full`. The library mints the message's 128-bit wire id as a version-four UUID at
enqueue and returns an `Envelope` (`id: EnvelopeId`, `count`, `composed_at`): `count` is one for
the first message to that peer and one more for each after it, persisted so a dropped message
never reuses its count, and `composed_at` is the moment it was queued. `Envelope::id()` is the
16-byte form the receiver deduplicates on; `Envelope::wire_id()` (or `EnvelopeId::uuid_text()`)
is the standard lowercase hyphenated UUID text the document carries, while `EnvelopeId`'s
`Display`/`Debug` keeps the 32-hex spelling the tracing events' `message_id` carries. An outcome's
`id` is the same `EnvelopeId`, so `id.uuid_text()` names the envelope's wire spelling.

`MessageProvider::fields(&self, reference: &str) -> Option<MessageFields>` answers the fields as
the product's row holds them now, or `None` when the product can no longer fill that reference
(the message is then dropped with reason `unfillable`). `MessageFields` holds `text: String`, the
absolute `attachments: Vec<PathBuf>` in the order the receiver gets them, and an optional
`metadata: Option<String>` — one JSON object (any keys and nesting; surrounding whitespace is
allowed), carried byte-for-byte and never interpreted or changed by the library, including on
delivery. The provider runs inline with no library lock held and must not block the runtime driving
the machine (blocking on the host's own worker thread is fine); it may be called concurrently from
several threads and must synchronize its own state, and it is called again on every
attempt, so the fields it returns may change between attempts. A structural fault of the fields is
a permanent drop with reason `invalid`: `text` and `metadata` together over `MAX_BODY_BYTES` (4
MiB) before JSON encoding, `metadata` not one JSON object, an attachment path that is not absolute
or not UTF-8, an attachment file name that is not one ordinary `FolderPath` component of at most
255 bytes, attachment metadata over `MAX_ATTACHMENT_METADATA_BYTES` (1 MiB), or attachment sizes
totalling over `MAX_FILE_BYTES` (1 GiB, counting a path named more than once once per entry). A
structural fault is reported as `invalid` even when an attached file is also missing. A missing,
unreadable, non-ordinary or symbolic-linked file, a file whose size changed, and every
receiver-side attachment failure are attachment failures, retried as described below, not invalid
fields.

The library builds the message's JSON document only for the wire, from the fields the provider
returned, in one fixed layout:

- `id` — the wire id as standard hyphenated UUID text, written lowercase; it must name the
  envelope's identifier, and a mismatch makes the frame unreadable (the receiver accepts either
  hex case in it).
- `text` — the message text as a JSON string; always present, may be empty. On delivery every
  occurrence of an attached sender path inside it is rewritten to that attachment's delivered
  absolute path.
- `attachments` — present only when the message has attachments: an array of
  `{"path": ..., "name": ..., "size": ...}` objects in the provider's order, naming each file's
  absolute sender path, its ordinary file name and its size in bytes at the moment the message was
  offered. An empty array is not this format; absent means no attachments.
- `metadata` — present only when the provider supplied one: its JSON object text embedded
  byte-for-byte at the end of the document, never reformatted, reordered or interpreted.

The keys appear in that order, with no other members and no whitespace around the fixed fields;
the metadata object keeps its own bytes exactly. The receiver accepts only that one canonical
layout this build writes; a document in another layout, with duplicate or unknown members, a
non-UUID id, an attachment path that is not absolute on either platform this crate runs on, an
attachment name that is not an ordinary `FolderPath` component, or text and metadata together over
`MAX_BODY_BYTES` is unreadable and refused as such. There is no compatibility with the former
layout: old and new builds do not exchange messages, and an old queued record is not read.

The sizes are:

- `text` and `metadata` together are at most `MAX_BODY_BYTES` (4 MiB) as the provider hands them
  over, before the document is encoded as JSON.
- the `attachments` array is bounded separately at `MAX_ATTACHMENT_METADATA_BYTES` (1 MiB).
- the document as it travels may exceed 4 MiB: JSON escaping expands text up to six times (quotes,
  backslashes, control characters), plus the id, the attachment metadata and the braces —
  `MAX_DOCUMENT_BYTES` is about 25 MiB (`6 * MAX_BODY_BYTES + MAX_ATTACHMENT_METADATA_BYTES +
  256`). The wire ceiling (`MAX_MESSAGE_BYTES`) and the place one message takes in the 32 MiB
  in-flight ceiling are sized to fit that; one maximum-size document still fits in
  `MAX_IN_FLIGHT_BYTES`. A peer's queue is bounded by its `MAX_QUEUE` count cap and the reference
  bound, not by a derived file ceiling. Attachment bytes travel as a stream and are not charged to
  the in-flight ceiling.
- after the receiver rewrites paths, the delivered document must still fit within
  `MAX_DOCUMENT_BYTES`; a message whose rewritten document would not is answered unreadable — the
  sender records the `unreadable` outcome and drops the message, and the receiver removes the
  files this attempt published for it and its hidden partials, leaving any reused earlier copy.

The product names attached files by their absolute local paths when the provider supplies the
fields; a relative path is a structural `invalid`, and a document whose attachment path is not
absolute is not one this build reads. An attachment's name must be one ordinary `FolderPath`
component: not empty, not `.` or `..`, no separator, no reserved character (`\`, `:`, `<`, `>`,
`"`, `|`, `?`, `*`), no trailing dot or space, no control, line-breaking or bidi-reordering
character, and at most 255 bytes; anything else is an `invalid` provider field or, in a received
document, unreadable. The sender checks each attached file on the sender's disk when the message
is offered: it must be an existing ordinary file of the size the document records, and their total
at most `MAX_FILE_BYTES` (1 GiB), counting a path named more than once once per entry. There is no
separate ceiling on the number of files; an empty list is no attachments. A message with
attachments still waits in the queue and is delivered when the pair is connected: the files are
read from the sender's disk at the moment of delivery, and their bytes are hashed for the delivery
digests only after the receiver asks for them.

An attachment failure — on the sender's side a missing, unreadable, non-ordinary or
symbolic-linked file, a file whose size changed, or a delivery-time overflow of the 1 GiB total;
on the receiver's side a write fault, a digest mismatch that cannot be resolved, a publish failure
or a size ceiling — does not deliver the message, does not lose it, and does not stall the queue.
The sender tells its product once per message and failing file with a `message_refused` event
carrying reason `attachment` and `file` naming the sender's file path (not on every retry), and
retries the same message boundedly: `ATTACHMENT_RETRIES` (5) retries after the first failure, with
waits of `ATTACHMENT_RETRY_FIRST` (5 s) multiplied by `ATTACHMENT_RETRY_GROWTH` (2) after each
further failure, capped at `ATTACHMENT_RETRY_MAX` (60 s) — 5, 10, 20, 40 and 60 seconds; a sixth
consecutive failure drops the message with outcome reason `attachment` and a `message_dropped`
event with that reason. The retry count is in memory only, so a restart begins the bounded retries
afresh. The failing message holds the head of its peer's queue through its wait, so nothing behind
it is offered first and per-pair count order holds; a message dropped after its retries is the
reported gap when the next one arrives. A message that is merely waiting — the peer offline, a
reconnect, beacon throttling, the in-flight budget — holds the head without counting a retry, and
so does a refusal a retry may pass.

On the receiving machine the files land in one attachments folder configured with
`.attachments(path)` when the machine opens; the library never creates that folder, resolves it
once and judges it like the storage root, and never puts a path from the peer into a file name. A
file keeps its original name; when that name is already taken in the folder, a suffix is added
(for example `photo-1.jpg`), and a name the crate reserves for its own unfinished files
(`.mahbot-attachment-<64 hex>.<suffix>`, compared ignoring ASCII case so a case-insensitive folder
cannot alias one) is renamed past that prefix. A verified file is published into the folder as a
private copy through a temporary file, never replacing an existing name: the copy's length and
digest are re-checked before it is published, and the copy is published by a no-replace rename
where the filesystem supports one, or by a hard link and unlink of the copy otherwise. An existing
file is never adopted by content, while a publish retried after a crash recognises its own earlier
copy by its recorded original name, file identity when one was recorded, size and digest and
reuses it instead of adding a suffix. A machine with no attachments folder configured refuses
messages that carry attachments, and the sender records the `not-supplied` outcome and emits
`message_refused` with that reason (it supplies no `Operation::ReceiveAttachments`); a receiver
that does not hold the attachments right or does not map `Operation::ReceiveAttachments` to a
declared right refuses the message like any ungranted request, with the sender's outcome and event
reason `rights`; an id the receiver already took is answered taken before that admission. A
message with attachments needs both the message operation and the attachments operation, while a
message without attachments needs only the message operation. In the delivered `Delivery` every
attachment's `path` — and every occurrence inside `text` — is the receiving machine's absolute
path in the attachments folder, and each `DeliveredAttachment` carries the sender's `name`, the
`published` name the file actually got in that folder (the original, plus the suffix when it
collided), its `size`, its SHA-256 `digest` and that absolute `path`. A document naming the same
sender path twice delivers one file, its bytes travel once, and both attachment entries share the
one published file. Attachment bytes travel on the message's stream after a plan of digests and
sizes and a resume exchange of offsets; the receiver keeps an unfinished file and the digest state
it belongs to in the attachments folder, so a connection dropped mid-attachment resumes from where
it stopped even if the receiving machine restarted, and a partial is verified by its digest so a
file that changed between attempts is not spliced onto the old partial. A copy an earlier attempt
already published is reused only after its recorded file identity, size and digest are checked
against the copy; a copy changed in place is not reused. The 1 GiB total is checked again when the
files are read for delivery. The library hashes attachment files for these digests; folder
operations still hash nothing and rely on the product's reported digest.

The unfinished files are named `.mahbot-attachment-<key>.partial` and
`.mahbot-attachment-<key>.state`, where `<key>` is the SHA-256 of the domain label
`mahbot-attachment-partial`, the sender's fingerprint, the message's 16-byte identifier and the
attachment's index; a publish copies through `.mahbot-attachment-<key>.copy` and records the magic
`mahbot-attachment-published`, the version `1`, the original and destination names, the copy's file
identity (or `-` when the platform names none) and the digest it was verified against in
`.mahbot-attachment-<key>.published`, one field per line. The state file holds the magic
`mahbot-attachment-state`, a version byte and the 32-byte digest. A state file that is unreadable,
of another version or naming another digest is not resumed from: the partial starts over from zero
and the state is rewritten. If the receiving product takes a message but the receiving queue
cannot be written, the files this attempt published stay with the product and the partials are
removed; if the product took nothing, only the files this attempt published are removed (a copy
reused from an earlier attempt stays) and the verified partials stay so the next offer resumes
from their end. An offer and its answer are bounded by `MESSAGE_BUDGET` (750 s, about thirty-four
KiB/s for a maximum-size document) on both sides, with each attachment additionally bounded by
`FILE_WAIT` and `FILE_STALL`; an offer the in-flight budget cannot hold is answered `Throttled`
with `BUDGET_RETRY` (at least `MIN_THROTTLE_WAIT`), and a peer's offer window admits at most 1024
offers a minute (`MAX_OFFERS_PER_WINDOW` per `MESSAGE_WINDOW`).

`Deliveries::deliver` receives the message's typed fields in a `Delivery`: `sender` (the
transport's attested peer), `envelope`, `text` with every attachment path already rewritten for
this machine, `attachments: Vec<DeliveredAttachment>` in the sender's order, `metadata` exactly as
the sender supplied it when present, and `gap` (how the sender's count moved before this message
when it did not move by one: `Gap::Missing { count }` naming that many missing messages, or
`Gap::Rewound` when the count did not move forward). Each `DeliveredAttachment` holds the sender's
`name`, the `published` name it got in the attachments folder, its `size`, its SHA-256 `digest` and
its absolute `path`; the product parses and interprets `text` and `metadata` itself, and the
library never does. Its answer is `Acceptance::Taken` or `Acceptance::Refused`; there is no "not
now" answer. `Refused` makes the sender record a `Product` outcome — reported through `Outcomes`
when configured and a `message_refused` event with reason `product` — drop the message at once and
never offer it again. The receiving library removes the files this attempt published for that
message (checking each file's identity and size first) and its hidden partials, leaving any copy
reused from an earlier attempt because it may already belong to the product. Once the sender has
that refusal answer the message is not offered again, so its attachments are not re-transferred;
if the answer itself is lost with a dropped connection the message is offered again, as
at-least-once delivery allows. The files of a message the product took belong to the product; a
message the sender dropped from its queue before the receiver took it can leave the receiver's
hidden `.mahbot-attachment-*` partial, state, copy and publish-marker files and any published copy
in the attachments folder, and cleaning those leftovers is the product's folder cleanup.

One queued message is one record under `message/<peer>/q/<count>-<composed>-<queued>-<id>`: its
key carries the envelope's count, composed and queued moments and 16-byte identifier in the
ordered-base64 fields that make key order the count order, and its value is the magic
`mahbot-peer-queued`, the version placeholder byte (written 1, never read), a state byte (0
pending, 1 refused, 2 dropped), a reason byte (0 while pending, otherwise the outcome reason's
code: 1 `product`, 2 `rights`, 3 `not-supplied`, 4 `floor`, 5 `unreadable`, 6 `trust_withdrawn`,
7 `unfillable`, 8 `invalid`, 9 `attachment`) and the product's reference as UTF-8 text. No document
and no fields are stored in the queue. A `Forgotten` outcome is in-process only and has no queue
code: forgetting the pair reports it from the erased queue and never writes it to a record. A
queued value that is not a valid queued record — for
instance one written by an older build — is a damaged record, like any record this build cannot
read as its own; its repair is deleting that record, and nothing in it is offered. Queue occupancy
is key-only: a damaged queued record still occupies its queue slot, counts toward `MAX_QUEUE` and
appears in `pending` and `waiting` until it is deleted or dropped by its identifier, so
`QueueState::Empty` means no queue record is held; the head skips the damaged record without
rewriting it, losing only that message. A damaged metadata record refuses enqueuing and taking for
that peer naming its key, while offering an already-queued message and dropping or pruning the
queue still work; a damaged taken-identifier record blocks taking for that peer naming its key and
no identifier is pretended remembered, while offering and queue drops still work. A take is
recorded before the receiver answers it taken, and the sender deletes its queued record only when
that answer arrives; a crash between the two leaves the message queued and the next offer is
answered already-taken. There is no cross-record transaction: the take record and the sender's
delete are separate writes.

Every terminal outcome of a queued message is recorded durably on its queue record first (state
and reason), then reported — through `Outcomes::outcome(MessageOutcome { peer, id, reference,
reason })` (its `id` is the envelope's `EnvelopeId`, and `id.uuid_text()` is its wire spelling)
when the product supplied a callback, and always through the matching tracing event
(`message_refused` for a refusal, `message_dropped` for a drop) — and then the record is removed.
Forgetting a pair is the one exception: the queue is being erased, so each still-queued message is
reported with the decision its record already carried when it had one, otherwise with `Forgotten`,
and a `message_dropped` event with that reason without writing a new decision record; a crash or a
retry after a partial erase may report the same drop again, and a damaged queued record whose
reference cannot be read emits only the event. The outcome callback runs
inline with no library lock held and must not block the runtime driving
the machine (blocking on the host's own worker thread is fine); it may be called concurrently from
several threads and must synchronize its own state. A panic in it stops the service leaving the
record decided, while a panic in the provider or the delivery handler stops it leaving the message
queued. A crash after the decision is recorded and before the
record is removed reports the same outcome again after restart and never offers or retries the
message. `MessageOutcomeReason` is the shared vocabulary: `kind()` (`MessageOutcomeKind`) is `Refused` for
`Product`, `Rights`, `NotSupplied`, `Floor` and `Unreadable` and `Dropped` for `TrustWithdrawn`,
`Unfillable`, `Invalid`, `Attachment` and `Forgotten`; `person_can_help()` is false only for
`Product` and `Unreadable`; `retry()` is always `Never`. There is no outcome for a message the
receiver took: the product reads
its own queue state and its `Deliveries` takes. A permanent refusal, an unfillable reference,
invalid fields and exhausted attachment retries each conclude the message so the queue moves on; a
refusal a retry may pass keeps the message queued and, when it names a wait, throttles the peer for
a wait clamped to at least `MIN_THROTTLE_WAIT` and at most the message window.

`machine.messages()` gives the `Messages` handle: `pending(peer)` lists every queued envelope in
count order (damaged records included), `waiting(peer)` lists each envelope with how long it has
waited on this machine's clock, `state(peer)` answers `QueueState` (`Empty`, `WaitingForPair`,
`Untrusted`, `Throttled { retry_after }` carrying the longest of the offer throttle and a failed
attachment's retry wait, or `Ready`), `drop_message(peer, id)` drops one queued message by its
identifier (an identifier that is not queued succeeds and does nothing), `prune(peer, older_than)`
drops the peer's queued messages that have waited longer than that relative age and answers how
many, and `sweep()` drops a withdrawn peer's queued messages with reason `TrustWithdrawn` and ages
out taken identifiers. The machine's 30-second cadence runs the same sweep. Neither product drop
verb is gated by trust, so a withdrawn peer's queue can still be dropped or pruned, and an offer
already in flight may still be taken by the far side; those two drop the record without reporting
an outcome. The library never drops a queued message by age on its own: a queued message's lifetime
is the product's. The queue is bounded only by `MAX_QUEUE` and the reference bound, so a product
that never prunes eventually gets `MessageError::Full` for a full queue. Withdrawing trust drops
the peer's queue, records each dropped message's `TrustWithdrawn` outcome (reported through
`Outcomes` when supplied and a `message_dropped` event with reason `trust_withdrawn`); a damaged
queued record removed in that sweep emits only the event, since its reference cannot be read.
Forgetting the pair drops its queue the same way and then erases the queue, its metadata, the taken
identifiers and the peer's record: a queued record that already carries a recorded decision keeps
and reports that decision, the rest report `forgotten`, and a damaged queued record emits only the
event because its reference cannot be read.

## What the product must obey

The library reads no ambient state, apart from three documented places: `FileStorage::open` (or
`FileStorage::open_with_temp_dir`) resolves and judges the storage root and the configured temporary
directory once, `Machine::open` resolves the configured attachments folder once, and the access rule
resolves the storage root when judging it; each reads the working directory for a relative path.
What is resolved is the pathname: retargeting a symbolic link or renaming the resolved directory
needs a restart. A product-supplied `Storage` has no root path in the library; its own backup, repair
and durability are its database's operations. It writes no process-wide value, opens no socket,
starts no thread, builds no runtime, reads no clock and no environment. It emits tracing events,
which a process-global
subscriber may collect; the library itself writes nothing. Time is the machine's: it is stamped from
the `Moment` handed to `MachineConfig::new`, and a state you are handed says how long until the next
attempt rather than when it falls due. `Machine::open` is called inside that runtime too, because
the endpoint it builds spawns its driver there.

A machine's identity is an ML-DSA-44 signing key and a hybrid encryption key (X25519 and ML-KEM-768):
its public key is the one composite encoding of both, and its fingerprint — the name a person reads
and the peer id — is the SHA-256 digest of that whole encoding, so a substituted encryption key cannot
match a fingerprint. The identity record, under the storage's `identity` key, holds the signing seed,
the encryption secret and the composite public key in the fixed `mahbot-peer-identity` container
whose tag is 2. Peers seal introductions to that encryption key. A machine never met is found by a
one-time invitation alone: `machine.invitation()` shows a random secret held in memory only, with a
limited lifetime (`peer::INVITATION_LIFETIME`, five minutes) and the waiting machine's fingerprint, and
the joining machine computes the rendezvous handle from that secret; a machine keeps one waiting
invitation at a time, an invitation is consumed by one pairing attempt and discarded after pairing,
and a joining machine refuses an invitation it has already used. After pairing both machines derive
the pair's rendezvous secret from the same pairing transcript, and the invitation is discarded. The
pair's secret runs a one-way ratchet stepped by `HANDLE_EPOCH_SECS` (300 seconds), anchored at the
pairing moment: each beacon handle — peer and tunnel alike — is
`SHA-256(domain ‖ step ‖ secret ‖ fingerprint)`, so the fingerprint alone yields no handle, and the
two sides of a pair derive distinct handles. The record keeps the current chain state at its
high-water step, the previous step's handles and the previous step's blob key for the
neighbouring-step window; advancing overwrites the old state and never rewinds, so earlier handles
cannot be recomputed from the record — only the previous step's handles and blob key remain — and a
long offline catches up one hash per skipped epoch, at most ten years of steps in one advance with
the rest on later calls. A registration's key material is sealed under a key derived from the secret
(the invitation's during pairing, the pair's current step in normal work), and the opened key's
digest is checked against the expected fingerprint from the invitation or the pair record.

The identity record is read at open, and the machine mints its identity only when the storage has
no identity record and no other record, and never a second one. A damaged identity record refuses
the open (`KeyFileError::Malformed { key, reason }`) and is never replaced. If the identity record
is missing while the storage still holds any other record — a peer record, a queued message, a
taken-identifier bucket, an action-memory record or any record whose key this build does not
recognise — opening the machine is refused as `KeyFileError::StateWithoutKey { found }`, naming
what was found: restore the identity record, or clear that state to start a new machine. A storage
that cannot be listed while checking that state is `KeyFileError::Listing`. Unknown
keys count as state. For `FileStorage`, empty legacy directories, old lock files and temporary
files, and a leftover `audit.log`, `audit.lock` or `.audit.*` file from a build that kept an audit
log are inert: nothing reads or deletes them and they are not state of the machine; a leftover
`.record.` temporary of this crate's own interrupted write is swept when the storage opens, under
the root lock that guards that write. A root that still holds records of the old journal layout is
not inert: `FileStorage::open` refuses it as `FileStorageError::OldLayout { root, found }`, naming
what was found, with no migration; the repair is deleting the old records. It never invents a
label, and never executes a message, an action body or a file: an action goes to your `Executor`, a
message goes to your `Deliveries` handler as typed fields (the library builds its JSON document
only for the wire), and a folder's bytes go only to the product's `Folder` and `FolderSink`. The
library ships no folder, sink or fetch destination of its own, reads and writes no file for a
folder operation, and hashes no file for a folder operation (attachment sender files, partials and
reused copies are hashed for their delivery digests as described under Messages); the receiving
machine's product reports the digest it computed for a folder file and the library compares it with
the sender's. Where received folder files land, how
they are published and how they are protected are the product's responsibility; leftover unfinished
files from an earlier build, such as a `.unfinished` area, are the product's to clean. Received
message attachments land in the configured `.attachments` folder as described under Messages, and
the hidden `.mahbot-attachment-*` files and published copies a message the sender dropped before
the receiver took it leaves there are the product's folder cleanup too.

The library's 1024 ceilings are safety backstops, not product policy: they bound what a product that
sets no limits can make the machine do, and the product's real limits are its refusals. Per peer and
per direction the backstops are 1024 concurrent raw byte streams, 1024 queued messages
(`peer::MAX_QUEUE`), and 1024 starts a minute for streams and messages; folder-operation starts stay
32,768 a minute. The connection admits 8192 concurrent streams over a 64 MiB connection window with
an 8 MiB stream window. `.limits` is not a ceiling surface: it sets the record failure and attempt
limits only. The action layer keeps its own ceilings: one peer's at-most-once memory holds at most
`MAX_EXECUTED` (65,536) executed identifiers and `MAX_UNKNOWN` (65,536) unknown marks, in memory and
in storage, for `ACTION_MEMORY_RETENTION` (seven days) measured from the action's start; the
identifiers are split across 64 bucket records per family, each record bounded by
`MAX_RECORD_VALUE_BYTES`. A full executed memory refuses a new identifier with
`ActionAnswer::MemoryFull` rather than forgetting one, while unknown marks drop the oldest at their
cap and expired entries are trimmed whenever the memory is touched. The action window admits 4,096
actions per peer per 60-second minute, in memory only, so a burst of an active agent's actions is
not throttled while a flood is still answered `ActionAnswer::SlowDown`; every other service keeps
its own window. A peer's message queue keeps at most `MAX_TAKEN` (65,536) taken identifiers for the
seven-day taken retention (`peer::TAKEN_RETENTION`), oldest by moment then id dropped at the cap,
split across 64 bucket records per peer, and at most `MAX_QUEUE` (1024) queued message records,
one record per message holding the product's reference and its state, bounded by
`MAX_REFERENCE_BYTES` (1024 bytes) plus the fixed header, a damaged record included until it is
deleted or dropped. A metadata record per peer carries the next and last counts. The queue's
storage is bounded by those count caps and the reference bound, not by a separate file ceiling. The
library never drops a queued message by age on its own: a queued message's lifetime is the
product's, through `Messages::drop_message`, `Messages::prune` and `Messages::waiting` reached
through `machine.messages()`; withdrawing trust drops the peer's queue and records each message's
`TrustWithdrawn` outcome. The taken-identifier memory is the library's backstop for at-least-once
delivery: `peer::MAX_TAKEN` identifiers are remembered, oldest forgotten first, and
`peer::TAKEN_RETENTION` ages them out; past it the same message can be delivered again. Wire and
format bounds (4 MiB text and metadata together, a 1024-byte `MAX_REFERENCE_BYTES` message
reference, 1 MiB attachment metadata, a `MAX_DOCUMENT_BYTES` wire message document of about 25 MiB —
not a record bound, since `MAX_RECORD_VALUE_BYTES` is the 10 MiB peer-record ceiling — 4 MiB action
body and result, 1 GiB file, folder path limits, a 256 KiB folder
read, a 16,384-entry / 8 MiB folder listing — the entry and byte ceilings are independent, so a
folder with long paths can hit the byte ceiling first — retention times), liveness bounds (stall,
silence, the file wait), pre-authentication flood bounds and the beacon's own limits stay
technical.

One shared ceiling bounds what one peer can have in flight at once in one direction:
`peer::MAX_IN_FLIGHT_BYTES`, 32 MiB, across every service that holds a decoded body or a frame —
messages, actions and their results, folder listings (with the entries they are built from and
their encoded answer), reads and file chunk buffers — and it is a fixed backstop, not a `Limits`
field and not a protocol field. Each operation's right and floor are settled before the in-flight
budget — for a message with attachments the message operation is settled before its document is
read and the attachments operation once the document names its attachments, before any attachment
byte moves, releasing the document's charge when refused (an offer's per-peer rate window is
counted before its frame is read); bytes are charged by their actual size when they exist — an
incoming frame by its length, an outgoing answer frame by its declared length once its head is
known and before its body is read (a write or fetch charges its chunk buffer rather than its small
reply frames), a listing by the entries returned and its answer by its exact size before it is
encoded, a read or a chunk by the buffer it holds — and released when they are gone, never as a
worst-case reservation before the bytes exist. An outgoing request's body is not charged, and a
local refusal still means the request may have run. A running action keeps its
charge until its execution ends, even if the connection is lost; durable queues and action
memories have their own ceilings and are not charged. Each direction also admits at most 1024
operations in flight at once, so the ceiling bounds concurrent work whatever its size. Exceeding
the ceiling is the slow-down answer the service already carries with the shortest retry wait —
`Answer::Throttled` for a message, `ActionAnswer::SlowDown` for an action, and
`FolderError::Limit { retry_after: Some(_) }` for a folder operation or answer; an action whose
result cannot be carried is still answered `RanNotCarried`. An operation already holding its bytes
is not cancelled when the ceiling is reached: new bytes that do not fit are refused until the held
bytes are released, and an answer that cannot be carried is refused locally with the service's
slow-down answer. The ceiling is per peer and per direction, so one peer's in-flight bytes neither
refuse another peer nor its own opposite direction.

One storage is one machine, and two storages are two peers even on one machine. One storage belongs
to one running machine at a time: the library keeps no process-wide state and the machine runner is
single-shot, and it takes no lifetime lock over a product-supplied storage or a file-backed root;
`FileStorage` keeps its root lock internally for every write, removal and operation-scoped
read-decide-write section, and one machine per root stays the documented rule, so two processes
working the same root or storage concurrently is unsupported. A direct dial target that is loopback
is never dialled, whether the product declared it, the record learned it or a peer or the beacon
offered it; declaring a loopback address is accepted and advertised like any other declared address,
but it is not a dial target. The configured beacon endpoint is not filtered and is dialled as given,
and a tunnel is carried over the beacon session rather than dialled, so two instances on one
computer cannot connect directly over 127.0.0.1: they meet through a beacon tunnel — run locally
when their sockets are loopback-bound — or over a non-loopback address of that machine.

The storage is whatever the host supplied. `FileStorage`'s root must already exist and is never
created. `FileStorage::open` resolves the storage root once and uses that resolved path for the
store's life, so a relative or symlinked root stays one place even if the working directory changes
or the link is retargeted; resolution is of the pathname, so retargeting the link or renaming the
resolved directory needs a restart. `FileStorage::records_dir(root)` names the records directory,
`record_file(root, key)` the file holding a key's record, `record_key(file)` the key a record file
holds, `lock_file(root)` the root lock and `identity_file(root)` the identity record's file; they
build these from the root you pass without opening or locking anything and create nothing, so they
are the unresolved backup and repair inventory — resolve the root the same way before naming files
for a backup. A product-backed `Storage` has no such paths: backup and repair of its records are
its own database's operations. The library's record keys are its own, short printable ASCII with
ordered-base64 fields that a host store treats as opaque text: `identity`, `peer/<token>`,
`message/<peer>/meta`, `message/<peer>/q/<count>-<composed>-<queued>-<id>`,
`message/<peer>/t/<bucket>` and `action/<peer>/x/<bucket>` or `action/<peer>/u/<bucket>`, where
`<token>` is the 32-byte peer digest in ordered base64. Forgetting a pair erases exactly the
recognised keys of that fingerprint across these three families — its peer record, its message
metadata, queue and taken buckets, and its action memory — through `Storage::delete`, leaving
`identity`, every other peer's keys and any unrecognised key under the same textual prefix in
place; a key that merely looks peer-shaped stays reported as unknown-key trouble. `FileStorage` maps each record to
`records/<hex of key>.record` under the root, creates the `records/` directory privately on the
first record write (a fresh empty root is left untouched until then; an existing `records/` is
validated at open and its leftovers swept, while a root holding only inert leftovers leaves no
`records/` behind), and holds one root lock at `lock` (`FileStorage::lock_file(root)`) for writes,
removals and each operation-scoped section, which a writer waits for;
the identity record's file is `FileStorage::identity_file(root)`. The record keys and the
`FileStorage` layout under the root are permanent and private to the account the product runs as:
the rule is "no account but the owner can create, remove or rename anything inside", and it judges
the directory holding the root and every directory the crate creates. The root itself must belong
to that account, while the directory holding it need not, and may be sticky so a scratch root under
`/tmp` passes. Reading by others is not a refusal, because a read bit takes no pair away. Every file
and directory is created with that protection rather than hardened after it, Windows included. A
root left by the old journal layout is not read or migrated: `FileStorage::open` refuses it as
`FileStorageError::OldLayout { root, found }`, naming what it found, and the repair is deleting the
old records; empty old directories, old lock files and leftover temporaries stay inert. That
recognition belongs to the file-backed store; a product-backed `Storage` keeps its own schema and
migration, and a key this build does not recognise is reported as trouble and counts as state for
the identity check. The
optional temporary directory is configured on `FileStorage::open_with_temp_dir(root, temp_dir)`
(not on `MachineConfig`) for the temporary files the store stages for record writes — attachment
publishing stages its private copy inside the attachments folder — instead of beside each
destination; without it a temporary stays a sibling of its destination. The temporary directory
must already exist (the crate never creates it), is resolved once with the storage root when the
`FileStorage` opens, is judged like the root (no other account may modify it or the directory holding
it), and must be on the same filesystem as the resolved storage root, checked once at open by
comparing the resolved directories' filesystem identity (the device on unix, the volume serial on
Windows); a later mount change or a separately mounted subdirectory is not detected. Several roots
may share one temporary directory: names staged there carry a token derived from the resolved
storage root, so each root's open sweeps only its own temporaries. A refused or missing temporary
directory is a `FileStorageError` (with `DirectoryError` for the configured directory) and leaves
nothing created and no key minted. A finished write is published by one rename and both directories
— the destination's and the temporary one — are flushed after it. `.attachments(path)` names the one
existing directory where received message attachments land; the crate never creates it, resolves it
once when `Machine::open` runs and judges it like the storage root, and keeps an unfinished
attachment, its digest state file, its publish copy and its publish marker inside it (named with a
digest of the peer, the message id and the attachment index) so a dropped transfer resumes after a
restart. A folder operation adds no format. A file a folder moves is neither the crate's format nor
under the root: the product's folder or fetch destination decides where it lands and how it is
published, and any unfinished file an earlier build left in `.unfinished` beside it is the product's
to clean. One record per peer holds a peer record, one record per queued message holds the
product's reference and its state and reason bytes in a key carrying the envelope's count, moments
and identifier, and a per-peer metadata record holds the next and last counts; each peer's taken
identifiers are batched in 64 id buckets, and its action memory is batched in 64 buckets per
family. A peer record is capped at 10 MiB (the internal `MAX_RECORD_BYTES`): a write that would take
it past that ceiling is refused as too large and leaves the record as it was. Values never exceed
`MAX_RECORD_VALUE_BYTES`, the 10 MiB ceiling a peer record already has — the largest bound any
durable record can reach; the library's records stay smaller in practice (the identity is about
5 KiB, a queued message record holds only the product's reference, at most `MAX_REFERENCE_BYTES`
(1024 bytes) plus its header, and the fullest taken, executed or unknown bucket is about 1.5 MiB).
A write above the bound is refused before it is written, and the library's readers treat a stored
value above it as damage, as an oversized peer record already is; a host store must accept values
up to the bound and refuse a larger one before writing it. The
numbers retired with removed meanings stay retired and are never reused: the old closed capability
encoding (including its retired byte 4), the record's default-marker tag 0x08, the screen answer's
statuses 3 and 7, the action answer's statuses 7, 11, 12 and 14 and its request field tags 0x02 and
0x04, the transfer wire's offer tags 0x01, 0x02 and 0x03, answer tags 0x01 through 0x05, statuses
1 through 14 and limit bytes 1 through 4, the folder
wire's request op 8, answer status 1 and its retired event frame (magic, tags, kinds, change kinds
and end reasons), the message queue's record tag 0x03, and the beacon's refusal code 1. The message
request's field 0x04 is not retired: it keeps its slot and now carries the message's JSON
document in its one layout. A record
of the old shape — one carrying a capability byte or a default marker — is damaged and mended by
that record's existing rule. A paired record carries its rendezvous ratchet under tag 0x0f (chain
state, high-water step, four previous-step handles and previous-step blob key); a paired record
without it is not this build's format and is damaged like any other record this build cannot read.

One damaged record is isolated to that record: opening the machine skips it where it can, every
other peer and record keeps working, and each damaged record is reported as its own trouble naming
its record key. The repair is deleting that record — for a `FileStorage` root,
`FileStorage::record_file(root, key)` names the file; for a product store it is the product's
database operation. A damaged peer record blocks everything for that peer; a damaged message record
loses only that queued message (the head skips it and it is never rewritten, while its record still
occupies its queue slot until deleted or dropped); a damaged taken-identifier record blocks taking
for that peer and no identifier is pretended remembered; a damaged executed action-memory record
blocks running actions for that peer so an action never runs twice while the unknown memory keeps
working, and a damaged unknown action-memory record blocks the unknown memory alone; a damaged
identity record refuses the open and is never replaced. More than one damaged record is reported,
not only the first. Peer-owned damage and store failures appear in that peer's own trouble
(`PairedPeer.trouble` or `PeerState.trouble`), including a failure on that peer's record keys or
peer-scoped listing prefix; faults with no peer — an unrecognised record key (including a malformed
peer-record name), a storage finding, a store failure naming no peer, or a root listing failure —
appear in `MachineState.trouble`. `MachineState.unread` reports a peer-family listing failure, the
failure to list the peer records; on the file-backed store an unreadable records directory is one
failure shared by the root and peer-family listings, so it is shown once on `unread` rather than in
`trouble`. One failure is shown once, on its own surface: a failure's
identity is its source — the record key, peer and source, or the storage failure that raised it —
attached where the failure is raised rather than derived from its rendered prose, while a split
refusal that carries no source identity is identified by its kind and text, so a failure met in both
a cached round and a live scan, sweep or listing is shown once whatever order the sources join in
and whatever wording its sighting carried, its retry and person-can-help answer merged
conservatively; two distinct failures that happen to read alike stay two failures. The operator's
view shows each failure once across the projections it prints. A record whose bytes the library
cannot parse is damage, not a store error. Every state read lists the storage afresh, so deleting a
damaged record or repairing the storage clears its report without a restart, and record bytes are
validated in bounded round-robin slices: a record not yet checked is checked when its turn comes,
and a previously checked record is revalidated within a bounded number of state reads, with its mark
dropped when the machine writes or deletes it or it leaves the listing; each scanned prefix keeps
its own round-robin cursor, so a peer's scan and the family-wide scan do not move each other's turn,
a cursor advances past a record that left the listing and is dropped only when its scope holds no
listed record; a failed read is kept as that record's outcome until its next turn, so a persistent
store failure stays reported. A state call therefore does not read every queued record and action
bucket at the documented caps, while damage made outside the machine is still found; a damaged
record is left in place and never rewritten, and no new durable file is introduced.

An interrupted publish leaves a temporary beside its destination in `records/` — or in the
configured temporary directory when one is set — named `.record.` followed by six random ASCII
alphanumeric characters. In the configured temporary directory the name also carries the root's
token between the prefix and the six characters (`.record.<token>.<six>`), so a directory shared by
several roots is swept only for its own; a sibling keeps the shorter name. Opening the `FileStorage`
sweeps its own leftover `.record.` temporaries from the configured temporary directory as well as
`records/`, under the root lock. Only regular files are candidates, never a directory or a link. A
removal that fails does not block the open: the leftover is reported as a `StorageFinding` with the
sweep's cause and reaches `MachineState.trouble` through `Storage::findings` until its path is
deleted or its directory reads again; a file in `records/` that is not a record is likewise a
finding. `findings` re-reads `records/` for leftovers and non-records and keeps the opening sweep
failures, without scanning the configured temporary directory on every call. This build sweeps
only the naming above; a leftover a previous binary wrote under another name is not removed. The
beacon's key root is swept the same way when it opens,
and a failure there is printed to stderr. Attachment publishing's own temporary is the `.copy` file
inside the attachments folder, removed with the message's other hidden files as described under
Messages.

Once a call reports that a durable change happened, the change survives a sudden power loss. For a
`FileStorage` root the crate flushes the record file, then the directory holding its entry — after a
create, a rename or a removal — and, when a temporary was staged in the configured temporary
directory, that directory too, and flushes the parent of every directory it creates, on unix and on
Windows (a file's own sync does not make its directory entry durable, and on macOS a full sync does
not either). A host-supplied `Storage` promises the same in its own terms: a write returns only once
the record is durable and atomic for that record, a delete is durable and idempotent, and the library
never trusts an unconfirmed write. The covered changes are the identity record written, a peer record
written or removed, a message queued, its terminal outcome recorded on its queue record, taken or
dropped, a taken-identifier bucket written, a queue metadata record written, an action identifier
remembered or forgotten, an action-memory bucket written, an attachment partial, state or publish
marker written or removed, and an attempt in an existing record recorded or cleared. The guarantee
begins when the crate records the change: a message is durable as taken once the crate records the
take, not when the product's delivery callback returns — at-least-once delivery happens before the
take is recorded — and a receiver
records an executed action identifier before running the action, so an unconfirmed write means the
action is not run; the sender deletes its queued record only when the answer arrives, so a crash
between take and delete leaves it queued and the retry is answered already-taken. A terminal
outcome is durable on the sender's queue record before it is reported and before the record is
removed, so a crash between the two reports the same outcome again after restart and never retries
the message. Attempts for a peer with no record stay in memory by design. Background writes
(address facts, attempt pruning) are covered like public calls. No cross-record transaction is
promised: a crash may leave one record changed and another not. Only changes this build makes are
covered; a record a previous binary
created is not retroactively flushed. If a directory flush fails after the create, rename or removal
succeeded, the call reports an error — the crate never reports success for a change it could not
make durable, though what was written may or may not survive a crash. Hidden attachment-file cleanup
after a take or refusal is best-effort: a removal that succeeds is flushed, and a failed cleanup
leaves its files behind without failing the take or refusal it followed. A later operation that
finds the change already in place is a read of existing state and does not promise to flush it
again.

Everything this build writes is version one: one shape, this build's, with a placeholder version
byte of 1 in each format and wire message that carries one. The protocol and record format version
bytes — the peer record, the queued message record, queue metadata, taken buckets and action-memory
buckets — are written and never read; the attachment state file and publish marker check their own
version and ignore a file that names another, and the message document is accepted only in its one
canonical layout. The record headers' magics (`mahbot-peer-record`, `mahbot-peer-queued`,
`mahbot-peer-meta`, `mahbot-peer-taken`, `mahbot-peer-executed`, `mahbot-peer-unknown`), the
identity container's `mahbot-peer-identity`, and the public-key, seal and key-blob headers are
fixed format tags, not version fields, and keep their exact bytes; the identity record's tag is 2.
There is no negotiation, no second edition and no compatibility path. A thing that does not match
is damaged: a record whose key is recognised but whose bytes this build cannot read as its own
format is damage, reported naming its key, and the repair is deleting that record; a record whose
key this build does not recognise is trouble naming the key and is never read; a peer this build
cannot read is not adopted and a beacon it cannot read is unreachable or malformed. A second
version will be considered only after the peers are fully integrated, together with whatever
machinery it then needs.

The beacon routes by opaque 32-byte handles derived from secrets, not from fingerprints. A pair's
handle is `SHA-256(domain ‖ step ‖ secret ‖ fingerprint)` — one-way, different in every
five-minute step, distinct per side and per domain (registration and tunnel). Each pair's secret is
created at pairing from the pairing transcript and ratchets with time: the step is the 300-second
epoch anchored at pairing, both sides compute the step from their clocks and catch up the chain one
hash per skipped epoch (at most ten years of steps per advance) without exchanging anything, the
stored step is a high-water mark that a clock stepping back does not rewind, and advancing overwrites
the old state so earlier handles cannot be recomputed from the record (only the previous step's
handles and blob key are kept for the window). A waiting machine's invitation — one random secret at
a time, held in memory only, with a limited lifetime — yields its rendezvous handle
`SHA-256(domain ‖ step ‖ secret)`, and the joining machine registers a reply handle from the
invitation secret and its own fingerprint, which the waiting machine computes from the opening; the
joining machine refuses an invitation it has already used. Registrations name only the current step's
handle, while a lookup, an introduction and a tunnel try the steps around their own clock, so a
small clock difference across a boundary still meets; the previous step's blob key stays available
for a registration the beacon has not yet expired. Each rendezvous call rereads the pair's record
under the record-map write lock so a removed or re-paired record is seen at once; a presence
registration round therefore reads every paired peer's record once, with any catch-up reading
again. The beacon stores each registration as a handle,
the observed address, the connection and the sealed key material. It cannot tell which identity is
behind a handle, cannot compute the pairing comparison — six symbols over both composite public keys
and both fresh values, shown on both machines. It necessarily sees handles and the graph of handle
interactions (including that one machine's pair handles share a presence connection), the count,
size and timing of flights, the source address of a registration, the presence session those
registrations ride on, and the volume of a carried tunnel. It holds no per-identity share: its limits
are per connection and global capacity, so one machine may mint many handles (up to the
per-connection ceiling). A leaked fingerprint alone reaches nothing: no handle, no lookup answer, no
registration overwrite, no dial target and no pairing attempt, because the invitation is random; an
address learned another way still meets a refusal at the handshake, and the fingerprint stays the
identity for trust, records and TLS pinning. An old invitation is useless once used or expired, and
a compromised pair secret exposes only that pair's handles. A tunnel is paired when both machines
ask for each other's tunnel handles — a domain of their own, asked for the steps around each clock,
so a clock difference across a boundary still meets; the beacon cannot tie them to a registration,
cannot read the tunnel, and a pair it mis-pairs is refused by the pin.

The beacon sizes itself to a quarter of the memory the host gives it — a cgroup's `memory.max`
(cgroup v2) or `memory.limit_in_bytes` (v1) when one is set, otherwise the machine's total;
`--memory` overrides both. An idle connection is charged its fixed protocol state and task plus the
minimum window each way it always has, so thousands of idle connections fit on the half-gigabyte
host. Activity is charged separately from the same share: extra window credit granted to a
connection carrying a tunnel (with a conservative reassembly margin, since quinn exposes window
setters and no buffered-byte getter), the tunnel's copy buffers, exchange frame buffers, registry
entries and pending requests. The share bounds admission and the extra window credit the beacon
grants, not the service an admitted connection gets: an admitted connection always gets its tunnel,
running on the minimum window when the share has no room for more and receiving more credit as the
share frees. When the beacon is at capacity it refuses new connections as before, without evicting
live connections or queueing. A connection holds at most 256 registration handles — two per pair
(peer and tunnel) plus an invitation's handles, sharing the cap with any previous-step entries still
within their TTL, so at most 128 pairs fit and fewer while the previous step or an invitation is
registered — replacing its oldest place rather than growing when it mints more; the whole registry
is capped at `min(connections × 256, share / REGISTRY_ENTRY_CHARGE)`, where an entry is charged its
map overhead plus the sealed key blob, budgeted at the largest blob a registration may carry (4,096
bytes, about 4.25 KB per entry). That cap counts the entries alone; besides it, a registration
evicts the oldest entry whenever the share left after the admitted connections and their active
charges has no room for the new one. When the registry is empty nothing is left to evict, so an
admitted connection's mandatory registration is stored past the share at extreme pressure. The
connection, carried-tunnel, pending-tunnel and global handle ceilings, and the per-connection
shares, are all derived from the same memory figure rather than fixed numbers.

Every refusal is a typed value, never a log line a caller can continue past. `Refusal` is the one
vocabulary for a pair that is not working, and every public failure type answers the same two
independent questions: `person_can_help()` says whether a person's act can change it, and `retry()`
answers `peer::Retry::{Now, After(wait), Later, Never}` — whether trying the same operation again
later, with nobody changing anything, may succeed, and the shortest relative wait the library knows
when it knows one (`Retry::possible()` and `Retry::wait()` read the two halves). The answers are
independent: a full queue a person can clear and a busy record lock answer both yes, while a right
withdrawn until a person restores it answers no to a retry and yes to a person's act. For the
file-backed store, a permission refusal, a read-only filesystem or a full disk is a person's repair
with no automatic retry; a busy or temporarily unavailable file is retryable. A host-supplied store
classifies each failure and finding with `StorageError::classified`/`identified` and
`StorageFinding::classified`/`identified`; an unclassified failure is retryable now and not a
person's repair of durable state, and an unclassified finding is never retryable and a person
repairs it.
`Refusal::Nowhere` answers that a person can help, because a person configures the beacon or pairs
again; pairing against a peer the beacon holds no registration for is retryable rather than an
unfixable fault; and a beacon that rate-limits an introduction answers a slow-down with its wait,
not an unknown peer. `FramingFault` answers neither question: a frame's refusal answers false,
because bytes that arrived are the sender's to mend, and a file's answers true, because a person
clears or repairs a file on the machine they run. Every public enum is `#[non_exhaustive]`, so a
host's match always needs a wildcard. A remote refusal carries its precise `Retry` (with the wait)
on the wire, and every layer whose answer has a step carries it beside the retry; a message refusal
carries its cause and retry. A remote answer that the receiving machine could not authorise
(`Unauthorised`) carries the receiver's retry. A step alone answers `Step::person_can_help`
coarsely, and the answer holding the refusal carries the precise retry. `Refusal::Floor` prints "the
floor refused: …" and `Refusal::Product` prints "a product refused the request". A trouble joining
several distinct failures is one `Refusal::Several`, whose fields are not publicly constructible,
whose `failures()` yields each constituent in canonical order (rendered text, with the debug form
breaking ties), and whose `Refusal::combine(failures)` rebuilds that combined form: exact-equal
sightings collapse to one, distinct failures that happen to read alike stay distinct, each prints in
its own spelling, and the combined retry and whether a person can help are merged conservatively.
Inside the machine a failure's identity is carried by its source where it is raised, so a failure
from a cached round and a live scan or listing is deduplicated without matching wording.

## Product refusals

The product may refuse any incoming request, and the caller sees the refusal. The order is
authenticate, the library's supply check (an operation with no supply is refused as the floor
step's answer before the right is read), the operation's right, the floor, then the product's
supply decides per request; a product refusal is never a `Step::Floor` refusal, and the `Floor`
stays the host's per-pair, per-right policy, asked with the right's name. A product refusal is its
own typed outcome — the sender's product learns a message was refused through the message's
`Product` outcome (its `Outcomes` callback and a `message_refused` event with reason `product`),
`StreamError::RefusedByProduct` for a raw byte stream open,
`FolderError::RefusedByProduct` for a folder request, a local fetch sink or a source it reads —
distinct from a rights refusal, a floor refusal and a store failure;
its `person_can_help` is false because the other machine's product decided. A product refusal is
emitted as a `refused` event with `Refusal::Product`, naming the right, the operation and the folder
when one is named. A local supply refusal — the requester's own fetch sink, or a source it reads —
is emitted on the machine where it happened with `Refusal::Product` too, wherever the product
refused. Events are best-effort: there is no write-before-effect, their order is best-effort, and
nothing fails because a subscriber is absent or a log cannot be written.

The supplies decide: `Deliveries::deliver` answers `Acceptance::{Taken, Refused}`; `Refused` makes
the sender record a `Product` outcome and drop the message at once, reported through
`Outcomes::outcome` when the product supplies it and always through `message_refused` with reason
`product`, and the receiving library removes the files this attempt published for that message
(checking identity and size) and its hidden partials, leaving any reused copy — a message's
terminal outcome is reported through the optional `Outcomes` callback and the tracing event, and
without the callback the events are the only notice; `Listings::refuses_folders` refuses the
folder-name listing per peer; `Folder::refuses(peer, folder, FolderRequest)` refuses a folder
listing, read, write, replace, delete or rename per peer and folder, and a folder's `Read::Refused`
or `FolderDone::Refused` and a folder's or fetch sink's `Stored::Refused` carry the same class when
decided during the operation;
`StreamHandler::refuses(peer, right)` refuses an incoming byte stream before it is allowed, with the
right's name the request carried. Fetch is covered too: the source folder may refuse the read, and
the requester's own `FolderSink` may refuse locally with `Stored::Refused`. A store failure stays a
store failure: `Stored::Failed`, `FolderDone::Failed`, a panicking supply, or a missing digest are
still `StoreFailed`. A panic in a refusal supply is caught and treated as a refusal, never as a
grant. A sender-side attachment refusal keeps the message queued for its bounded retries (holding
the head of the queue) and emits `message_refused` with reason `attachment` and the file's path
once per message and file; when the retries run out the message is dropped with outcome reason
`attachment` and a `message_dropped` event with that reason.

A machine may name no label of its own: it calls no `.binding(...)`. A finished ceremony then
leaves the pair unbound and invents no label, and the far side's claim is what names the pair,
read with `machine.claim(&peer)` until you bind this machine with `machine.rights().bind`. Binding
grants nothing by itself, and such a machine must not be presented as paired to one until you have
bound it. The binding is this machine's own statement and names the pair; the claim is the far
side's and grants nothing; the pair is the peer together with that label, so moving to another
label is a new pair that inherits nothing.

`quinn`'s `AsyncUdpSocket` and `Runtime` are re-exported as `peer::AsyncUdpSocket` and `peer::Runtime`:
name your socket and runtime through this crate, and still supply an implementation, because no runtime
feature is enabled on `quinn` here and the library adds no executor, socket or timer driver to your
graph. Take this crate as a published, versioned release — never a path dependency or a git reference —
because the product itself is published. Cryptography comes from the crate's existing provider; the
crate adds no system dependency, no external binary and no C toolchain beyond it.

## Events

The library emits ordinary `tracing` events for the acts and refusals it decides; it owns no file,
budget, retention or durable vocabulary. `tracing` is a plain dependency with no feature gate. A
product installs a subscriber and decides where, how and how long
each fact is kept. Every event carries the target `mahbot_peers`, and its name is both the event's
metadata name and an `event` field with the same value, so a subscriber can filter on either.

Acts are emitted at `INFO`; `refused`, `message_refused` and `message_dropped` are emitted at
`WARN`. Events are best-effort: their order is best-effort, and nothing in the library fails because
a subscriber is absent or a destination cannot be written. An event is emitted outside the library's
locks, so a subscriber never runs while a record lock is held, and an event for a completed act is
emitted only after the effect it names has happened: a failed write and a product refusal emit no
success event, and `action_executed` follows the executor's `Ran` answer, so a declined action and a
run that timed out or panicked emit no success event. A queued message's terminal outcome is
recorded on its queue record first, then reported once per message through the product's `Outcomes`
callback when one is supplied and through the matching event (`message_refused` for a refusal,
`message_dropped` for a drop), and then its record is removed; a crash between the report and the
removal reports the same outcome again after restart rather than retrying the message. A forgotten
pair's queued messages keep a decision their record already carried and otherwise report reason
`forgotten`, without a new recorded decision, because the queue is being erased. A missing or
unreadable attachment emits `message_refused` once for that message and file, not on every retry,
and its bounded retries end with the message's `attachment` outcome plus a `message_dropped` event
with reason `attachment`. Bodies and results are never carried: message text and metadata, action
bodies and action results stay out of every event; an attachment failure's `message_refused` names
only the sender file's path in its `file` field.

Every event carries `peer`, the peer's fingerprint as 64 lowercase hex characters. Events about a
pair also carry `label` (the pair's label) and `right` (the right's name, empty when the refusal
came before a right was resolved), except `forgotten`, which names only the peer because nothing of
the pair is left; `refused` also carries `operation` (the guarded operation's
wording); events about a grant, an action, a stream or a folder operation also carry `issuer` (the
person's name) and `expires_at` (unix seconds, absent when the right has no term). The table lists
each event's own fields beyond those.

| event | own fields |
| --- | --- |
| `granted` | `kind` (`created`, `widened` or `restored`) |
| `refused` | `operation`, `refusal` (the refusal's wording), `folder` (absent when none was named) |
| `ended` | — |
| `withdrawn` | `by` (the person's name) |
| `trust_withdrawn` | `by`, `rights` (the count of rights cleared) |
| `trust_restored` | `by` |
| `attempt_lock_cleared` | `by` |
| `forgotten` | — |
| `message_refused` | `message_id` (32 hex), `count`, `reason` (`rights`, `not-supplied`, `floor`, `product`, `unreadable` or `attachment`), `file` (the sender's attachment path when one could not be delivered; absent for other refusals) |
| `message_dropped` | `message_id` (32 hex), `count`, `reason` (`trust_withdrawn`, `unfillable`, `invalid`, `attachment` or `forgotten`); one event per dropped message |
| `action_executed` | `action_id` (32 hex) |
| `stream_opened` | — |
| `folder_listed` | `folder` (absent for a folder-name listing), `count` |
| `file_read` | `folder`, `file`, `offset`, `length` |
| `file_fetched` | `folder`, `file`, `length`, `digest` (64 hex) |
| `file_written` | `folder`, `file`, `length`, `digest` (64 hex) |
| `file_replaced` | `folder`, `file`, `length`, `digest` (64 hex) |
| `file_deleted` | `folder`, `file` |
| `file_renamed` | `folder`, `file` (the old name), `to` (the new name) |

A refusal is a typed fact returned to the caller and visible in the state projection; only the
durable record of it is the product's business. A queued message's terminal outcome travels the
same vocabulary through the optional `Outcomes::outcome(MessageOutcome { peer, id, reference,
reason })` callback, which runs inline with no library lock held and must not block the runtime
driving the machine (blocking on the host's own worker thread is fine; it may be called concurrently
and must synchronize its own state), and through the matching
tracing event, which is always emitted: `message_refused` carries a receiver's refusal (`product`,
`rights`, `not-supplied`, `floor` or `unreadable`) and `message_dropped` a drop (`trust_withdrawn`,
`unfillable`, `invalid`, `attachment` or `forgotten`), once per message. There is no outcome for a
message the receiver took — the product reads its queue state and its `Deliveries` takes — and a per-file
attachment failure before the message ends is reported by its `message_refused` event with reason
`attachment`, and the message stays queued through its retry.

## The client

The member `client` (`mahbot-peers-client`) is the program an operator runs on two machines to reach a
working pair over a real network. It is not a product — it keeps a message's fields in memory
only and runs no actions — and is macOS and Linux only.

```sh
cargo build -p mahbot-peers-client   # add --release for a real path

mahbot-peers-client --root DIR --label LABEL --listen ADDR:PORT
                    [--attachments DIR]
                    [--beacon ADDR:PORT --pin FINGERPRINT] [--events FILE]
```

A clean machine needs Rust 1.99.1 (`rustup` installs it from `rust-toolchain.toml`), a C compiler and
CMake, because `aws-lc-rs` builds AWS-LC from source: the Xcode command line tools and
`brew install cmake` on macOS, `build-essential cmake` on Debian.

The root directory is the operator's to create: a missing one is reported as a fact, with the
command that creates it, and the process exits 1. The client opens `--root` as a `FileStorage`
(`FileStorage::open`), so it follows the file-backed store's rules: the root must already exist, be
owned by the account that runs the client, and not be writable by group or others — `0700` and
`0755` pass, `0777` is refused — and a root left by the old journal layout is refused naming what
was found, the repair being deleting the old records. The client configures no temporary directory
for the store; temporaries stay beside their records. `--attachments DIR` is where received message
attachments land; it is optional, must already exist like the root (the client refuses a missing one
with the command that creates it), and is judged by the same ownership and permission rule when the
machine opens. Without it the client configures no attachments folder and refuses messages that
carry attachments. Sending attachments does not need `--attachments`; only receiving them does.
`--label` names the pair, and both machines must be given the same label: each side shows its own
and it is not echoed from the
far side. `--listen` is the address and port the client binds and declares; a port of zero asks the
system for one, and a wildcard address is refused because it declares nothing. `--beacon` with
`--pin` is a beacon given on the command line, both or neither; with neither, the client fetches
`https://mahbot.com/beacon.json` over HTTPS and takes both facts from it. The client installs a
tracing subscriber: the library's events are shown on the console and, when `--events FILE` is
given, appended to that file; it no longer tails an audit log.

`wait` shows a one-time invitation, prints it, and answers one pairing for its lifetime
(five minutes); `pair <invitation>` enters the invitation the other machine showed. Both show the six
symbols and the other machine's fingerprint, then ask `do they match? [y/N]`, and three mismatches
close the pair on that machine until a person runs `clear <fingerprint>`.
The client declares its own right names — `write`, `take-files`, `work` and `put-files` — and maps
the operations to them, and after a pairing it applies its own default by granting `write`; the
library grants nothing by itself. Receiving a message and receiving its attachments are both mapped
to `write`, so a paired operator needs no further grant for either. `send <fingerprint> <text>`
queues a message by a reference the client keeps in memory with the fields the operator gave; the
library mints the wire UUID and builds the document when the message is about to be offered, and
the client prints the queued id, count and composed moment. `send <fingerprint> --attach <path>...
[-- <text>]` attaches one or more files named by their absolute paths on the sender's machine;
quote a path with spaces in `"`, with `\"` and `\\` escaping a quote and a backslash, and `-- <text>`
carries text that starts with `--attach`. A trailing `--` with nothing after it sends empty text in
one line, so `send <fingerprint> --attach <path> --` sends empty text with the file. `send
<fingerprint>` with nothing after it — and `send <fingerprint> --attach <path>...` with nothing
after it — enters the message text over several lines instead: the text ends at a line that is
exactly `.`, the lines before it are the text joined with newlines, the `.` line is not part of the
text, and the text may be empty. End of input or a read error before that line sends nothing. An
interactively typed single line is bounded by the terminal's line discipline, as a whole line:
`send <fingerprint> ` (about 70 bytes) and the text count against the same buffer, and the `-- <text>`
form shares that limit. It is about 4 KiB on Linux — a 5120-byte single line arrived truncated to
4025 — and about 1 KiB on macOS, where a longer single line stalled the input. The client imposes no
line cap of its own. The multiline form lifts only the limit on the total, because each of its lines
is still one terminal line: for longer text, type short lines or feed the input through a pipe,
which the terminal does not cap. Piped input is a valid way to feed the client, though not an
interactively tested mode. The library's bound on the whole message remains: text and metadata
together are at most 4 MiB (`MAX_BODY_BYTES`). The files are read from the sender's disk at
delivery, not at send: keep them in place until the receiver takes the message. Because the client
keeps the fields in memory only — forgetting them once the message reaches an outcome or the send is
refused — a message still queued after a client restart can no longer be filled and is dropped with
the `unfillable` outcome, which the client prints; the client prints every terminal outcome the
library reports (`message refused` or `message dropped` with the peer, wire id, reference and
reason). On delivery the client gets the message's typed fields and prints them: sender, wire id,
count, composed moment, an escaped bounded preview of the text and its byte count — with the
attachment paths rewritten to the receiving machine's attachments directory — the metadata's escaped
bounded preview when present, each delivered attachment with its name, published name, size, SHA-256
digest and path, and the gap when the count did not move by one; a message without attachments or
metadata adds no line. The attached files are in that directory. `grant` and `withdraw` accept any
declared right name; the client exposes no folder, executor or stream handler, so only `write` has a
supply and `grant` answers `NotSupplied` for the other declared names. A name the client did not
declare is refused as an unknown right. `peers` also prints the rights the peer granted to this
machine, as it last reported them. Every word a far side can write — message text, metadata and
attachment names, a refusal's wording, a right's name — is escaped before it is printed, so nothing a
peer wrote can forge a line or move the cursor. Message text and metadata can be several MiB (up to
4 MiB together), so the client prints a bounded escaped preview of the first 256 bytes and the byte
count rather than dumping them to the terminal; only the typed attachment list is shown in full.

## Building and testing

The crate declares 1.99.1 as its minimum Rust version and this repository pins the same compiler. The
gates:

```sh
cargo fmt --all -- --check
cargo test
cargo test -p mahbot-peers-client
cargo test -p mahbot-peers-harness --test summary -- --ignored   # the slow run
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace
cargo package --offline -p mahbot-peers   # needs a committed tree
cargo build -p mahbot-beacon-server
cargo build -p mahbot-peers-client
bash deploy/beacon-deploy.test.sh
```

`.github/workflows/gates.yml` runs that list on a push to `main` and on every pull request, each as its
own invocation: `cargo test` at the workspace root and never `--workspace`, and the packaging check
after a build in the same job so it never meets a cold registry. It also reads the tarball's file list
back, proving the published crate carries no directory but its own `src/`. The macOS-only cases — the
extended ACL, the root access list and the extended rule — are unproducible there, so the local gate is
still the one that sees them.

A `cargo audit` of the whole graph runs by hand before every tag and release and on any change to the
lock file; the result goes into the release notes.

`cargo test` is the standard run: at the workspace root, on a warm build, with nothing else running.
The client's own tests run separately as `cargo test -p mahbot-peers-client` because the client is
not a default member. Every case is bounded — the runner abandons one that never answers
and fails the run with its name. A case whose cost is work at the size of what it proves belongs to the
slow run, which is started on purpose and is the only verdict for some capabilities:

```sh
cargo test -p mahbot-peers-harness --test summary -- --ignored
cargo test -p mahbot-peers-harness --test costs -- --ignored --nocapture   # what each case costs
```

`the_split_is_the_one_argued_here` in `harness/tests/summary.rs` holds the standard run to at least
three quarters of the cases and each run to its ceiling. Put a case whose cost is work in the slow run
rather than the standard one, and never weaken the library's durability to buy it back. The rig
exercises the same `Storage` seam over a `FileStorage` root and, where a case needs a store with no
path, over the in-memory `Storage` implementation in `harness/src/memory.rs`; both are shared by
restarts the way a real store is.

`harness`, `beacon` and `beacon-server` enable `mahbot-peers/internals`, and `harness` and `beacon` are
default members, so the workspace gates compile the rig's view, not a consumer's. The beacon server and
the client are deliberately not default members: each enables quinn's tokio runtime, and building one in
the same invocation would give the harness's tokio a `time` feature it is written without. The
consumer-view gate is its own invocation, and a consumer build must not enable `internals`:

```sh
cargo check -p mahbot-peers
cargo clippy -p mahbot-peers --lib -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps -p mahbot-peers
```

`windows-check` type-checks and lints the Windows access layer and directory flush for both
Windows targets on a host that is not Windows. The targets must be added once:

```sh
rustup target add x86_64-pc-windows-msvc x86_64-pc-windows-gnu
cargo check  -p mahbot-peers-windows-check --target x86_64-pc-windows-msvc
cargo clippy -p mahbot-peers-windows-check --target x86_64-pc-windows-msvc -- -D warnings
cargo check  -p mahbot-peers-windows-check --target x86_64-pc-windows-gnu
cargo clippy -p mahbot-peers-windows-check --target x86_64-pc-windows-gnu -- -D warnings
```

The suite keeps no process-global state, never waits for wall time, opens no socket and starts no
process: the dial order and the manager's reactions to a faulty wire are simulated, what a real router
does is not observed, and the beacon's stop signal is the operator's check.

## The beacon's host

The beacon runs on the host that serves the owner's landing site: Ubuntu 24.04 on x86-64, one virtual
core, half a gigabyte of memory, address 178.62.30.96. The landing site is a second, independent
service on it, and the two share one directory — `/var/lib/mahbot-peers`, which the site only reads —
and nothing else: no account and no port. The beacon binds UDP 4433 and never 443, because the
landing's Caddy very likely holds UDP 443 for HTTP/3. `deploy/mahbot-beacon.service` is the unit,
`deploy/beacon-deploy.sh` installs and verifies it, and `deploy/beacon-deploy.test.sh` is one of the
gates. What the host ends up holding:

```sh
/opt/mahbot-beacon/bin/mahbot-beacon-server            # the binary, the deploy account's
/opt/mahbot-beacon/bin/mahbot-beacon-server.previous   # the one before it
/opt/mahbot-beacon/bin/mahbot-beacon-server.rollback   # the installed binary saved during a rollback, kept only if restoring it failed
/opt/mahbot-beacon/mahbot-beacon.service               # the unit as the deploy shipped it
/opt/mahbot-beacon/mahbot-beacon.service.previous      # the unit before that one
/etc/systemd/system/mahbot-beacon.service              # what root runs, installed by the deploy
/var/lib/mahbot-beacon/identity.key                    # the key, the service account's
/var/lib/mahbot-peers/beacon.json                      # the published address and identity
```

The key root is outside the deployed directory, belongs to `mahbot-beacon` and is mode 0700; the deploy
checks it and its parent but never writes either, so the script cannot replace the key. Deleting
`identity.key` inside that root is the deliberate act that makes a new beacon and breaks every pin;
the root itself stays with its owner and mode. The unit runs as `mahbot-beacon` and never as a dynamic
user, whose uid is chosen per start and could not own a key root the admin creates beforehand. It
restarts the beacon when it exits in failure and gives up rather than looping, and sends both streams
to the journal, so the identity printed at start is readable long after. An explicit memory limit is
not required in the unit — the beacon sizes itself to the host total and honours a cgroup or
service-manager limit when one is set — and the one figure an operator may pass is `--memory`, which
overrides both.

The deploy runs when every gate passed and either a push changed one of the paths the workflow
watches — `src/`, `beacon/`, `beacon-server/`, the root `Cargo.toml` and `Cargo.lock`, the compiler
pin, the unit, or the deploy script — or a person starts the workflow by hand. A manual run states
whether a new identity is intended: without `accept_new_identity` it is an ordinary deploy, and with
it the deploy accepts a fingerprint that differs from the published document's. An ordinary deploy
on a merge never carries the statement. A deploy drops every registration and every carried tunnel,
because the beacon's state is its process.

The site serves the document at `https://mahbot.com/beacon.json`, with no caching, and answers 404
until it exists. It holds two fields and no version field, because it is a hand-out for the site and the
client, not one of the library's formats:

```json
{"address":"178.62.30.96:4433","fingerprint":"<64 lowercase hex>"}
```

`address` is the literal IPv4 address and port the unit starts the beacon on, taken from that one
`--listen` argument, and `fingerprint` is the identity the deploy read back from the beacon's own
`identity` line after the restart. The document is the tripwire's baseline: an ordinary deploy
requires the beacon to come up on the published fingerprint, and a deploy that fails, rolls back or
stops the service leaves the document as it was. An ordinary deploy refuses when the document is
missing while a binary is installed, because the journal is not the baseline. A deliberate deploy
publishes the new fingerprint after the beacon came up on it; if the document cannot be written, the
unit is stopped rather than left running on an identity the document does not name. Editing the
unit's `--listen` means editing the site at the same time.

The credential the repository holds is the deploy key, and it is not a narrow one: the account it acts
as owns the binary the unit starts and the unit file the sudo rule installs as root, so it can run
code as `mahbot-beacon` or as root, and its journal group reads every service's journal. Hold it as
root-equivalent. A missing account, directory, sudo rule, journal group or key root is named before
anything is installed; a closed UDP port is the one thing it cannot see, which is why step 7 is the
admin's act.

1. **Make the deploy key pair**, outside the checkout. The workflow's `ssh` runs with
   `BatchMode=yes`, so it cannot have a passphrase:
   `ssh-keygen -t ed25519 -N '' -C beacon-deploy-ci -f ~/beacon-deploy-ci`; the private file is the
   `BEACON_DEPLOY_KEY` secret.

2. **Connect the repository to the CI service**, `github.com/edezhic/mahbot-peers`, with Actions
   enabled — that is what runs `.github/workflows/gates.yml` — and set the four names in
   **Settings → Secrets and variables → Actions**:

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
   `install -d -o mahbot-beacon -g mahbot-beacon -m 0700 /var/lib/mahbot-beacon` — the mode stated
   rather than left to the tool, matching the unit's `StateDirectoryMode=0700`.

5. **Create the deploy account and its directories.** `beacon-deploy` has a home and a shell, because
   `ssh` and `scp` need both, and owns `/opt/mahbot-beacon` and `/var/lib/mahbot-peers` and nothing else
   outside its home:

   ```sh
   useradd --create-home --user-group --shell /bin/sh beacon-deploy
   install -d -o beacon-deploy -g beacon-deploy -m 0755 /opt/mahbot-beacon /opt/mahbot-beacon/bin
   install -d -o beacon-deploy -g beacon-deploy -m 0755 /var/lib/mahbot-peers
   usermod -aG systemd-journal beacon-deploy
   ```

   The 0755 is what lets `mahbot-beacon` search `/opt/mahbot-beacon` and run the binary in it, and what
   lets the site read the document. The deploy refuses, naming the path, when that directory is absent,
   not writable by `beacon-deploy`, writable by anyone else, or closed to others. `~/.ssh` must be 0700
   and `authorized_keys` 0600, both owned by `beacon-deploy`, or `StrictModes` refuses the key. Copy
   both public keys to the host's `/root/`, then run as root:

   ```sh
   install -d -m 0700 -o beacon-deploy -g beacon-deploy /home/beacon-deploy/.ssh
   install -m 0600 -o beacon-deploy -g beacon-deploy /root/beacon-deploy-ci.pub /home/beacon-deploy/.ssh/authorized_keys
   cat /root/id_ed25519.pub >> /home/beacon-deploy/.ssh/authorized_keys
   stat -c '%a %U %G' /home/beacon-deploy /home/beacon-deploy/.ssh /home/beacon-deploy/.ssh/authorized_keys
   ```

   The last line must print `750 beacon-deploy beacon-deploy` then `700` and `600`. The operator's key
   is appended, never installed: a second `install` would overwrite the CI key, and it carries the same
   power.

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

   Two commands put the unit in place — a complete file, then one rename, so systemd never reads a
   half-written one — and the pinned arguments do not pin the installed file's contents. `visudo -cf`
   proves the syntax and not the mode: sudo ignores a drop-in root does not own or that anyone can
   write, and logs the skip instead of failing, so the deploy's `sudo -n -l` probe is where a wrong file
   surfaces. The last line must print `440 root root`.

7. **Open the firewall.** The beacon takes inbound UDP 4433 from anywhere. The deploy takes inbound
   TCP 22 from a GitHub-hosted runner, whose addresses are not fixed: GitHub publishes them at
   `https://api.github.com/meta` under `actions`. Allow 22 from those ranges and from the
   administrator's own address. Nothing else is opened.

8. **Let the first deploy run, then enable the unit.** The unit file is installed by that deploy, and
   only the admin can make it start at boot: `systemctl enable mahbot-beacon`. The first start mints
   the key and that deploy publishes its address and identity. A first deploy that failed before a
   binary was installed is retried by re-running the failed jobs of that run: a fresh push is not the
   retry, and with no previous binary `--rollback` is not the way back from it. If the binary was
   installed but the document was not published, an ordinary retry is refused because the published
   document is missing; a manual deliberate deploy with `accept_new_identity` publishes it.

Reading the fingerprint — the one the product pins. The document carries it, and the deploy prints it
as `the beacon is up on UDP 4433: identity <fp>`. An ordinary deploy refuses when the published
document is missing while a binary is installed, naming the missing document and the deliberate
deploy as the fix. `listening on` is printed only after the port is bound, so it is the beacon's own
word about its socket.

```sh
journalctl -u mahbot-beacon -o cat | grep -E '^(identity|listening on) ' | tail -n 2
systemctl is-active mahbot-beacon
```

Deleting `/var/lib/mahbot-beacon/identity.key` is the deliberate act that makes a new beacon — the
beacon root holds nothing but the key, so deleting the key is enough — and it breaks every pin the
product holds. A machine whose storage still holds other records is refused when its identity record
alone is deleted; making a new machine means clearing those records as well. The key root itself
stays where it is with its owner and mode; it may be empty. There is no migration across a
key-format change: the new binary cannot read an old key file, so the key must be deleted.

1. Stop the unit on the host (`systemctl stop mahbot-beacon`) and delete only the key file:
   `rm /var/lib/mahbot-beacon/identity.key`.
2. Start a manual run of the `gates` workflow on `main` with `accept_new_identity` ticked. The deploy
   copies the new binary, restarts the unit, accepts a well-formed fingerprint that differs from the
   published document's, publishes the new document, and prints the old and new identities. Every
   other check — the address, the key root's owner and mode, the unit, the service coming up — is
   unchanged.
3. A deliberate deploy that fails before the restart leaves the old binary installed and the unit as
   it was, stopped if it was stopped in step 1; a failure in the unit or binary installation says
   the beacon was not restarted, while preflight failures name their own cause. A failure after the
   restart does not roll back to the previous binary or identity: the unit is stopped, the installed
   binary stays at its path, the previous binary stays at `.previous`, and the document stays as it
   was; fix the named failure and run the deliberate deploy again. If the new binary could not read
   the current key file, the deploy says to delete `identity.key` first. A manual `--rollback`
   combined with the statement is refused.

An ordinary deploy that finds a different fingerprint still fails and tries the previous binary back.
When the previous binary cannot prove the old identity — it cannot read the current key file, or it
does not come up — the deploy does not leave the host on that binary: the installed binary stays at
its path, the unit stays stopped, the previous binary stays at `.previous`, the document stays as it
was, and the deploy says so and names the deliberate deploy as the way forward. If the new binary
also cannot read the key file (for example, a key-format change without deleting the old key), the
message names the deliberate deploy, which requires deleting `identity.key` first.

Going back to the previous binary. The host has no checkout, so the script is copied to it and run as
the deploy account, the account the sudo rule belongs to. The block is a subshell: the staging directory
goes when the rollback ends, and the block's status is the rollback's own:

```sh
(
  set -e
  staging=$(ssh beacon-deploy@178.62.30.96 'mktemp -d "$HOME/deploy.XXXXXXXX"')
  trap 'ssh beacon-deploy@178.62.30.96 "rm -rf $staging" || true' EXIT
  scp deploy/beacon-deploy.sh "beacon-deploy@178.62.30.96:$staging/"
  ssh beacon-deploy@178.62.30.96 "bash $staging/beacon-deploy.sh --rollback"
)
```

A rollback checks the previous binary against the published document's fingerprint; when no document
is published, it only proves the beacon answers, not that it kept an identity. If that binary cannot
prove the identity — including when it cannot read the current key file — the same recoverable end
state applies: the installed binary stays at its path, the unit is stopped, the previous binary stays
at `.previous`, and the deploy says a deliberate deploy is the way forward. One previous binary is
kept. Roll back only while no deploy is running: a person and the pipeline write the same files and
nothing on the host serialises them.

## The two-host check

The acceptance procedure for a pair on a real network: two machines, a beacon you can stop, and the
client on each, written for two people because the pairing compares symbols by voice. A step marked
**not exercised** has no observation from a real run and is the design as the modules state it; the
procedure itself is `library.peer.connect.real_network`. Host A runs the beacon and one client; host
B runs the second client.

A run on 30.12.2026 at commit `a1fe459` exercised steps 1–5; this README was edited after that run.
The run used two hosts — a temporary second droplet and the operator's machine — and the deployed
public beacon rather than a local beacon on host A, stopped and started with its service manager.

Every directory a client opens must already exist, belong to the account that runs the client and
not be writable by group or others; create them with the owner-only command shown below: the
beacon's root on the beacon host, each machine's own storage root, one attachments directory per
machine when exercising attachments (give each client `--attachments` with its own directory), and a
send directory on the host that sends files. Note each machine's address, because `--listen` needs a
literal one; the blocks use A's address `192.168.1.20` and B's `192.168.1.21`.

On host A, the beacon host:

```sh
cargo build --release -p mahbot-peers-client
cargo build --release -p mahbot-beacon-server
install -d -m 700 /tmp/beacon-root /tmp/a-root /tmp/a-attach /tmp/a-send
printf 'one\n' > /tmp/a-send/note.txt
printf 'two\n' > "/tmp/a-send/two words.txt"
./target/release/mahbot-beacon-server --listen 0.0.0.0:4433 --root /tmp/beacon-root

./target/release/mahbot-peers-client --root /tmp/a-root --attachments /tmp/a-attach \
    --label work --listen 192.168.1.20:4434 --beacon 192.168.1.20:4433 --pin <identity>
```

On host B:

```sh
cargo build --release -p mahbot-peers-client
install -d -m 700 /tmp/b-root /tmp/b-attach
./target/release/mahbot-peers-client --root /tmp/b-root --attachments /tmp/b-attach \
    --label work --listen 192.168.1.21:4434 --beacon 192.168.1.20:4433 --pin <identity>
```

The beacon's `identity` line is the fingerprint both clients pin, and both machines use the same
`--label work` (omit `--attachments` on one machine to prove it refuses messages carrying
attachments instead).

1. **Pair.** On B run `wait` with no arguments: it prints a five-minute one-time invitation and waits.
   On A run `pair <invitation>` with that text. Both clients show the six symbols and the other
   machine's fingerprint; both operators compare them by voice and answer `y` to confirm. Three
   mismatches close the pair on that machine until a person runs `clear <fingerprint>`; a restart
   does not reopen it.

   **Run 30.12.2026, `a1fe459`.** `wait` on one host printed the invitation and `pair` on the other;
   both sides showed the same six symbols and the other machine's fingerprint, both confirmed, and
   the client reported the pair, the default right and a connected direct route.
2. **Message.** `send <fingerprint> hello` on A queues a message whose fields stay in the client's memory only, with a library-minted wire UUID, and B prints the delivered message's typed fields. `send <fingerprint>` on A, followed by several lines and a line with only `.`, sends text containing newlines.

   **Run 30.12.2026, `a1fe459`.** A short text, a text of about 4 KB, and a multiline text with
   Cyrillic and emoji crossed in both directions. Each interactively typed line is still one terminal
   line (see the client section); longer text goes in short lines over the multiline form.
3. **Message with attachments.** Keep `/tmp/a-send` files in place until B takes the message: the
   sender reads them at delivery, not at send. On A run `send <B's fingerprint> --attach
   /tmp/a-send/note.txt --attach "/tmp/a-send/two words.txt" -- hello with files`; B prints the
   delivered message (its text attachment paths rewritten to `/tmp/b-attach`) and its full
   attachment list, and `/tmp/b-attach` contains `note.txt` and `two words.txt` (a repeated name gets
   a suffix). `send <B's fingerprint> --attach /tmp/a-send/note.txt --` sends empty text with one
   file; without the trailing `--` the same command enters the text over several lines.

   **Run 30.12.2026, `a1fe459`.** A text with two attached files crossed in both directions, and an
   attachment with empty text was published under a collision-suffixed name; digests and sizes
   matched.
4. **The route.** The `peers` command output on either client shows the pair's route: `route direct`
   when the two meet directly and `route via the beacon` when they cannot. To force the beacon route,
   block, on each host, everything the client sends from its peer port except to the beacon's port —
   by port, not by host — and type `reconnect` on either client until the `peers` line reads `route
   via the beacon`; messages still cross. Lift the block and type `reconnect` again to let a direct
   dial punch through: a carried connection is not converted to a direct one while it lives, so where
   the punch works the line returns to `route direct`, and where it cannot the pair comes back
   carried, which is not a failure.

   **Run 30.12.2026, `a1fe459`.** The route showed as direct in the `peers` output. With the
   droplet's peer port blocked except the beacon's UDP port — on the droplet's side only — and
   `reconnect`, the route became via the beacon; messages and an attachment were delivered. Removing
   the rule and running `reconnect` returned it to direct.
5. **Stop the beacon.** Stop it with SIGTERM: the carried pair ends at once, and a direct pair is
   untouched. Start the beacon again with the same command and root: each client's registration
   returns and the carried pair recovers with no person and no restart.

   **Run 30.12.2026, `a1fe459`.** The deployed public beacon was stopped and started twice with its
   service manager, for outages of 50 s and 38 s. An established direct connection stayed connected
   while the beacon was down, and `reconnect` at that time re-dialled directly: the beacon being down
   did not disturb a direct pair. A carried pair dropped at once when the beacon stopped and its
   messages queued; `reconnect` while the beacon was down left the pair unable to connect because
   the beacon was unreachable. After the beacon was started again with the same command and root,
   both clients registered with it again on their own, the connection returned via the beacon and
   the queued message was delivered.
6. **Withdraw.** `withdraw <fingerprint> write` on B (the right B granted to A as its own default);
   A's messages are refused and B's status names it. **Not exercised** on 30.12.2026.
7. **What the check cannot show.** The route the `peers` command prints is `PeerState.route`: a
   per-socket listing proves nothing, because both kinds of traffic share one socket.

Additional observations from the 30.12.2026 run at `a1fe459`:

- **Receiver restart.** The receiver quit; the sender sent one message carrying a text and an
  attachment (one queued). The receiver was started again on the same storage root without pairing
  again, and the queued message was delivered.
- **Sender restart — not exercised.** The reference client keeps a message's provider fields in its
  own memory, so restarting the sending side was not exercised.
