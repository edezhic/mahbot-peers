//! The workspace's cross-cutting invariants, and the scan that proves each one awake.
//!
//! An invariant is a claim no single module can demonstrate on its own — "nothing reads ambient
//! configuration" — so it is checked by scanning sources. Two guards keep that honest: an empty
//! scan is a violation, and every invariant carries a positive control its own check must flag.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Clone, Debug)]
pub struct Source {
    pub path: String,
    pub text: String,
    /// `None` for a source no tree holds, judged as a crate root where every top-level `pub`
    /// item is reachable.
    reachable: Option<Arc<crate::inventory::Reachable>>,
}

impl Source {
    #[must_use]
    pub fn new(path: &str, text: &str) -> Self {
        Self {
            path: path.to_owned(),
            text: text.to_owned(),
            reachable: None,
        }
    }

    #[must_use]
    fn finding(&self, line: usize, detail: impl Into<String>) -> Finding {
        Finding {
            path: self.path.clone(),
            line,
            detail: detail.into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub path: String,
    pub line: usize,
    pub detail: String,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}: {}", self.path, self.line, self.detail)
    }
}

#[derive(Clone, Copy)]
pub struct Invariant {
    pub id: &'static str,
    pub claim: &'static str,
    /// The files this invariant covers; an entry ending in `/` covers everything under it. Empty
    /// means every source.
    pub scope: &'static [&'static str],
    pub control: &'static str,
    pub check: fn(&Source) -> Vec<Finding>,
}

impl Invariant {
    #[must_use]
    pub fn covers(&self, path: &str) -> bool {
        self.scope.is_empty() || in_scope(self.scope, path)
    }
}

fn in_scope(scopes: &[&str], path: &str) -> bool {
    scopes.iter().any(|entry| match entry.strip_suffix('/') {
        Some(_) => path.starts_with(entry),
        None => *entry == path,
    })
}

impl fmt::Debug for Invariant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Invariant")
            .field("id", &self.id)
            .field("claim", &self.claim)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Violation {
    Duplicate(&'static str),
    NoInvariants,
    ScannedNothing,
    ReachabilityEmpty,
    ScopeNotFound {
        invariant: &'static str,
    },
    ControlNotCaught {
        invariant: &'static str,
    },
    Found {
        invariant: &'static str,
        finding: Finding,
    },
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Duplicate(id) => write!(f, "invariant {id} is listed twice"),
            Self::NoInvariants => f.write_str("the invariant list is empty"),
            Self::ScannedNothing => f.write_str("the scan covered no source files"),
            Self::ReachabilityEmpty => f.write_str(
                "the reachability surface read no public type, so the checks that judge \
                 reachability saw nothing",
            ),
            Self::ScopeNotFound { invariant } => {
                write!(f, "invariant {invariant} found no file in its scope")
            }
            Self::ControlNotCaught { invariant } => {
                write!(f, "invariant {invariant} did not catch its own control")
            }
            Self::Found { invariant, finding } => {
                write!(f, "invariant {invariant} does not hold at {finding}")
            }
        }
    }
}

pub type Report = crate::report::Report<Violation>;

const CONTROL_PATH: &str = "<control>";

#[must_use]
pub fn check(invariants: &[Invariant], sources: &[Source]) -> Report {
    let mut report = Report::new(("files", sources.len()), ("invariants", invariants.len()));
    if invariants.is_empty() {
        report.violations.push(Violation::NoInvariants);
    }
    if sources.is_empty() {
        report.violations.push(Violation::ScannedNothing);
    }
    if sources
        .iter()
        .filter_map(|source| source.reachable.as_deref())
        .any(|reachable| reachable.enums.is_empty() || reachable.types.is_empty())
    {
        report.violations.push(Violation::ReachabilityEmpty);
    }
    for (index, invariant) in invariants.iter().enumerate() {
        if invariants[..index]
            .iter()
            .any(|earlier| earlier.id == invariant.id)
        {
            report.violations.push(Violation::Duplicate(invariant.id));
        }
        let control = Source::new(CONTROL_PATH, invariant.control);
        if (invariant.check)(&control).is_empty() {
            report.violations.push(Violation::ControlNotCaught {
                invariant: invariant.id,
            });
        }
        let covered: Vec<&Source> = sources
            .iter()
            .filter(|source| invariant.covers(&source.path) && !exempt(invariant.id, &source.path))
            .collect();
        if !sources.is_empty() && covered.is_empty() {
            report.violations.push(Violation::ScopeNotFound {
                invariant: invariant.id,
            });
        }
        for source in covered {
            for finding in (invariant.check)(source) {
                report.violations.push(Violation::Found {
                    invariant: invariant.id,
                    finding,
                });
            }
        }
    }
    report
}

/// The code lines of a source, with line numbers; comment-only lines are skipped, so prose may
/// name a forbidden construct while the check still forbids it in code.
fn code_lines(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.lines()
        .enumerate()
        .map(|(index, line)| (index + 1, line))
        .filter(|(_, line)| !line.trim_start().starts_with("//"))
}

#[must_use]
pub fn forbidden(source: &Source, needles: &[&str]) -> Vec<Finding> {
    code_lines(&source.text)
        .filter_map(|(line, text)| {
            let needle = needles.iter().find(|needle| text.contains(**needle))?;
            Some(source.finding(line, format!("uses `{needle}`: {}", text.trim())))
        })
        .collect()
}

/// The rig's one file allowed to read the wall clock: it captures the origin every virtual
/// instant is measured from, and it holds the runner's bound on a case.
pub const CLOCK_FILE: &str = "harness/src/clock.rs";

/// This file, which is not scanned: it holds the forbidden constructs as data.
pub const TABLE_FILE: &str = "harness/src/invariants.rs";

pub const ENTRY_FILE: &str = "beacon-server/src/main.rs";

pub const CLIENT_FILE: &str = "client/src/main.rs";

pub const BINDING_FILE: &str = "src/peer/binding.rs";

pub const INBOX_FILE: &str = "src/peer/inbox.rs";

pub const PRESENCE_FILE: &str = "src/peer/presence.rs";

pub const UNIX_ACCESS_FILE: &str = "src/identity/access/unix.rs";

pub const TRANSFER_MODULE: &str = "src/peer/transfer.rs";
pub const TRANSFER_SINK_FILE: &str = "src/peer/transfer/sink.rs";

pub const ACCEPTOR_FILES: &[&str] = &[BINDING_FILE, INBOX_FILE];

/// A source file that some invariants do not cover, and why. The exemption is per invariant, not
/// per file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Exemption {
    pub path: &'static str,
    pub exempt_from: &'static [&'static str],
    pub reason: &'static str,
}

pub const EXEMPT: &[Exemption] = &[
    Exemption {
        path: ENTRY_FILE,
        exempt_from: &[
            "workspace.no_ambient_configuration",
            "workspace.no_real_sockets",
            "workspace.single_source_of_time",
        ],
        reason: "the process entry point: it binds the UDP socket, reads the listening address and the directory holding its key from the command line, owns the executor and the monotonic clock. Everything else is scanned here like anywhere: how the command line is read, what it means and how the server is configured are pure functions in `mahbot-beacon`, and the key file is the peer library's `identity.key`, reached only through `keyfile::load_or_create` — so it stays under `identity.key_is_never_replaced`, `identity.key_file_name_is_one_place` and `identity.key_is_minted_in_one_place`, as a machine's identity is.",
    },
    Exemption {
        path: CLIENT_FILE,
        exempt_from: &[
            "workspace.no_ambient_configuration",
            "workspace.no_real_sockets",
            "workspace.single_source_of_time",
        ],
        reason: "the client's process entry point: the operator's tool, which binds the UDP socket it declares, reads the storage root, the receive and send directories and the assistant label from the command line, owns the wall clock and the display's pacing, and fetches the published document over HTTPS — the one HTTP connection the client makes, issued from this file through the HTTP client. It is not the library and not a product: every other invariant scans it, so it keeps no process-global state and spawns no process, and it reaches the key only through `Machine::open`, which mints `identity.key` when the root has none — so it is not a second mint site.",
    },
    Exemption {
        path: BINDING_FILE,
        exempt_from: &["peer.one_stream_acceptor"],
        reason: "one of the pair's two stream acceptors: the binding exchange takes the first stream a connection carries, on the side that accepted it. It answers `peer.one_acceptor_per_file` with exactly one `accept_bi` call site, and every other invariant scans it like any other source.",
    },
    Exemption {
        path: INBOX_FILE,
        exempt_from: &["peer.one_stream_acceptor"],
        reason: "the pair's other stream acceptor: the inbox takes every stream after the binding exchange and decides by the frame's magic which layer it belongs to. It answers `peer.one_acceptor_per_file` with exactly one `accept_bi` call site, and every other invariant scans it like any other source.",
    },
    Exemption {
        path: UNIX_ACCESS_FILE,
        exempt_from: &["identity.key_is_never_replaced"],
        reason: "the crate's one private-file creator on unix: it asks the creating call for mode 0600 and `create_new` is the one write it performs, so it never opens a file that is already there. It cannot reach the key by name — `identity.key_file_name_is_one_place` keeps the name in the key file's own module — and every other invariant scans it like any other source.",
    },
];

#[must_use]
pub fn exempt(id: &str, path: &str) -> bool {
    EXEMPT
        .iter()
        .any(|exemption| exemption.path == path && exemption.exempt_from.contains(&id))
}

pub const MACHINE_FILE: &str = "harness/src/machine.rs";

pub const KEY_FILE_SOURCE: &str = "src/identity/keyfile.rs";

pub const KEY_PATH_SOURCE: &str = "src/peer/paths.rs";

pub const IDENTITY_SCOPE: &[&str] = &["src/identity.rs", "src/identity/"];

/// The crates the scan covers, as directory scopes. Every scanned source must be inside this list
/// or inside [`UNSHIPPED_SCOPE`], so a new crate must be added to one.
pub const SHIPPED_SCOPE: &[&str] = &["src/", "beacon/", "beacon-server/"];

pub const UNSHIPPED_SCOPE: &[&str] = &[
    "harness/",
    "windows-check/",
    "client/",
    "tests/",
    "benches/",
    "build.rs",
];

pub const KEY_FILE_NAME: &str = r#""identity.key""#;

pub const KEY_MINT_SOURCE: &str = "src/identity/key.rs";

pub const KEY_PAIR: &str = "PqdsaKeyPair::from_seed";

pub const KEY_MINT: &str = "Identity::mint";

pub const MINT_FORMS: &[&str] = &[KEY_PAIR, KEY_MINT];

pub const MINT_RANDOM: &str = "SystemRandom::new()";

pub const INVARIANTS: &[Invariant] = &[
    Invariant {
        id: "workspace.no_ambient_configuration",
        claim: "no source performs a runtime environment lookup — a variable, an argument, the working, home or temporary directory, or the executable's own path — apart from the two exempt process entry points, `beacon-server/src/main.rs` and `client/src/main.rs`, which read their command line, and two library exceptions: the shipped file sink resolves the directory it was given with `fs::canonicalize` when it is opened, and `Machine::open` resolves the storage root and the configured temporary directory once when it opens the machine, each of which reads the working directory for a relative path; what is resolved is the pathname, so retargeting a link or renaming the resolved directory needs a restart",
        scope: &[],
        control: r#"let root = std::env::var("MAHBOT_ROOT").unwrap();"#,
        check: no_ambient_configuration,
    },
    Invariant {
        id: "workspace.no_process_global_state",
        claim: "no source opens a line with a `static` item — any visibility, any attribute prefix — and no source names a once, lazy or thread-local cell",
        scope: &[],
        control: "#[cfg(test)]\npub(super) static CURRENT_ROOT: AtomicU64 = AtomicU64::new(0);",
        check: no_process_global_state,
    },
    Invariant {
        id: "workspace.single_source_of_time",
        claim: "time comes from the injected clock: no wall-clock instant, no sleep, no runtime timer, no real-time wait, apart from the two exempt process entry points, `beacon-server/src/main.rs` and `client/src/main.rs`",
        scope: &[],
        control: "let started = std::time::Instant::now();",
        check: single_source_of_time,
    },
    Invariant {
        id: "workspace.no_real_sockets",
        claim: "datagrams travel only through the abstract-socket seam; no source creates a real socket, apart from the two exempt process entry points, `beacon-server/src/main.rs` and `client/src/main.rs`",
        scope: &[],
        control: r#"let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;"#,
        check: no_real_sockets,
    },
    Invariant {
        id: "workspace.no_external_processes",
        claim: "the suite needs no external host: no source spawns a process",
        scope: &[],
        control: r#"let out = std::process::Command::new("git").output()?;"#,
        check: no_external_processes,
    },
    Invariant {
        id: "workspace.public_enums_are_marked",
        claim: "every enum a host can reach carries `#[non_exhaustive]`, so a host's match always has a wildcard and the compiler never silently misses a variant a later build adds",
        scope: &["src/"],
        control: "pub enum Unmarked { One }",
        check: public_enums_are_marked,
    },
    Invariant {
        id: "workspace.every_failure_answers_person_can_help",
        claim: "every host-reachable type whose name marks it as a failure — `*Error`, `*Refusal`, `*Failure`, `*Malformed`, `*Reason` — or as an outcome or reason a state answer carries answers both `person_can_help` (whether a person's act can change it) and `retry` (whether trying again later with nobody changing anything may succeed, and the shortest relative wait), so the two questions about failure have one place to ask them. `Step` answers `person_can_help` alone, because the precise `Retry` travels beside it in every answer that carries a step. `FramingFault` answers neither, the vocabulary a message or action frame and a queue or action memory are worded in: who mends one is its carrier's question — the peer's build for bytes that arrived, a person for a file on this machine's own root — so the carriers answer and the shared vocabulary states the rule instead",
        scope: &["src/"],
        control: "pub enum SomethingError { One }\npub enum OtherError { Two }\nimpl OtherError {\n    fn person_can_help(&self) -> bool { true }\n}\n",
        check: every_failure_answers_person_can_help,
    },
    Invariant {
        id: "harness.handle_names_no_path",
        claim: "the file holding the machine handle names no `Path` type, so a direct path accessor cannot be added unnoticed",
        scope: &[MACHINE_FILE],
        control: "pub fn root(&self) -> &Path { &self.root }",
        check: handle_names_no_path,
    },
    Invariant {
        id: "identity.key_is_never_replaced",
        claim: "no shipped source removes a directory, copies a path or calls `fs::rename` — any can take the key with the path it lives in or clone the identity; the peer record's, audit log's, message queues' and action memories' publishes rename a temporary file of their own into place through `tempfile`, from the configured temporary directory when one is set and beside the destination otherwise, which moves no key and replaces no file but the record, log, queue or memory they just wrote; and no source of the identity module outside its access module truncates, deletes, copies onto or overwrites the key file: the one write path publishes a new file through a temporary — in the configured temporary directory when one is set, beside the destination otherwise — and a publish that would clobber an existing key is not on this list. The access module is where a private file is created, which needs a writable handle, and it cannot reach the key by name",
        scope: SHIPPED_SCOPE,
        control: "std::fs::remove_dir_all(&root)?;",
        check: no_key_replacement,
    },
    Invariant {
        id: "identity.key_file_name_is_one_place",
        claim: "the quoted literal `\"identity.key\"` appears in one source file the crates ship, the key file's own module, and the bare name `file_in` — the function that builds the key's path — appears only there and in the seam's path module, which calls it and builds nothing. Prose that mentions the name reaches no file, and `file_in` is matched at identifier boundaries, so a longer name that ends in it does not count",
        scope: SHIPPED_SCOPE,
        control: r#"let key = root.join("identity.key");"#,
        check: key_file_name_is_one_place,
    },
    Invariant {
        id: "identity.key_is_minted_in_one_place",
        claim: "a key is minted in exactly one place — `Identity::mint`, in the module that owns the key, from the system's randomness: one `SystemRandom::new()` draw for the signing seed and X25519 secret and one ML-KEM key generation — and reached from exactly one place, the key file's create path, which runs only when no key file is there; no other source, the test rig included, builds a signing key pair or names the mint at all",
        scope: &[],
        control: "let pair = PqdsaKeyPair::from_seed(&signature::ML_DSA_44_SIGNING, &seed)?;",
        check: key_is_minted_in_one_place,
    },
    Invariant {
        id: "beacon.no_persistent_state",
        claim: "the beacon keeps no state on disk: neither its protocol and client nor its server library touches a file, so a restart loses every registration by construction",
        scope: &[
            "src/beacon.rs",
            "src/beacon/client.rs",
            "src/beacon/time.rs",
            "src/beacon/wire.rs",
            "beacon/src/capacity.rs",
            "beacon/src/clock.rs",
            "beacon/src/config.rs",
            "beacon/src/core.rs",
            "beacon/src/lib.rs",
            "beacon/src/server.rs",
        ],
        control: "std::fs::write(path, bytes)?;",
        check: no_persistent_state,
    },
    Invariant {
        id: "beacon.server_send_window_is_the_connection_window",
        claim: "the beacon's server starts every connection at `MIN_CONNECTION_WINDOW` on both sides, so an idle connection holds only its fixed state and minimum window; the transport exposes setters and no getters, so the source is what proves it",
        scope: &["beacon/src/config.rs"],
        control: "transport.send_window(CONNECTION_WINDOW);",
        check: server_send_window_is_the_connection_window,
    },
    Invariant {
        id: "beacon.no_other_send_window",
        claim: "no beacon source but `beacon/src/config.rs` and `beacon/src/server.rs` sets a send window or calls a connection's receive-window setter: config starts every connection at `MIN_CONNECTION_WINDOW` both ways, and the server's one helper passes its granted window to both the send and receive setters from the capacity ledger, so no connection can make the beacon hold more than the capacity charges",
        scope: &[
            "src/beacon/",
            "src/beacon.rs",
            "beacon/src/",
            "beacon-server/src/",
        ],
        control: "transport.send_window(quinn::VarInt::from_u32(1 << 20));",
        check: only_the_server_bounds_a_send_window,
    },
    Invariant {
        id: "beacon.wire_names_no_identity",
        claim: "the beacon's wire, its registry and its server name no fingerprint or public key: every frame carries handles and sealed blobs, so a compromised beacon cannot read an identity from what it stores or relays",
        scope: &[
            "src/beacon/wire.rs",
            "beacon/src/core.rs",
            "beacon/src/server.rs",
        ],
        control: "let peer: Fingerprint = caller.fingerprint();",
        check: wire_names_no_identity,
    },
    Invariant {
        id: "messages.no_capability_from_a_body",
        claim: "the message layer names no capability and asks no question of its own: its one decision is `Rights::may_take_message`, whose inputs are the transport's peer, the floor and the moment, so a body cannot select a capability or reach a grant",
        scope: &["src/peer/messages.rs", "src/peer/messages/"],
        control: r#"let capability = Capability::WORK;"#,
        check: layer_names_no_capability,
    },
    Invariant {
        id: "actions.no_capability_from_a_body",
        claim: "the action layer names no `Capability` value of its own and asks no question of its own: its decisions are `Rights::may_run_action`, for an action and for a named tool call alike, whose inputs are the transport's peer, the floor and the moment, plus a lookup of the tool's name in this machine's own catalogue, which decides only whether this machine has that tool and never what is allowed; so a body cannot select a capability or reach a grant, and the capability it records is the one that decision returned",
        scope: &["src/peer/actions.rs", "src/peer/actions/"],
        control: r#"let capability = Capability::WORK;"#,
        check: layer_names_no_capability,
    },
    Invariant {
        id: "tools.no_capability_from_a_name",
        claim: "the tools layer names no `Capability` value of its own and asks no question of its own: its one decision is `Rights::may_list_tools`, whose inputs are the transport's peer, the floor and the moment, so a tool's name, a description or a listing cannot select a capability or reach a grant; the catalogue is a machine-wide declaration and nothing a peer sends can change it",
        scope: &["src/peer/tools.rs", "src/peer/tools/"],
        control: r#"let capability = Capability::WORK;"#,
        check: layer_names_no_capability,
    },
    Invariant {
        id: "transfers.name_decides_nothing",
        claim: "the transfer layer names no `Capability` value of its own and asks no question of its own: its one decision is `Rights::may_put_file`, whose inputs are the transport's peer, the floor, the moment and no folder, so a transfer's name cannot select a permission or reach a grant; the module that owns the name reads no meaning into it — it is never split, trimmed, matched by prefix or suffix, parsed or case-folded, because the crate compares two names for equality — while the shipped sink is the one place that reads a name's characters for anything else: to prove it is one path component before it becomes a path",
        scope: &["src/peer/transfer.rs", "src/peer/transfer/"],
        control: r#"let capability = Capability::WORK;"#,
        check: name_decides_nothing,
    },
    Invariant {
        id: "transfers.name_is_not_a_path",
        claim: "the module that carries a transfer's name never turns it into a filesystem path and never writes a file: it compares two names for equality and hands the bytes to a sink — the shipped `Directory` or the product's own — which is the only thing that decides where they land",
        scope: &["src/peer/transfer.rs"],
        control: r#"let path = std::path::Path::new(name.as_str());"#,
        check: name_is_not_a_path,
    },
    Invariant {
        id: "transfers.one_name_to_a_path",
        claim: "of the files under the transfer layer's directory, only the shipped sink turns a transfer's name into a path: it builds a final path in one place, that place takes the value its bare-name rule returns, and the value is built nowhere else, so no name reaches the directory unproved; every other file compares two names for equality and is path-free",
        scope: &["src/peer/transfer/"],
        control: r#"let path = std::path::Path::new(name.as_str());"#,
        check: one_name_to_a_path,
    },
    Invariant {
        id: "screen.capability_from_the_layer",
        claim: "the screen layer names no `Capability` value of its own and asks no question of its own: its two decisions are `Rights::may_show_screen` and `Rights::screen_standing`, whose inputs are the transport's peer, the floor and the moment, so a view's request cannot select a capability or reach a grant",
        scope: &["src/peer/screen.rs", "src/peer/screen/"],
        control: r#"let capability = Capability::SEE_SCREEN;"#,
        check: layer_names_no_capability,
    },
    Invariant {
        id: "screen.keeps_nothing",
        claim: "a view keeps nothing on disk: the screen layer opens no file and writes no frame anywhere, so a picture exists in memory from the capture to the viewer's sink and nowhere else",
        scope: &["src/peer/screen.rs", "src/peer/screen/"],
        control: "std::fs::write(path, bytes)?;",
        check: no_persistent_state,
    },
    Invariant {
        id: "folder.capability_from_the_layer",
        claim: "the folder layer names no `Capability` value of its own and asks no question of its own: its decisions are the `Rights::may_take_files` and `Rights::may_put_file` methods for taking and putting files, whose inputs are the transport's peer, the floor, the moment and the addressed folder for the refusal row, so a file name, a folder name or an operation's body cannot select a capability or reach a grant",
        scope: &["src/peer/folder.rs", "src/peer/folder/"],
        control: r#"let capability = Capability::TAKE_FILES;"#,
        check: layer_names_no_capability,
    },
    Invariant {
        id: "folder.keeps_nothing",
        claim: "the folder layer keeps nothing on disk: it opens no file and turns no name into a path, because the product supplies the folder and the library only carries operations over it",
        scope: &["src/peer/folder.rs", "src/peer/folder/"],
        control: "std::fs::write(path, bytes)?;",
        check: no_persistent_state,
    },
    Invariant {
        id: "folder.name_is_not_a_path",
        claim: "the folder layer never turns a folder name into a filesystem path and never touches a file: the product's folder supply is the only thing that decides where bytes land, and the library proves only that the name is a relative sequence of ordinary components",
        scope: &["src/peer/folder.rs", "src/peer/folder/"],
        control: r#"let path = std::path::Path::new(name.as_str());"#,
        check: folder_name_is_not_a_path,
    },
    Invariant {
        id: "streams.keeps_nothing",
        claim: "a byte stream keeps nothing on disk and outlives no connection: the stream layer opens no file and writes no byte anywhere but the pair's stream",
        scope: &["src/peer/streams.rs", "src/peer/streams/"],
        control: "std::fs::write(path, bytes)?;",
        check: no_persistent_state,
    },
    Invariant {
        id: "peer.one_stream_acceptor",
        claim: "the pair's connection is accepted in two files the exemption table names — the binding exchange, which owns the first stream a connection carries, and the inbox, which owns every stream after it and decides by the frame's magic which layer it belongs to — and in no other file under the peer layer; no service takes a stream of its own",
        scope: &["src/peer.rs", "src/peer/"],
        control: "let (send, recv) = connection.accept_bi().await?;",
        check: one_stream_acceptor,
    },
    Invariant {
        id: "peer.one_acceptor_per_file",
        claim: "each of the pair's two acceptor files has at most one `accept_bi` call site: a second reader in either would race the first for the connection's streams and could take a frame meant for the other layer. The exemption test holds each file to at least one, since a file that stopped accepting would leave its half of the connection unread",
        scope: ACCEPTOR_FILES,
        control: "let (send, recv) = connection.accept_bi().await?;\nlet (send, recv) = connection.accept_bi().await?;",
        check: one_acceptor_per_file,
    },
    Invariant {
        id: "peer.one_beacon_registration",
        claim: "the machine's beacon registration is made and read in one file — the presence — and nowhere else under the crate's sources: the beacon keeps a bounded set of handles per connection and the latest registration of a handle wins, so a second session that registers the machine's handles takes them over and a second reader takes a pushed introduction the ceremony was waiting for. The harness's rig registers raw sessions of its own, which the claim's scope leaves out; the two sessions the crate opens elsewhere — the manager's lookup and the tunnel's own ask — register nothing and read nothing, and nothing in the beacon's server or its entry point opens a client session at all",
        scope: &["src/"],
        control: "let lifetime = session.register(handle).await?;\nlet flight = session.next_introduction_within(WAIT).await?;",
        check: one_beacon_registration,
    },
    Invariant {
        id: "peer.one_protocol_version",
        claim: "the peer protocol's version is one constant — `PROTOCOL_VERSION`, declared once beside the exchange that carries it — and no frame or payload module of the peer protocol declares a `*VERSION` constant of its own; the five peer-side durable formats under `src/peer/` — record, audit, messages, actions and the binding fact — and the identity formats — the composite public key's encoding, the seal envelope, the key blob and the identity key file — each carry their own `*VERSION` constant, and those are the only other place a `*VERSION` constant belongs. The beacon protocol's own `PROTOCOL_VERSION` sits beside its wire in `src/beacon/wire.rs` and is outside this invariant's scope",
        scope: &[
            "src/peer.rs",
            "src/peer/",
            "src/identity/key.rs",
            "src/identity/keyfile.rs",
            "src/identity/seal.rs",
        ],
        control: "const PAYLOAD_VERSION: u8 = 1;",
        check: one_peer_protocol_version,
    },
];

#[must_use]
pub fn find(id: &str) -> Option<&'static Invariant> {
    INVARIANTS.iter().find(|invariant| invariant.id == id)
}

/// Every source file the invariants cover: the whole workspace, because a wall-clock sleep or an
/// environment lookup in a test breaks the same promises as one in the code under test. Paths are
/// relative to the workspace root and always use `/`.
#[must_use]
pub fn workspace_sources() -> Vec<Source> {
    let workspace_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the harness sits in the workspace");
    let reachable = crate::inventory::reachable().map(Arc::new);
    let mut sources = Vec::new();
    for file in rs_files_under(workspace_dir) {
        let relative = file
            .strip_prefix(workspace_dir)
            .expect("sources live under the workspace")
            .components()
            .map(|component| component.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
        if relative == TABLE_FILE {
            continue;
        }
        let text = std::fs::read_to_string(&file).expect("a source file reads as utf-8");
        sources.push(Source {
            path: relative,
            text,
            reachable: reachable.clone(),
        });
    }
    sources.sort_by(|left, right| left.path.cmp(&right.path));
    sources
}

fn rs_files_under(dir: &Path) -> Vec<PathBuf> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("a source directory reads") {
            let path = entry.expect("a directory entry reads").path();
            if path.is_dir() {
                // `target/` and dotted directories hold no code of ours.
                let name = path.file_name().unwrap_or_default().to_string_lossy();
                if name != "target" && !name.starts_with('.') {
                    walk(&path, out);
                }
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                out.push(path);
            }
        }
    }
    let mut files = Vec::new();
    walk(dir, &mut files);
    files
}

fn no_ambient_configuration(source: &Source) -> Vec<Finding> {
    // `env::` catches every runtime lookup whatever its name, and `std::env` catches the import
    // that would put it behind a shorter path.
    forbidden(source, &["std::env", "std::{env", "env::"])
}

fn no_process_global_state(source: &Source) -> Vec<Finding> {
    let mut findings = forbidden(
        source,
        &[
            "OnceLock",
            "OnceCell",
            "LazyLock",
            "lazy_static",
            "once_cell",
            "thread_local",
        ],
    );
    // A `static` is process-wide whatever its type, so the declaration is what is checked.
    for (line, text) in code_lines(&source.text) {
        if declares_static(text) {
            findings.push(source.finding(
                line,
                format!("declares process-wide state: {}", text.trim()),
            ));
        }
    }
    findings
}

fn item_of(line: &str) -> Option<&str> {
    let mut rest = line.trim();
    while let Some(attribute) = rest.strip_prefix("#[") {
        rest = attribute[attribute.find(']')? + 1..].trim_start();
    }
    if let Some(visibility) = rest.strip_prefix("pub") {
        let visibility = visibility.trim_start();
        rest = match visibility.strip_prefix('(') {
            Some(group) => group[group.find(')')? + 1..].trim_start(),
            None => visibility,
        };
    }
    Some(rest)
}

/// The item may be split across lines (`pub static` and the name on the next), so a line that
/// ends at the `static` keyword counts.
fn declares_static(line: &str) -> bool {
    item_of(line)
        .and_then(|rest| rest.strip_prefix("static"))
        .is_some_and(|after| after.is_empty() || after.starts_with(|c: char| c.is_whitespace()))
}

fn single_source_of_time(source: &Source) -> Vec<Finding> {
    if source.path == CLOCK_FILE {
        return Vec::new();
    }
    forbidden(
        source,
        &[
            "Instant::now",
            "SystemTime::now",
            "thread::sleep",
            "tokio::time",
            "recv_timeout",
            ".recv()",
            "::recv()",
            "thread::park",
            "Condvar",
        ],
    )
}

fn no_real_sockets(source: &Source) -> Vec<Finding> {
    forbidden(
        source,
        &[
            "UdpSocket::bind",
            "TcpListener::bind",
            "TcpStream::connect",
            "UnixListener::bind",
            "UnixStream::connect",
            "UnixDatagram::bind",
            "Socket::new(",
            "Endpoint::new(",
            "Endpoint::client(",
            "Endpoint::server(",
            "from_raw_fd",
        ],
    )
}

/// Every enum a host can reach carries `#[non_exhaustive]`, so a host's match needs a wildcard.
fn public_enums_are_marked(source: &Source) -> Vec<Finding> {
    let Some(found) = reachable_types_in(source) else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    for (index, _, _) in found.types.iter().filter(|(_, _, is_enum)| *is_enum) {
        let marked = found.lines[..*index].iter().rev().take_while(|earlier| {
            let earlier = earlier.trim_start();
            earlier.starts_with("#[")
                || earlier.starts_with("///")
                || earlier.starts_with("//")
                || earlier.is_empty()
        });
        if !marked
            .into_iter()
            .any(|earlier| earlier.contains("#[non_exhaustive]"))
        {
            findings.push(source.finding(
                index + 1,
                "an enum a host can reach is not marked `#[non_exhaustive]`",
            ));
        }
    }
    findings
}

/// The failure types a host can reach must answer whether a person's act changes the failure, and
/// every public failure answers whether a retry may help.
fn every_failure_answers_person_can_help(source: &Source) -> Vec<Finding> {
    let Some(found) = reachable_types_in(source) else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    for (index, name, _) in &found.types {
        if answers_the_person_question_only(name) {
            if !declares_method(&found.lines, name, "fn person_can_help") {
                findings.push(source.finding(
                    index + 1,
                    format!("`{name}` is a failure type with no `fn person_can_help`"),
                ));
            }
            continue;
        }
        if !answers_the_person_question(name) {
            continue;
        }
        for method in ["fn person_can_help", "fn retry"] {
            if !declares_method(&found.lines, name, method) {
                findings.push(source.finding(
                    index + 1,
                    format!("`{name}` is a failure type with no `{method}`"),
                ));
            }
        }
    }
    findings
}

struct ReachableTypes<'a> {
    lines: Vec<&'a str>,
    types: Vec<(usize, String, bool)>,
}

/// Reachability is the crate's own module walk: a type in a module no host can name is not matched.
fn reachable_types_in(source: &Source) -> Option<ReachableTypes<'_>> {
    let lines: Vec<&str> = source.text.lines().collect();
    let mut declared = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("pub enum ") {
            declared.push((index, type_name(rest), true));
        } else if let Some(rest) = trimmed.strip_prefix("pub struct ") {
            declared.push((index, type_name(rest), false));
        }
    }
    if declared.is_empty() {
        return None;
    }
    let Some(reachable) = source.reachable.as_deref() else {
        return Some(ReachableTypes {
            lines,
            types: declared,
        });
    };
    let module = crate::inventory::module_of_source(&source.path).unwrap_or_default();
    let types = declared
        .into_iter()
        .filter(|(_, name, is_enum)| {
            let key = (module.clone(), name.clone());
            if *is_enum {
                reachable.enums.contains(&key)
            } else {
                reachable.types.contains(&key)
            }
        })
        .collect();
    Some(ReachableTypes { lines, types })
}

fn type_name(rest: &str) -> String {
    rest.chars()
        .take_while(|character| character.is_alphanumeric() || *character == '_')
        .collect()
}

fn declares_method(lines: &[&str], name: &str, method: &str) -> bool {
    let header = format!("impl {name} {{");
    for (index, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if !trimmed.starts_with(&header) {
            continue;
        }
        let indent = line.len() - trimmed.len();
        for held in &lines[index + 1..] {
            let held_trimmed = held.trim_start();
            if held_trimmed == "}" && held.len() - held_trimmed.len() == indent {
                break;
            }
            if held_trimmed.contains(method) {
                return true;
            }
        }
    }
    false
}

/// The name is the matcher: a failure type named in none of these shapes is not judged, so a
/// failure type called something else would escape both this check and the enum-marker one.
fn answers_the_person_question(name: &str) -> bool {
    name.ends_with("Error")
        || name.ends_with("Refusal")
        || name.ends_with("Failure")
        || name.ends_with("Malformed")
        || name.ends_with("Reason")
        || matches!(
            name,
            "Insecurity" | "ActionAnswer" | "Listing" | "TransferLimit" | "ViewOutcome"
        )
}

/// The answer that states whether a person's act changes the refusal but not whether a retry may
/// help: `Step` is the coarse wire step, and the precise `Retry` travels beside it.
fn answers_the_person_question_only(name: &str) -> bool {
    matches!(name, "Step")
}

fn no_external_processes(source: &Source) -> Vec<Finding> {
    forbidden(source, &["process::Command", "Command::new"])
}

fn handle_names_no_path(source: &Source) -> Vec<Finding> {
    forbidden(source, &["Path"])
}

/// Removing a directory, copying a path and renaming a path can take the key wherever they happen.
fn no_key_replacement(source: &Source) -> Vec<Finding> {
    let mut findings = forbidden(source, &["remove_dir", "fs::copy", "fs::rename"]);
    if !in_scope(IDENTITY_SCOPE, &source.path) {
        return findings;
    }
    // `persist_noclobber(` does not contain `persist(`, so the safe publish stays legal.
    findings.extend(forbidden(
        source,
        &[
            "remove_file",
            "fs::write",
            "File::create",
            "persist(",
            "replace_private",
            "truncate",
            "set_len",
            ".append(",
            "create(true)",
            ".write(true)",
        ],
    ));
    findings
}

fn key_file_name_is_one_place(source: &Source) -> Vec<Finding> {
    if source.path == KEY_FILE_SOURCE {
        return Vec::new();
    }
    let mut findings = forbidden(source, &[KEY_FILE_NAME]);
    if source.path == KEY_PATH_SOURCE {
        return findings;
    }
    for (line, text) in code_lines(&source.text) {
        if names_file_in(text) {
            findings.push(source.finding(line, format!("uses `file_in`: {}", text.trim())));
        }
    }
    findings
}

fn names_file_in(text: &str) -> bool {
    let ident = |character: char| character.is_alphanumeric() || character == '_';
    text.match_indices("file_in").any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + "file_in".len()..].chars().next();
        !before.is_some_and(ident) && !after.is_some_and(ident)
    })
}

fn occurrences(source: &Source, forms: &[&str]) -> Vec<usize> {
    code_lines(&source.text)
        .flat_map(|(line, text)| {
            let count: usize = forms
                .iter()
                .map(|form| text.match_indices(form).count())
                .sum();
            std::iter::repeat_n(line, count)
        })
        .collect()
}

fn key_is_minted_in_one_place(source: &Source) -> Vec<Finding> {
    let allowed: &[&str] = if source.path == KEY_MINT_SOURCE {
        &[KEY_PAIR]
    } else if source.path == KEY_FILE_SOURCE {
        &[KEY_MINT]
    } else {
        return forbidden(source, MINT_FORMS);
    };
    let elsewhere: Vec<&str> = MINT_FORMS
        .iter()
        .copied()
        .filter(|form| !allowed.contains(form))
        .collect();
    let mut findings = forbidden(source, &elsewhere);
    let found = occurrences(source, allowed);
    if source.path == KEY_MINT_SOURCE {
        match found.as_slice() {
            [_] => {}
            [] => findings.push(source.finding(1, "the key's module builds no key pair at all")),
            [second, ..] => findings.push(source.finding(
                *second,
                format!(
                    "the key's module builds a key pair {} times; every expansion goes through \
                     one construction",
                    found.len()
                ),
            )),
        }
        let draws = occurrences(source, &[MINT_RANDOM]);
        match draws.as_slice() {
            [_] => {}
            [] => findings.push(source.finding(
                1,
                "the key's module draws no fresh key material, so no key is minted",
            )),
            [_, second, ..] => findings.push(source.finding(
                *second,
                format!(
                    "the key's module draws fresh key material {} times; a key is minted once",
                    draws.len()
                ),
            )),
        }
    } else {
        match found.as_slice() {
            [_] => {}
            [] => findings.push(source.finding(1, "the key file's module never reaches the mint")),
            [_, second, ..] => findings.push(source.finding(
                *second,
                format!(
                    "the key file's module mints a key {} times; there must be one",
                    found.len()
                ),
            )),
        }
    }
    findings
}

/// The beacon's wire and core name no identity: handles and sealed blobs are all they carry.
fn wire_names_no_identity(source: &Source) -> Vec<Finding> {
    forbidden(
        source,
        &[
            "Fingerprint",
            "PeerId",
            "PublicKey",
            "public_key",
            "fingerprint",
        ],
    )
}

fn no_persistent_state(source: &Source) -> Vec<Finding> {
    forbidden(source, &["std::fs", "OpenOptions", "File::"])
}

fn server_send_window_is_the_connection_window(source: &Source) -> Vec<Finding> {
    let lines: Vec<(usize, &str)> = code_lines(&source.text).collect();
    let send: Vec<_> = lines
        .iter()
        .filter(|(_, text)| text.contains("send_window("))
        .collect();
    let recv: Vec<_> = lines
        .iter()
        .filter(|(_, text)| text.contains("receive_window("))
        .collect();
    let send_min = send
        .iter()
        .filter(|(_, text)| text.contains("send_window(MIN_CONNECTION_WINDOW)"))
        .count();
    let recv_min = lines
        .iter()
        .enumerate()
        .filter(|(index, (_, text))| {
            text.contains("receive_window(")
                && (text.contains("MIN_CONNECTION_WINDOW")
                    || lines
                        .get(index + 1)
                        .is_some_and(|(_, next)| next.contains("MIN_CONNECTION_WINDOW")))
        })
        .count();
    if send.len() == 1 && send_min == 1 && recv.len() == 1 && recv_min == 1 {
        return Vec::new();
    }
    vec![source.finding(
        send.first().map_or(1, |(line, _)| *line),
        format!(
            "the server sets the send window {} time(s), {send_min} of them to \
             MIN_CONNECTION_WINDOW, and the receive window {} time(s), {recv_min} of them to that \
             figure; it must start both windows once, at that figure",
            send.len(),
            recv.len()
        ),
    )]
}

const SERVER_CONFIG_FILE: &str = "beacon/src/config.rs";
const SERVER_SOURCE_FILE: &str = "beacon/src/server.rs";

fn only_the_server_bounds_a_send_window(source: &Source) -> Vec<Finding> {
    if source.path == SERVER_CONFIG_FILE {
        return Vec::new();
    }
    if source.path == SERVER_SOURCE_FILE {
        let lines: Vec<(usize, &str)> = code_lines(&source.text).collect();
        let send: Vec<_> = lines
            .iter()
            .filter(|(_, text)| text.contains("set_send_window("))
            .collect();
        let recv: Vec<_> = lines
            .iter()
            .filter(|(_, text)| text.contains("set_receive_window("))
            .collect();
        let all_send = lines
            .iter()
            .filter(|(_, text)| text.contains("send_window("))
            .count();
        let all_recv = lines
            .iter()
            .filter(|(_, text)| text.contains("receive_window("))
            .count();
        let send_arg = send
            .iter()
            .filter(|(_, text)| text.contains("set_send_window(window)"))
            .count();
        let recv_arg = lines
            .iter()
            .enumerate()
            .filter(|(index, (_, text))| {
                text.contains("set_receive_window(")
                    && (text.contains("from_u64(window)")
                        || lines
                            .get(index + 1)
                            .is_some_and(|(_, next)| next.contains("from_u64(window)")))
            })
            .count();
        let calls: Vec<_> = lines
            .iter()
            .filter(|(_, text)| text.contains("set_windows(") && !text.contains("fn set_windows("))
            .collect();
        let window_calls = calls
            .iter()
            .filter(|(_, text)| text.contains(", window)"))
            .count();
        if send.len() == 1
            && send_arg == 1
            && all_send == 1
            && recv.len() == 1
            && recv_arg == 1
            && all_recv == 1
            && !calls.is_empty()
            && window_calls == calls.len()
        {
            return Vec::new();
        }
        return vec![source.finding(
            1,
            format!(
                "the server's window helper has {} send-window call(s), {send_arg} passing \
                 `window`, of {all_send} total, and {} receive-window call(s), {recv_arg} passing \
                 `window`, of {all_recv} total, with {window_calls} of {} helper call(s) passing \
                 `window`; both setters must apply the grant's chosen window",
                send.len(),
                recv.len(),
                calls.len()
            ),
        )];
    }
    forbidden(source, &["send_window(", "set_receive_window("])
}

/// The machine registers and reads its pushes in one session, and the latest registration of a
/// handle wins, so a second session or a second reader takes over the machine's.
fn one_beacon_registration(source: &Source) -> Vec<Finding> {
    if source.path == PRESENCE_FILE {
        return Vec::new();
    }
    forbidden(source, &["session.register(", ".next_introduction_within("])
}

/// The peer-side durable formats and the identity formats, whose version bytes are their own: disk
/// and key encodings, not the peer wire.
const DISK_VERSION_FILES: &[&str] = &[
    "src/identity/key.rs",
    "src/identity/keyfile.rs",
    "src/identity/seal.rs",
    "src/peer/access.rs",
    "src/peer/actions/store.rs",
    "src/peer/audit.rs",
    "src/peer/messages/store.rs",
    "src/peer/record.rs",
];

fn declared_version(line: &str) -> Option<&str> {
    let name = item_of(line)?
        .strip_prefix("const ")?
        .split(':')
        .next()?
        .trim();
    name.ends_with("VERSION").then_some(name)
}

/// Every frame and payload of the peer protocol reads one number, so a wire format with its own
/// `*VERSION` constant would be a second number to move in step; the peer-side durable formats and
/// the identity formats carry their own under the same exact-match rule.
fn one_peer_protocol_version(source: &Source) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (line, text) in code_lines(&source.text) {
        let Some(name) = declared_version(text) else {
            continue;
        };
        let allowed = if name == "PROTOCOL_VERSION" {
            source.path == "src/peer/binding.rs"
        } else {
            DISK_VERSION_FILES.contains(&source.path.as_str())
        };
        if !allowed {
            findings.push(source.finding(
                line,
                format!(
                    "declares `{name}`, a second version beside `PROTOCOL_VERSION`: {}",
                    text.trim()
                ),
            ));
        }
    }
    findings
}

/// A peer layer names no capability and asks no question of its own: a body enters as bytes.
fn layer_names_no_capability(source: &Source) -> Vec<Finding> {
    forbidden(source, NAME_DECIDES)
}

const NAME_DECIDES: &[&str] = &[
    "Capability",
    "Question",
    "grant(",
    "withdraw(",
    "bind(",
    "decide(",
];

/// A name is a key: two names are compared for equality and nothing else. A split, trimmed,
/// prefix-matched, parsed or case-folded name could select a path, a permission or a transfer.
const NAME_IS_OPAQUE: &[&str] = &[
    "split",
    "trim",
    "starts_with",
    "ends_with",
    "strip_prefix",
    "strip_suffix",
    "parse(",
    "to_lowercase",
    "to_uppercase",
    "contains(",
    "find(",
];

fn name_decides_nothing(source: &Source) -> Vec<Finding> {
    let mut tokens = NAME_DECIDES.to_vec();
    if source.path == TRANSFER_MODULE {
        tokens.extend_from_slice(NAME_IS_OPAQUE);
    }
    forbidden(source, &tokens)
}

/// The module that owns the transfer's decisions never turns a name into a path and never touches
/// a file: a sink is the only thing that decides where bytes land.
fn name_is_not_a_path(source: &Source) -> Vec<Finding> {
    not_a_path(source, true)
}

/// The folder layer names components and never builds a path: the product's folder is the one
/// place that joins a name to its directory.
fn folder_name_is_not_a_path(source: &Source) -> Vec<Finding> {
    not_a_path(source, false)
}

fn not_a_path(source: &Source, names_path: bool) -> Vec<Finding> {
    const TOKENS: &[&str] = &[
        "std::path",
        "Path",
        "std::fs",
        "fs::",
        "File::",
        "OpenOptions",
        "tempfile",
        "create_dir",
        "remove_file",
        ".join(",
        "canonicalize",
    ];
    if names_path {
        return forbidden(source, TOKENS);
    }
    let tokens: Vec<&str> = TOKENS
        .iter()
        .copied()
        .filter(|token| *token != "Path")
        .collect();
    forbidden(source, &tokens)
}

/// The shipped sink must prove a name is one path component before it builds one: it builds a
/// final path in one place, and that place takes the proof the rule returns.
fn one_name_to_a_path(source: &Source) -> Vec<Finding> {
    if source.path != TRANSFER_SINK_FILE {
        return name_is_not_a_path(source);
    }
    let mut joins = 0;
    let mut proofs = 0;
    let mut takes_proof = false;
    for (_, text) in code_lines(&source.text) {
        joins += text.matches("self.dir.join(").count();
        proofs += text.matches("Bare(").count();
        takes_proof |= text.contains("fn path_of(") && text.contains("name: Bare");
    }
    let mut findings = Vec::new();
    if joins != 1 {
        findings.push(source.finding(
            1,
            format!("builds a final path in {joins} places, not the one"),
        ));
    }
    if !takes_proof {
        findings.push(source.finding(
            1,
            "its path builder does not take the value the bare-name rule returns",
        ));
    }
    if proofs != 1 {
        findings.push(source.finding(
            1,
            format!("builds that value in {proofs} places, not the rule's one"),
        ));
    }
    findings
}

/// No file under the peer layer accepts a stream of the pair's connection: a service that
/// accepted its own would race the inbox and could take a frame meant for the other layer.
fn one_stream_acceptor(source: &Source) -> Vec<Finding> {
    forbidden(source, &["accept_bi("])
}

/// Each acceptor file has at most one `accept_bi` call site: the binding exchange's first stream
/// and the inbox's every stream after it.
fn one_acceptor_per_file(source: &Source) -> Vec<Finding> {
    let acceptors = occurrences(source, &["accept_bi("]);
    if let [_, second, ..] = acceptors.as_slice() {
        return vec![source.finding(
            *second,
            format!(
                "has {} `accept_bi` call sites; each acceptor file has one reader, so remove all \
                 but one",
                acceptors.len()
            ),
        )];
    }
    Vec::new()
}
