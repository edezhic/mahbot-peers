//! The workspace's cross-cutting invariants, and the scan that proves each one
//! awake.
//!
//! An invariant is a claim no single module can demonstrate on its own — "nothing
//! reads ambient configuration", "there is one source of time" — so it is checked
//! by scanning sources instead. Two guards keep the check honest: an empty scan
//! is a violation, and every invariant carries a positive control, a snippet its
//! own check must flag. An invariant that has gone blind fails instead of passing
//! over nothing.
//!
//! This file holds the checkers and the table together, and the scan skips it for
//! what it is: it contains the forbidden constructs as data, and a checker's own
//! pattern list is not evidence.
//!
//! Five source files beyond this one are exempt from some invariants, and the exemption is data
//! too: the beacon server's process entry point and the client each bind a real socket, read the
//! environment and read the wall clock, because that is what a host's entry point is for; the
//! binding exchange and the inbox are the two places the pair's connection is accepted, each with
//! one `accept_bi` call site; and the unix creator opens a writable handle to create a file that
//! is not there. [`EXEMPT`] names every one of them, the invariants it does not answer to, and
//! why; every other invariant judges them like any other source, so the entry point's key
//! handling is scanned. The summary check proves the list is exactly these files and these many
//! invariants each, that each exemption is needed, and that nothing else about them is excused.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// One source file as the checks see it: a display path and its text.
#[derive(Clone, Debug)]
pub struct Source {
    pub path: String,
    pub text: String,
    /// What a host can reach in the crate's tree, read once for a whole scan: a check that judges
    /// reachability reads this rather than re-walking `src/` for every file. `None` for a source no
    /// tree holds — a control or a case's own text — which is judged as a crate root, where every
    /// top-level `pub` item is reachable by definition.
    reachable: Option<Arc<crate::inventory::Reachable>>,
}

impl Source {
    /// A source no tree holds: a control's snippet or a case's own text, judged as a crate root.
    #[must_use]
    pub fn new(path: &str, text: &str) -> Self {
        Self {
            path: path.to_owned(),
            text: text.to_owned(),
            reachable: None,
        }
    }
}

/// One place an invariant does not hold.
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

/// A claim about the sources, with the control that proves the check can fail.
#[derive(Clone, Copy)]
pub struct Invariant {
    pub id: &'static str,
    pub claim: &'static str,
    /// The files this invariant covers, by display path; an entry ending in `/`
    /// covers everything under that directory. Empty means every source, which is
    /// the usual case; a claim about one module names it here rather than hiding a
    /// path comparison inside its check. A file that does not answer to this
    /// invariant at all says so in [`EXEMPT`].
    pub scope: &'static [&'static str],
    /// A snippet this invariant's check must flag. It is scanned in-process, so
    /// the proof that the check is awake costs no subprocess and no fixture.
    pub control: &'static str,
    pub check: fn(&Source) -> Vec<Finding>,
}

impl Invariant {
    #[must_use]
    pub fn covers(&self, path: &str) -> bool {
        self.scope.is_empty() || in_scope(self.scope, path)
    }
}

/// Whether `path` is one of `scopes`: a file named outright, or anything under an
/// entry that ends in `/`.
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

/// One way the invariant set failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Violation {
    Duplicate(&'static str),
    /// The invariant list is empty, so the check proves nothing.
    NoInvariants,
    /// The scan covered no files at all, so every invariant passed vacuously.
    ScannedNothing,
    /// The reachability surface read no type at all, so the checks that judge reachability passed
    /// over every declaration without seeing one.
    ReachabilityEmpty,
    /// A scoped invariant found no file in its scope, so it checked nothing.
    ScopeNotFound {
        invariant: &'static str,
    },
    /// The invariant's own positive control was not flagged.
    ControlNotCaught {
        invariant: &'static str,
    },
    /// The invariant does not hold somewhere in the scanned sources.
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

/// What the scan found.
pub type Report = crate::report::Report<Violation>;

/// The path the scan gives its own control snippet. It is not a workspace file, so a checker that
/// needs the crate's surface judges the snippet as a crate root rather than looking it up.
const CONTROL_PATH: &str = "<control>";

/// Check every invariant over every source, and prove each check awake with its
/// control. An empty source list is a violation, not a pass.
#[must_use]
pub fn check(invariants: &[Invariant], sources: &[Source]) -> Report {
    let mut report = Report::new(("files", sources.len()), ("invariants", invariants.len()));
    if invariants.is_empty() {
        report.violations.push(Violation::NoInvariants);
    }
    if sources.is_empty() {
        report.violations.push(Violation::ScannedNothing);
    }
    // A reachability surface that read no type is the same empty scan: both checks that judge
    // reachability would pass over every declaration without seeing one.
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
        if !sources.is_empty()
            && !sources
                .iter()
                .any(|source| invariant.covers(&source.path) && !exempt(invariant.id, &source.path))
        {
            report.violations.push(Violation::ScopeNotFound {
                invariant: invariant.id,
            });
        }
        for source in sources
            .iter()
            .filter(|source| invariant.covers(&source.path) && !exempt(invariant.id, &source.path))
        {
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

/// The code lines of a source, with line numbers: comment-only lines are
/// skipped, so prose may name a forbidden construct while the check still
/// forbids it in code.
fn code_lines(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.lines()
        .enumerate()
        .map(|(index, line)| (index + 1, line))
        .filter(|(_, line)| !line.trim_start().starts_with("//"))
}

/// Every code line of `source` that contains one of `needles`.
///
/// This is the whole of most invariants: a needle is a construct the workspace
/// promises not to use, and the finding names the line that uses it.
#[must_use]
pub fn forbidden(source: &Source, needles: &[&str]) -> Vec<Finding> {
    code_lines(&source.text)
        .filter_map(|(line, text)| {
            let needle = needles.iter().find(|needle| text.contains(**needle))?;
            Some(Finding {
                path: source.path.clone(),
                line,
                detail: format!("uses `{needle}`: {}", text.trim()),
            })
        })
        .collect()
}

/// The rig's one file allowed to read the wall clock: it captures the origin every virtual instant
/// is measured from, and it holds the runner's bound on a case.
pub const CLOCK_FILE: &str = "harness/src/clock.rs";

/// The file that holds the checkers and this table. It is not scanned: it
/// contains the forbidden constructs as data, and a checker's own pattern list is
/// not evidence.
pub const TABLE_FILE: &str = "harness/src/invariants.rs";

/// The beacon server's process entry point: one of the two files exempt from ambient reads,
/// real sockets and the wall clock.
pub const ENTRY_FILE: &str = "beacon-server/src/main.rs";

/// The client's process entry point: the other file exempt from ambient reads, real sockets
/// and the wall clock. It is the operator's tool, not the library, so it is scanned for
/// everything else.
pub const CLIENT_FILE: &str = "client/src/main.rs";

/// The binding exchange: it takes the first stream a connection carries, on the side that
/// accepted the connection.
pub const BINDING_FILE: &str = "src/peer/binding.rs";

/// The inbox: it takes every stream after the binding exchange and decides by the frame's magic
/// which layer owns it.
pub const INBOX_FILE: &str = "src/peer/inbox.rs";

/// The one file that registers the machine and reads what the beacon pushes to it.
pub const PRESENCE_FILE: &str = "src/peer/presence.rs";

/// The crate's private-file creator on unix: the one place a writable handle is opened, and only
/// to create a file that is not there.
pub const UNIX_ACCESS_FILE: &str = "src/identity/access/unix.rs";

/// The module that owns a transfer's name: the one place a name could be read rather than
/// carried.
pub const TRANSFER_MODULE: &str = "src/peer/transfer.rs";
/// The sink this crate ships: the one file of the transfer layer that may turn a name into a path.
pub const TRANSFER_SINK_FILE: &str = "src/peer/transfer/sink.rs";

/// The two files that accept a stream of the pair's connection. They are the only entries
/// [`EXEMPT`] excuses from `peer.one_stream_acceptor`, and the summary check proves the two
/// lists name the same files.
pub const ACCEPTOR_FILES: &[&str] = &[BINDING_FILE, INBOX_FILE];

/// A source file that some invariants do not cover, and why.
///
/// The exemption is per invariant, not per file: a file listed here is scanned
/// like any other by every invariant not named in [`Exemption::exempt_from`], so an
/// exemption cannot hide a claim the file is still supposed to answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Exemption {
    pub path: &'static str,
    /// The invariants this file does not answer to, by id.
    pub exempt_from: &'static [&'static str],
    pub reason: &'static str,
}

/// The documented exemptions, and the summary check proves both that each listed
/// invariant is still tripped by the file and that no other one is, and pins how many
/// invariants each file is excused from, so an added excuse has to be argued for there.
pub const EXEMPT: &[Exemption] = &[
    Exemption {
        path: ENTRY_FILE,
        exempt_from: &[
            "workspace.no_ambient_configuration",
            "workspace.no_real_sockets",
            "workspace.single_source_of_time",
        ],
        reason: "the process entry point: it binds the UDP socket, reads the listening address and the directory holding its key from the command line, owns the executor and the wall clock. Everything else is scanned here like anywhere: how the command line is read, what it means and how the server is configured are pure functions in `mahbot-beacon`, and the key file is the peer library's `identity.key`, reached only through `keyfile::load_or_create` — so it stays under `identity.key_is_never_replaced`, `identity.key_file_name_is_one_place` and `identity.key_is_minted_in_one_place`, as a machine's identity is.",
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

/// Whether `path` does not answer to the invariant `id`: only a documented
/// exemption excuses a file, and only from the invariants it names.
#[must_use]
pub fn exempt(id: &str, path: &str) -> bool {
    EXEMPT
        .iter()
        .any(|exemption| exemption.path == path && exemption.exempt_from.contains(&id))
}

/// The handle that must not name a path.
pub const MACHINE_FILE: &str = "harness/src/machine.rs";

/// The only source that may name or write the key file, and the only one that may
/// mint a key.
pub const KEY_FILE_SOURCE: &str = "src/identity/keyfile.rs";

/// The one other source that may name `file_in`: the seam's path module calls it to name the
/// key file for a backup or a repair, and builds no path of its own.
pub const KEY_PATH_SOURCE: &str = "src/peer/paths.rs";

/// The module that owns the key file, as a directory scope: the invariant that no
/// source replaces it covers these files, and reaching the key from anywhere else
/// would take its name, which `identity.key_file_name_is_one_place` forbids.
pub const IDENTITY_SCOPE: &[&str] = &["src/identity.rs", "src/identity/"];

/// The crates the scan covers, as directory scopes: a claim about what this
/// workspace ships leaves the test rig out, since the rig produces the very file
/// states the key invariants forbid.
///
/// A summary check asserts that every scanned source is inside this list or inside
/// [`UNSHIPPED_SCOPE`], so a crate added beside these cannot stay outside the
/// key-name invariant by being forgotten here.
pub const SHIPPED_SCOPE: &[&str] = &["src/", "beacon/", "beacon-server/"];

/// The scanned trees that are not shipped library code: the test rig, the Windows type-check
/// crate, the client, and the root package's dev targets and build script.
pub const UNSHIPPED_SCOPE: &[&str] = &[
    "harness/",
    "windows-check/",
    "client/",
    "tests/",
    "benches/",
    "build.rs",
];

/// The literal name of the key file, as a code path that means to reach it has to
/// spell it, for the invariant that only one file does.
pub const KEY_FILE_NAME: &str = r#""identity.key""#;

/// The module that owns the key itself: the one place an ML-DSA-44 key pair is built, and the
/// one place a key is minted from fresh randomness.
pub const KEY_MINT_SOURCE: &str = "src/identity/key.rs";

/// The call that builds an ML-DSA-44 key pair from a seed: the only constructor this crate
/// uses, for the rebuild of a stored key and for a mint alike.
pub const KEY_PAIR: &str = "PqdsaKeyPair::from_seed";

/// The call that reaches the mint: `Identity::mint`, which the key file's create path makes.
pub const KEY_MINT: &str = "Identity::mint";

/// Every way to build a key pair, so a second minting path cannot be added under another name.
pub const MINT_FORMS: &[&str] = &[KEY_PAIR, KEY_MINT];

/// The crate's one draw of fresh key material: the system randomness a mint fills its seed from.
/// The needle is the constructor, not the call's argument, so renaming the seed or splitting the
/// statement does not read as "no mint".
pub const MINT_RANDOM: &str = "SystemRandom::new()";

/// Every form of ambient read the configuration scanner must catch, and the
/// look-alikes it must leave alone. They live in this file because it is the one
/// file the scan skips: a scanner's own pattern list is not evidence, but the
/// witness that proves the scanner awake needs the patterns somewhere.
pub const AMBIENT_FORMS: &[&str] = &[
    r#"let root = std::env::var("MAHBOT_ROOT");"#,
    "use std::env;",
    "let dir = env::temp_dir();",
    "let exe = env::current_exe();",
    "let home = env::home_dir();",
    "let args: Vec<_> = env::args_os().collect();",
    "let cwd = env::current_dir();",
    "let root = std::env::temp_dir();",
];

pub const AMBIENT_LOOKALIKES: &[&str] = &[
    r#"let name = "MAHBOT_ROOT";"#,
    r#"const ENV_PREFIX: &str = "env";"#,
    r#"let value = configuration::lookup("root");"#,
    "// std::env::var is forbidden here",
];

/// Every form of `static` declaration the process-global-state scanner must
/// catch, and the look-alikes it must leave alone.
pub const STATIC_FORMS: &[&str] = &[
    "static A: u32 = 0;",
    "pub static B: u32 = 0;",
    "pub(crate) static C: u32 = 0;",
    "pub (crate) static C2: u32 = 0;",
    "pub(self) static D: u32 = 0;",
    "pub(super) static E: u32 = 0;",
    "pub(in crate::x) static F: u32 = 0;",
    "#[cfg(test)] static G: u32 = 0;",
    "#[cfg(test)] pub(super) static H: u32 = 0;",
    "static mut I: u32 = 0;",
    "pub static",
];

pub const STATIC_LOOKALIKES: &[&str] = &[
    "let static_value = 1;",
    "const LIMIT: u32 = 1;",
    "pub(crate) const OTHER: u32 = 1;",
    "pub(in crate::x) const THIRD: u32 = 1;",
    "pub use foo::statics;",
    "pub fn statically() {}",
];

pub const INVARIANTS: &[Invariant] = &[
    Invariant {
        id: "workspace.no_ambient_configuration",
        claim: "no source performs a runtime environment lookup — a variable, an argument, the working, home or temporary directory, or the executable's own path — with two exceptions: the shipped file sink resolves the directory it was given with `fs::canonicalize` when it is opened, and the access rule resolves the storage root once when it judges it, each of which reads the working directory for a relative path",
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
        claim: "time comes from the injected clock: no wall-clock instant, no sleep, no runtime timer, no real-time wait",
        scope: &[],
        control: "let started = std::time::Instant::now();",
        check: single_source_of_time,
    },
    Invariant {
        id: "workspace.no_real_sockets",
        claim: "datagrams travel only through the abstract-socket seam; no source creates a real socket",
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
        claim: "every host-reachable type whose name marks it as a failure — `*Error`, `*Refusal`, `*Failure`, `*Malformed`, `*Reason` — or as an outcome or reason a state answer carries answers `person_can_help`, so the one question about failure has one place to ask it. The one type that does not is `FramingFault`, the vocabulary a message or action frame and a queue or action memory are worded in: who mends one is its carrier's question — the peer's build for bytes that arrived, a person for a file on this machine's own root — so the carriers answer and the shared vocabulary states the rule instead",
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
        claim: "no shipped source removes a directory, copies a path or calls `fs::rename` — any can take the key with the path it lives in or clone the identity; the peer record's and the audit log's publishes rename a temporary file of their own into place through `tempfile`, which moves no key and replaces no file but the record or the log they just wrote; and no source of the identity module outside its access module truncates, deletes, copies onto or overwrites the key file: the one write path publishes a new file beside it, and a publish that would clobber an existing key is not on this list. The access module is where a private file is created, which needs a writable handle, and it cannot reach the key by name",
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
        claim: "a key is minted in exactly one place — `Identity::mint`, in the module that owns the key, from one draw of the system's randomness — and reached from exactly one place, the key file's create path, which runs only when no key file is there; no other source, the test rig included, builds a key pair or names the mint at all",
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
        claim: "the beacon's server bounds its send side to `CONNECTION_WINDOW` — the same figure the transport advertises as its receive window, and one of the two windows the capacity charges a connection — in exactly one call site, so no connection can make the beacon hold about nine times what the books say; the transport exposes setters and no getters, so the source is what proves it",
        scope: &["beacon/src/config.rs"],
        control: "transport.send_window(quinn::VarInt::from_u32(1 << 20));",
        check: server_send_window_is_the_connection_window,
    },
    Invariant {
        id: "beacon.no_other_send_window",
        claim: "no beacon source but `beacon/src/config.rs` sets a send window: the library's client keeps the transport's own send bound, because what a peer machine holds is not the beacon's, so the server's one call is the whole of what the beacon holds against a connection",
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
        claim: "the transfer layer names no `Capability` value of its own and asks no question of its own: its one decision is `Rights::may_take_file`, whose inputs are the transport's peer, the floor and the moment, so a transfer's name cannot select a permission or reach a grant; the module that owns the name reads no meaning into it — it is never split, trimmed, matched by prefix or suffix, parsed or case-folded, because the crate compares two names for equality — while the shipped sink is the one place that reads a name's characters for anything else: to prove it is one path component before it becomes a path",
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
        claim: "the machine's beacon registration is made and read in one file — the presence — and nowhere else under the crate's sources: the beacon keeps one registration per peer, so a second session that registers displaces the machine's, and a second reader takes a pushed introduction the ceremony was waiting for. The harness's rig registers raw sessions of its own, which the claim's scope leaves out; the two sessions the crate opens elsewhere — the manager's lookup and the tunnel's own ask — register nothing and read nothing, and nothing in the beacon's server or its entry point opens a client session at all",
        scope: &["src/"],
        control: "let lifetime = session.register().await?;\nlet flight = session.next_introduction_within(WAIT).await?;",
        check: one_beacon_registration,
    },
    Invariant {
        id: "peer.one_protocol_version",
        claim: "the peer protocol's version is one constant — `PROTOCOL_VERSION`, declared once beside the exchange that carries it and the byte a fact carries whether the fact is sent or kept — and no frame or payload module declares a `*VERSION` constant of its own; the four peer-side durable files each carry their own, and those four are the only other place a `*VERSION` constant belongs in the peer layer",
        scope: &["src/peer.rs", "src/peer/"],
        control: "const PAYLOAD_VERSION: u8 = 1;",
        check: one_peer_protocol_version,
    },
];

/// The invariant with this id, for a case that has to run one directly.
#[must_use]
pub fn find(id: &str) -> Option<&'static Invariant> {
    INVARIANTS.iter().find(|invariant| invariant.id == id)
}

/// Every source file the invariants cover: the whole workspace, because a
/// wall-clock sleep or an environment lookup in a test breaks the same promises as
/// one in the code under test, and a `build.rs`, `benches/` or `examples/` added to
/// a crate is scanned without this function changing. Two kinds of directory are
/// passed over: `target/`, which holds the dependencies' sources, and dotted
/// directories, which hold tool state. The table is skipped too, and a file's
/// [`EXEMPT`] entry only takes it out of the invariants it names.
///
/// Paths are relative to the workspace root and always use `/`, so a finding
/// reads the same on every host.
#[must_use]
pub fn workspace_sources() -> Vec<Source> {
    let workspace_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the harness sits in the workspace");
    // Read once: a reachability check that re-walked `src/` per file would cost the scan the tree
    // once for every file that declares a public type.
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
                // `target/` holds the dependencies' sources and a dotted directory
                // holds tool state: neither is this workspace's code, so both are
                // passed over. A vendored dependency would need its own rule.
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
    // `env::` catches every runtime lookup, whatever the name — `var`, `args`,
    // `current_dir`, `temp_dir`, `current_exe`, `home_dir`, … — and `std::env`
    // catches the import that would put it behind a shorter path.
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
    // A `static` item is process-wide whatever its type: `static mut` and
    // `static AtomicU64` are the same hazard, so the declaration is what is
    // checked, not the mutability keyword.
    for (line, text) in code_lines(&source.text) {
        if declares_static(text) {
            findings.push(Finding {
                path: source.path.clone(),
                line,
                detail: format!("declares process-wide state: {}", text.trim()),
            });
        }
    }
    findings
}

/// One code line with its attribute prefix and visibility stripped, so what is left starts at the
/// item itself.
fn item_of(line: &str) -> Option<&str> {
    let mut rest = line.trim();
    // An attribute written on the same line as the item: `#[cfg(test)] static …`.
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

/// Whether one code line opens a `static` item, whatever its visibility and
/// attribute prefix.
///
/// The item may be split across lines (`pub static` and the name on the next),
/// so a line that ends at the `static` keyword counts: the declaration is what
/// matters, not what follows it.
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

/// Every enum a host can reach carries `#[non_exhaustive]`, so a host's match always has a
/// wildcard and the compiler never silently misses a variant a later build adds.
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
            findings.push(Finding {
                path: source.path.clone(),
                line: index + 1,
                detail: "an enum a host can reach is not marked `#[non_exhaustive]`".to_owned(),
            });
        }
    }
    findings
}

/// The failure types a host can reach answer the one question about failure: a type whose name
/// marks it as a failure, or as a state answer's outcome, and which never says whether a person's
/// act changes it fails.
fn every_failure_answers_person_can_help(source: &Source) -> Vec<Finding> {
    let Some(found) = reachable_types_in(source) else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    for (index, name, _) in &found.types {
        if !answers_the_person_question(name) {
            continue;
        }
        if !declares_person_can_help(&found.lines, name) {
            findings.push(Finding {
                path: source.path.clone(),
                line: index + 1,
                detail: format!("`{name}` is a failure type with no `person_can_help`"),
            });
        }
    }
    findings
}

/// The `pub enum` and `pub struct` declarations a host can reach in one source, with the source's
/// lines.
struct ReachableTypes<'a> {
    lines: Vec<&'a str>,
    /// Each reachable declaration's line index, name, and whether it is an enum.
    types: Vec<(usize, String, bool)>,
}

/// The `pub enum` and `pub struct` declarations a host can reach in one source.
///
/// Reachability is the crate's own module walk, the one the inventory reads: a type in a module no
/// host can name — the rights decision's `Speaker`, behind a `pub(crate) mod` — is not one a host
/// matches, while one a reachable module re-exports is. A source no tree holds is judged as a
/// crate root, where every top-level `pub` item is reachable by definition. `None` when the source
/// declares no public type at all, so the walk is not run for a file it cannot judge.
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
    // Both checks that read this are scoped to `src/`, so the module is always derived; a path
    // outside it would be looked up under the crate root's own key, which is where a declaration
    // at the crate root lives.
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

/// The name a `pub enum` or `pub struct` declaration line opens with.
fn type_name(rest: &str) -> String {
    rest.chars()
        .take_while(|character| character.is_alphanumeric() || *character == '_')
        .collect()
}

/// Whether the `impl {name}` block of a type declares `person_can_help`: a method in the type's
/// own block, not in a sibling type's.
fn declares_person_can_help(lines: &[&str], name: &str) -> bool {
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
            if held_trimmed.contains("fn person_can_help") {
                return true;
            }
        }
    }
    false
}

/// The names a failure type goes by: an error, a refusal, a failure, a malformed payload, and the
/// outcome and reason types a host receives from a state answer.
///
/// The name is the matcher: a reachable type named in none of these shapes is not judged, so a
/// failure type called something else would escape both this check and the enum-marker one. The
/// vocabulary is this crate's, and every name in it is listed here.
fn answers_the_person_question(name: &str) -> bool {
    name.ends_with("Error")
        || name.ends_with("Refusal")
        || name.ends_with("Failure")
        || name.ends_with("Malformed")
        || name.ends_with("Reason")
        || matches!(
            name,
            "Insecurity" | "Step" | "ActionAnswer" | "Listing" | "TransferLimit" | "ViewOutcome"
        )
}

fn no_external_processes(source: &Source) -> Vec<Finding> {
    forbidden(source, &["process::Command", "Command::new"])
}

fn handle_names_no_path(source: &Source) -> Vec<Finding> {
    forbidden(source, &["Path"])
}

/// The ways the key can be replaced, or taken away with the path that holds it.
///
/// Removing a directory, copying a path and renaming a path judge every shipped
/// source: the first destroys the key with the directory it lives in, the second
/// clones the identity, and the third can move the storage root or publish over the
/// key. The record publishes with `tempfile`'s persist, not `fs::rename`, so no
/// shipped source needs a rename. The forms that write one file judge the identity
/// module.
fn no_key_replacement(source: &Source) -> Vec<Finding> {
    // Removing a directory, copying a path or renaming a path can take the key with
    // it, wherever it happens: these judge every shipped source.
    let mut findings = forbidden(source, &["remove_dir", "fs::copy", "fs::rename"]);
    // The one file that creates the crate's private files on unix needs a writable handle, and
    // answers this invariant through the exemption table rather than a skip here: `create_new`
    // never opens what is already there, and the exemption is proved by the summary check.
    if !in_scope(IDENTITY_SCOPE, &source.path) {
        return findings;
    }
    // Writing one file judges the module that owns the key. `create_new` is the one
    // write it performs, and it lives in `tempfile`, which is not on this list
    // because its temporary file is not the key. `persist(` is the overwriting
    // publish beside the one this crate uses; `persist_noclobber(` does not contain
    // it, so the safe call stays legal while the one that clobbers a racing
    // creator's key does not.
    findings.extend(forbidden(
        source,
        &[
            "remove_file",
            "fs::write",
            "File::create",
            "persist(",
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
    // The literal a new code path would write, and the function it would use to
    // build the key's path: either is a second way to the key, which is what this
    // claim forbids. The seam's path module is the one caller allowed: it names the
    // key file for a backup and builds no path. The function is matched by its bare
    // name, so `keyfile::file_in(..)`, a brace import and an alias all count; a longer
    // name that merely ends in it (`tempfile_in`) does not.
    let mut findings = forbidden(source, &[KEY_FILE_NAME]);
    if source.path == KEY_PATH_SOURCE {
        return findings;
    }
    for (line, text) in code_lines(&source.text) {
        if names_file_in(text) {
            findings.push(Finding {
                path: source.path.clone(),
                line,
                detail: format!("uses `file_in`: {}", text.trim()),
            });
        }
    }
    findings
}

/// Whether a line names the function `file_in`, not a longer identifier it ends.
fn names_file_in(text: &str) -> bool {
    let ident = |character: char| character.is_alphanumeric() || character == '_';
    text.match_indices("file_in").any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + "file_in".len()..].chars().next();
        !before.is_some_and(ident) && !after.is_some_and(ident)
    })
}

/// Every line of `source` that names one of `forms`, one entry per occurrence, so two
/// occurrences written on one line are two.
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
    // The mint is defined in the key's own module and reached by name from the key file's
    // create path. Every other source, the test rig included, may name neither the pair
    // constructor nor the mint: either would be a second way to become a new machine.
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
        // A stored key is rebuilt from its seed and a new one is minted from fresh material, and
        // both expand it through the module's one construction: exactly one pair construction, and
        // exactly one draw of randomness.
        match found.as_slice() {
            [_] => {}
            [] => findings.push(Finding {
                path: KEY_MINT_SOURCE.to_owned(),
                line: 1,
                detail: "the key's module builds no key pair at all".to_owned(),
            }),
            [second, ..] => findings.push(Finding {
                path: KEY_MINT_SOURCE.to_owned(),
                line: *second,
                detail: format!(
                    "the key's module builds a key pair {} times; every expansion goes through \
                     one construction",
                    found.len()
                ),
            }),
        }
        let draws = occurrences(source, &[MINT_RANDOM]);
        match draws.as_slice() {
            [_] => {}
            [] => findings.push(Finding {
                path: KEY_MINT_SOURCE.to_owned(),
                line: 1,
                detail: "the key's module draws no fresh key material, so no key is minted"
                    .to_owned(),
            }),
            [_, second, ..] => findings.push(Finding {
                path: KEY_MINT_SOURCE.to_owned(),
                line: *second,
                detail: format!(
                    "the key's module draws fresh key material {} times; a key is minted once",
                    draws.len()
                ),
            }),
        }
    } else {
        // The key file's module reaches the mint once: the create path, which runs only when
        // no key file is there. A second call would be a second way to mint.
        match found.as_slice() {
            [_] => {}
            [] => findings.push(Finding {
                path: KEY_FILE_SOURCE.to_owned(),
                line: 1,
                detail: "the key file's module never reaches the mint".to_owned(),
            }),
            [_, second, ..] => findings.push(Finding {
                path: KEY_FILE_SOURCE.to_owned(),
                line: *second,
                detail: format!(
                    "the key file's module mints a key {} times; there must be one",
                    found.len()
                ),
            }),
        }
    }
    findings
}

fn no_persistent_state(source: &Source) -> Vec<Finding> {
    forbidden(source, &["std::fs", "OpenOptions", "File::"])
}

/// The server's send window is the one figure the books charge, set once.
///
/// `quinn` exposes the transport setters and no getters, so what the server configured cannot be
/// read back from a connection; the source is what proves it. The transport's own default is about
/// nine times this figure, so a missing call would let one connection retain about nine times the
/// send side the books charge, and a second call would be a second answer to what one connection
/// costs.
fn server_send_window_is_the_connection_window(source: &Source) -> Vec<Finding> {
    let (mut first, mut calls, mut exact) = (None, 0, 0);
    for (line, text) in code_lines(&source.text) {
        if !text.contains("send_window(") {
            continue;
        }
        first.get_or_insert(line);
        calls += 1;
        exact += usize::from(text.contains("send_window(CONNECTION_WINDOW)"));
    }
    if calls == 1 && exact == 1 {
        return Vec::new();
    }
    vec![Finding {
        path: source.path.clone(),
        line: first.unwrap_or(1),
        detail: format!(
            "the server sets the send window {calls} time(s), {exact} of them to CONNECTION_WINDOW; \
             it must set it once, to that figure"
        ),
    }]
}

/// The beacon's server configuration: the one beacon source that bounds a send side.
const SERVER_CONFIG_FILE: &str = "beacon/src/config.rs";

/// No beacon source but the server's configuration bounds its own send side.
///
/// The library's client keeps the transport's default, because what a peer machine holds is not the
/// beacon's; a second call anywhere in the beacon would be a second answer to what one connection
/// costs it.
fn only_the_server_bounds_a_send_window(source: &Source) -> Vec<Finding> {
    if source.path == SERVER_CONFIG_FILE {
        return Vec::new();
    }
    forbidden(source, &["send_window("])
}

/// A machine's beacon registration is made and read in one file: the presence.
///
/// The beacon keeps one registration per peer and the latest wins, so a session that registers
/// elsewhere displaces the machine's — the machine becomes unfindable and a flight pushed to the
/// displaced registration is never read. The same goes for a second reader: the beacon hands each
/// pushed introduction to one `accept_uni` caller, so a reader outside the presence takes flights
/// meant for the ceremony. The scan is lexical — the method calls are the vocabulary such a
/// second registration or reader would have to use — and the presence being the only caller is
/// what makes the property structural.
fn one_beacon_registration(source: &Source) -> Vec<Finding> {
    if source.path == PRESENCE_FILE {
        return Vec::new();
    }
    forbidden(source, &[".register()", ".next_introduction_within("])
}

/// The four peer-side durable formats, whose version bytes are their own and not the peer
/// protocol's: disk, not wire. The key file's is the identity's, outside this scope.
const DISK_VERSION_FILES: &[&str] = &[
    "src/peer/actions/store.rs",
    "src/peer/audit.rs",
    "src/peer/messages/store.rs",
    "src/peer/record.rs",
];

/// A `const` whose name ends in `VERSION`, with its declared name.
fn declared_version(line: &str) -> Option<&str> {
    let name = item_of(line)?
        .strip_prefix("const ")?
        .split(':')
        .next()?
        .trim();
    name.ends_with("VERSION").then_some(name)
}

/// The peer protocol's version is one constant, and only the peer-side durable formats carry
/// another.
///
/// Every frame and payload of the peer protocol reads the same number, so a wire format that grew
/// its own `*VERSION` constant would be a second number to move in step with the first. The four
/// durable formats this scan covers — the record, the audit log, the message queue and the action
/// memory — each carry their own version under the same exact-match rule, and those four files are
/// the one place such a constant belongs outside `PROTOCOL_VERSION`, which is declared once beside
/// the exchange that carries it. The stored fact is not a fifth number: its byte is
/// `PROTOCOL_VERSION` itself, because the fact is the exchange's payload and is kept in a record.
/// The key file's own version and the beacon protocol's are outside the peer layer and outside this
/// scan.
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
            findings.push(Finding {
                path: source.path.clone(),
                line,
                detail: format!(
                    "declares `{name}`, a second version beside `PROTOCOL_VERSION`: {}",
                    text.trim()
                ),
            });
        }
    }
    findings
}

/// A peer layer names no capability and asks no question of its own.
///
/// Its one decision is a rights method whose inputs are the transport's peer, the floor
/// and the moment: nothing a body says is an input, so no body can select a capability, ask a
/// question or reach a grant. The tokens are the layer's own: a grant, a withdrawal, a binding
/// or a decision taken here would be a second path from bytes to a right. The scan is lexical —
/// it pins the vocabulary such a path would have to use — and the signatures are what make the
/// property structural: a body enters as bytes, and the only capability is the one the rights
/// method fixes on the receiver's side.
fn layer_names_no_capability(source: &Source) -> Vec<Finding> {
    forbidden(source, NAME_DECIDES)
}

/// The tokens that would let bytes select something here: a capability, a question, a grant or a
/// decision taken in the layer itself.
const NAME_DECIDES: &[&str] = &[
    "Capability",
    "Question",
    "grant(",
    "withdraw(",
    "bind(",
    "decide(",
];

/// The tokens that would make the layer read a meaning into a name rather than carry it.
///
/// The frame codec parses frames — a magic, a version, a stated length — so this scan is the
/// layer's own module, where a name is a key: two names are compared for equality and nothing
/// else. A name that is split, trimmed, prefix-matched, parsed or case-folded could select a
/// path, a permission or a transfer.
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

/// The transfer layer's one decision, and the name it carries: no capability of its own, and no
/// meaning read into the name in the module that owns it.
fn name_decides_nothing(source: &Source) -> Vec<Finding> {
    let mut tokens = NAME_DECIDES.to_vec();
    if source.path == TRANSFER_MODULE {
        tokens.extend_from_slice(NAME_IS_OPAQUE);
    }
    forbidden(source, &tokens)
}

/// The module that owns the transfer's decisions never turns a name into a path and never touches
/// a file: a sink — the shipped `Directory` or the product's own — is the only thing that decides
/// where bytes land.
fn name_is_not_a_path(source: &Source) -> Vec<Finding> {
    forbidden(
        source,
        &[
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
        ],
    )
}

/// The transfer layer's other files keep that promise, and the one that keeps the product's
/// received files must prove a name is one path component before it builds one: it builds a final
/// path in one place, that place takes the proof the rule returns, and the proof is built nowhere
/// else.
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
    let mut finding = |detail: String| {
        findings.push(Finding {
            path: source.path.clone(),
            line: 1,
            detail,
        });
    };
    if joins != 1 {
        finding(format!(
            "builds a final path in {joins} places, not the one"
        ));
    }
    if !takes_proof {
        finding("its path builder does not take the value the bare-name rule returns".to_owned());
    }
    if proofs != 1 {
        finding(format!(
            "builds that value in {proofs} places, not the rule's one"
        ));
    }
    findings
}

/// No file under the peer layer accepts a stream of the pair's connection: the two
/// that do are the documented exemptions, and `peer.one_acceptor_per_file` holds each
/// of them to one. A service that accepted its own stream would race the inbox and
/// could take a frame meant for the other layer.
fn one_stream_acceptor(source: &Source) -> Vec<Finding> {
    forbidden(source, &["accept_bi("])
}

/// Each acceptor file has at most one `accept_bi` call site: the binding exchange's first
/// stream and the inbox's every stream after it. A second call site in either file would be a
/// second reader of the same connection, racing the first for streams it may not own — it could
/// take a frame meant for the other layer. The exemption test holds each file to at least one,
/// since a file that stopped accepting would leave its half of the connection unread.
fn one_acceptor_per_file(source: &Source) -> Vec<Finding> {
    // Occurrences are counted, not lines, so two calls written on one line are two.
    let acceptors: Vec<usize> = code_lines(&source.text)
        .flat_map(|(line, text)| std::iter::repeat_n(line, text.matches("accept_bi(").count()))
        .collect();
    if let [_, second, ..] = acceptors.as_slice() {
        return vec![Finding {
            path: source.path.clone(),
            line: *second,
            detail: format!(
                "has {} `accept_bi` call sites; each acceptor file has one reader, so remove all \
                 but one",
                acceptors.len()
            ),
        }];
    }
    Vec::new()
}
