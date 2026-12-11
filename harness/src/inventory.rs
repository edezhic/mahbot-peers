//! The capability inventory, the check that pairs it with recorded cases, and the run that asks
//! those cases for their verdicts.
//!
//! The behaviours this workspace claims are listed here: either witnessed by a recorded case
//! or recorded as unproducible, with the fact that puts the case out of reach here and the
//! procedure that produces it elsewhere. The check runs in both directions, because either half
//! can drift: an entry with no case fails, and a case whose entry no longer exists fails.
//!
//! The pairing reads the tables and runs nothing; [`run`] runs the cases, as wide as the machine
//! and with a bound on each one, so a stuck case fails the run by name instead of ending it.
//!
//! The list is maintained by hand and the check cannot prove it exhaustive; it
//! proves that what is listed is witnessed, and that nothing is witnessed that
//! is not listed. It also judges every recorded procedure, on every host, because a
//! record nobody here can run is worth only what an operator can follow: a blank
//! one, one with an unfilled `<placeholder>`, one that changes a key file without
//! saying its root is a scratch one, one that quotes a repair ending in `it`
//! instead of naming the file, and one whose code span names an item the published
//! crate keeps to itself are each a violation.
//!
//! Two of those rules read the sources rather than the table, so neither can drift from the
//! code. Which names a procedure may not spell is read from `src/`: a `pub(crate)` method, a
//! type of a module the crate keeps to itself, and a path into one are the closed surface, and a
//! name a reachable module re-exports is not. An item gated by a `#[cfg(feature = …)]` attribute
//! is not part of the surface a default build exposes. The other source rule keeps the seam's own
//! case file honest: it may drive the rig's fixtures, but its text may not name
//! `mahbot_peers::internals` as code.
//!
//! The rig's own cases reach the closed surface through its shared fixtures, so the closure is
//! not proven per case. It is proven by the consumer-view gate — `cargo check`, `clippy` and
//! `doc` for `mahbot-peers` alone, with the `internals` feature off — which is the build the
//! published crate has.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::num::NonZeroUsize;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::{self, available_parallelism};
use std::time::Duration;

use crate::clock::{Bounded, bounded};

/// One behaviour this workspace claims, and whether a case witnesses it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capability {
    /// Stable id, namespaced by owner: `library.identity.…`, `library.peer.…`.
    pub id: &'static str,
    /// `Some` with the fact that puts the case out of reach, when no case can exist
    /// here; the procedure an operator elsewhere follows is the entry's own, so the
    /// two cannot part company.
    pub unproducible: Option<&'static str>,
    /// The recorded procedure that produces the state elsewhere, if this entry has
    /// one — attached to the entry so no id can be typed twice or misspelt, and set
    /// whichever branch of a `cfg!` built the entry.
    pub procedure: Option<&'static str>,
}

impl Capability {
    /// An entry that a recorded case must witness.
    #[must_use]
    pub const fn witnessed(id: &'static str) -> Self {
        Self {
            id,
            unproducible: None,
            procedure: None,
        }
    }

    /// An entry that no case here can witness: why not, and how a host that can
    /// produces it.
    #[must_use]
    pub const fn unproducible(id: &'static str, why: &'static str, how: &'static str) -> Self {
        Self {
            id,
            unproducible: Some(why),
            procedure: Some(how),
        }
    }

    /// The same entry with its recorded procedure, for a host that witnesses the state
    /// and still has to judge the text an operator elsewhere follows.
    #[must_use]
    pub const fn with_procedure(mut self, how: &'static str) -> Self {
        self.procedure = Some(how);
        self
    }
}

/// A recorded case that witnesses at least one capability; one case may carry several
/// claims. The case runs once, whatever the number.
#[derive(Clone, Copy)]
pub struct Witness {
    /// Stable id, unique across the table; this is the "recorded case".
    pub id: &'static str,
    /// The capability ids this case speaks for.
    pub capabilities: &'static [&'static str],
    /// Which run holds it: the standard one, or the slow one started on purpose.
    pub run: Run,
    /// The case itself. It returns `Err` with the reason it failed.
    pub case: fn() -> Result<(), String>,
}

/// Which run a case belongs to.
///
/// `Standard` is `cargo test`; `Slow` is the command the README's "Building and testing" names,
/// started on purpose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Run {
    /// Runs under `cargo test`.
    Standard,
    /// Runs under the slow command only; see the README's "Building and testing".
    Slow,
}

impl fmt::Debug for Witness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Witness")
            .field("id", &self.id)
            .field("capabilities", &self.capabilities)
            .finish_non_exhaustive()
    }
}

/// One way a check fails: a disagreement between the inventory and the witness table, a case's
/// verdict, or a case's cost.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Violation {
    DuplicateCapability(&'static str),
    DuplicateWitness(&'static str),
    /// The inventory is empty, so the check proves nothing.
    NoCapabilities,
    /// A case speaks for an entry already declared impossible.
    WitnessForUnproducible {
        witness: &'static str,
        capability: &'static str,
    },
    /// A capability no case speaks for and no reason excuses.
    Unwitnessed {
        capability: &'static str,
    },
    /// A case for a capability the inventory no longer lists.
    OrphanWitness {
        witness: &'static str,
        capability: &'static str,
    },
    /// An entry marked unproducible without saying what puts the case out of reach.
    NoReason {
        capability: &'static str,
    },
    /// An entry marked unproducible without saying how a host that can produces it.
    NoProcedure {
        capability: &'static str,
    },
    /// A procedure with an unfilled placeholder such as `<root>` or `<path>`: the
    /// operator cannot run it, and could aim it at anything.
    Placeholder {
        capability: &'static str,
        placeholder: &'static str,
    },
    /// A procedure that changes a key file without saying its root is a scratch one.
    /// Aimed at an installation's own root while it runs, it would leave that machine
    /// unable to load its key.
    NotOnScratchRoot {
        capability: &'static str,
    },
    /// A procedure quoting a repair that ends in `it` rather than naming the file: the
    /// runtime message carries the path, so a quote without one is stale and not a
    /// command an operator can run.
    PathlessCommand {
        capability: &'static str,
    },
    /// The case ran and its claim did not hold.
    Failed {
        witness: &'static str,
        capability: &'static str,
        detail: String,
    },
    /// The case panicked instead of returning a verdict.
    Panicked {
        witness: &'static str,
        capability: &'static str,
        detail: String,
    },
    /// A case answered, but cost more real time than any case in the run should: it has grown
    /// past its neighbours, and its cost is the work it does. Cost is a property of the case, not
    /// of each claim it speaks for, so this is reported once.
    Slow {
        witness: &'static str,
        took: Duration,
        budget: Duration,
    },
    /// The case did not answer within the bound the run gave it: it waits on something no clock
    /// will wake, and the runner abandoned it rather than wait for it.
    TimedOut {
        witness: &'static str,
        capability: &'static str,
        bound: Duration,
    },
    /// The inventory judged fewer procedures than `PROCEDURE_FLOOR`, so one has gone missing.
    ProcedureFloor {
        judged: usize,
    },
    /// A procedure names an item the published crate does not expose, so an operator
    /// following it would reach for something a consumer cannot call.
    ProcedureNamesPrivate {
        capability: &'static str,
        name: String,
    },
    /// The seam's own case file names the rig's one mechanism as code. The file drives fixtures
    /// built on the mechanism, but its own text must exercise the published surface, so a case
    /// cannot reach a closed item the way a consumer cannot.
    SeamFileReachesInternals,
    /// A public name a host can reach by more than one path.
    NameHasTwoPaths {
        name: String,
        modules: Vec<String>,
    },
    /// A reachable type carries a type no public module exposes: a host can hold the value but
    /// cannot name its type.
    UnnameablePayload {
        name: String,
        held: String,
    },
    /// The one-path rule did not report a surface that exposes one name from two modules, so it
    /// is blind and every clean surface passes it vacuously.
    OnePathRuleBlind,
    /// The one-path rule did not report a glob re-export that exposes a second path, so it is
    /// blind to the shape a glob creates.
    GlobRuleBlind,
    /// The payload rule did not report a reachable type carrying a closed type, so it is blind.
    PayloadRuleBlind,
    /// The reachability walk did not treat a `pub enum` a closed module declares and a reachable
    /// one re-exports as reachable, so both enum checks would pass over it.
    ReexportRuleBlind,
    /// The payload rule did not report a reachable type whose public method takes or returns a
    /// closed type, so a public call's unnameable value passes it.
    SignatureRuleBlind,
    /// The reachability walk did not follow a re-export through two closed modules, so a type the
    /// tree lifts that way is treated as unreachable and both enum checks pass over it.
    TwoHopRuleBlind,
    /// The published source could not be read, so a procedure naming a closed item would pass a
    /// scan that read nothing. A scan that saw no surface must not pass.
    SurfaceUnreadable,
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateCapability(id) => write!(f, "capability {id} is listed twice"),
            Self::DuplicateWitness(id) => write!(f, "witness {id} is listed twice"),
            Self::NoCapabilities => f.write_str("the inventory is empty"),
            Self::WitnessForUnproducible {
                witness,
                capability,
            } => write!(
                f,
                "witness {witness} speaks for {capability}, which is declared unproducible"
            ),
            Self::Unwitnessed { capability } => {
                write!(f, "capability {capability} has no witness")
            }
            Self::OrphanWitness {
                witness,
                capability,
            } => {
                write!(
                    f,
                    "witness {witness} speaks for unknown capability {capability}"
                )
            }
            Self::NoReason { capability } => {
                write!(
                    f,
                    "capability {capability} is unproducible without saying why"
                )
            }
            Self::ProcedureFloor { judged } => write!(
                f,
                "the inventory judged {judged} recorded procedures, fewer than the floor of \
                 {PROCEDURE_FLOOR}"
            ),
            Self::NoProcedure { capability } => {
                write!(
                    f,
                    "capability {capability} is unproducible without saying how it is produced"
                )
            }
            Self::Placeholder {
                capability,
                placeholder,
            } => write!(
                f,
                "capability {capability} has the unfilled placeholder {placeholder} in its \
                 procedure, so an operator cannot run it as written"
            ),
            Self::NotOnScratchRoot { capability } => write!(
                f,
                "capability {capability} changes a key file without saying its root is a \
                 scratch one, so an operator could aim it at a live installation"
            ),
            Self::PathlessCommand { capability } => write!(
                f,
                "capability {capability} quotes a repair that ends in `it` instead of \
                 naming the file, which is not the command the program prints"
            ),
            Self::Failed {
                witness,
                capability,
                detail,
            } => write!(f, "witness {witness} for {capability} failed: {detail}"),
            Self::Panicked {
                witness,
                capability,
                detail,
            } => {
                write!(f, "witness {witness} for {capability} panicked: {detail}")
            }
            Self::Slow {
                witness,
                took,
                budget,
            } => write!(
                f,
                "witness {witness} took {took:?}, at or past the {budget:?} the run allows: it has \
                 grown past its neighbours, and its cost is the work it does"
            ),
            Self::TimedOut {
                witness,
                capability,
                bound,
            } => write!(
                f,
                "witness {witness} for {capability} did not answer within {bound:?}: it waits on \
                 something no clock will wake"
            ),
            Self::ProcedureNamesPrivate { capability, name } => write!(
                f,
                "capability {capability} has a procedure naming `{name}`, which the published \
                 crate does not expose"
            ),
            Self::SeamFileReachesInternals => {
                f.write_str("the seam's case file names the rig's `internals` mechanism as code")
            }
            Self::NameHasTwoPaths { name, modules } => write!(
                f,
                "`{name}` is reachable by {} public paths: {}",
                modules.len(),
                modules.join(", ")
            ),
            Self::UnnameablePayload { name, held } => write!(
                f,
                "`{name}` carries `{held}`, which no public module exposes: a host can hold the \
                 value but cannot name its type"
            ),
            Self::OnePathRuleBlind => f.write_str(
                "the one-path rule did not report a name two modules expose, so it is blind",
            ),
            Self::GlobRuleBlind => f.write_str(
                "the one-path rule did not report a glob re-export that exposes a second path",
            ),
            Self::PayloadRuleBlind => f.write_str(
                "the payload rule did not report a reachable type carrying a closed type",
            ),
            Self::ReexportRuleBlind => f.write_str(
                "the reachability walk did not report a re-exported closed module's enum as \
                 reachable, so it is blind",
            ),
            Self::SignatureRuleBlind => f.write_str(
                "the payload rule did not report a public method carrying a closed type",
            ),
            Self::TwoHopRuleBlind => f.write_str(
                "the reachability walk did not follow a re-export through two closed modules",
            ),
            Self::SurfaceUnreadable => {
                f.write_str("the procedure scan cannot read the published source")
            }
        }
    }
}

/// What the check found.
pub type Report = crate::report::Report<Violation>;

/// The claims this workspace makes, for this host: the library's and the few the
/// harness keeps about its own machines.
///
/// An entry is a behaviour a caller may rely on. Entries only one platform can produce are
/// added by the platform table, so a host that cannot produce them says so with the
/// procedure that does, instead of passing over them.
#[must_use]
pub fn capabilities() -> Vec<Capability> {
    let mut all = CAPABILITIES.to_vec();
    all.extend(platform_capabilities());
    all
}

/// The seam file's text, read when this file is compiled so the check never scans nothing.
const SEAM_TEXT: &str = include_str!("witnesses/seam.rs");

/// The one mechanism a rig case reaches, spelled as a case file spells it.
const INTERNALS: &str = "mahbot_peers::internals";

/// `text` with comments and string-literal contents removed, ready to be searched for a path.
fn stripped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        match character {
            '/' if characters.peek() == Some(&'/') => {
                characters.next();
                for next in characters.by_ref() {
                    if next == '\n' {
                        out.push('\n');
                        break;
                    }
                }
            }
            '/' if characters.peek() == Some(&'*') => {
                characters.next();
                let mut depth = 1;
                while let Some(next) = characters.next() {
                    match next {
                        '/' if characters.peek() == Some(&'*') => {
                            characters.next();
                            depth += 1;
                        }
                        '*' if characters.peek() == Some(&'/') => {
                            characters.next();
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                out.push(' ');
            }
            '"' => {
                let mut escaped = false;
                for next in characters.by_ref() {
                    if escaped {
                        escaped = false;
                    } else if next == '\\' {
                        escaped = true;
                    } else if next == '"' {
                        break;
                    }
                }
                out.push(' ');
            }
            other => out.push(other),
        }
    }
    out
}

/// The shipped crate's closed surface, as its own sources spell it.
///
/// Read from `src/` when the check runs rather than kept as a hand-written list: a name that
/// becomes public stops being reported without anybody editing a table, and a name added to the
/// closed surface is caught the day it is added. A procedure is what an operator elsewhere
/// follows, so naming a closed type, method or module sends them to something a consumer of the
/// published crate cannot call.
#[derive(Debug, Default)]
struct ClosedSurface {
    /// `(type, method)` for every `pub(crate) fn` inside an `impl` block.
    members: BTreeSet<(String, String)>,
    /// `(type, method)` for every `pub fn` inside an `impl` block.
    public_members: BTreeSet<(String, String)>,
    /// Every item declared `pub(crate)` anywhere, and every top-level `pub` item of a module the
    /// crate keeps to itself.
    items: BTreeSet<String>,
    /// Every item declared `pub` in a reachable module, and every name a reachable module
    /// re-exports: what makes a bare name reachable.
    public_items: BTreeSet<String>,
    /// Every name a reachable module exposes as a public path, keyed to the modules that expose
    /// it: a name with two paths is a name a host cannot import twice.
    exposed: BTreeMap<String, BTreeSet<String>>,
    /// Every `pub enum` declared anywhere in the crate, keyed by the module that declares it and
    /// its name: the declarations the reachability walk has to answer for.
    enums: BTreeSet<(String, String)>,
    /// The module paths a reachable module globs (`pub use crate::peer::*`), each of which
    /// exposes every `pub` name the source module declares.
    globs: BTreeSet<(String, String)>,
    /// Every named re-export's full alias path and the full path it reaches for
    /// (`peer::transfer::SinkError` → `peer::transfer::sink::SinkError`), for every module: a
    /// re-export chain may pass through a module the crate keeps to itself, and only the last hop
    /// names the declaration.
    chains: BTreeMap<String, String>,
    /// The declaration paths a reachable module's re-export reaches once every hop is followed.
    resolved: BTreeSet<String>,
    /// Every name a module declares `pub`, reachable or not: what a glob exposes.
    declared: BTreeMap<String, BTreeSet<String>>,
    /// The type names each declared `pub enum`/`pub struct` carries in its body, keyed by
    /// `(module, name)`: a reachable type whose payload names a type no public module exposes is
    /// a value a host can hold but cannot name.
    payloads: BTreeMap<(String, String), BTreeSet<String>>,
    /// The type names a type's `pub fn` signatures carry, keyed by the module the `impl` block sits
    /// in and the type's name: a public call that takes or returns a type no public module exposes
    /// is the same unnameable value in another position. The block's module is the key because an
    /// `impl` may sit elsewhere than the declaration; [`Self::resolve_signature_owners`] answers
    /// the declaration it belongs to.
    signature_payloads: BTreeMap<(String, String), BTreeSet<String>>,
    /// The module paths the crate keeps to itself, `peer::connect` and `beacon` included.
    closed: BTreeSet<String>,
    /// The names that are modules rather than items: a procedure naming a module alone spells a
    /// word — the key file's own name is `identity.key` — while a path *into* one is a reach.
    modules: BTreeSet<String>,
}

impl ClosedSurface {
    /// Read every source under `src/`.
    ///
    /// `None` when the tree or one of its files cannot be read: a scan that read nothing must
    /// not pass, so the caller reports it instead of judging procedures against an empty set.
    fn read() -> Option<Self> {
        let root = std::path::Path::new(SRC);
        let mut files = Vec::new();
        walk(root, &mut files)?;
        files.sort();
        // The module path each file holds, keyed by the path this walk spells.
        let mut modules = BTreeMap::new();
        for file in &files {
            if let Some(module) = module_of(root, file) {
                modules.insert(file.clone(), module);
            }
        }
        let mut surface = Self::default();
        // The crate root is reachable; everything below is decided from what declares it.
        let mut reachable = vec![(modules.get(&root.join("lib.rs"))?.clone(), false)];
        let mut seen = BTreeSet::new();
        while let Some((module, closed)) = reachable.pop() {
            if !seen.insert(module.clone()) {
                continue;
            }
            let Some(file) = modules
                .iter()
                .find(|(_, held)| **held == module)
                .map(|(path, _)| path.clone())
            else {
                continue;
            };
            let text = std::fs::read_to_string(&file).ok()?;
            for (name, visible) in declarations(&text) {
                let child = if module.is_empty() {
                    name.clone()
                } else {
                    format!("{module}::{name}")
                };
                let child_closed = closed || !visible;
                if child_closed {
                    surface.closed.insert(child.clone());
                }
                surface.modules.insert(name);
                reachable.push((child, child_closed));
            }
            surface.absorb(&text, &module, closed);
            // The hop a re-export names is recorded for every module: a re-export chain may pass
            // through a module the crate keeps to itself, and only its last hop names the
            // declaration the reachability checks answer for.
            surface.record_chains(&text, &module);
            // A name a reachable module re-exports is a name a consumer can write: the record's
            // own error type is `pub(crate)`-module machinery re-exported from `peer`, and a
            // procedure naming it is naming the published surface. `internals` is not reachable,
            // so what it re-exports stays closed.
            if !closed {
                surface.absorb_reexports(&text, &module);
            }
        }
        surface.resolve_chains();
        surface.resolve_signature_owners();
        Some(surface)
    }

    /// Follow every reachable module's re-export to the path that declares the name: a name a host
    /// writes may be lifted through a module the crate keeps to itself, and the declaration the
    /// reachability checks answer for is the last hop's.
    fn resolve_chains(&mut self) {
        let mut resolved = BTreeSet::new();
        for (name, modules) in &self.exposed {
            for module in modules {
                let mut path = format!("{module}::{name}");
                let mut seen = BTreeSet::new();
                while let Some(next) = self.chains.get(&path) {
                    if !seen.insert(path.clone()) {
                        break;
                    }
                    path.clone_from(next);
                }
                resolved.insert(path);
            }
        }
        self.resolved = resolved;
    }

    /// Answer, for each `impl` block, the module that declares the type it belongs to: a block may
    /// sit in a module other than its type's, so the bare owner name it carries is resolved against
    /// the declarations the walk found. An owner the block's own module declares is that one — the
    /// shape a same-named type elsewhere in the tree must not borrow — and anything else falls back
    /// to every module that declares the name, which judges one block against several same-named
    /// types rather than missing one. An owner no module declares is a trait's blanket `impl`, which
    /// has no payloads to judge.
    fn resolve_signature_owners(&mut self) {
        let declared: Vec<(String, String)> = self.payloads.keys().cloned().collect();
        let mut resolved: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
        for (own, types) in std::mem::take(&mut self.signature_payloads) {
            let holders = if self.payloads.contains_key(&own) {
                vec![own]
            } else {
                declared
                    .iter()
                    .filter(|(_, name)| *name == own.1)
                    .cloned()
                    .collect()
            };
            for holder in holders {
                resolved
                    .entry(holder)
                    .or_default()
                    .extend(types.iter().cloned());
            }
        }
        self.signature_payloads = resolved;
    }

    /// Take one file's items and members, given the module it holds and whether that module is
    /// reachable.
    fn absorb(&mut self, text: &str, module: &str, closed: bool) {
        let lines: Vec<&str> = text.lines().collect();
        let mut index = 0;
        while index < lines.len() {
            let line = lines[index];
            let top_level = !line.starts_with(char::is_whitespace);
            let trimmed = line.trim_start();
            if starts_with_keyword(trimmed, "impl") {
                let indent = line.len() - trimmed.len();
                let mut header = String::from(trimmed);
                let mut body = index + 1;
                while !header.contains('{') && body < lines.len() {
                    header.push(' ');
                    header.push_str(lines[body].trim());
                    body += 1;
                }
                if let Some(owner) = impl_owner(&header)
                    && !header.trim_end().ends_with("{}")
                {
                    // A block on the header's own line — `impl Error for X {}` — has no body to
                    // scan, and the next line is the next item rather than part of this one.
                    let mut inner = body;
                    while inner < lines.len() {
                        let held = lines[inner];
                        let held_trimmed = held.trim_start();
                        if held_trimmed == "}" && held.len() - held_trimmed.len() == indent {
                            break;
                        }
                        if let Some((visibility, kind, name)) = item(held_trimmed)
                            && kind == "fn"
                            && matches!(visibility, Visibility::Public | Visibility::Crate)
                        {
                            let member = (owner.clone(), name);
                            if visibility == Visibility::Public {
                                self.public_members.insert(member);
                                self.signature_payloads
                                    .entry((module.to_owned(), owner.clone()))
                                    .or_default()
                                    .extend(signature_types(&lines, inner));
                            } else {
                                self.members.insert(member);
                            }
                        }
                        inner += 1;
                    }
                    index = inner;
                }
            } else if top_level && let Some((visibility, kind, name)) = item(trimmed) {
                if visibility == Visibility::Public && kind == "enum" {
                    self.enums.insert((module.to_owned(), name.clone()));
                }
                if visibility == Visibility::Public {
                    self.declared
                        .entry(module.to_owned())
                        .or_default()
                        .insert(name.clone());
                }
                if matches!(visibility, Visibility::Public | Visibility::Crate)
                    && matches!(kind, "enum" | "struct")
                {
                    self.payloads.insert(
                        (module.to_owned(), name.clone()),
                        body_types(&lines, index, kind),
                    );
                }
                match visibility {
                    // A `pub` item of a module the crate keeps to itself is not reachable: the
                    // beacon's `Beacon` is `pub` and no consumer can name it. One a re-export
                    // lifts into a reachable module is reachable after all, which `public_items`
                    // answers from the re-export.
                    Visibility::Public if closed => {
                        self.items.insert(name);
                    }
                    Visibility::Public => {
                        // A declaration in a reachable module is a path a host writes, the same
                        // way a re-export is: one name declared here and re-exported there has
                        // two paths, so both are recorded in the one map.
                        if module != "peer::paths" {
                            self.exposed
                                .entry(name.clone())
                                .or_default()
                                .insert(module.to_owned());
                        }
                        self.public_items.insert(name);
                    }
                    Visibility::Crate => {
                        self.items.insert(name);
                    }
                    Visibility::Private => {}
                }
            }
            index += 1;
        }
    }

    /// Record one module's named re-export hops, reachable or not: a chain may pass through a
    /// module the crate keeps to itself, so the hop is the alias path and the path it reaches for.
    fn record_chains(&mut self, text: &str, module: &str) {
        for reexport in reexports(text, module) {
            if let Reexport::Named { name, path } = reexport {
                self.chains.insert(format!("{module}::{name}"), path);
            }
        }
    }

    /// Take one reachable module's re-exports: every name it lifts is a path a host writes.
    fn absorb_reexports(&mut self, text: &str, module: &str) {
        if module.starts_with("internals") {
            return;
        }
        for reexport in reexports(text, module) {
            match reexport {
                Reexport::Named { name, .. } => {
                    // `peer::paths` is the one public module whose function names collide with
                    // the modules they name, so it is the one exception to the one-path rule.
                    if module != "peer::paths" {
                        self.exposed
                            .entry(name.clone())
                            .or_default()
                            .insert(module.to_owned());
                    }
                    self.public_items.insert(name);
                }
                Reexport::Glob { path } => {
                    if module != "peer::paths" {
                        self.globs.insert((module.to_owned(), path));
                    }
                }
            }
        }
    }

    /// A surface built from synthetic sources, for the controls: the declaration, the re-export
    /// and the payload have to come out of the parser, not a hand-built map. A closed module
    /// stands for the machinery a consumer cannot name.
    fn scan(sources: &[(&str, &str, bool)]) -> Self {
        let mut surface = Self::default();
        for (module, text, closed) in sources {
            surface.absorb(text, module, *closed);
            surface.record_chains(text, module);
            if !closed {
                surface.absorb_reexports(text, module);
            }
        }
        surface.resolve_chains();
        surface.resolve_signature_owners();
        surface
    }

    /// The names a reachable module exposes from more than one module, whether by declaring the
    /// name `pub`, by re-exporting it, or by globbing a module that declares it: each has two
    /// public paths, so a host that imports both modules by glob cannot compile, and which one a
    /// bare name means is decided by accident.
    fn duplicate_paths(&self) -> Vec<(String, Vec<String>)> {
        let mut exposed = self.exposed.clone();
        for (module, source) in &self.globs {
            for name in self.declared.get(source).into_iter().flatten() {
                exposed
                    .entry(name.clone())
                    .or_default()
                    .insert(module.clone());
            }
        }
        exposed
            .iter()
            .filter(|(_, modules)| modules.len() > 1)
            .map(|(name, modules)| (name.clone(), modules.iter().cloned().collect()))
            .collect()
    }

    /// The reachable public types that carry a type no public module exposes: the `Role` shape,
    /// where a call returns a value a host can hold but cannot name. A type's body and its public
    /// methods are both places a payload sits.
    ///
    /// Nameability is the name's: a reachable module exposes it, or a module that declares it is
    /// reachable. The path is exact where the parser can follow it, but a re-export chain through
    /// a closed module and a type a macro generates are both invisible to it, so a name a
    /// reachable module exposes counts.
    fn unreachable_payloads(&self) -> Vec<(String, String)> {
        let mut declared: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for (module, name) in self.payloads.keys() {
            declared
                .entry(name.as_str())
                .or_default()
                .insert(module.as_str());
        }
        let mut found = Vec::new();
        for ((module, name), types) in &self.payloads {
            if !self.is_reachable(module, name) {
                continue;
            }
            let mut held = types.clone();
            if let Some(signature) = self.signature_payloads.get(&(module.clone(), name.clone())) {
                held.extend(signature.iter().cloned());
            }
            for held in &held {
                let Some(modules) = declared.get(held.as_str()) else {
                    continue;
                };
                let nameable = self.public_items.contains(held)
                    || modules
                        .iter()
                        .any(|declaring| self.is_reachable(declaring, held));
                if !nameable {
                    found.push((name.clone(), held.clone()));
                }
            }
        }
        found
    }

    /// Whether a declaration in `module` named `name` is a path a host can write.
    fn is_reachable(&self, module: &str, name: &str) -> bool {
        self.exposed
            .get(name)
            .is_some_and(|modules| modules.contains(module))
            // A re-export lifted through one or more modules the crate keeps to itself: the hop a
            // host writes names the last module, and the declaration is the one at the end.
            || self.resolved.contains(&format!("{module}::{name}"))
            // A reachable module that globs the declaring one exposes every name it declares.
            || (self
                .declared
                .get(module)
                .is_some_and(|names| names.contains(name))
                && self.globs.iter().any(|(_, source)| source == module))
    }

    /// The enums a host can reach: a `pub enum` declared in a reachable module, or one a reachable
    /// module re-exports from the module that declares it. The module is part of the key:
    /// `peer`'s `Refusal` and the beacon wire's `Refusal` are different types, and a closed
    /// module's `Refusal` is not reachable because `peer` re-exports its own.
    fn reachable_enums(&self) -> BTreeSet<(String, String)> {
        self.enums
            .iter()
            .filter(|(module, name)| self.is_reachable(module, name))
            .cloned()
            .collect()
    }

    /// Every type a host can reach, enums and structs alike: what a check that asks a question of
    /// a failure type has to answer for.
    fn reachable_types(&self) -> BTreeSet<(String, String)> {
        self.payloads
            .keys()
            .filter(|(module, name)| self.is_reachable(module, name))
            .cloned()
            .collect()
    }

    /// The names one procedure's code spans spell that the published crate keeps to itself.
    ///
    /// A span is tokenised on everything that is not alphanumeric, `_` or `::`, so `A::b` is read
    /// as the path it is and `b` as a bare name. A name is reported when the crate declares it
    /// closed and no `pub` item anywhere answers to it.
    fn private_names(&self, how: &str) -> Vec<String> {
        let mut found: Vec<String> = Vec::new();
        for span in how.split('`').skip(1).step_by(2) {
            for token in span.split(|character: char| {
                !character.is_ascii_alphanumeric() && character != '_' && character != ':'
            }) {
                let token = token.trim_matches(':');
                if token.is_empty() {
                    continue;
                }
                if self.names_a_closed_item(token) && !found.iter().any(|held| held == token) {
                    found.push(token.to_owned());
                }
            }
        }
        found
    }

    /// Whether one token names something the published crate does not expose.
    fn names_a_closed_item(&self, token: &str) -> bool {
        let segments: Vec<&str> = token.split("::").filter(|each| !each.is_empty()).collect();
        // A path into a closed module names the module: `beacon::Beacon` names `beacon`,
        // `peer::connect` names the closed `peer::connect`, `internals::peer::Connections` names
        // the closed `internals::peer`. A single word that is only a module is not a reach: a
        // procedure writing `beacon` names the service, not a call into the crate.
        if segments.len() > 1 && self.closed.contains(segments[0]) {
            return true;
        }
        for end in 2..=segments.len() {
            if self.closed.contains(&segments[..end].join("::")) {
                return true;
            }
        }
        match segments.as_slice() {
            // A bare name is an item, and a module is not one: a procedure writing `identity.key`
            // spells a file's name, not a call, so a name that is only a module is left alone.
            [] => false,
            [name] => {
                self.items.contains(*name)
                    && !self.public_items.contains(*name)
                    && !self.modules.contains(*name)
            }
            [.., owner, name] => {
                let member = ((*owner).to_owned(), (*name).to_owned());
                (self.members.contains(&member) && !self.public_members.contains(&member))
                    || (self.items.contains(*owner) && !self.public_items.contains(*owner))
            }
        }
    }
}

/// One `pub use` statement's contribution, as a reachable module spells it.
enum Reexport {
    /// A name the module lifts, and the full path it reaches for (`peer::Refusal`).
    Named { name: String, path: String },
    /// A module whose every `pub` name the statement exposes.
    Glob { path: String },
}

/// The re-exports one reachable module spells, as its `pub use` statements write them.
///
/// A named re-export carries the name a consumer writes and the full path the statement reaches
/// for, so `Malformed as KeyFileMalformed` still lifts `identity::keyfile::Malformed` and a closed
/// module's `TransportError` is reachable because `peer` re-exports it. A glob names no name but
/// exposes every `pub` name of the module it reaches for. `self`/`super`/`crate` are path words
/// rather than names. The statement may span lines, so the gather runs until the semicolon. A
/// `pub use` behind a `#[cfg(feature = …)]` attribute is skipped: the name it lifts is not in a
/// default build, so a consumer cannot write it. The crate's own `internals` feature is the case
/// that matters, and the rule is stated for any feature gate rather than that one name.
fn reexports(text: &str, module: &str) -> Vec<Reexport> {
    let lines: Vec<&str> = text.lines().collect();
    let mut names = Vec::new();
    let mut gated = false;
    let mut index = 0;
    while index < lines.len() {
        let trimmed = lines[index].trim_start();
        if trimmed.starts_with("#[") {
            let (attribute, next) = attribute_at(&lines, index);
            if cfg_gates_a_feature(&attribute) {
                gated = true;
            }
            index = next;
            continue;
        }
        if trimmed.starts_with("///") || trimmed.starts_with("//!") {
            index += 1;
            continue;
        }
        let Some(rest) = trimmed.strip_prefix("pub use") else {
            if !trimmed.is_empty() {
                gated = false;
            }
            index += 1;
            continue;
        };
        let skip = gated;
        gated = false;
        let mut statement = String::from(rest);
        index += 1;
        while !statement.contains(';') && index < lines.len() {
            statement.push(' ');
            statement.push_str(lines[index].trim());
            index += 1;
        }
        if skip {
            continue;
        }
        let body = statement.split(';').next().unwrap_or(&statement);
        // A `pub use path::{A, B}` statement: the group's path prefixes every name inside it.
        let (prefix, inner) = match body.split_once('{') {
            Some((prefix, rest)) => (
                format!("{}::", prefix.trim().trim_end_matches("::")),
                rest.split('}').next().unwrap_or(rest),
            ),
            None => (String::new(), body),
        };
        for item in inner.split(',') {
            let item = item
                .trim()
                .trim_matches(|character| character == '{' || character == '}')
                .trim();
            if item.is_empty() {
                continue;
            }
            let (source, alias) = match item.split_once(" as ") {
                Some((source, alias)) => (source.trim(), Some(alias.trim())),
                None => (item, None),
            };
            if source == "*" || source.ends_with("::*") {
                let path = source.trim_end_matches('*').trim_end_matches("::").trim();
                let path = resolve_path(path, module);
                if !path.is_empty() {
                    names.push(Reexport::Glob { path });
                }
                continue;
            }
            let full = if prefix.is_empty() || source.contains("::") {
                source.to_owned()
            } else {
                format!("{prefix}{source}")
            };
            let path = resolve_path(&full, module);
            let name = alias.map_or_else(
                || {
                    source
                        .rsplit("::")
                        .next()
                        .unwrap_or(source)
                        .trim()
                        .to_owned()
                },
                ToOwned::to_owned,
            );
            if !name.is_empty()
                && !path.is_empty()
                && !matches!(name.as_str(), "self" | "super" | "crate" | "*")
            {
                names.push(Reexport::Named { name, path });
            }
        }
    }
    names
}

/// The module path a `pub use` item reaches for, with `crate`/`self`/`super` resolved against the
/// module that spells it and a relative path prefixed with that module.
fn resolve_path(path: &str, module: &str) -> String {
    let path = path
        .trim()
        .trim_matches(|character| character == '{' || character == '}')
        .trim();
    if let Some(rest) = path.strip_prefix("crate::") {
        return rest.to_owned();
    }
    if let Some(rest) = path.strip_prefix("self::") {
        return if rest.is_empty() {
            module.to_owned()
        } else {
            format!("{module}::{rest}")
        };
    }
    if let Some(rest) = path.strip_prefix("super::") {
        let parent = module.rsplit_once("::").map_or("", |(parent, _)| parent);
        return if rest.is_empty() {
            parent.to_owned()
        } else {
            format!("{parent}::{rest}")
        };
    }
    match path {
        "self" => module.to_owned(),
        "super" => module
            .rsplit_once("::")
            .map_or_else(String::new, |(parent, _)| parent.to_owned()),
        _ if module.is_empty() => path.to_owned(),
        _ => format!("{module}::{path}"),
    }
}

/// The type names a top-level `pub enum`/`pub struct` carries in its body: an enum's variant
/// payloads and a struct's `pub` fields. Comments and attributes are skipped; only the type
/// position of each field is read, so a field or variant name is not mistaken for a type.
fn body_types(lines: &[&str], start: usize, kind: &str) -> BTreeSet<String> {
    let mut types = BTreeSet::new();
    for (offset, line) in lines[start..].iter().enumerate() {
        if offset > 0 && !line.starts_with(char::is_whitespace) {
            break;
        }
        let trimmed = line.trim();
        if trimmed.starts_with("///") || trimmed.starts_with("//") || trimmed.starts_with("#[") {
            continue;
        }
        if kind == "struct" && offset > 0 && !trimmed.starts_with("pub ") {
            continue;
        }
        field_types(trimmed, &mut types);
    }
    types
}

/// The type names one field or variant line carries: inside a tuple payload's `(...)`, or after
/// each named field's `:`. The name before a `:` is the field's, not a type.
fn field_types(line: &str, into: &mut BTreeSet<String>) {
    // A tuple payload — `Variant(Type)` or `pub struct Foo(Type)` — names no field, so the whole
    // parenthesised part is type.
    if let (Some(open), Some(close)) = (line.find('('), line.rfind(')'))
        && close > open
    {
        collect_types(&line[open + 1..close], into);
        return;
    }
    for field in split_fields(line) {
        if let Some((_, held)) = field.split_once(':')
            && !held.starts_with(':')
        {
            collect_types(held, into);
        }
    }
}

/// Split a field line on the commas that are not inside `<>`, `()`, `[]` or `{}`, after stripping
/// the braces of a variant's own body.
fn split_fields(line: &str) -> Vec<&str> {
    let line = line
        .trim()
        .trim_start_matches('{')
        .trim_end_matches('}')
        .trim_end_matches(',');
    let mut fields = Vec::new();
    let mut depth = 0i32;
    let mut start = 0;
    for (index, character) in line.char_indices() {
        match character {
            '<' | '(' | '[' | '{' => depth += 1,
            '>' | ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                fields.push(&line[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    fields.push(&line[start..]);
    fields
}

/// The type names one `pub fn` signature carries: the capitalised words inside its parameter list
/// and its return type. A function's own name and its parameter names are lower-case, so they are
/// not read as types, and a generic parameter or a bound the crate does not declare is dropped by
/// the caller's lookup.
fn signature_types(lines: &[&str], start: usize) -> BTreeSet<String> {
    let mut signature = String::new();
    let mut depth = 0i32;
    for line in &lines[start..] {
        signature.push_str(line);
        signature.push(' ');
        depth += line.matches('(').count() as i32 - line.matches(')').count() as i32;
        if depth <= 0 && (line.contains('{') || line.contains(';')) {
            break;
        }
        if signature.len() > 4096 {
            break;
        }
    }
    let mut words = BTreeSet::new();
    collect_types(&signature, &mut words);
    words.retain(|word| word.starts_with(char::is_uppercase));
    words
}

/// The identifiers one type position spells, for [`field_types`].
fn collect_types(line: &str, into: &mut BTreeSet<String>) {
    let mut word = String::new();
    for character in line.chars() {
        if character.is_alphanumeric() || character == '_' {
            word.push(character);
        } else if !word.is_empty() {
            into.insert(std::mem::take(&mut word));
        }
    }
    if !word.is_empty() {
        into.insert(word);
    }
}

/// Whether an attribute, whole, gates its item behind a feature.
///
/// `internals` is the crate's one non-default feature; any `feature = …` gate is treated the
/// same way, because the answer is about what a default build exposes rather than about one
/// name. A `cfg` that mentions neither is not a feature gate and leaves the item public.
#[must_use]
pub fn cfg_gates_a_feature(attribute: &str) -> bool {
    attribute.trim_start().starts_with("#[cfg(")
        && (attribute.contains("internals") || attribute.contains("feature"))
}

/// Whether an attribute, whole, gates its item behind the `internals` feature itself.
#[must_use]
pub fn cfg_gates_internals(attribute: &str) -> bool {
    cfg_gates_a_feature(attribute) && attribute.contains("internals")
}

/// The whole `#[…]` attribute that starts at `lines[index]`, joined, and the index of the first
/// line after it.
#[must_use]
pub fn attribute_at(lines: &[&str], index: usize) -> (String, usize) {
    let mut attribute = String::new();
    let mut depth = 0isize;
    let mut index = index;
    while index < lines.len() {
        let line = lines[index].trim();
        attribute.push_str(line);
        depth += line.matches('[').count() as isize - line.matches(']').count() as isize;
        index += 1;
        if depth <= 0 {
            break;
        }
    }
    (attribute, index)
}

/// Where the published crate's own sources live, beside the harness.
const SRC: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../src");

/// Every `.rs` file under `directory`, sorted by the walk's own path.
fn walk(directory: &std::path::Path, found: &mut Vec<std::path::PathBuf>) -> Option<()> {
    for entry in std::fs::read_dir(directory).ok()? {
        let entry = entry.ok()?;
        let path = entry.path();
        if path.is_dir() {
            walk(&path, found)?;
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(path);
        }
    }
    Some(())
}

/// The module path a file holds: `src/lib.rs` is the root, `src/a/b.rs` and `src/a/b/mod.rs`
/// are both `a::b`.
fn module_of(root: &std::path::Path, file: &std::path::Path) -> Option<String> {
    let relative = file.strip_prefix(root).ok()?;
    let mut segments: Vec<String> = relative
        .components()
        .map(|component| component.as_os_str().to_string_lossy().into_owned())
        .collect();
    let last = segments.pop()?;
    let last = last.strip_suffix(".rs")?.to_owned();
    if last != "lib" && last != "mod" {
        segments.push(last);
    }
    Some(segments.join("::"))
}

/// How a declaration is visible.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Visibility {
    /// `pub`.
    Public,
    /// `pub(crate)`.
    Crate,
    /// Neither: a name only this module and its children see.
    Private,
}

/// The module declarations one file makes, with whether each is `pub` in a default build.
///
/// Only `mod x;` counts: an inline `mod tag { … }` holds constants, not a module a procedure
/// could name. A declaration behind a `#[cfg(feature = …)]` attribute is not public: the module
/// it names is not in a default build, so a consumer cannot write it. The crate's own `internals`
/// feature is the case that matters, and the rule is stated for any feature gate.
fn declarations(text: &str) -> Vec<(String, bool)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut found = Vec::new();
    let mut gated = false;
    let mut index = 0;
    while index < lines.len() {
        let line = lines[index];
        let trimmed = line.trim_start();
        if trimmed.starts_with("#[") {
            let (attribute, next) = attribute_at(&lines, index);
            if cfg_gates_a_feature(&attribute) {
                gated = true;
            }
            index = next;
            continue;
        }
        if trimmed.starts_with("///") || trimmed.starts_with("//!") {
            index += 1;
            continue;
        }
        if !line.starts_with(char::is_whitespace)
            && trimmed.ends_with(';')
            && let Some((visibility, kind, name)) = item(trimmed)
            && kind == "mod"
        {
            found.push((name, !gated && visibility == Visibility::Public));
        }
        if !trimmed.is_empty() {
            gated = false;
        }
        index += 1;
    }
    found
}

/// Whether a trimmed line opens the item whose keyword is `keyword`.
fn starts_with_keyword(trimmed: &str, keyword: &str) -> bool {
    trimmed.strip_prefix(keyword).is_some_and(|rest| {
        rest.is_empty() || rest.starts_with(|next: char| !next.is_alphanumeric() && next != '_')
    })
}

/// The visibility, keyword and name of an item declaration, if the line is one.
///
/// The line's first word is the visibility; the name is the identifier after the item's keyword,
/// so `pub(crate) const fn open(` reads as the function `open` and `pub struct Rights {` as the
/// type `Rights`.
fn item(trimmed: &str) -> Option<(Visibility, &str, String)> {
    let (visibility, rest) = if let Some(rest) = trimmed.strip_prefix("pub(crate)") {
        (Visibility::Crate, rest)
    } else if let Some(rest) = trimmed.strip_prefix("pub") {
        if rest.starts_with('(') {
            return None;
        }
        (Visibility::Public, rest)
    } else {
        (Visibility::Private, trimmed)
    };
    let mut words = rest.split_whitespace().peekable();
    let mut word = words.next()?;
    // Modifiers come before the keyword: `const fn`, `async fn`, `unsafe fn`. A `const` that is
    // not followed by a function is the keyword itself — `pub const LIMIT: u32` declares a
    // constant, and a constant is a public name like any other.
    while matches!(word, "async" | "unsafe" | "default")
        || word.starts_with('"')
        || (word == "const"
            && words
                .peek()
                .is_some_and(|next| matches!(*next, "fn" | "unsafe" | "async" | "extern")))
    {
        word = words.next()?;
    }
    if !matches!(
        word,
        "fn" | "struct" | "enum" | "trait" | "type" | "const" | "static" | "mod" | "union"
    ) {
        return None;
    }
    let name = words.next()?;
    let name: String = name
        .chars()
        .take_while(|character| character.is_alphanumeric() || *character == '_')
        .collect();
    if name.is_empty() || name.starts_with(|first: char| first.is_ascii_digit()) {
        return None;
    }
    Some((visibility, word, name))
}

/// The type an `impl` header is for: the type after `for` when there is one, otherwise the type
/// the header names.
fn impl_owner(header: &str) -> Option<String> {
    let mut rest = header.strip_prefix("impl")?.trim_start();
    // `impl<'a>` and `impl<F: Fn() -> bool>`: the generic list is not the owner.
    if rest.starts_with('<') {
        let mut depth = 0;
        let mut cut = None;
        for (index, character) in rest.char_indices() {
            match character {
                '<' => depth += 1,
                '>' => {
                    depth -= 1;
                    if depth == 0 {
                        cut = Some(index + 1);
                        break;
                    }
                }
                _ => {}
            }
        }
        rest = &rest[cut?..];
    }
    let end = rest
        .find(['{', '<'])
        .into_iter()
        .chain(rest.find(" where"))
        .min()
        .unwrap_or(rest.len());
    let named = rest[..end].trim();
    let owner = named.rsplit(" for ").next().unwrap_or(named).trim();
    let owner = owner.rsplit("::").next().unwrap_or(owner).trim();
    let name: String = owner
        .chars()
        .take_while(|character| character.is_alphanumeric() || *character == '_')
        .collect();
    (!name.is_empty()).then_some(name)
}

/// The types a host can reach, as the crate's own sources spell them, read once for a whole scan:
/// a `pub` type in a module a consumer can name, or one a reachable module re-exports.
#[derive(Clone, Debug)]
pub(crate) struct Reachable {
    /// The `pub enum` declarations, which a marker check answers for.
    pub(crate) enums: BTreeSet<(String, String)>,
    /// Every `pub` enum and struct, which a check asking a failure type a question answers for.
    pub(crate) types: BTreeSet<(String, String)>,
}

/// What a host can reach in the crate's own sources, or `None` when `src/` cannot be read: a caller
/// then judges every declaration rather than passing over a surface it never saw.
#[must_use]
pub(crate) fn reachable() -> Option<Reachable> {
    let surface = ClosedSurface::read()?;
    Some(Reachable {
        enums: surface.reachable_enums(),
        types: surface.reachable_types(),
    })
}

/// The module a `src/` source path holds, for a caller that has a scanned [`Source`] rather than
/// the absolute file the surface walk read.
///
/// [`Source`]: crate::invariants::Source
#[must_use]
pub(crate) fn module_of_source(path: &str) -> Option<String> {
    module_of(std::path::Path::new("src"), std::path::Path::new(path))
}

/// The claims only one platform can decide, for this host.
///
/// Both variants are compiled on every host and only one is chosen: a claim stated
/// with `#[cfg]` in two places is a branch nobody on the other platform ever
/// type-checks, which is how a table that cannot build elsewhere ships green.
fn platform_capabilities() -> Vec<Capability> {
    let insecure_file = if cfg!(unix) {
        Capability::witnessed("library.identity.key_file.insecure_file")
            .with_procedure(UNIX_MODE_HOW)
    } else {
        Capability::unproducible(
            "library.identity.key_file.insecure_file",
            "the case is unix-only: this host has none of the facts it is built on — no mode bits, no ownership numbers, and no second account. A link or a directory at the key's path is refused by the Windows reader as well, but no case here builds those states for it — creating a link needs an elevated prompt or Developer Mode — and the access-list states have their own entry (`library.identity.key_file.windows_dacl`)",
            UNIX_MODE_HOW,
        )
    };
    let extended_acl = if cfg!(target_os = "macos") {
        Capability::witnessed("library.identity.key_file.extended_acl")
            .with_procedure(MACOS_ACL_HOW)
    } else {
        Capability::unproducible(
            "library.identity.key_file.extended_acl",
            "the extended access list that this reader reads is Darwin's `acl(3)`, a macOS fact: a Linux POSIX ACL that grants another account also raises the group bits, so the mode rule refuses it first, and this host reads no such list",
            MACOS_ACL_HOW,
        )
    };
    let extended_rule = if cfg!(target_os = "macos") {
        Capability::witnessed("library.identity.access.extended_rule")
            .with_procedure(MACOS_WRITABLE_ROOT_HOW)
    } else {
        Capability::unproducible(
            "library.identity.access.extended_rule",
            "the state is an extended access entry on the storage root, which only Darwin reads: a Linux POSIX ACL that lets another account write in the root also raises the group bits, so the mode rule refuses it first, and this host reads no such list",
            MACOS_WRITABLE_ROOT_HOW,
        )
    };
    let root_access_list = if cfg!(target_os = "macos") {
        Capability::witnessed("library.identity.key_file.root_access_list")
            .with_procedure(MACOS_ROOT_HOW)
    } else {
        Capability::unproducible(
            "library.identity.key_file.root_access_list",
            "only macOS is witnessed: the state is an access entry a directory hands to the files created inside it, and an extended entry survives the mode `create` sets. A Windows directory hands its list on too, but the writer protects the new file's list before the check runs, so a run that publishes the key does not raise this refusal there — only the swap `keyfile::create` documents, where the list is applied to one path and read from another, does; a Linux host reads no access list at all, so the state does not exist there",
            MACOS_ROOT_HOW,
        )
    };
    let peer_record_insecure = if cfg!(unix) {
        Capability::witnessed("library.peer.record.insecure_file")
            .with_procedure(PEER_RECORD_INSECURE_HOW)
    } else {
        Capability::unproducible(
            "library.peer.record.insecure_file",
            "the case sets a unix mode on the record file: this host has no mode bits, and the access-list state it would need instead has its own entry (`library.peer.record.windows_dacl`)",
            PEER_RECORD_INSECURE_HOW,
        )
    };
    let sink_private = if cfg!(unix) {
        Capability::witnessed("library.peer.transfer.sink_private").with_procedure(SINK_PRIVATE_HOW)
    } else {
        Capability::unproducible(
            "library.peer.transfer.sink_private",
            "the case sets unix modes on the sink's directory and reads them back: this host has no mode bits, and the state it would need instead — a directory granting `Everyone` read — is one no case here builds, because this workspace has no Windows host and its access-list reader is only type-checked, by `windows-check`, for both Windows targets",
            SINK_PRIVATE_HOW,
        )
    };
    let peer_record_insecure_dir = if cfg!(unix) {
        Capability::witnessed("library.peer.record.insecure_directory")
            .with_procedure(PEER_RECORD_INSECURE_DIR_HOW)
    } else {
        Capability::unproducible(
            "library.peer.record.insecure_directory",
            "the case sets a unix mode on the records directory: this host has no mode bits, and the access-list state it would need instead has its own entry (`library.peer.record.windows_dacl`)",
            PEER_RECORD_INSECURE_DIR_HOW,
        )
    };
    let peer_record_private_dir = if cfg!(unix) {
        Capability::witnessed("library.peer.record.private_directory")
            .with_procedure(PEER_RECORD_PRIVATE_DIR_HOW)
    } else {
        Capability::unproducible(
            "library.peer.record.private_directory",
            "the case reads the created directory's unix mode: this host has no mode bits, and the access list a created directory is given instead is covered by `library.peer.record.windows_dacl`",
            PEER_RECORD_PRIVATE_DIR_HOW,
        )
    };
    let peer_record_symlink = if cfg!(unix) {
        Capability::witnessed("library.peer.record.symlinked_directory")
            .with_procedure(PEER_RECORD_SYMLINK_HOW)
    } else {
        Capability::unproducible(
            "library.peer.record.symlinked_directory",
            "the case replaces `peers/` with a symbolic link: this host has no unix links, and the access-list state it would need instead has its own entry (`library.peer.record.windows_dacl`)",
            PEER_RECORD_SYMLINK_HOW,
        )
    };
    let audit_before_effect = if cfg!(unix) {
        Capability::witnessed("library.peer.audit.before_effect")
            .with_procedure(AUDIT_BEFORE_EFFECT_HOW)
    } else {
        Capability::unproducible(
            "library.peer.audit.before_effect",
            "the case makes the record write fail by closing a directory to writes with a unix mode: this host has no mode bits, and the access-list state it would need instead has its own entry (`library.peer.record.windows_dacl`)",
            AUDIT_BEFORE_EFFECT_HOW,
        )
    };
    let audit_private = if cfg!(unix) {
        Capability::witnessed("library.peer.audit.private").with_procedure(AUDIT_PRIVATE_HOW)
    } else {
        Capability::unproducible(
            "library.peer.audit.private",
            "the case sets a unix mode on the log: this host has no mode bits, and the access-list state it would need instead has its own entry (`library.peer.audit.windows_dacl`)",
            AUDIT_PRIVATE_HOW,
        )
    };
    let audit_private_on_write = if cfg!(unix) {
        Capability::witnessed("library.peer.audit.private_on_write")
            .with_procedure(AUDIT_PRIVATE_ON_WRITE_HOW)
    } else {
        Capability::unproducible(
            "library.peer.audit.private_on_write",
            "the case sets a unix mode on the log between two appends: this host has no mode bits, and the access-list state it would need instead has its own entry (`library.peer.audit.windows_dacl`)",
            AUDIT_PRIVATE_ON_WRITE_HOW,
        )
    };
    let unreadable_record = if cfg!(unix) {
        Capability::witnessed("library.peer.connect.unreadable_record")
            .with_procedure(UNREADABLE_RECORD_HOW)
    } else {
        Capability::unproducible(
            "library.peer.connect.unreadable_record",
            "the case makes a record unreadable by loosening its unix mode: this host has no mode bits, and the access-list state it would need instead has its own entry (`library.peer.record.windows_dacl`)",
            UNREADABLE_RECORD_HOW,
        )
    };
    let messages_private = if cfg!(unix) {
        Capability::witnessed("library.peer.messages.private").with_procedure(MESSAGES_PRIVATE_HOW)
    } else {
        Capability::unproducible(
            "library.peer.messages.private",
            "the case sets a unix mode on the messages directory and on one queue file: this host has no mode bits, and the access-list state it would need instead is the one `library.peer.record.windows_dacl` records, which no case builds here",
            MESSAGES_PRIVATE_HOW,
        )
    };
    let actions_private = if cfg!(unix) {
        Capability::witnessed("library.peer.actions.private").with_procedure(ACTIONS_PRIVATE_HOW)
    } else {
        Capability::unproducible(
            "library.peer.actions.private",
            "the case sets a unix mode on the actions directory and on one action memory: this host has no mode bits, and the access-list state it would need instead is the one `library.peer.record.windows_dacl` records, which no case builds here",
            ACTIONS_PRIVATE_HOW,
        )
    };
    let actions_untraced = if cfg!(unix) {
        Capability::witnessed("library.peer.actions.untraced").with_procedure(ACTIONS_UNTRACED_HOW)
    } else {
        Capability::unproducible(
            "library.peer.actions.untraced",
            "the case makes the actions directory readable but not writable with a unix mode: this host has no mode bits, and the access-list state it would need instead is the one `library.peer.record.windows_dacl` records, which no case builds here",
            ACTIONS_UNTRACED_HOW,
        )
    };
    let root_write = host_dependent(
        "library.identity.key_file.root_write",
        "the case sets a mode on the storage root: this host has no mode bits, and the access-list states a root can carry instead are recorded by `library.identity.key_file.windows_dacl`",
        ROOT_MODE_HOW,
    );
    let root_holder = host_dependent(
        "library.identity.key_file.root_holder",
        "the case sets a mode on the directory that holds the storage root: this host has no mode bits, and the access-list states a directory can carry instead are recorded by `library.peer.record.windows_dacl`",
        ROOT_MODE_HOW,
    );
    let beacon_root = host_dependent(
        "library.identity.key_file.beacon_root",
        "the case sets a mode on the key directory the beacon's entry point loads: this host has no mode bits, and the access-list states a root can carry instead are recorded by `library.identity.key_file.windows_dacl`",
        ROOT_MODE_HOW,
    );
    let root_owner = Capability::unproducible(
        "library.identity.key_file.root_owner",
        "the case needs a directory owned by a second account, and the suite runs as one unprivileged account that spawns no process; the same fact for the key file is `library.identity.key_file.foreign_owner`",
        ROOT_OWNER_HOW,
    );
    vec![
        insecure_file,
        extended_acl,
        extended_rule,
        root_access_list,
        root_write,
        root_holder,
        beacon_root,
        root_owner,
        Capability::unproducible(
            "library.identity.key_file.windows_create_protected",
            "the observation is a Windows creating call's security descriptor and the absence of a later hardening call: this host has no Windows API, no Process Monitor and no Windows file system, and the harness's own Windows reader and writer are only type-checked by `windows-check`",
            WINDOWS_CREATE_PROTECTED_HOW,
        ),
        Capability::unproducible(
            "library.identity.key_file.buffer_wiped",
            BUFFER_WIPED_WHY,
            BUFFER_WIPED_HOW,
        ),
        peer_record_insecure,
        peer_record_insecure_dir,
        sink_private,
        audit_before_effect,
        audit_private,
        audit_private_on_write,
        unreadable_record,
        peer_record_private_dir,
        peer_record_symlink,
        messages_private,
        actions_private,
        actions_untraced,
        host_dependent(
            "library.peer.connect.transient_record",
            RECORD_FAULT_WHY,
            TRANSIENT_RECORD_HOW,
        ),
        host_dependent(
            "library.peer.connect.transient_record_live",
            RECORD_FAULT_WHY,
            TRANSIENT_RECORD_LIVE_HOW,
        ),
        host_dependent(
            "library.peer.actions.deferred_record",
            RECORD_FAULT_WHY,
            DEFERRED_RECORD_HOW,
        ),
        Capability::witnessed("library.peer.record.missing_directory"),
        host_dependent(
            "library.peer.inbox.decision_outlives_its_round",
            UNIX_STATE_WHY,
            LATE_DECISION_HOW,
        ),
        host_dependent(
            "library.peer.messages.service_reports_a_broken_queue",
            UNIX_STATE_WHY,
            BROKEN_QUEUE_HOW,
        ),
        Capability::witnessed("library.peer.seam.trouble_momentary"),
        host_dependent(
            "library.peer.seam.momentary_fault",
            UNIX_STATE_WHY,
            MOMENTARY_RUNNER_HOW,
        ),
        host_dependent(
            "library.peer.seam.ceremony_default",
            UNIX_STATE_WHY,
            CEREMONY_DEFAULT_HOW,
        ),
    ]
}

/// One entry whose only witness needs a state this host can build with unix calls.
///
/// The claim itself is about this crate's layers and holds on every host; what is unverified
/// elsewhere is that the platform answers those states the same way, which `why` says in the words
/// that entry's states need — [`UNIX_STATE_WHY`] for a directory put into a state the operating
/// system refuses, [`RECORD_FAULT_WHY`] for the record fault.
fn host_dependent(id: &'static str, why: &'static str, how: &'static str) -> Capability {
    if cfg!(unix) {
        Capability::witnessed(id).with_procedure(how)
    } else {
        Capability::unproducible(id, why, how)
    }
}

/// Why a case built on a unix file state cannot be claimed on another host.
const UNIX_STATE_WHY: &str = "each case puts a directory into a state the operating system refuses — hidden, unreadable, or closed to writes — and the harness builds that state with a unix mode or a directory replaced by a link. Whether another host reports those states as the same refusal is unverified: this workspace has no Windows host, and the Windows reader and writer are only type-checked, by `windows-check`, for both Windows targets. The crate's own rule is the same on every host; what is unproduced here is the fault the case makes";

const MOMENTARY_RUNNER_HOW: &str = "In a scratch root, run the case `a_momentary_fault_does_not_end_the_runner` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it pairs two machines, starts both runners, moves one machine's `peers/` directory aside for ten clock seconds, and asserts that neither runner has ended; it then puts the directory back and waits for the pair to be live again. Nothing in the scratch root is kept";

const CEREMONY_DEFAULT_HOW: &str = "In a scratch root, run the case `the_ceremony_leaves_a_working_pair` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it pairs two machines through their machine runners, requires both to hold a right, and sends a message that the far side's delivery sink receives; then, in a fresh pair, it hides the initiating machine's `peers/` directory after both people have answered the comparison and restores it while the ceremony's record write is still ahead, and requires the same `Paired` outcome and the same delivery. Nothing in the scratch root is kept";

const BROKEN_QUEUE_HOW: &str = "In a scratch root, run the case `a_queue_that_cannot_be_written_is_retried_and_a_record_that_cannot_be_read_ends` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it closes a machine's `messages/` directory to writes and the service keeps running, then writes bytes that are not a record and the service returns that refusal. Nothing in the scratch root is kept";

const PEER_RECORD_INSECURE_HOW: &str = "In a scratch root, run the case `peer_record_refuses_other_readers` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it writes one record, `chmod 644` on that record file in the scratch root, and opens the store again, which refuses with `is not private`. `chmod 600` on the same file in the same scratch root makes the same store open and the pairing readable.";

const SINK_PRIVATE_HOW: &str = "In a scratch root, run the case `the_sink_directory_is_private` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it opens a `Directory` over a path that does not exist and reads both the directory and `.unfinished` — each is 0700 — then receives one file and reads its mode, 0600. It makes another directory with `chmod 775` in the same scratch root and opens a `Directory` over it, which refuses with `SinkError::Insecure` naming that directory and leaves its mode at 0775, and one with `chmod 755`, which it opens; a symbolic link at a third path in the same scratch root is refused too. On Windows, grant `Everyone` write on the directory and open a `Directory` over it, which refuses with the same error class.";

const PEER_RECORD_PRIVATE_DIR_HOW: &str = "In a scratch root, run the case `peer_record_creates_a_private_directory` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it opens the store on an empty root, which creates `peers/`, and reads the directory's mode — it is 0700.";

const PEER_RECORD_INSECURE_DIR_HOW: &str = "In a scratch root, run the case `peer_record_refuses_other_writers` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it writes one record, `chmod 777` on the `peers/` directory in the scratch root, and opens the store again, which refuses with `is not private`. `chmod 700` on the same directory makes the same store open and the pairing readable.";

/// What a host that can produce this state does.
const PEER_RECORD_SYMLINK_HOW: &str = "In a scratch root, run the case `peer_record_refuses_a_symlinked_directory` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it writes one record, renames `peers/` aside and puts a symbolic link in its place, then opens the store again, which refuses with `it is a symbolic link, which is never followed`. Replacing the link with the real directory makes the same store open and the pairing readable.";

const AUDIT_BEFORE_EFFECT_HOW: &str = "In a scratch root, run the case `the_audit_is_written_before_the_record_changes` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it closes the record's directory to writes with `chmod 555`, grants a right, sees the record write fail, and reads the log — the grant is there and the right is not; `chmod 700` on the same directory restores it.";

const AUDIT_PRIVATE_HOW: &str = "In a scratch root, run the case `the_audit_is_private_to_the_account` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it writes one entry, `chmod 644` on `audit.log` in the scratch root, and opens the log again, which refuses with `is not private`. `chmod 600` on the same file in the same scratch root makes the same log open and the entry readable.";

const AUDIT_PRIVATE_ON_WRITE_HOW: &str = "In a scratch root, run the case `the_audit_rechecks_privacy_on_every_append` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it opens the log and appends one entry, `chmod 644` on `audit.log` in the scratch root, and appends again, which refuses with `is not private` and names the file. `chmod 600` on the same file in the same scratch root makes the next append land and the entry readable.";

const MESSAGES_PRIVATE_HOW: &str = "In a scratch root, run the case `a_message_file_is_private_to_the_account` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it opens the message layer on an empty root, which creates `messages/` mode 0700, and queues one message; `chmod 777` on the `messages/` directory in the scratch root makes the next open refuse with `is not private`, and `chmod 700` on the same directory opens it again; `chmod 644` on the queue file makes `pending` refuse with `is not private`, and `chmod 600` on the same file reads the queue.";

const ACTIONS_PRIVATE_HOW: &str = "In a scratch root, run the case `an_action_file_is_private_to_the_account` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it opens the action layer on an empty root, which creates `actions/` mode 0700, and records one identifier; `chmod 777` on the `actions/` directory in the scratch root makes the next open refuse with `is not private`, and `chmod 700` on the same directory opens it again; `chmod 644` on the memory file makes `unknown` refuse with `is not private`, and `chmod 600` on the same file reads it.";

const ACTIONS_UNTRACED_HOW: &str = "In a scratch root, run the case `an_untraceable_unknown_names_both_outcomes` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it pairs two machines, holds the receiving machine's execution past its 60-second budget, makes the sender's `actions/` directory readable but not writable with `chmod 500`, and asks one action; the call answers a fault naming both outcomes, and `chmod 700` on the same directory lets a repeat be answered as already executed.";

/// What a host that can produce this state does.
const UNREADABLE_RECORD_HOW: &str = "In a scratch root, run the case `an_unreadable_record_is_not_an_unpaired_machine` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it pairs two machines, `chmod 644` on the peer's record file in the scratch root, and dials, which refuses with `not trusted: its record cannot be read` and names the record. `chmod 600` on the same file in the same scratch root makes the same dial connect.";

const RECORD_FAULT_WHY: &str = "the case produces the fault by putting an empty directory where the records directory belongs and closing it to every account, so a record read through it is refused by the operating system before a byte is seen. A unix host answers that as an I/O fault. Whether a Windows host does the same is unverified: this workspace has no Windows host, and the reader answers only a missing path as \"no record\", so a host that reports this path as one that does not resolve would see a refusal instead of the deferral. The directory that carries the fault is `peers/` itself, not a record's own path: a directory at a record's path is a different state — the reader refuses a non-regular file as insecure before it reads a byte, on every platform, and that is a decision rather than a deferral. The fault cannot be arranged on such a host without an access-list edit, and this suite builds none. The Windows reader and writer are type-checked for both Windows targets by `windows-check`, which any host builds";

/// What a host that can put a queue and a records directory out of reach does.
const LATE_DECISION_HOW: &str = "In a scratch root, run the case `a_decision_outlives_its_round` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it pairs two machines and runs both services; it queues one message on the receiving machine and makes that queue unreadable, so each of the receiving service's rounds ends on the message layer's `Io` and the service sleeps its poll; it moves the receiving machine's `peers` directory aside so a first transfer's stream task meets `RecordError::Gone` and files that fault of the moment; it puts the directory back and replaces the audit log with bytes that are not a log, so a second transfer's stream task meets `TransferError::Audit(AuditError::Malformed)`; and it moves no clock between the two faults, so the next round takes the decision the one cell holds and the peer runner's reading service ends with the transfer layer's refusal. A cell per round would have carried both faults into the round that started the reader, and the service would never end. Nothing in the scratch root is kept";

/// What a host that can produce this state does.
const TRANSIENT_RECORD_HOW: &str = "In a scratch root, run the case `a_transient_record_fault_defers_the_dial` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it pairs two machines, replaces the `peers` directory of one machine's scratch root with an empty directory no account may enter, and dials — the answer is `Refusal::Momentary` naming the record, the keeper keeps running, the dial count does not advance, and the directory is put back when the case ends. Nothing in the scratch root is kept.";

/// What a host that can produce this state does.
const TRANSIENT_RECORD_LIVE_HOW: &str = "In a scratch root, run the case `a_transient_record_fault_keeps_the_connection`: it pairs two machines, connects them, replaces the `peers` directory of one machine's scratch root with an empty directory no account may enter, and asks for a dial — the answer is `Refusal::Momentary` naming the record, the pair keeps the connection it holds and still carries on it, no stop is written, and once the directory is back the same connection still carries. Nothing in the scratch root is kept.";

/// What a host that can produce this state does.
const DEFERRED_RECORD_HOW: &str = "In a scratch root, run the case `a_transient_record_fault_defers_an_action`: it pairs two machines and replaces the laptop's `peers` directory with an empty directory no account may enter — an ask whose record fault is still unread when the budget's last dial-length begins is answered `ActionError::Refused` with `Refusal::Momentary` naming the record and does not stop the pair; when the directory is put back while a second ask waits, the ask reads trust again and the link shows its own dial; and after a dial that met a silent peer, the fault is answered with that failure rather than the deferral. Nothing in the scratch root is kept.";

// The paragraphs every procedure shares, written once: each expands to a string
// literal, so a record splices it in with `concat!` instead of repeating the sentence
// most likely to drift.
macro_rules! build_once {
    () => {
        "From the checkout's root, build once as yourself: `cargo build -p mahbot-beacon-server`, the binary that loads its key from the root through the key file's own writer — the same one a machine uses. It is `target/debug/mahbot-beacon-server`; no step runs `cargo` under `sudo`, so `target/` stays yours. "
    };
}
macro_rules! loopback_port {
    () => {
        "Every run uses `--listen 127.0.0.1:0`, which asks the OS for a free loopback port and prints it, so no step depends on a fixed port. "
    };
}
macro_rules! unix_scratch_root {
    () => {
        "(1) A scratch root, never the product's own: `root=\"$(mktemp -d)\"` and `key=\"$root/identity.key\"`. "
    };
}
macro_rules! first_run {
    () => {
        "(2) With no key there yet, run `target/debug/mahbot-beacon-server --listen 127.0.0.1:0 --root \"$root\"`: it loads the key before it binds, prints `identity …` and serves until Ctrl-C; `\"$key\"` now exists, 1387 bytes, mode 0600. Stop it with Ctrl-C before the next step. "
    };
}
macro_rules! protected_list {
    () => {
        "icacls \"%key%\" /inheritance:r /grant:r \"%USERNAME%\":F"
    };
}
macro_rules! stop_and_clean {
    () => {
        "Ctrl-C, then `rm -rf \"$root\"`; nothing outside the scratch root was touched."
    };
}

// The recorded procedures. Each one names a scratch root of its own before it changes
// anything, says which state it needs before it runs a command, and checks the result
// of each change — the refusal it must raise, or the same identity once repaired — so a
// reader can follow it without filling in a placeholder, and none of them touches the
// root the product uses. The inventory check refuses a procedure that leaves an
// unfilled `<placeholder>`, quotes a repair that ends in `it` instead of naming the
// file, or changes a key file without saying its root is a scratch one.
const WINDOWS_CREATE_PROTECTED_HOW: &str = concat!(
    "On a Windows host, where the harness's Windows half would run if it could build there. ",
    build_once!(),
    "(1) A scratch root, never the product's own: `set root=%TEMP%\\peers-scratch`, `mkdir \"%root%\"` and `set key=%root%\\identity.key`. ",
    "(2) Start Process Monitor with a filter on the path `%key%` for the operations `CreateFile`, `SetSecurityInfo` and `SetNamedSecurityInfo`. ",
    "(3) Run `target\\debug\\mahbot-beacon-server.exe --listen 127.0.0.1:0 --root \"%root%\"`: it prints `identity …`. In the trace, the `CreateFile` that makes `identity.key` carries the protected list naming the owner, SYSTEM and Administrators, and no `SetSecurityInfo` or `SetNamedSecurityInfo` follows it — the file never exists with the directory's inherited list, not even for an instant. ",
    "(4) `icacls \"%key%\"` shows the protected list, and the server command prints the same `identity …` line again; a file created without that list is refused as inherited by `library.identity.key_file.windows_dacl`. ",
    "Ctrl-C, then `rmdir /s /q \"%root%\"`.",
);

const BUFFER_WIPED_WHY: &str = "the wipe is a write to memory the library has already released: no safe code in the rig can read a buffer after the library has dropped it, and a case that looked at freed memory would be reading another allocation's bytes. The fact is not observable from a case at all";

/// How a host that can watch memory produces it.
const BUFFER_WIPED_HOW: &str = "Read the source: the key file's reader wipes the bytes it read as soon as they have been decoded, and its creator wipes the container once it has been written and flushed, whatever the outcome; the identity wipes its own seed when it goes away, and the mechanism is the `zeroize` crate. A host that can observe memory runs the beacon binary under a memory sanitiser or a debugger with a watchpoint on the buffer's address, and sees the bytes zeroed before the allocation is freed; this workspace's suite has no such observer, and the claim is recorded as unproducible rather than pretended.";

/// What a host that can put a storage root, or the directory that holds it, into a mode another
/// account can write through does.
const ROOT_MODE_HOW: &str = concat!(
    "On a unix host, where `cargo test -p mahbot-peers-harness` runs the case `a_root_others_can_write_is_refused` itself. ",
    build_once!(),
    loopback_port!(),
    "(1) A scratch root of its own, never the product's: `root=\"$(mktemp -d)/root\"` and `mkdir -p \"$root\"`, then `chmod 755 \"$root\"` — another account may read it and not write in it. ",
    "(2) Run `target/debug/mahbot-beacon-server --listen 127.0.0.1:0 --root \"$root\"`: it prints `identity …`; stop it with Ctrl-C, and `ls -A \"$root\"` holds exactly `identity.key`. ",
    "(3) `chmod 775 \"$root\"`, then the same command: it must refuse, naming that root, saying group or other permission bits let another account write in it (mode 0775), and appending `chmod 700` with the root's path; `ls -A \"$root\"` still holds only the key from (2). ",
    "(4) `chmod 700 \"$root\"` and `chmod 777 \"$(dirname \"$root\")\"`, then the same command: it must refuse, naming the directory that holds the root, saying an account other than its owner may create, remove or rename what is inside it, and appending `chmod go-w` with that directory's path. ",
    "(5) `chmod 1777 \"$(dirname \"$root\")\"`, the sticky mode a temporary directory has, then the same command again: it prints the same `identity …` line, because in a sticky directory only an entry's own owner may remove or rename it. ",
    "Ctrl-C, then `chmod 700 \"$(dirname \"$root\")\"` and `rm -rf \"$(dirname \"$root\")\"`.",
);

/// What a host that can give a storage root to a second account does.
const ROOT_OWNER_HOW: &str = concat!(
    "On a unix host with a second account, run the shell as the account the product runs as and use `sudo` only for the ownership step: this suite runs as one unprivileged account and spawns no process, so it never produces a directory owned by another. ",
    build_once!(),
    loopback_port!(),
    "(1) A scratch root, never the product's own: `root=\"$(mktemp -d)/root\"` and `mkdir -p \"$root\"`. ",
    "(2) Run `target/debug/mahbot-beacon-server --listen 127.0.0.1:0 --root \"$root\"` and stop it with Ctrl-C: it prints `identity …` and `ls -A \"$root\"` holds exactly `identity.key`. ",
    "(3) `sudo chown nobody \"$root\"` gives the root itself to a second account. With that owner, run `sudo target/debug/mahbot-beacon-server --listen 127.0.0.1:0 --root \"$root\"`: the loader must refuse, naming the root and both accounts — `nobody` and the account that runs the process — appending no command, because handing the root back is a command for the account the product runs as rather than for the root-run process that found it; nothing is written. ",
    "(4) `sudo chown \"$(id -un)\" \"$root\"`, then the same command without `sudo` prints the same `identity …` line as (2). ",
    "Ctrl-C, then `rm -rf \"$(dirname \"$root\")\"`.",
);

const UNIX_MODE_HOW: &str = concat!(
    "On a unix host, where `cargo test -p mahbot-peers-harness` runs the case `key_file_refuses_other_readers` itself. ",
    build_once!(),
    loopback_port!(),
    unix_scratch_root!(),
    first_run!(),
    "(3) With the key from (2), `chmod 644 \"$key\"`, then the same command: it must refuse, naming the file, saying group or other permission bits are set (mode 0644), appending `chmod 600` with this file's path, and exit non-zero. ",
    "(4) `chmod 600 \"$key\"`, then the same command again: the same `identity …` line as (2), because the key never changed. ",
    stop_and_clean!(),
);

const MACOS_ACL_HOW: &str = concat!(
    "On a macOS host, where `cargo test -p mahbot-peers-harness` runs the case `key_file_refuses_an_extended_entry` itself; only macOS reads the extended access list this check is about, which a POSIX ACL on another unix is not. ",
    build_once!(),
    loopback_port!(),
    unix_scratch_root!(),
    first_run!(),
    "(3) `chmod +a 'everyone allow read' \"$key\"` and `ls -le \"$key\"` to see the entry; `everyone` is an ACL word of the platform, not a name from its display language. ",
    "Run the same command: it must refuse, naming the file, saying extended access entries allow an account other than the owner and appending `chmod -N` with this file's path. ",
    "(4) `chmod -N \"$key\"`, then the same command again: the same `identity …` line as (2). ",
    stop_and_clean!(),
);

const MACOS_WRITABLE_ROOT_HOW: &str = concat!(
    "On a macOS host, where `cargo test -p mahbot-peers-harness` runs the case `a_root_another_account_may_write_in_is_refused` itself; the state is an extended access entry, which only Darwin reads. ",
    build_once!(),
    loopback_port!(),
    "(1) A scratch root with no key yet, never the product's own: `root=\"$(mktemp -d)/writable\"` and `mkdir -p \"$root\"`, then `chmod 700 \"$root\"`. ",
    "(2) `chmod +a 'everyone allow add_file' \"$root\"` and `ls -led \"$root\"` to see the entry: on a directory that right is the one that lets another account put a file in it. ",
    "(3) Run `target/debug/mahbot-beacon-server --listen 127.0.0.1:0 --root \"$root\"`: it must refuse, naming that root, saying extended access entries let an account other than the owner write in the directory, that no key was written, and appending `chmod -N` with the root's path; `ls -A \"$root\"` must be empty — no key, not even a temporary. ",
    "(4) `chmod -N \"$root\"`, then the same command again: it prints `identity …`, and `ls -A \"$root\"` now holds exactly `identity.key`. ",
    "Ctrl-C, then `rm -rf \"$(dirname \"$root\")\"`.",
);

const MACOS_ROOT_HOW: &str = concat!(
    "On a macOS host, where `cargo test -p mahbot-peers-harness` runs the case `key_file_refuses_a_sharing_root` itself. ",
    build_once!(),
    loopback_port!(),
    "(1) A scratch root with no key yet, never the product's own: `root=\"$(mktemp -d)/sharing\"` and `mkdir -p \"$root\"`. ",
    "(2) `chmod +a 'everyone allow read,file_inherit,directory_inherit' \"$root\"` and `ls -led \"$root\"` to see the entry every new file inside it inherits. ",
    "(3) Run `target/debug/mahbot-beacon-server --listen 127.0.0.1:0 --root \"$root\"`: it must refuse, naming that root, saying extended access entries allow an account other than the owner, that no key was written and that the directory or its owner is what has to change, and appending `chmod -N` with the root's path; `ls -A \"$root\"` must be empty — no key, not even a temporary. ",
    "(4) `chmod -N \"$root\"`, then the same command again: it prints `identity …`, and `ls -A \"$root\"` now holds exactly `identity.key`. ",
    "Ctrl-C, then `rm -rf \"$(dirname \"$root\")\"`.",
);

const UNIX_OWNER_HOW: &str = concat!(
    "On a unix host with a second account, run the shell as the account that should own the key, not as root: every step that needs root says `sudo`, and the rest run as that account. This suite runs as one unprivileged account and spawns no process, so it never produces a file owned by another. ",
    build_once!(),
    loopback_port!(),
    unix_scratch_root!(),
    first_run!(),
    "(3) `sudo chown nobody \"$key\"` gives the file to a second account (`nobody` resolves on macOS and Linux). ",
    "With that owner, run `sudo target/debug/mahbot-beacon-server --listen 127.0.0.1:0 --root \"$root\"`: root can still open the file, and the loader must refuse it, naming `nobody` with its number and `root` (0) — the account that owns the file and the account that runs the process — appending no command, because the repair is a hand-back to the account the product runs as and is a command for that account rather than for the root-run process that found the file; nothing is written. ",
    "(4) `sudo chown \"$(id -un)\" \"$key\"` gives it back to the account you run as, and the same command without `sudo` prints the same `identity …` line as (2), because the key never changed. ",
    "On Windows the same fact is produced by step (8) of `library.identity.key_file.windows_dacl`. ",
    stop_and_clean!(),
);

const WINDOWS_DACL_HOW: &str = concat!(
    "On a Windows host, in a command prompt of the account the product runs as and with the checkout's root as the working directory; the host needs a C toolchain for `aws-lc-rs` (the MSVC build tools with the Windows SDK, or a MinGW `x86_64-w64-mingw32-gcc`), because `aws-lc-rs` compiles its C for the target. `aws-lc-sys` builds with that compiler alone, but falls back to its CMake builder when its own dependency check fails, so a host without CMake can fail the build in a way that installing CMake fixes; the provider's prebuilt NASM is what an x86-64 host assembles with. ",
    "Every step below changes the key file's access list or owner, so every step is on a scratch root and none may be aimed at the product's own root; a run that prints `identity …` then serves until Ctrl-C, so stop each one with Ctrl-C before the next step. ",
    "(1) `cargo build -p mahbot-beacon-server`, the binary that loads its key from the root through the key file's own writer — the same one a machine uses; it is `target\\debug\\mahbot-beacon-server.exe`. ",
    loopback_port!(),
    "(2) `set root=%TEMP%\\peers-scratch`, `rmdir /s /q \"%root%\" 2>nul` in case an earlier run left it, `mkdir \"%root%\"`, then `set key=%root%\\identity.key` — a fixed name, so every shell this procedure opens can define the same two paths. ",
    "(3) With no key there yet, run `target\\debug\\mahbot-beacon-server.exe --listen 127.0.0.1:0 --root \"%root%\"`: it loads the key before it binds, prints `identity …` and serves until Ctrl-C; `%key%` now exists, 1387 bytes. ",
    "`dir /q \"%key%\"` names the account you ran as in the owner column, and `icacls \"%key%\"` lists that account and the two built-in accounts — the ones `S-1-5-18` and `S-1-5-32-544` name, spelled as this machine spells them — with full control and no (I) inherited mark: a protected list written by the create. ",
    "(4) `cargo test -p mahbot-peers-harness` — this harness's first Windows build — runs the rule and every all-host key-file case against the real reader and writer. The rest produces, one at a time, the states no case can: a command creates a state, the next clears it, and the run after the clearing prints the same `identity …` line again. ",
    "(5) With the key from (3), a fourth account: `icacls \"%key%\" /grant \"*S-1-1-0\":R` grants Everyone by its SID, so the command reads the same whatever the display language. ",
    "The same command must refuse, naming that SID's account as this machine spells it (`Everyone` on an English install) and saying that account is neither the owner, SYSTEM nor Administrators. The message appends no command; `identity::Insecurity` gives the fact and `identity::Remedy` the repair, and `icacls \"%key%\" /remove:g \"*S-1-1-0\"` removes the entry in that one call, after which the same command prints the same `identity …` line. ",
    "(6) With the key from (3), an absent list, which no `icacls` flag writes: run `powershell` from this command prompt — the child inherits `%key%` as `$env:key` — and in it run ",
    "`$sig = '[DllImport(\"advapi32.dll\", SetLastError=true, CharSet=System.Runtime.InteropServices.CharSet.Unicode)] public static extern uint SetNamedSecurityInfo(string p, int t, uint s, System.IntPtr o, System.IntPtr g, System.IntPtr d, System.IntPtr sa);'`, ",
    "`$adv = Add-Type -MemberDefinition $sig -Name Adv -Namespace Win32 -PassThru`, then ",
    "`[void]$adv::SetNamedSecurityInfo($env:key, 1, 4, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero)` — object type 1 is a file, security information 4 is its DACL, and a null DACL is the absent list. ",
    "`exit` returns to this command prompt, where `%key%` is still defined and every remaining command belongs. ",
    "Back in the command prompt, the same server command must refuse, saying the file carries no access list at all, so every account is allowed; `icacls \"%key%\" /reset` gives the default inherited list, then `",
    protected_list!(),
    "` restores a protected one, and the same server command prints `identity …` again. ",
    "(7) With the key from (3), an inherited list: `icacls \"%key%\" /inheritance:e` must make it refuse, saying the list is inherited from the directory and appending `icacls` with this file's path and `/inheritance:r /grant:r \"%USERNAME%\":F`. ",
    "`icacls \"%key%\" /reset` gives the default inherited list and `",
    protected_list!(),
    "` restores a protected list, after which the same command prints `identity …` again. ",
    "(8) With the key from (3), a foreign owner: start an elevated prompt of the same account — not another administrator's, whose `%TEMP%` and `%USERNAME%` would name a different directory and a different account — and in it define the same two paths again, `set root=%TEMP%\\peers-scratch` and `set key=%root%\\identity.key`, then run `icacls \"%key%\" /setowner \"*S-1-5-32-544\"`, which gives the file to Administrators. ",
    "Back in the original command prompt, where `%key%` is still defined, the same server command must refuse, naming `Administrators`, saying it may rewrite the list, and appending `icacls` with this file's path and `/setowner \"%USERNAME%\"`; ",
    "return to the elevated prompt and run `icacls \"%key%\" /setowner \"%USERNAME%\"`, after which the server command in the original prompt prints the same `identity …` line again, because ownership is a fact of its own, read apart from the list. ",
    "Two shapes no step here produces: a file with no owner at all, and an access entry this reader cannot attribute to an account. The rule refuses them as `Unowned` and as an unattributable entry in the case that step (4) runs against both as data. The message for the unowned file appends `icacls` with this file's path and `/setowner \"%USERNAME%\"`; the one for the unattributable entry appends nothing, and the two calls that repair it are the `/reset` and the protected list of steps (6) and (7). ",
    "(9) `rmdir /s /q \"%root%\"`.",
);

/// The claims every host witnesses: the library's and the harness's together.
const CAPABILITIES: &[Capability] = &[
    // The library: identity, the pinned handshake, the transport seam, the
    // beacon.
    Capability::witnessed("library.identity.digest_fingerprint"),
    Capability::witnessed("library.tls.pinned_handshake"),
    Capability::witnessed("library.tls.untrusted_peer_refused"),
    Capability::witnessed("library.beacon.lookup"),
    Capability::witnessed("library.beacon.orderly_shutdown"),
    Capability::unproducible(
        "library.beacon.stop_signal",
        "the suite starts no process and sends no signal, so the delivery of the signal and the exit status have no verdict here; nor can a drain that will not finish be staged — quinn drains even a frozen peer in milliseconds — so the branch that abandons it has no case on any host; the close and the bounded wait are `library.beacon.orderly_shutdown`",
        "on two hosts, as in `library.peer.connect.real_network`: start a beacon from this repository, run the client on each with its own storage root, receive directory, send directory and declared address, the same `--assistant` label, and the beacon given with `--beacon` and `--pin`, pair them by the six symbols, then force the pair onto the carried route — block what each client sends from its peer port to everything but the beacon's port, as the two-host check's step 8 spells it, and type `reconnect` on either client until the block reads `route via the beacon`. Stop the beacon with SIGTERM: each client's block shows the registration gone after one failed dial rather than a refresh interval later, and the carried pair loses its connection at once, while the beacon's own output shows `stopping: telling every connection the beacon is going away` and then `stopped`, and its exit status is zero, without the service manager having to kill it. Start it again with the same command: both registrations return and the pair is carried again with no person and no restart. A second SIGTERM sent straight after the first often lands while the drain is still running and ends the process at once with a non-zero status — the check shows that as well as the orderly stop — and one sent after the drain finds the process already gone",
    ),
    Capability::witnessed("library.beacon.register_identity"),
    Capability::witnessed("library.beacon.introduction_authenticated"),
    Capability::witnessed("library.beacon.introduction_opaque"),
    Capability::witnessed("library.beacon.wire_closed"),
    Capability::witnessed("library.beacon.wire_version"),
    Capability::witnessed("library.beacon.pin"),
    Capability::witnessed("library.beacon.auth"),
    Capability::witnessed("library.beacon.address_codec"),
    Capability::witnessed("library.beacon.wire_tunnel"),
    Capability::witnessed("library.beacon.tunnel_pairing"),
    Capability::witnessed("library.beacon.tunnel_consent"),
    Capability::witnessed("library.beacon.tunnel_capacity"),
    Capability::witnessed("library.beacon.tunnel_caller_share"),
    Capability::witnessed("library.beacon.tunnel_share_residual"),
    Capability::witnessed("library.beacon.tunnel_limits"),
    Capability::witnessed("library.beacon.tunnel_carried"),
    Capability::witnessed("library.beacon.tunnel_abandoned"),
    Capability::witnessed("library.beacon.tunnel_nothing_stored"),
    Capability::witnessed("library.beacon.full_fact"),
    Capability::witnessed("library.net.idle_timeout_bounds"),
    Capability::witnessed("library.net.default_idle_timeout"),
    Capability::witnessed("library.net.keep_alive"),
    Capability::witnessed("library.net.quiet_pair_default"),
    // The peer layer: the durable record, the ceremony and the manager.
    Capability::witnessed("library.peer.record.root_required"),
    Capability::witnessed("library.peer.record.drops_expired_attempts"),
    Capability::witnessed("library.peer.record.round_trip"),
    Capability::witnessed("library.peer.record.malformed"),
    Capability::witnessed("library.peer.record.version"),
    Capability::witnessed("library.peer.record.never_unpairs"),
    Capability::witnessed("library.peer.record.survives_restart"),
    Capability::witnessed("library.peer.record.lock"),
    Capability::witnessed("library.peer.record.person_write_locked_writes_nothing"),
    Capability::witnessed("library.peer.record.disproved"),
    Capability::witnessed("library.peer.record.proof_beats_a_disproof"),
    Capability::witnessed("library.peer.record.address_moment"),
    Capability::witnessed("library.peer.record.oversized_write"),
    Capability::witnessed("library.peer.pairing.same_string"),
    Capability::witnessed("library.peer.pairing.both_confirm"),
    Capability::witnessed("library.peer.pairing.one_sided"),
    Capability::witnessed("library.peer.pairing.own_identity"),
    Capability::witnessed("library.peer.pairing.attempt_limit"),
    Capability::witnessed("library.peer.pairing.flight_timeout"),
    Capability::witnessed("library.peer.pairing.attempt_expiry"),
    Capability::witnessed("library.peer.pairing.failure_leaves_no_attempt"),
    Capability::witnessed("library.peer.pairing.string_not_carried"),
    Capability::witnessed("library.peer.pairing.flight_bytes"),
    Capability::witnessed("library.peer.pairing.comparison_covers_keys"),
    Capability::witnessed("library.peer.connect.direct"),
    Capability::witnessed("library.peer.connect.hint_first"),
    Capability::witnessed("library.peer.connect.remembered_first"),
    Capability::witnessed("library.peer.connect.beacon_second"),
    Capability::witnessed("library.peer.connect.stops"),
    Capability::witnessed("library.peer.connect.recovery_state"),
    Capability::witnessed("library.peer.connect.nowhere"),
    Capability::witnessed("library.peer.connect.nowhere_failure"),
    Capability::witnessed("library.peer.connect.a_stop_reopens_when_its_cause_goes"),
    Capability::witnessed("library.peer.connect.not_trusted_never_retried"),
    Capability::witnessed("library.peer.connect.ensure_stops_and_reopens"),
    Capability::witnessed("library.peer.connect.beacon_restart"),
    Capability::witnessed("library.peer.connect.moved_address"),
    Capability::witnessed("library.peer.presence.rearms"),
    Capability::witnessed("library.peer.presence.departure_notice"),
    Capability::witnessed("library.peer.connect.vanish_bound"),
    Capability::witnessed("library.peer.connect.quiet_pair_outlives_the_bound"),
    Capability::witnessed("library.peer.connect.recheck_spread"),
    Capability::unproducible(
        "library.peer.connect.outcomes_extensible",
        "a non-exhaustive enum is a compile-time property: the compiler refuses an exhaustive match in a downstream crate, so no case inside this workspace can observe it, and nothing here is a downstream crate",
        "in a checkout of this crate, write `fn f(r: mahbot_peers::peer::Refusal) { match r { mahbot_peers::peer::Refusal::Nowhere => {} } }` in a separate crate that depends on it: the build fails with `non-exhaustive patterns`, which is the property; then add `_ => {}` and it builds",
    ),
    Capability::witnessed("library.peer.connect.one_per_pair"),
    Capability::witnessed("library.peer.connect.same_starter"),
    Capability::witnessed("library.peer.connect.tie_break_closes"),
    Capability::witnessed("library.peer.connect.tie_break_teaches_no_address"),
    Capability::witnessed("library.peer.connect.keep_connected"),
    Capability::witnessed("library.peer.connect.keeper_failed"),
    Capability::witnessed("library.peer.connect.keeper_bound"),
    Capability::unproducible(
        "library.peer.connect.keeper_strike_cleared",
        "the rig cannot land the second adoption between the death of one connection and the keeper's judgement of it: its accept loop and the keeper share one simulated clock, and the keeper judges the connection in the same poll that sees it closed",
        "on two machines on a real network, pair them and make the peer accept a connection and drop it inside the settle window while a second dial from this machine is in flight — a peer script that closes every accepted connection at once does it, and so does a breakpoint in the connection manager's adoption of the accepted connection held between the close and the keeper's judgement; the pair's recovery then counts the dropped connection as a dial that carried nothing even though the second dial connected, which the peer's state shows as the dial count growing after a connection was kept",
    ),
    Capability::witnessed("library.peer.connect.transient_adoption"),
    Capability::witnessed("library.peer.connect.keeper_link_failure"),
    Capability::witnessed("library.peer.connect.keeper_carried"),
    Capability::witnessed("library.peer.connect.keeper_after_restart"),
    Capability::witnessed("library.peer.connect.reconnect_after_restart"),
    Capability::witnessed("library.peer.connect.empty_connection_is_paced"),
    Capability::witnessed("library.peer.connect.network_change_does_not_refund_an_episode"),
    Capability::witnessed("library.peer.connect.bookkeeping_released"),
    Capability::witnessed("library.peer.access.binding"),
    Capability::witnessed("library.peer.rights.put_files"),
    Capability::witnessed("library.peer.rights.default_write"),
    Capability::witnessed("library.peer.rights.default_once"),
    Capability::witnessed("library.peer.rights.withdrawn"),
    Capability::witnessed("library.peer.rights.ended"),
    Capability::witnessed("library.peer.rights.floor"),
    Capability::witnessed("library.peer.rights.not_supplied_grant"),
    Capability::witnessed("library.peer.rights.not_supplied_at_use"),
    Capability::witnessed("library.peer.rights.untrusted"),
    Capability::witnessed("library.peer.rights.unauthenticated"),
    Capability::witnessed("library.peer.rights.survive_restart"),
    Capability::witnessed("library.peer.rights.trust_withdrawn"),
    Capability::witnessed("library.peer.rights.trust_restored"),
    Capability::witnessed("library.peer.rights.file_grant_withdrawn"),
    Capability::witnessed("library.peer.rights.bound_pair_only"),
    Capability::witnessed("library.peer.audit.torn_tail"),
    Capability::witnessed("library.peer.audit.torn_tail_on_append"),
    Capability::witnessed("library.peer.audit.person_room"),
    Capability::witnessed("library.peer.audit.peer_fairness"),
    Capability::witnessed("library.peer.audit.never_jams"),
    Capability::witnessed("library.peer.audit.no_room_removed"),
    Capability::witnessed("library.peer.audit.over_cap_repaired"),
    Capability::witnessed("library.peer.audit.missing_is_empty"),
    Capability::witnessed("library.peer.audit.torn_tail_past_cap"),
    Capability::unproducible(
        "library.peer.audit.private_on_create",
        "no case can observe an instant that does not exist: the window was a race between creating the file and tightening its mode, and the suite holds one account, so it cannot watch a second one open the file between the two; what a case can show is the final rule, which `library.peer.audit.private` does",
        "on a host with a second account, run the process that opens the log on an empty root in a loop, and from the second account loop opening the same path: every open either fails with `ENOENT` before the publish or with `EACCES` after it, never succeeds, and `ls -l` on the file shows `-rw-------` from the instant it exists",
    ),
    Capability::witnessed("library.peer.audit.torn_header"),
    Capability::witnessed("library.peer.audit.entry_shape"),
    Capability::witnessed("library.peer.rights.steps"),
    Capability::witnessed("library.peer.audit.every_act"),
    Capability::witnessed("library.peer.record.unknown_capability"),
    Capability::witnessed("library.peer.access.claim_newest"),
    Capability::witnessed("library.peer.access.fact_version"),
    Capability::witnessed("library.peer.access.fact_malformed"),
    Capability::witnessed("library.peer.binding.version"),
    Capability::witnessed("library.peer.binding.version_not_a_path"),
    Capability::witnessed("library.peer.binding.version_unread"),
    Capability::witnessed("library.peer.binding.version_forgotten"),
    Capability::witnessed("library.peer.connect.binding_not_traffic"),
    Capability::witnessed("library.peer.connect.withdrawn_stops"),
    Capability::witnessed("library.peer.connect.withdrawn_any_store"),
    Capability::witnessed("library.tls.resumption_off"),
    Capability::witnessed("library.peer.access.rebind"),
    Capability::witnessed("library.peer.rights.withdrawn_while_connected"),
    Capability::witnessed("library.peer.rights.ended_while_connected"),
    Capability::witnessed("library.peer.rights.fresh_view"),
    // The message layer: the queue a sender keeps, the offer it makes, the answers a
    // receiver gives, and the rights around both.
    Capability::witnessed("library.peer.messages.compose"),
    Capability::witnessed("library.peer.messages.body_stored_as_written"),
    Capability::witnessed("library.peer.messages.queue_bounded"),
    Capability::witnessed("library.peer.messages.too_large"),
    Capability::witnessed("library.peer.messages.body_bounded"),
    Capability::witnessed("library.peer.messages.closed_pair"),
    Capability::witnessed("library.peer.messages.queue_survives_restart"),
    Capability::witnessed("library.peer.messages.retention"),
    Capability::witnessed("library.peer.messages.trust_withdrawn"),
    Capability::witnessed("library.peer.messages.taken_once"),
    Capability::witnessed("library.peer.messages.dedup_survives_restart"),
    Capability::witnessed("library.peer.messages.receipt"),
    Capability::witnessed("library.peer.messages.receipt_gone_message"),
    Capability::witnessed("library.peer.messages.receipt_survives_restart"),
    Capability::witnessed("library.peer.messages.receipt_bounded"),
    Capability::witnessed("library.peer.messages.rewind"),
    Capability::witnessed("library.peer.messages.offered_when_connected"),
    Capability::witnessed("library.peer.messages.waiting_for_pair"),
    Capability::witnessed("library.peer.messages.order"),
    Capability::witnessed("library.peer.messages.gap"),
    Capability::witnessed("library.peer.messages.floor"),
    Capability::witnessed("library.peer.messages.no_delivery_sink"),
    Capability::witnessed("library.peer.messages.sinkless_can_send"),
    Capability::witnessed("library.peer.messages.refusal_is_final"),
    Capability::witnessed("library.peer.messages.held_queue"),
    Capability::witnessed("library.peer.messages.taken_is_not_a_drop"),
    Capability::witnessed("library.peer.messages.service_sweeps"),
    Capability::witnessed("library.peer.messages.throttle"),
    Capability::witnessed("library.peer.messages.offering_is_not_traffic"),
    Capability::witnessed("library.peer.messages.format"),
    Capability::witnessed("library.peer.messages.malformed"),
    // The action layer: the identifier the caller names, the at-most-once memory, the answer
    // that never guesses, the right, and the one connection it shares with messages.
    Capability::witnessed("library.peer.actions.identifier_from_caller"),
    Capability::witnessed("library.peer.actions.identifier_is_one_operation"),
    Capability::witnessed("library.peer.actions.at_most_once"),
    Capability::witnessed("library.peer.actions.memory_survives_restart"),
    Capability::witnessed("library.peer.actions.memory_retention"),
    Capability::witnessed("library.peer.actions.unknown_mark"),
    Capability::witnessed("library.peer.actions.unknown_survives_restart"),
    Capability::witnessed("library.peer.actions.never_retried"),
    Capability::witnessed("library.peer.actions.trust_withdrawal_clears"),
    Capability::witnessed("library.peer.actions.in_flight_repeat"),
    Capability::witnessed("library.peer.actions.memory_full"),
    Capability::witnessed("library.peer.actions.expired_cleared_first"),
    Capability::witnessed("library.peer.actions.result_bounded"),
    Capability::witnessed("library.peer.actions.body_stored_as_written"),
    Capability::witnessed("library.peer.actions.body_bounded"),
    Capability::witnessed("library.peer.actions.format"),
    Capability::witnessed("library.peer.actions.malformed"),
    Capability::witnessed("library.peer.actions.right"),
    Capability::witnessed("library.peer.actions.refusal_not_remembered"),
    Capability::witnessed("library.peer.actions.declined"),
    Capability::witnessed("library.peer.actions.body_cannot_reach_a_capability"),
    Capability::witnessed("library.peer.actions.source_has_no_capability"),
    Capability::witnessed("library.peer.actions.kind_closed"),
    Capability::witnessed("library.peer.actions.one_budget"),
    Capability::witnessed("library.peer.actions.connect_failure"),
    Capability::witnessed("library.peer.actions.audit_first"),
    Capability::witnessed("library.peer.actions.audit_full_stops"),
    Capability::witnessed("library.peer.actions.audit_entry"),
    Capability::witnessed("library.peer.actions.audit_no_body"),
    Capability::witnessed("library.peer.actions.shared_connection"),
    Capability::witnessed("library.peer.messages.shared_connection"),
    Capability::witnessed("library.peer.inbox.dispatch"),
    Capability::witnessed("library.peer.inbox.one_reader"),
    Capability::witnessed("library.peer.actions.unreadable_answered"),
    Capability::witnessed("library.peer.actions.throttle"),
    Capability::witnessed("library.peer.actions.separate_window"),
    Capability::witnessed("library.peer.actions.slow_down_not_traffic"),
    Capability::witnessed("library.peer.actions.execution_bounded"),
    Capability::witnessed("library.peer.actions.one_pair_at_a_time"),
    Capability::witnessed("library.peer.actions.service_reports_a_broken_memory"),
    Capability::witnessed("library.peer.actions.identifier_hex"),
    Capability::witnessed("library.peer.actions.not_sent_not_spent"),
    // The tools: the catalogue a product declares, the listing a peer holding the right asks
    // for, and the named call that runs as an action.
    Capability::witnessed("library.peer.tools.seam_invoke"),
    Capability::unproducible(
        "library.peer.connect.real_network",
        "the suite opens no socket and starts no process, so no real path exists here; the simulated link proves the order the dials go in and what the connection manager does with a wire that drops, delays and reorders, not what a real router does, and the classes that do not connect are refused by construction rather than observed",
        "on two hosts behind different home routers, start a beacon from this repository on one of them and run the client on each with its own `--root`, `--receive`, `--send`, `--assistant` (the same label on both machines) and `--listen` (that machine's own address and port), pointed at the beacon with `--beacon` and `--pin`; pair the two machines by comparing the six symbols, and read the block each client prints: the pair comes up with `route direct` where the punch works and `route via the beacon` where it cannot. To force the carried route, block what each client sends from its peer port to everything but the beacon's port — by port, not by host, as the two-host check's step 8 spells it — and type `reconnect` on either client: the block settles on `route via the beacon`, with messages still delivered over it (it is reprinted only when it changes, so a `route none` or `dialling` line may or may not be seen on the way). Stop the beacon with SIGTERM and start it again: each registration returns and the pair is carried again with no person and no restart. Lift the block and type `reconnect` again: a carried connection is not converted into a direct one while it lives, so ending it is what lets the next dial punch through — where the punch works on this topology the block then reads `route direct`, and where it cannot the pair comes back carried, which is not a failure. The record learns an address from a completed direct handshake and none from a carried connection — a rule the library keeps and the block does not print — and nothing the beacon prints says which route a pair took: its output is its identity, its listening address, its memory and share, the count of connections it serves, and its stop",
    ),
    Capability::unproducible(
        "library.peer.record.crash_mid_publish",
        "the suite starts no process, so it cannot kill one at the instant between the write and the rename; every publish is flushed before the rename, so what a crash can still lose is the directory entry, not the file's contents",
        "in a scratch root, run a process that rewrites one peer record in a loop and kill it with SIGKILL at a random instant; reopen the store — the record is the previous one or the new one, never a partial file, and a leftover `.peer.` temporary file is ignored because it is not a `*.record`",
    ),
    Capability::unproducible(
        "library.peer.record.windows_dacl",
        "no case builds the access-list state the Windows reader refuses: granting a second account read access needs an elevated prompt and a second account, and the suite spawns no process and holds one account; the rule is type-checked for both Windows targets, and the first run on Windows is the operator's. The first open on an empty root is not a refusal: the store gives the `peers/` directory it creates the explicit three-account list, with inheritance switched off, before it reads it",
        "in a scratch root on Windows, open the store once on an empty root — it creates `peers/`, and `icacls \"%peers%\"` shows the owner, SYSTEM and Administrators with no `(I)` entries — then run `icacls` to grant a second account read access to one `*.record` file and reopen the store: the refusal names the file and the account; repeat on the `peers/` directory itself, which the store checks on every open; `icacls \"%record%\" /inheritance:r /grant:r \"%USERNAME%\":F` restores it and the same store opens",
    ),
    Capability::unproducible(
        "library.peer.audit.crash_mid_append",
        "the suite starts no process, so it cannot kill one between the append's flush and the record's write; the order is what the case can prove — the entry is flushed before the record changes — and what a crash can still leave is a recorded act that did not happen",
        "in a scratch root, run a process that grants and withdraws one right in a loop and kill it with SIGKILL at a random instant; reopen the log — every complete entry is there, at most the last is cut back, and every grant on file has either the right it names or a later refusal of it",
    ),
    Capability::unproducible(
        "library.peer.audit.windows_dacl",
        "no case builds the access-list state the Windows reader refuses: granting a second account read access needs an elevated prompt and a second account, and the suite spawns no process and holds one account; the rule is type-checked for both Windows targets",
        "in a scratch root on Windows, open the log once on an empty root — it creates `audit.log`, and `icacls \"%audit%\"` shows the owner, SYSTEM and Administrators with no `(I)` entries — then run `icacls` to grant a second account read access and reopen: the refusal names the file and the account; `icacls \"%audit%\" /inheritance:r /grant:r \"%USERNAME%\":F` restores it and the same log opens",
    ),
    // The harness itself: the machine it builds and the clock it forbids waiting on.
    Capability::witnessed("harness.machine.restart"),
    Capability::unproducible(
        "harness.clock.no_wall_clock_wait",
        "no single case can prove an absence across the suite, and measuring elapsed wall time inside one would need the clock this harness forbids, and would be flaky besides; the absence is enforced structurally instead — in a default build the harness's tokio has no `time` feature, so a timer sleep does not compile, the runtime it builds has no timer driver, so a sleep that did compile would panic, and the single-source-of-time invariant forbids a thread sleep or a real-time wait outside `clock.rs`. The one real-time wait in the rig is the runner's bound on a case (`clock::bounded`), which no case waits on to make time pass: it is what abandons a case that waits on nothing wakable",
        "read `harness/Cargo.toml` for the absent `time` feature, and run the default suite; a change that adds the feature or a driver fails the review of that file, and a thread sleep or a real-time wait anywhere outside `harness/src/clock.rs` fails `workspace.single_source_of_time`",
    ),
    // The key file: one identity per root, created once, readable only by the
    // accounts the rule allows, and never replaced.
    Capability::witnessed("library.identity.key_file.one_identity_per_root"),
    Capability::witnessed("library.identity.key_file.created_once"),
    Capability::witnessed("library.identity.key_file.malformed"),
    Capability::unproducible(
        "library.identity.key_file.foreign_owner",
        "the case needs a file owned by a second account, and the suite runs as one unprivileged account that spawns no processes, so the state cannot be built here; the refusal names the owning account, and the command hands the file to that account",
        UNIX_OWNER_HOW,
    ),
    Capability::unproducible(
        "library.identity.key_file.windows_dacl",
        "no case produces a refusing access-list state: an inherited list, an absent list and an allowed fourth account each needs an access-list edit, a foreign owner needs another account or a privileged write, and this suite spawns no process and holds one account. Two shapes the procedure cannot show being produced — a file with no owner and an entry this reader cannot attribute — are named as unproducible beside the rule that decides them. The rule those states feed is witnessed on every host as data, and the writer and reader are exercised by the all-host key-file cases wherever the harness runs: the key file's writer sets the protected list, sets the owner and reads both back before a key byte is written. The Windows reader and writer are type-checked for both Windows targets by `windows-check`, which any host builds; the first run of this harness on Windows is the operator's, and its output is not recorded here",
        WINDOWS_DACL_HOW,
    ),
    Capability::witnessed("library.tls.own_identity_refused"),
    Capability::witnessed("library.tls.pinned_value"),
    Capability::witnessed("library.tls.hybrid_only"),
    Capability::witnessed("library.peer.transfer.arrives"),
    Capability::witnessed("library.peer.transfer.not_a_message"),
    Capability::witnessed("library.peer.transfer.resume"),
    Capability::witnessed("library.peer.transfer.wait_anchor"),
    Capability::witnessed("library.peer.transfer.wait_ends"),
    Capability::witnessed("library.peer.transfer.cadence_ends"),
    Capability::witnessed("library.peer.transfer.record_unreadable"),
    Capability::witnessed("library.peer.transfer.retry_not_running"),
    Capability::witnessed("library.peer.transfer.digest_unanswerable"),
    Capability::witnessed("library.peer.transfer.unbound"),
    Capability::witnessed("library.peer.transfer.retry_gap"),
    Capability::witnessed("library.peer.transfer.split_answer"),
    Capability::witnessed("library.peer.transfer.partial_answer"),
    Capability::witnessed("library.peer.transfer.repeated_offset"),
    Capability::witnessed("library.peer.transfer.limit_not_pair"),
    Capability::witnessed("library.peer.transfer.spent_wait"),
    Capability::witnessed("library.peer.transfer.verdict_margin"),
    Capability::witnessed("library.peer.transfer.stop_dial"),
    Capability::witnessed("library.peer.transfer.stop_tail"),
    Capability::witnessed("library.peer.transfer.store_failed"),
    Capability::witnessed("library.peer.transfer.ended"),
    Capability::witnessed("library.peer.transfer.ended_unfinished"),
    Capability::witnessed("library.peer.transfer.publish_failed"),
    Capability::witnessed("library.peer.transfer.replaced_tells_sink"),
    Capability::witnessed("library.peer.transfer.size_bound"),
    Capability::witnessed("library.peer.transfer.directory"),
    Capability::witnessed("library.peer.transfer.bare_name"),
    Capability::witnessed("library.peer.transfer.resume_rate"),
    Capability::witnessed("library.peer.transfer.unfinished_bound"),
    Capability::witnessed("library.peer.transfer.panicking_source"),
    Capability::witnessed("library.peer.transfer.panicking_sink"),
    Capability::witnessed("library.peer.transfer.crash_left"),
    Capability::witnessed("library.peer.transfer.no_replace"),
    Capability::witnessed("library.peer.transfer.already_published"),
    Capability::witnessed("library.peer.transfer.published_memory"),
    Capability::witnessed("library.peer.transfer.mismatch_discards"),
    Capability::witnessed("library.peer.transfer.two_peers"),
    Capability::witnessed("library.peer.transfer.publish_race"),
    Capability::witnessed("library.peer.floor.by_permission"),
    Capability::witnessed("library.peer.transfer.restart"),
    Capability::witnessed("library.peer.transfer.restart_keep"),
    Capability::witnessed("library.peer.transfer.restart_remove"),
    Capability::witnessed("library.peer.transfer.stall"),
    Capability::witnessed("library.peer.transfer.no_pair"),
    Capability::witnessed("library.peer.transfer.answered_pair"),
    Capability::witnessed("library.peer.transfer.answered_then_silent"),
    Capability::witnessed("library.peer.transfer.wait_attempt"),
    Capability::witnessed("library.peer.transfer.stall_attempt"),
    Capability::witnessed("library.peer.transfer.already_complete"),
    Capability::witnessed("library.peer.transfer.conflict"),
    Capability::witnessed("library.peer.transfer.running_name"),
    Capability::witnessed("library.peer.transfer.digest_mismatch"),
    Capability::witnessed("library.peer.transfer.offset_after_right"),
    Capability::witnessed("library.peer.transfer.right_withdrawn"),
    Capability::witnessed("library.peer.transfer.binding_recheck"),
    Capability::witnessed("library.peer.transfer.trust_withdrawn"),
    Capability::witnessed("library.peer.transfer.stopped"),
    Capability::witnessed("library.peer.transfer.stop_final"),
    Capability::witnessed("library.peer.transfer.stop_through_a_stalled_sink"),
    Capability::witnessed("library.peer.transfer.dead_visible"),
    Capability::witnessed("library.peer.transfer.local_refusals"),
    Capability::witnessed("library.peer.transfer.malformed_offer"),
    Capability::witnessed("library.peer.transfer.unknown_answer"),
    Capability::witnessed("library.peer.transfer.no_sink"),
    Capability::witnessed("library.peer.transfer.source_unreadable"),
    Capability::witnessed("library.peer.transfer.backpressure"),
    Capability::witnessed("library.peer.transfer.progress"),
    Capability::witnessed("library.peer.transfer.state"),
    Capability::witnessed("library.peer.transfer.not_an_action"),
    Capability::witnessed("library.peer.transfer.round_trips"),
    Capability::witnessed("library.peer.transfer.one_go"),
    Capability::witnessed("library.net.buffer_bound"),
    Capability::witnessed("library.net.streams_only"),
    Capability::witnessed("library.peer.transfer.two_running"),
    Capability::witnessed("library.peer.transfer.start_limit"),
    Capability::witnessed("library.peer.transfer.resume_not_counted"),
    Capability::witnessed("library.peer.transfer.audit"),
    Capability::witnessed("library.peer.transfer.not_recorded"),
    Capability::witnessed("library.peer.transfer.carried"),
    Capability::witnessed("library.peer.transfer.causes_dial"),
    Capability::witnessed("library.peer.transfer.slow_sink"),
    Capability::witnessed("library.peer.transfer.stopped_waiting"),
    Capability::witnessed("library.peer.transfer.stop_visible"),
    Capability::witnessed("library.peer.transfer.resume_without_progress"),
    Capability::witnessed("library.peer.transfer.offset_past_the_end"),
    Capability::witnessed("library.peer.transfer.throttle_bound"),
    Capability::witnessed("library.peer.transfer.partial_without_digest"),
    Capability::witnessed("library.peer.transfer.clean_end"),
    Capability::unproducible(
        "library.peer.transfer.ended_required",
        "a compile failure is not a runtime case: the rig can only run what compiles, so the absence of a method is decided by the compiler and by the consumer-view gate, not by a witness",
        "In a scratch root, make a crate whose manifest depends on the published `mahbot-peers` by path, and give it one source file that imports `Sink`, `Held`, `Stored`, `Digest` and `TransferName` from `mahbot_peers::peer` and declares `struct S` with an `impl Sink for S` that answers what the sink holds, takes the bytes and names the digest it assembled, and has no `ended`. Running cargo check on that crate must fail with `E0046`, naming `ended` as the method the impl is missing. Adding `ended`, which records the outcome and answers `Settled::Done`, makes the same command pass, so the failure is about the missing method and nothing else.",
    ),
    Capability::unproducible(
        "library.net.transfer_throughput",
        "no host here can produce a real link: the rig has no bandwidth model. The harness delivers every datagram through an in-memory socket on a clock the test moves, so a transfer's rate is the number of scheduler turns the case gave it, and no case can say what a gigabit path or a 100 ms round trip does to it. What the rig can pin is the part that decides the rate — the windows `MAX_BUFFERED_BYTES` and `MAX_STREAM_BYTES` and the one chunk the sender holds — and that is `library.net.buffer_bound` and `library.peer.transfer.round_trips`",
        "On two hosts with a 1 Gbit/s path between them, run the client on each with its own `--root`, `--receive` and `--send`, the same `--assistant` label, that machine's own address and port as `--listen`, and the beacon as `--beacon`/`--pin`; pair the two machines, and on the receiving one grant the file right (put-files) to the sender with `grant`, naming the sender's fingerprint. Put a 1 GiB file in the sender's `--send` directory and type `offer` with the receiving machine's fingerprint and the file's name. The client sets 4 MiB send and receive buffers on the socket before binding it, so the run measures the path and not the kernel's default. While bytes move, the block reprints a `transfer sending` line for the file every two seconds with the bytes moved so far and the file's total, and the sender prints one `transfer sending … finished` line carrying the byte count when the transfer ends; neither line has a timestamp, so time the run by hand — the rate is the bytes between two printed counts over the two seconds between them, or, when the first moving line already reports some bytes, the file's length minus that count over the interval from that line to the finished one. With the path shaped to a 100 ms round trip it must be at least 50 MB/s, and at 200 ms at least 25 MB/s. Shape it on Linux with `sudo tc qdisc add dev eth0 root netem delay 50ms`, naming the interface that carries the path in place of `eth0`, and on macOS with `sudo dnctl pipe 1 config delay 50` plus `sudo pfctl -e` and a `pfctl` rule that sends the peer port's traffic into pipe 1, written as a `dummynet out quick proto udp from any to` clause naming the other machine's address and peer port and ending in `pipe 1`, undone with `sudo pfctl -f /etc/pf.conf` and `sudo dnctl -q flush`. What the two runs must show is that the rate follows the path and the window, not the hashing",
    ),
    Capability::unproducible(
        "library.peer.traverse.ipv6_candidate",
        "the rig models IPv4 only: the link hands out IPv4 addresses and nothing in it produces or routes an IPv6 one, so no case here can put an IPv6 candidate on the wire. The crate itself carries any family — the candidate payload and the peer record use the same family-tagged address codec the ceremony does — and the filter refuses IPv6 loopback, link-local and multicast and gates a unique-local address on a declared one in the same block.",
        "On two hosts with global IPv6 addresses, run the client on each with its own `--root`, `--receive` and `--send`, the same `--assistant` label, and `--listen` given that machine's global IPv6 address and a port. The client binds exactly the address it declares, and whether that socket also carries IPv4 is the platform's — an IPv6 bind is IPv6-only on macOS and dual-stack by default on Linux — so nothing here rests on it. The beacon's IPv6 address is what both platforms reach: start the beacon on `[::]:4433`, which answers an IPv6 dial on either platform (a `0.0.0.0:4433` bind answers none), and give `--beacon` that address and port in brackets, with `--pin`. Pair them by the six symbols. Both blocks must then read `route direct` and a message must cross. On this pair the declared address, the beacon-observed address and the peer's candidates are all IPv6, so which of them completed the dial is not something the client reports — the library exposes no live connection address — but a pair that forms at all has carried the peer's IPv6 candidate on the wire and the punch has dialled it. A global address needs no declaration to be admitted: the filter's fallback takes it, while a unique-local candidate is the one gated on this machine having declared a unique-local address in the same block, which is the filter's own rule. A pair that reads `route via the beacon` instead means the candidate was refused or unreachable.",
    ),
    Capability::witnessed("library.peer.tunnel.never_when_direct"),
    Capability::witnessed("library.peer.tunnel.carries_everything"),
    Capability::witnessed("library.peer.tunnel.teaches_no_address"),
    Capability::witnessed("library.peer.tunnel.teardown"),
    Capability::witnessed("library.peer.tunnel.version"),
    Capability::witnessed("library.peer.tunnel.direct_wins"),
    Capability::witnessed("library.peer.tunnel.floor"),
    Capability::witnessed("library.peer.tunnel.close_is_not_blamed"),
    Capability::witnessed("library.peer.tunnel.reasons"),
    Capability::witnessed("library.peer.tunnel.asks_apart"),
    Capability::witnessed("library.peer.tunnel.stalled_transfer"),
    Capability::witnessed("library.peer.tunnel.withdrawal"),
    Capability::witnessed("library.peer.tunnel.state_names_the_beacon"),
    Capability::witnessed("library.peer.tunnel.beacon_gone"),
    Capability::witnessed("library.peer.tunnel.no_beacon"),
    Capability::witnessed("library.peer.tunnel.wrong_peer"),
    Capability::witnessed("library.peer.tunnel.hold_expires"),
    Capability::witnessed("library.peer.tunnel.hold_credit"),
    Capability::witnessed("library.peer.tunnel.limit_is_named"),
    Capability::witnessed("library.peer.seam.machine_runner"),
    Capability::witnessed("library.peer.seam.claim_before_default"),
    Capability::witnessed("library.peer.seam.unbound_ceremony"),
    Capability::witnessed("library.peer.seam.claim_read"),
    Capability::witnessed("library.peer.seam.unbound_messages"),
    Capability::witnessed("library.peer.seam.bind_from_claim"),
    Capability::witnessed("library.peer.seam.claim_fault"),
    Capability::witnessed("library.peer.seam.claim_redelivered"),
    Capability::witnessed("library.peer.seam.withdrawal_stops"),
    Capability::witnessed("library.peer.seam.run_without_machine"),
    Capability::witnessed("library.peer.seam.run_single_shot"),
    Capability::witnessed("library.peer.seam.machine_run_single_shot"),
    Capability::witnessed("library.peer.seam.cadence_continues"),
    Capability::witnessed("library.peer.seam.startup_expiry"),
    Capability::witnessed("library.peer.seam.startup_prune_fault"),
    Capability::witnessed("library.peer.seam.restart_after_decision"),
    Capability::witnessed("library.peer.seam.recovery_idle_after_restore"),
    Capability::witnessed("library.peer.seam.stop_survives_an_unreadable_record"),
    Capability::witnessed("library.peer.seam.machine_state_per_peer"),
    Capability::witnessed("library.peer.seam.machine_state"),
    Capability::witnessed("library.peer.seam.one_vocabulary"),
    Capability::witnessed("library.peer.seam.one_answer"),
    Capability::witnessed("library.peer.seam.paths"),
    Capability::witnessed("library.peer.seam.persons_acts"),
    Capability::witnessed("library.peer.seam.action"),
    Capability::witnessed("library.peer.seam.transfer"),
    Capability::witnessed("library.peer.seam.right_lapses"),
    Capability::witnessed("library.peer.seam.recovery"),
    Capability::witnessed("library.peer.seam.record_gone"),
    Capability::witnessed("library.peer.seam.drop_stops_registration"),
    Capability::witnessed("library.peer.seam.stopped_run_stops_registration"),
    Capability::witnessed("library.peer.seam.stop_during_a_dial"),
    Capability::witnessed("library.peer.seam.startup_prune"),
];

/// The first `<placeholder>` in a procedure.
///
/// A record is for an operator, who can fill nothing in: a path or an account left
/// as `<root>` is one the reader has to guess, and the guess can be the live storage
/// root. The shape is narrow — a short run of name characters between angle
/// brackets — so ordinary prose is not caught.
fn placeholder(text: &'static str) -> Option<&'static str> {
    fn name_like(inner: &str) -> bool {
        !inner.is_empty()
            && inner.len() <= 24
            && inner.chars().all(|character| {
                character.is_ascii_alphanumeric() || " _-./\\:".contains(character)
            })
    }
    for (start, _) in text.match_indices('<') {
        let rest = &text[start + 1..];
        let Some(end) = rest.find('>') else {
            break;
        };
        if name_like(&rest[..end]) {
            return Some(&text[start..=start + 1 + end]);
        }
    }
    None
}

/// Whether a procedure quotes a repair that names no file.
///
/// The runtime message carries the path, so a quoted `chmod 600 it` is both stale and
/// unrunnable; only a code span that holds one of the tools is judged, so prose that
/// says "run it" is left alone.
fn quotes_a_pathless_command(how: &str) -> bool {
    how.split('`').skip(1).step_by(2).any(|span| {
        (span.contains("chmod") || span.contains("icacls")) && span.trim_end().ends_with(" it")
    })
}

/// Whether a procedure changes a key file, by the commands that would.
///
/// Such a record must also say that its root is a scratch one: aimed at the root an
/// installation uses, `chmod 644` on the key leaves that machine unable to load it.
fn changes_a_key_file(how: &str) -> bool {
    ["identity.key", "chmod", "chown", "icacls"]
        .iter()
        .any(|needle| how.contains(needle))
}

/// The rules that judge a recorded procedure, whatever host reads it.
///
/// [`check`] runs them over every recorded procedure, not only the entries this host cannot
/// produce: a stale procedure for the host that does produce its case would otherwise go unread.
#[must_use]
fn procedure_violations(capability: &'static str, how: &'static str) -> Vec<Violation> {
    let mut violations = Vec::new();
    if let Some(placeholder) = placeholder(how) {
        violations.push(Violation::Placeholder {
            capability,
            placeholder,
        });
    }
    if changes_a_key_file(how) && !how.to_ascii_lowercase().contains("scratch root") {
        violations.push(Violation::NotOnScratchRoot { capability });
    }
    if quotes_a_pathless_command(how) {
        violations.push(Violation::PathlessCommand { capability });
    }
    violations
}

/// The seam-file rule alone: whether the seam's own case file names the rig's mechanism as code.
///
/// Split out so the rule that can go red can be exercised on a doctored file text without running
/// the whole suite twice. [`check`] calls it with the real file's text, and the summary test calls
/// it with a doctored one.
#[must_use]
pub fn seam_file_violations(seam_text: &str) -> Vec<Violation> {
    if stripped(seam_text).contains(INTERNALS) {
        vec![Violation::SeamFileReachesInternals]
    } else {
        Vec::new()
    }
}

/// The fewest recorded procedures the check must judge.
///
/// Every entry that records one has it judged, so this is the count the tables compose on every
/// host. A `with_procedure` dropped from a witnessed entry leaves that entry's case passing, so the
/// floor is what notices; a deliberate removal lowers it in the same change.
const PROCEDURE_FLOOR: usize = 44;

/// Check the inventory against the witness table. Both directions are checked: an entry with no
/// witness and a witness with no entry are each a violation.
///
/// A witness names every capability its case speaks for, and an entry declared unproducible here
/// cannot be witnessed on this host.
///
/// This is the table check: it refuses a duplicate entry or case, an entry with no case, a case for
/// an entry that does not exist, an unproducible entry without a reason and a procedure, a
/// procedure with an unfilled placeholder, one that changes a key file outside a scratch root, a
/// pathless command, a name the published surface keeps private, or fewer procedures than
/// `PROCEDURE_FLOOR` — and it runs no case. [`run`]
/// asks the cases for their verdicts, which is the part that costs time and the part that needs a
/// bound.
#[must_use]
pub fn check(inventory: &[Capability], witnesses: &[Witness]) -> Report {
    let mut report = Report::new(
        ("capabilities", inventory.len()),
        ("witnesses", witnesses.len()),
    );

    if inventory.is_empty() {
        report.violations.push(Violation::NoCapabilities);
    }
    // The one mechanism's own shape — a non-default feature and one module — is pinned by
    // `the_rig_mechanism_is_one` in the summary test; `seam_file_violations` reads the seam file,
    // so neither is asserted twice here.
    report.violations.extend(seam_file_violations(SEAM_TEXT));
    let surface = ClosedSurface::read();
    if surface.is_none() {
        report.violations.push(Violation::SurfaceUnreadable);
    }
    if let Some(surface) = &surface {
        for (name, modules) in surface.duplicate_paths() {
            report
                .violations
                .push(Violation::NameHasTwoPaths { name, modules });
        }
        for (name, held) in surface.unreachable_payloads() {
            report
                .violations
                .push(Violation::UnnameablePayload { name, held });
        }
    }
    // The one-path rule's own controls: each shape the rule exists for must be reported, and the
    // declaration, the re-export, the glob and the payload must be what the parser found.
    let declared_then_reexported = ClosedSurface::scan(&[
        ("one", "pub enum Twice { One }\n", false),
        ("other", "pub use crate::one::Twice;\n", false),
    ]);
    if declared_then_reexported.duplicate_paths().is_empty() {
        report.violations.push(Violation::OnePathRuleBlind);
    }
    let globbed = ClosedSurface::scan(&[
        ("one", "pub enum Twice { One }\n", false),
        ("other", "pub use crate::one::*;\n", false),
    ]);
    if globbed.duplicate_paths().is_empty() {
        report.violations.push(Violation::GlobRuleBlind);
    }
    let closed_payload = ClosedSurface::scan(&[
        ("one", "pub enum Hidden { A }\n", true),
        ("two", "pub enum Shown { A(Hidden) }\n", false),
    ]);
    if closed_payload.unreachable_payloads().is_empty() {
        report.violations.push(Violation::PayloadRuleBlind);
    }
    // The third shape: a type a closed module declares and a reachable one re-exports is a path a
    // host writes, so both enum checks have to judge it.
    let closed_reexported = ClosedSurface::scan(&[
        ("one", "pub enum Hidden { A }\n", true),
        ("two", "pub use crate::one::Hidden;\n", false),
    ]);
    if !closed_reexported
        .reachable_enums()
        .contains(&("one".to_owned(), "Hidden".to_owned()))
    {
        report.violations.push(Violation::ReexportRuleBlind);
    }
    // The fourth shape: a public method that takes or returns a closed type is the same
    // unnameable value as a field of one.
    let closed_signature = ClosedSurface::scan(&[
        ("one", "pub enum Hidden { A }\n", true),
        (
            "two",
            "pub struct Shown;\nimpl Shown {\n    pub fn take(&self, hidden: Hidden) {}\n}\n",
            false,
        ),
    ]);
    if closed_signature.unreachable_payloads().is_empty() {
        report.violations.push(Violation::SignatureRuleBlind);
    }
    // The two-hop shape: a closed module re-exporting from another closed one, which a reachable
    // module then re-exports. Only the last hop names the declaration, and the tree lifts
    // `SinkError`, `FramingFault` and `Route` exactly this way.
    let two_hop = ClosedSurface::scan(&[
        ("one", "pub enum Hidden { A }\n", true),
        ("two", "pub use crate::one::Hidden;\n", true),
        ("three", "pub use crate::two::Hidden;\n", false),
    ]);
    if !two_hop
        .reachable_enums()
        .contains(&("one".to_owned(), "Hidden".to_owned()))
    {
        report.violations.push(Violation::TwoHopRuleBlind);
    }
    let mut judged = 0;
    for (index, capability) in inventory.iter().enumerate() {
        if inventory[..index]
            .iter()
            .any(|earlier| earlier.id == capability.id)
        {
            report
                .violations
                .push(Violation::DuplicateCapability(capability.id));
        }
        let procedure = capability.procedure.filter(|how| !how.trim().is_empty());
        if let Some(why) = capability.unproducible {
            if why.trim().is_empty() {
                report.violations.push(Violation::NoReason {
                    capability: capability.id,
                });
            }
            if procedure.is_none() {
                report.violations.push(Violation::NoProcedure {
                    capability: capability.id,
                });
            }
        }
        if let Some(how) = procedure {
            judged += 1;
            report
                .violations
                .extend(procedure_violations(capability.id, how));
            if let Some(surface) = &surface {
                for name in surface.private_names(how) {
                    report.violations.push(Violation::ProcedureNamesPrivate {
                        capability: capability.id,
                        name,
                    });
                }
            }
        }
        let has_case = witnesses
            .iter()
            .any(|witness| witness.capabilities.contains(&capability.id));
        if capability.unproducible.is_none() && !has_case {
            report.violations.push(Violation::Unwitnessed {
                capability: capability.id,
            });
        }
    }

    for (index, witness) in witnesses.iter().enumerate() {
        if witnesses[..index]
            .iter()
            .any(|earlier| earlier.id == witness.id)
        {
            report
                .violations
                .push(Violation::DuplicateWitness(witness.id));
        }
        for capability in witness.capabilities {
            let Some(entry) = inventory.iter().find(|entry| entry.id == *capability) else {
                report.violations.push(Violation::OrphanWitness {
                    witness: witness.id,
                    capability,
                });
                continue;
            };
            // A case may speak for any entry; what it cannot do is prove an entry that is declared
            // unproducible on this host.
            if entry.unproducible.is_some() {
                report.violations.push(Violation::WitnessForUnproducible {
                    witness: witness.id,
                    capability,
                });
            }
        }
    }

    if judged < PROCEDURE_FLOOR {
        report.violations.push(Violation::ProcedureFloor { judged });
    }

    report
}

/// How long one case may take before the run abandons it and names it.
///
/// The rig's time is a value a case moves, so a case's cost is work rather than waiting; the cases
/// that prove the bound itself are the only ones that pay real time, and every case in the tree
/// finishes well inside this. The bound is a ceiling for a stuck case, not a budget for a slow one;
/// `clock::bounded` says what it catches. Both runs share it, and a slow case does larger work, so
/// its margin is thinner: a slow case that grows past it wants its own bound rather than a higher
/// one here.
pub const CASE_BOUND: Duration = Duration::from_secs(60);

/// The most real time one case may cost before the run names it.
///
/// A guard against growth, not a load meter: a case's cost is the work it does, and how long that
/// work takes depends on how busy the host is, so a budget anywhere near a case's cost would fail
/// healthy rounds on a loaded machine. This sits far above every case the standard run holds and
/// below the hard bound, so what it names is a case that has grown pathologically rather than one
/// that met a busy CPU; the hard bound is what catches a hang.
pub const CASE_BUDGET: Duration = Duration::from_secs(40);

/// Run every case, on as many threads as this machine has, and report each failure against the
/// capabilities the case speaks for.
///
/// The cases share nothing — each builds what it needs, and no case reads what another built — so
/// the run is as wide as the machine. Each case is given `bound` on a thread of its own and reported
/// by name if the bound takes it; what an abandoned thread holds, no other case reads.
///
/// `budget` is the most real time a case may cost before its cost is reported: a case at or past
/// it has grown past its neighbours. The slow run passes `None`: its cases are slow on purpose.
///
/// A run that has abandoned the limit's worth of cases has already failed, and the bound is what
/// every remaining case would cost, so it stops asking rather than spend a round proving the same
/// thing again. The abandoned cases are named in the report either way.
///
/// Which cases a run holds, and whether each one speaks for an entry the inventory lists, are
/// [`check`]'s questions; this one asks the cases it is given for their verdicts.
#[must_use]
pub fn run(witnesses: &[Witness], bound: Duration, budget: Option<Duration>) -> Report {
    let next = AtomicUsize::new(0);
    let abandoned = AtomicUsize::new(0);
    let ran = AtomicUsize::new(0);
    let spoken_for = AtomicUsize::new(0);
    let pending: Mutex<Vec<(usize, Violation)>> = Mutex::new(Vec::new());
    thread::scope(|scope| {
        for _ in 0..workers().min(witnesses.len().max(1)) {
            scope.spawn(|| {
                loop {
                    if abandoned.load(Ordering::Relaxed) >= ABANDONED_LIMIT {
                        return;
                    }
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    let Some(witness) = witnesses.get(index) else {
                        return;
                    };
                    ran.fetch_add(1, Ordering::Relaxed);
                    spoken_for.fetch_add(witness.capabilities.len(), Ordering::Relaxed);
                    let (outcome, took) = outcome(witness, bound);
                    if matches!(&outcome, Outcome::TimedOut) {
                        abandoned.fetch_add(1, Ordering::Relaxed);
                    }
                    let mut found = pending.lock().expect("the failure list is not poisoned");
                    found.extend(witness.capabilities.iter().filter_map(|capability| {
                        outcome
                            .violation(witness.id, capability, bound)
                            .map(|violation| (index, violation))
                    }));
                    // Cost is a property of the case, not of each claim it speaks for.
                    if let (Some(budget), Some(took)) = (budget, took)
                        && took >= budget
                    {
                        found.push((
                            index,
                            Violation::Slow {
                                witness: witness.id,
                                took,
                                budget,
                            },
                        ));
                    }
                }
            });
        }
    });
    // The counts are what the run did, not what it was handed: a run that stopped asking reports
    // the cases it asked, so a failing report cannot imply the rest were proven.
    let mut report = Report::new(
        ("witnesses", ran.load(Ordering::Relaxed)),
        ("capabilities", spoken_for.load(Ordering::Relaxed)),
    );
    let mut failures = pending
        .into_inner()
        .expect("the failure list is not poisoned");
    failures.sort_by_key(|(index, _)| *index);
    report
        .violations
        .extend(failures.into_iter().map(|(_, violation)| violation));
    report
}

/// Time every case on its own, in table order: the measurement the slow split was made from.
///
/// One case at a time, so a number is the case's own work rather than a share of the machine. A case
/// that does not answer costs the bound, and a case that panics costs what it took to panic. This is
/// a measurement, not a check: it answers what each case costs, and the split those costs justify is
/// pinned in the summary test.
#[must_use]
pub fn serial_costs(witnesses: &[Witness], bound: Duration) -> Vec<(&'static str, Duration)> {
    witnesses
        .iter()
        .map(|witness| (witness.id, outcome(witness, bound).1.unwrap_or(bound)))
        .collect()
}

/// How many cases a run asks at once: one per core.
fn workers() -> usize {
    available_parallelism().map_or(1, NonZeroUsize::get)
}

/// How many cases a run lets the bound take before it stops asking.
///
/// One is a run that has failed: the case is named, and every further case would cost the bound
/// again to say the same thing, so the run stops at the first. That keeps a suite that has come
/// apart to one bound rather than a bound per stuck case.
pub(crate) const ABANDONED_LIMIT: usize = 1;

/// What one case answered.
enum Outcome {
    Passed,
    Failed(String),
    Panicked(String),
    /// It did not answer within the bound it was given.
    TimedOut,
}

impl Outcome {
    /// The violation this outcome is for one of the case's capabilities, or `None` when it held.
    fn violation(
        &self,
        witness: &'static str,
        capability: &'static str,
        bound: Duration,
    ) -> Option<Violation> {
        match self {
            Self::Passed => None,
            Self::Failed(detail) => Some(Violation::Failed {
                witness,
                capability,
                detail: detail.clone(),
            }),
            Self::Panicked(detail) => Some(Violation::Panicked {
                witness,
                capability,
                detail: detail.clone(),
            }),
            Self::TimedOut => Some(Violation::TimedOut {
                witness,
                capability,
                bound,
            }),
        }
    }
}

/// One case's verdict, taken on its own thread so the bound holds whatever it waits on, and what
/// it cost when it answered.
fn outcome(witness: &Witness, bound: Duration) -> (Outcome, Option<Duration>) {
    let case = witness.case;
    match bounded(witness.id, bound, move || std::panic::catch_unwind(case)) {
        Bounded::Answered {
            answer: Ok(Ok(())),
            took,
        } => (Outcome::Passed, Some(took)),
        Bounded::Answered {
            answer: Ok(Err(detail)),
            took,
        } => (Outcome::Failed(detail), Some(took)),
        Bounded::Answered {
            answer: Err(payload),
            took,
        } => (
            Outcome::Panicked(crate::report::panic_message(payload.as_ref())),
            Some(took),
        ),
        Bounded::TimedOut => (Outcome::TimedOut, None),
        // A thread that ended without answering gave the run no verdict, which is a failure. The
        // `catch_unwind` above covers the case body, so no case in the tree can reach this: it is
        // the rig itself coming apart, and it is reported as such rather than waited for.
        Bounded::Lost => (
            Outcome::Failed("its thread ended without answering".to_owned()),
            None,
        ),
    }
}
