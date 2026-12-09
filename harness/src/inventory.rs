//! The capability inventory, the check that pairs it with recorded cases, and the run that asks
//! those cases for their verdicts.
//!
//! Every behaviour this workspace exposes is an entry here: either witnessed by
//! a recorded case or recorded as unproducible, with the fact that puts the case out
//! of reach here and the procedure that produces it elsewhere. The check runs in
//! both directions, because either half can drift: an entry with no case fails, and
//! a case whose entry no longer exists fails.
//!
//! The pairing reads the tables and runs nothing; [`run`] runs the cases, as wide as the machine
//! and with a bound on each one, so a stuck case fails the run by name instead of ending it.
//!
//! The list is maintained by hand and the check cannot prove it exhaustive; it
//! proves that what is listed is witnessed, and that nothing is witnessed that
//! is not listed. It also reads each unproducible entry's procedure, because a
//! record nobody here can run is worth only what an operator can follow: a blank
//! one, one with an unfilled `<placeholder>`, one that changes a key file without
//! saying its root is a scratch one, one that quotes a repair ending in `it`
//! instead of naming the file, and one whose code span names an item the published
//! crate keeps to itself are each a violation. The inventory is data, so the
//! check can be handed a deliberately broken one in-process and must report it:
//! that is how the check itself is tested, with no subprocess and no manual step.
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

/// One behaviour this workspace exposes, and whether a case witnesses it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capability {
    /// Stable id, namespaced by owner: `library.identity.…`, `harness.link.…`.
    pub id: &'static str,
    /// What is claimed, in one sentence a reader can check against the case.
    pub claim: &'static str,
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
    pub const fn witnessed(id: &'static str, claim: &'static str) -> Self {
        Self {
            id,
            claim,
            unproducible: None,
            procedure: None,
        }
    }

    /// An entry that no case here can witness: why not, and how a host that can
    /// produces it.
    #[must_use]
    pub const fn unproducible(
        id: &'static str,
        claim: &'static str,
        why: &'static str,
        how: &'static str,
    ) -> Self {
        Self {
            id,
            claim,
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
    /// A converting failure type the completeness check names is not declared where it says, so
    /// the check would cover none of its variants.
    ConvertingFailureUnknown {
        name: &'static str,
    },
    /// A variant of a converting failure type that the witness does not build, so nothing checks
    /// that its answer matches the refusal it converts to.
    VariantNotWitnessed {
        name: &'static str,
        variant: String,
    },
    /// The completeness rule did not report a variant the witness omits, so it is blind.
    VariantRuleBlind,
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
            Self::ConvertingFailureUnknown { name } => write!(
                f,
                "`{name}` is not declared where the completeness check looks for it, so none of its \
                 variants is checked"
            ),
            Self::VariantNotWitnessed { name, variant } => write!(
                f,
                "`{name}::{variant}` is not built by the witness, so nothing checks that its answer \
                 matches the refusal it converts to"
            ),
            Self::VariantRuleBlind => f.write_str(
                "the completeness rule did not report a variant the witness omits, so it is blind",
            ),
            Self::SurfaceUnreadable => {
                f.write_str("the procedure scan cannot read the published source")
            }
        }
    }
}

/// What the check found.
pub type Report = crate::report::Report<Violation>;

/// The claims this workspace makes, for this host: the library's and the
/// harness's together.
///
/// An entry is a behaviour a caller may rely on. The harness is a deliverable in
/// its own right, so its machines, link, clock, beacon rig and checks are claimed
/// here exactly like the library's seams. Entries only one platform can produce are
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

/// The witness that builds every variant of every failure type that converts to `Refusal`, read
/// when this file is compiled so the completeness check never compares against nothing.
const REFUSAL_WITNESS: &str = include_str!("witnesses/refusal.rs");

/// The failure types a host can hold and that convert to `Refusal`, with the module that declares
/// them: the list [`REFUSAL_WITNESS`] has to build every variant of, because the answer a host is
/// given must be the answer of the refusal it converts to.
///
/// It is written here by hand rather than parsed out of the `impl From<…> for Refusal` blocks, so
/// a new converting type is added here with its case. The beacon's own error is left out on
/// purpose: it converts, but no public call returns it, so it is not a failure a host can hold.
const CONVERTING_FAILURES: &[(&str, &str)] = &[
    ("peer::actions", "ActionError"),
    ("peer::messages", "MessageError"),
    ("peer::record", "RecordError"),
    ("peer::rights", "RightsError"),
    ("peer::transfer", "TransferError"),
];

/// The variants of the converting failure types the witness does not name.
///
/// The witness builds each variant by hand, so it drifts the moment a variant is added. The
/// declaration is the authority: a variant no case names is a variant whose answer nothing checks.
fn converting_failure_violations(surface: &ClosedSurface, witness: &str) -> Vec<Violation> {
    let mut found = Vec::new();
    for (module, name) in CONVERTING_FAILURES {
        let Some(variants) = surface
            .variants
            .get(&((*module).to_owned(), (*name).to_owned()))
        else {
            found.push(Violation::ConvertingFailureUnknown { name });
            continue;
        };
        for variant in variants {
            // The witness names a variant as `Type::Variant`: a name that only appears under
            // another type — `RootMissing` is one of twelve names several layer errors share — is
            // not a case that builds this one.
            if !witness.contains(&format!("{name}::{variant}")) {
                found.push(Violation::VariantNotWitnessed {
                    name,
                    variant: variant.clone(),
                });
            }
        }
    }
    found
}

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
    /// The variant names each declared `pub enum` carries, keyed like [`Self::enums`]: the list a
    /// witness that builds every variant has to cover.
    variants: BTreeMap<(String, String), BTreeSet<String>>,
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
                    self.variants.insert(
                        (module.to_owned(), name.clone()),
                        variant_names(&lines, index),
                    );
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

/// The variant names a `pub enum` declaration carries: each item of its body, without the payload,
/// the attributes and the comments. A declaration written on one line is read between its braces,
/// and a body item indented further than one level is a field of a variant, not a variant.
fn variant_names(lines: &[&str], start: usize) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let header = lines[start];
    if let (Some(open), Some(close)) = (header.find('{'), header.rfind('}'))
        && close > open
    {
        for item in header[open + 1..close].split(',') {
            if let Some(name) = variant_name(item) {
                names.insert(name);
            }
        }
        return names;
    }
    let indent = header.len() - header.trim_start().len();
    for line in &lines[start + 1..] {
        let own = line.len() - line.trim_start().len();
        if own == indent && line.trim() == "}" {
            break;
        }
        // A variant sits one level in; a field of one sits two, so its type is not read as one.
        if own != indent + 4 {
            continue;
        }
        if let Some(name) = variant_name(line) {
            names.insert(name);
        }
    }
    names
}

/// The variant name one body line begins with, or `None` for a comment, an attribute, a field or a
/// brace: a variant is the only item of an enum's body that starts with a capital.
fn variant_name(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with("#[") {
        return None;
    }
    let name: String = trimmed
        .chars()
        .take_while(|character| character.is_ascii_alphanumeric() || *character == '_')
        .collect();
    name.chars()
        .next()
        .is_some_and(char::is_uppercase)
        .then_some(name)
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

/// The names one procedure's code spans spell that the published crate keeps to itself.
///
/// `None` when `src/` cannot be read: the caller reports that rather than passing a procedure it
/// never judged.
#[must_use]
pub(crate) fn private_names_in(how: &str) -> Option<Vec<String>> {
    Some(ClosedSurface::read()?.private_names(how))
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
        Capability::witnessed(
            "library.identity.key_file.insecure_file",
            INSECURE_FILE_CLAIM,
        )
        .with_procedure(UNIX_MODE_HOW)
    } else {
        Capability::unproducible(
            "library.identity.key_file.insecure_file",
            INSECURE_FILE_CLAIM,
            "the case is unix-only: this host has none of the facts it is built on — no mode bits, no ownership numbers, and no second account. A link or a directory at the key's path is refused by the Windows reader as well, but no case here builds those states for it — creating a link needs an elevated prompt or Developer Mode — and the access-list states have their own entry (`library.identity.key_file.windows_dacl`)",
            UNIX_MODE_HOW,
        )
    };
    let extended_acl = if cfg!(target_os = "macos") {
        Capability::witnessed("library.identity.key_file.extended_acl", EXTENDED_ACL_CLAIM)
            .with_procedure(MACOS_ACL_HOW)
    } else {
        Capability::unproducible(
            "library.identity.key_file.extended_acl",
            EXTENDED_ACL_CLAIM,
            "the extended access list that this reader reads is Darwin's `acl(3)`, a macOS fact: a Linux POSIX ACL that grants another account also raises the group bits, so the mode rule refuses it first, and this host reads no such list",
            MACOS_ACL_HOW,
        )
    };
    let root_access_list = if cfg!(target_os = "macos") {
        Capability::witnessed(
            "library.identity.key_file.root_access_list",
            ROOT_ACCESS_LIST_CLAIM,
        )
        .with_procedure(MACOS_ROOT_HOW)
    } else {
        Capability::unproducible(
            "library.identity.key_file.root_access_list",
            ROOT_ACCESS_LIST_CLAIM,
            "only macOS is witnessed: the state is an access entry a directory hands to the files created inside it, and an extended entry survives the mode `create` sets. A Windows directory hands its list on too, but the writer protects the new file's list before the check runs, so a run that publishes the key does not raise this refusal there — only the swap `keyfile::create` documents, where the list is applied to one path and read from another, does; a Linux host reads no access list at all, so the state does not exist there",
            MACOS_ROOT_HOW,
        )
    };
    let audit_lock_read = if cfg!(unix) {
        Capability::witnessed(
            "library.peer.audit.insecure_lock_read",
            AUDIT_LOCK_READ_CLAIM,
        )
        .with_procedure(AUDIT_LOCK_READ_HOW)
    } else {
        Capability::unproducible(
            "library.peer.audit.insecure_lock_read",
            AUDIT_LOCK_READ_CLAIM,
            "the case is unix-only: the state is a mode bit, which this host has none of, and no case here builds an access list that lets another account read one file",
            AUDIT_LOCK_READ_HOW,
        )
    };
    let unix_names = if cfg!(unix) {
        Capability::witnessed(
            "library.identity.access.unix_account_names",
            UNIX_NAMES_CLAIM,
        )
        .with_procedure(UNIX_NAMES_HOW)
    } else {
        Capability::unproducible(
            "library.identity.access.unix_account_names",
            UNIX_NAMES_CLAIM,
            "the names come from the platform's account directory, a unix fact: this host has no uid to resolve, so every unix refusal it prints carries numbers only",
            UNIX_NAMES_HOW,
        )
    };
    let peer_record_insecure = if cfg!(unix) {
        Capability::witnessed(
            "library.peer.record.insecure_file",
            PEER_RECORD_INSECURE_CLAIM,
        )
        .with_procedure(PEER_RECORD_INSECURE_HOW)
    } else {
        Capability::unproducible(
            "library.peer.record.insecure_file",
            PEER_RECORD_INSECURE_CLAIM,
            "the case sets a unix mode on the record file: this host has no mode bits, and the access-list state it would need instead has its own entry (`library.peer.record.windows_dacl`)",
            PEER_RECORD_INSECURE_HOW,
        )
    };
    let sink_private = if cfg!(unix) {
        Capability::witnessed("library.peer.transfer.sink_private", SINK_PRIVATE_CLAIM)
            .with_procedure(SINK_PRIVATE_HOW)
    } else {
        Capability::unproducible(
            "library.peer.transfer.sink_private",
            SINK_PRIVATE_CLAIM,
            "the case sets unix modes on the sink's directory and reads them back: this host has no mode bits, and the state it would need instead — a directory granting `Everyone` read — is one no case here builds, because this workspace has no Windows host and its access-list reader is only type-checked, by `windows-check`, for both Windows targets",
            SINK_PRIVATE_HOW,
        )
    };
    let peer_record_insecure_dir = if cfg!(unix) {
        Capability::witnessed(
            "library.peer.record.insecure_directory",
            PEER_RECORD_INSECURE_DIR_CLAIM,
        )
        .with_procedure(PEER_RECORD_INSECURE_DIR_HOW)
    } else {
        Capability::unproducible(
            "library.peer.record.insecure_directory",
            PEER_RECORD_INSECURE_DIR_CLAIM,
            "the case sets a unix mode on the records directory: this host has no mode bits, and the access-list state it would need instead has its own entry (`library.peer.record.windows_dacl`)",
            PEER_RECORD_INSECURE_DIR_HOW,
        )
    };
    let peer_record_private_dir = if cfg!(unix) {
        Capability::witnessed(
            "library.peer.record.private_directory",
            PEER_RECORD_PRIVATE_DIR_CLAIM,
        )
        .with_procedure(PEER_RECORD_PRIVATE_DIR_HOW)
    } else {
        Capability::unproducible(
            "library.peer.record.private_directory",
            PEER_RECORD_PRIVATE_DIR_CLAIM,
            "the case reads the created directory's unix mode: this host has no mode bits, and the access list a created directory is given instead is covered by `library.peer.record.windows_dacl`",
            PEER_RECORD_PRIVATE_DIR_HOW,
        )
    };
    let peer_record_read_only = if cfg!(unix) {
        Capability::witnessed(
            "library.peer.record.opens_read_only",
            PEER_RECORD_READ_ONLY_CLAIM,
        )
        .with_procedure(PEER_RECORD_READ_ONLY_HOW)
    } else {
        Capability::unproducible(
            "library.peer.record.opens_read_only",
            PEER_RECORD_READ_ONLY_CLAIM,
            "the case makes the records directory read-only with a unix mode: this host has no mode bits, and the access list it would need instead is not built by any case here",
            PEER_RECORD_READ_ONLY_HOW,
        )
    };
    let peer_record_symlink = if cfg!(unix) {
        Capability::witnessed(
            "library.peer.record.symlinked_directory",
            PEER_RECORD_SYMLINK_CLAIM,
        )
        .with_procedure(PEER_RECORD_SYMLINK_HOW)
    } else {
        Capability::unproducible(
            "library.peer.record.symlinked_directory",
            PEER_RECORD_SYMLINK_CLAIM,
            "the case replaces `peers/` with a symbolic link: this host has no unix links, and the access-list state it would need instead has its own entry (`library.peer.record.windows_dacl`)",
            PEER_RECORD_SYMLINK_HOW,
        )
    };
    let audit_before_effect = if cfg!(unix) {
        Capability::witnessed(
            "library.peer.audit.before_effect",
            AUDIT_BEFORE_EFFECT_CLAIM,
        )
        .with_procedure(AUDIT_BEFORE_EFFECT_HOW)
    } else {
        Capability::unproducible(
            "library.peer.audit.before_effect",
            AUDIT_BEFORE_EFFECT_CLAIM,
            "the case makes the record write fail by closing a directory to writes with a unix mode: this host has no mode bits, and the access-list state it would need instead has its own entry (`library.peer.record.windows_dacl`)",
            AUDIT_BEFORE_EFFECT_HOW,
        )
    };
    let audit_private = if cfg!(unix) {
        Capability::witnessed("library.peer.audit.private", AUDIT_PRIVATE_CLAIM)
            .with_procedure(AUDIT_PRIVATE_HOW)
    } else {
        Capability::unproducible(
            "library.peer.audit.private",
            AUDIT_PRIVATE_CLAIM,
            "the case sets a unix mode on the log: this host has no mode bits, and the access-list state it would need instead has its own entry (`library.peer.audit.windows_dacl`)",
            AUDIT_PRIVATE_HOW,
        )
    };
    let audit_private_on_write = if cfg!(unix) {
        Capability::witnessed(
            "library.peer.audit.private_on_write",
            AUDIT_PRIVATE_ON_WRITE_CLAIM,
        )
        .with_procedure(AUDIT_PRIVATE_ON_WRITE_HOW)
    } else {
        Capability::unproducible(
            "library.peer.audit.private_on_write",
            AUDIT_PRIVATE_ON_WRITE_CLAIM,
            "the case sets a unix mode on the log between two appends: this host has no mode bits, and the access-list state it would need instead has its own entry (`library.peer.audit.windows_dacl`)",
            AUDIT_PRIVATE_ON_WRITE_HOW,
        )
    };
    let unreadable_record = if cfg!(unix) {
        Capability::witnessed(
            "library.peer.connect.unreadable_record",
            UNREADABLE_RECORD_CLAIM,
        )
        .with_procedure(UNREADABLE_RECORD_HOW)
    } else {
        Capability::unproducible(
            "library.peer.connect.unreadable_record",
            UNREADABLE_RECORD_CLAIM,
            "the case makes a record unreadable by loosening its unix mode: this host has no mode bits, and the access-list state it would need instead has its own entry (`library.peer.record.windows_dacl`)",
            UNREADABLE_RECORD_HOW,
        )
    };
    let messages_private = if cfg!(unix) {
        Capability::witnessed("library.peer.messages.private", MESSAGES_PRIVATE_CLAIM)
            .with_procedure(MESSAGES_PRIVATE_HOW)
    } else {
        Capability::unproducible(
            "library.peer.messages.private",
            MESSAGES_PRIVATE_CLAIM,
            "the case sets a unix mode on the messages directory and on one queue file: this host has no mode bits, and the access-list state it would need instead is the one `library.peer.record.windows_dacl` records, which no case builds here",
            MESSAGES_PRIVATE_HOW,
        )
    };
    let actions_private = if cfg!(unix) {
        Capability::witnessed("library.peer.actions.private", ACTIONS_PRIVATE_CLAIM)
            .with_procedure(ACTIONS_PRIVATE_HOW)
    } else {
        Capability::unproducible(
            "library.peer.actions.private",
            ACTIONS_PRIVATE_CLAIM,
            "the case sets a unix mode on the actions directory and on one action memory: this host has no mode bits, and the access-list state it would need instead is the one `library.peer.record.windows_dacl` records, which no case builds here",
            ACTIONS_PRIVATE_HOW,
        )
    };
    let actions_untraced = if cfg!(unix) {
        Capability::witnessed("library.peer.actions.untraced", ACTIONS_UNTRACED_CLAIM)
            .with_procedure(ACTIONS_UNTRACED_HOW)
    } else {
        Capability::unproducible(
            "library.peer.actions.untraced",
            ACTIONS_UNTRACED_CLAIM,
            "the case makes the actions directory readable but not writable with a unix mode: this host has no mode bits, and the access-list state it would need instead is the one `library.peer.record.windows_dacl` records, which no case builds here",
            ACTIONS_UNTRACED_HOW,
        )
    };
    let root_write = host_dependent(
        "library.identity.key_file.root_write",
        ROOT_WRITE_CLAIM,
        "the case sets a mode on the storage root: this host has no mode bits, and the access-list states a root can carry instead are recorded by `library.identity.key_file.windows_dacl`",
        ROOT_MODE_HOW,
    );
    let root_holder = host_dependent(
        "library.identity.key_file.root_holder",
        ROOT_HOLDER_CLAIM,
        "the case sets a mode on the directory that holds the storage root: this host has no mode bits, and the access-list states a directory can carry instead are recorded by `library.peer.record.windows_dacl`",
        ROOT_MODE_HOW,
    );
    let beacon_root = host_dependent(
        "library.identity.key_file.beacon_root",
        BEACON_ROOT_CLAIM,
        "the case sets a mode on the key directory the beacon's entry point loads: this host has no mode bits, and the access-list states a root can carry instead are recorded by `library.identity.key_file.windows_dacl`",
        ROOT_MODE_HOW,
    );
    let root_owner = Capability::unproducible(
        "library.identity.key_file.root_owner",
        ROOT_OWNER_CLAIM,
        "the case needs a directory owned by a second account, and the suite runs as one unprivileged account that spawns no process; the rule and the message are witnessed as data by `library.identity.key_file.root_owner_wording`, and the same fact for the key file is `library.identity.key_file.foreign_owner`",
        ROOT_OWNER_HOW,
    );
    vec![
        insecure_file,
        extended_acl,
        root_access_list,
        unix_names,
        root_write,
        root_holder,
        beacon_root,
        root_owner,
        audit_lock_read,
        Capability::unproducible(
            "library.identity.key_file.windows_create_protected",
            WINDOWS_CREATE_PROTECTED_CLAIM,
            "the observation is a Windows creating call's security descriptor and the absence of a later hardening call: this host has no Windows API, no Process Monitor and no Windows file system, and the harness's own Windows reader and writer are only type-checked by `windows-check`",
            WINDOWS_CREATE_PROTECTED_HOW,
        ),
        Capability::unproducible(
            "library.identity.key_file.buffer_wiped",
            BUFFER_WIPED_CLAIM,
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
        peer_record_read_only,
        peer_record_symlink,
        messages_private,
        actions_private,
        actions_untraced,
        host_dependent(
            "library.peer.connect.transient_record",
            TRANSIENT_RECORD_CLAIM,
            RECORD_FAULT_WHY,
            TRANSIENT_RECORD_HOW,
        ),
        host_dependent(
            "library.peer.connect.transient_record_live",
            TRANSIENT_RECORD_LIVE_CLAIM,
            RECORD_FAULT_WHY,
            TRANSIENT_RECORD_LIVE_HOW,
        ),
        host_dependent(
            "library.peer.actions.deferred_record",
            DEFERRED_RECORD_CLAIM,
            RECORD_FAULT_WHY,
            DEFERRED_RECORD_HOW,
        ),
        Capability::witnessed(
            "library.peer.record.missing_directory",
            MISSING_DIRECTORY_CLAIM,
        ),
        Capability::witnessed(
            "library.peer.inbox.deferrable_fault_retried",
            DEFERRABLE_FAULT_CLAIM,
        ),
        host_dependent(
            "library.peer.inbox.decision_outlives_its_round",
            "a decision a transfer stream task files after the round that spawned its reader has ended still ends the peer runner's reading service: the service keeps one fault cell for its whole life, and a decision replaces a fault of the moment already in it",
            UNIX_STATE_WHY,
            LATE_DECISION_HOW,
        ),
        host_dependent(
            "library.peer.messages.service_reports_a_broken_queue",
            BROKEN_QUEUE_CLAIM,
            UNIX_STATE_WHY,
            BROKEN_QUEUE_HOW,
        ),
        Capability::witnessed("library.peer.seam.trouble_momentary", MOMENTARY_STATE_CLAIM),
        host_dependent(
            "library.peer.seam.momentary_fault",
            MOMENTARY_RUNNER_CLAIM,
            UNIX_STATE_WHY,
            MOMENTARY_RUNNER_HOW,
        ),
        host_dependent(
            "library.peer.seam.ceremony_default",
            CEREMONY_DEFAULT_CLAIM,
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
fn host_dependent(
    id: &'static str,
    claim: &'static str,
    why: &'static str,
    how: &'static str,
) -> Capability {
    if cfg!(unix) {
        Capability::witnessed(id, claim).with_procedure(how)
    } else {
        Capability::unproducible(id, claim, why, how)
    }
}

/// Why a case built on a unix file state cannot be claimed on another host.
const UNIX_STATE_WHY: &str = "each case puts a directory into a state the operating system refuses — hidden, unreadable, or closed to writes — and the harness builds that state with a unix mode or a directory replaced by a link. Whether another host reports those states as the same refusal is unverified: this workspace has no Windows host, and the Windows reader and writer are only type-checked, by `windows-check`, for both Windows targets. The crate's own rule is the same on every host; what is unproduced here is the fault the case makes";

/// The claim about a records directory that is not there this instant.
const MISSING_DIRECTORY_CLAIM: &str = "a `peers/` directory that is not there this instant answers `RecordError::Gone` rather than an absent record, so a dial defers instead of refusing, the pair is not stopped, and once the directory is back the same dial reaches the peer and the record still says the pair is paired";

/// The claim about a state read over a records directory that is not there this instant.
const MOMENTARY_STATE_CLAIM: &str = "a machine's state and its peer lookup answer a deferrable record fault — a `peers/` directory that is momentarily gone — as `Refusal::Momentary`, not `Refusal::RecordUnusable`, so the product knows a retry can outlast it; the peer list is that read's own answer, so an unlistable directory answers no peers and says why in `MachineState::unread`, never in `MachineState::trouble`";

/// The claim about a fault of the moment inside a running peer runner.
const MOMENTARY_RUNNER_CLAIM: &str = "a fault of the moment — a records directory that is gone — is retried inside the peer runner and never ends it: the runner is still running while the fault lasts, and the pair is live again once it passes";

/// What a host that can put a records directory out of reach does.
const MOMENTARY_RUNNER_HOW: &str = "In a scratch root, run the case `a_momentary_fault_does_not_end_the_runner` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it pairs two machines, starts both runners, moves one machine's `peers/` directory aside for ten clock seconds, and asserts that neither runner has ended; it then puts the directory back and waits for the pair to be live again. Nothing in the scratch root is kept";

/// The claim about a finished ceremony.
const CEREMONY_DEFAULT_CLAIM: &str = "a finished ceremony on machines that each have a binding leaves a pair that can speak: both machines hold a right for the pair, and a message composed after it reaches the far side's delivery sink with no second call a product can forget — including when the records directory is hidden while the ceremony's own record write is still ahead";

/// What a host that can hide a records directory does.
const CEREMONY_DEFAULT_HOW: &str = "In a scratch root, run the case `the_ceremony_leaves_a_working_pair` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it pairs two machines through their machine runners, requires both to hold a right, and sends a message that the far side's delivery sink receives; then, in a fresh pair, it hides the initiating machine's `peers/` directory after both people have answered the comparison and restores it while the ceremony's record write is still ahead, and requires the same `Paired` outcome and the same delivery. Nothing in the scratch root is kept";

/// The claim about a fault of the moment inside a running service.
const DEFERRABLE_FAULT_CLAIM: &str = "a fault of the moment met by a running service — a records directory that is not there — does not end the peer runner's reading service: the same future waits a round and reads again, and once the fault passes it offers the message that was waiting and lets a taken message leave the queue";

/// The claim about a service that meets a refusal rather than a fault.
const BROKEN_QUEUE_CLAIM: &str = "a queue or record this machine cannot use — bytes this build cannot read, a record whose bytes are not a record — ends the service and reaches whoever started it, whether the service's own round or a receiving task it started met the refusal; a fault of the moment is retried inside the service instead";

/// What a host that can make a queue unwritable does.
const BROKEN_QUEUE_HOW: &str = "In a scratch root, run the case `a_queue_that_cannot_be_written_is_retried_and_a_record_that_cannot_be_read_ends` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it closes a machine's `messages/` directory to writes and the service keeps running, then writes bytes that are not a record and the service returns that refusal. Nothing in the scratch root is kept";

/// The claim about a peer record reachable by another account.
const PEER_RECORD_INSECURE_CLAIM: &str = "a peer record whose mode lets group or other read it is refused as insecure, distinct from unreadable and from malformed, and never becomes trust";

/// What a host that can produce [`PEER_RECORD_INSECURE_CLAIM`] does: the mode is
/// unix's, so a unix host runs the case and the procedure only records it.
const PEER_RECORD_INSECURE_HOW: &str = "In a scratch root, run the case `peer_record_refuses_other_readers` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it writes one record, `chmod 644` on that record file in the scratch root, and opens the store again, which refuses with `is not private`. `chmod 600` on the same file in the same scratch root makes the same store open and the pairing readable.";

/// The claim about the directory the shipped file sink receives into.
const SINK_PRIVATE_CLAIM: &str = "the shipped sink creates its directory and its unfinished place private to the account and publishes received files private too; a directory another account can write in is refused when the sink is built, with the directory named and the mode left as it was found, one another account can only read is accepted, and a link at the path is refused as a link";

/// What a host that can produce [`SINK_PRIVATE_CLAIM`] does.
const SINK_PRIVATE_HOW: &str = "In a scratch root, run the case `the_sink_directory_is_private` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it opens a `Directory` over a path that does not exist and reads both the directory and `.unfinished` — each is 0700 — then receives one file and reads its mode, 0600. It makes another directory with `chmod 775` in the same scratch root and opens a `Directory` over it, which refuses with `SinkError::Insecure` naming that directory and leaves its mode at 0775, and one with `chmod 755`, which it opens; a symbolic link at a third path in the same scratch root is refused too. On Windows, grant `Everyone` write on the directory and open a `Directory` over it, which refuses with the same error class.";

/// The claim about the records directory itself being writable by another account.
const PEER_RECORD_INSECURE_DIR_CLAIM: &str = "a peer-record directory whose mode lets group or other write it is refused as insecure, distinct from unreadable and from malformed, and never becomes trust";

/// The claim about the directory this crate creates for its records.
const PEER_RECORD_PRIVATE_DIR_CLAIM: &str = "the `peers/` directory the store creates is private before it is read — owner read, write and search and nothing else";

/// What a host that can produce [`PEER_RECORD_PRIVATE_DIR_CLAIM`] does.
const PEER_RECORD_PRIVATE_DIR_HOW: &str = "In a scratch root, run the case `peer_record_creates_a_private_directory` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it opens the store on an empty root, which creates `peers/`, and reads the directory's mode — it is 0700.";

/// The claim about opening a records directory its owner cannot write.
const PEER_RECORD_READ_ONLY_CLAIM: &str = "opening the store writes nothing, so a records directory its owner can read and search but not write still opens and reads the records it holds";

/// What a host that can produce [`PEER_RECORD_READ_ONLY_CLAIM`] does.
const PEER_RECORD_READ_ONLY_HOW: &str = "In a scratch root, run the case `peer_record_opens_a_read_only_directory` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it opens the store once to create `peers/`, writes a record, `chmod 500` on the directory and opens the store again, which succeeds and reads the same record.";

/// The claim about the records directory being a symbolic link.
const PEER_RECORD_SYMLINK_CLAIM: &str = "a `peers/` directory that is a symbolic link is refused as insecure, as a linked key file is, so records cannot be made to land outside the root";

/// What a host that can produce [`PEER_RECORD_INSECURE_DIR_CLAIM`] does.
const PEER_RECORD_INSECURE_DIR_HOW: &str = "In a scratch root, run the case `peer_record_refuses_other_writers` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it writes one record, `chmod 777` on the `peers/` directory in the scratch root, and opens the store again, which refuses with `is not private`. `chmod 700` on the same directory makes the same store open and the pairing readable.";

/// What a host that can produce [`PEER_RECORD_SYMLINK_CLAIM`] does.
const PEER_RECORD_SYMLINK_HOW: &str = "In a scratch root, run the case `peer_record_refuses_a_symlinked_directory` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it writes one record, renames `peers/` aside and puts a symbolic link in its place, then opens the store again, which refuses with `it is a symbolic link, which is never followed`. Replacing the link with the real directory makes the same store open and the pairing readable.";

/// The claim about a unix file's mode, ownership and links, the same on every host:
/// only whether this host can produce the file states differs. Foreign ownership is
/// not part of it: that file state needs a second account and is its own entry.
const INSECURE_FILE_CLAIM: &str = "a key file that group or other permission bits reach, a symbolic link in its place, a directory in its place and a link a key would be written through are each refused and left byte for byte as they were, while an owner-only mode, including a read-only one, is accepted";

/// The claim about reading a log whose lock file another account can reach.
const AUDIT_LOCK_READ_CLAIM: &str = "a read of the log answers when the lock file beside it is reachable by another account — the read goes unlocked rather than refusing — while a log another account can reach is still refused, so the tolerance is the lock file's and not the privacy rule's";

/// What a host that can produce [`AUDIT_LOCK_READ_CLAIM`] does.
const AUDIT_LOCK_READ_HOW: &str = "In a scratch root, run the case `a_read_survives_an_insecure_lock_file` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it writes one refusal into the log, `chmod 644` on `audit.lock` and reads the log, which answers the entry; it then `chmod 644` on `audit.log` itself, and the same read refuses with `is not private`.";

/// The claim about a macOS extended access list on an existing key file, the same on every host.
const EXTENDED_ACL_CLAIM: &str = "the macOS reader refuses a 0600 key file that carries an extended access entry allowing an account other than its owner, and accepts a deny entry and the owner's own entry";

/// The claim about a storage root whose access list a new key file inherits.
const ROOT_ACCESS_LIST_CLAIM: &str = "a storage root whose access list a new key file inherits is refused before a key is minted, with the root named and nothing left behind, and clearing that list gives the root an identity";

/// The claim about a storage root another account can write in.
const ROOT_WRITE_CLAIM: &str = "a storage root whose group or other write bit is set is refused before anything is created, naming the root, the fact and a runnable `chmod 700` with the root's path, while a root at 0755 that others can only read is accepted and gains exactly the key file";

/// The claim about the directory that holds a storage root.
const ROOT_HOLDER_CLAIM: &str = "the directory that holds a storage root is judged too: one any account can write in is refused, naming that directory and `chmod go-w` with its path, while a sticky holder such as a temporary directory (mode 1777) is accepted";

/// The claim about the beacon's key directory.
const BEACON_ROOT_CLAIM: &str = "the key directory the beacon's entry point loads is the same call a machine's storage root takes, so a beacon started over a root another account can write in is refused before its key is read or created";

/// The claim about a root owned by another account.
const ROOT_OWNER_CLAIM: &str = "a storage root owned by another account is refused by the rule with the fact alone — the owner and this process's account, by name and number where the platform resolves them — and no command, because handing it back is a command for the account the product runs as";

/// The claim about the wording of a root owned by another account.
const ROOT_OWNER_WORDING_CLAIM: &str = "the rule that judges a storage root answers another account's ownership as the fact alone, and its refusal names the root and both accounts without appending a command";

/// The claim about the order of an act's two writes.
const AUDIT_BEFORE_EFFECT_CLAIM: &str = "a grant is appended to the log before the record changes, so a record write that fails leaves the act recorded and the right unwritten, never the reverse";

/// What a host that can produce [`AUDIT_BEFORE_EFFECT_CLAIM`] does.
const AUDIT_BEFORE_EFFECT_HOW: &str = "In a scratch root, run the case `the_audit_is_written_before_the_record_changes` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it closes the record's directory to writes with `chmod 555`, grants a right, sees the record write fail, and reads the log — the grant is there and the right is not; `chmod 700` on the same directory restores it.";

/// The claim about an audit log another account can read.
const AUDIT_PRIVATE_CLAIM: &str = "an audit log whose mode lets group or other read it is refused as insecure, with a message naming the file, and never trusted";

/// What a host that can produce [`AUDIT_PRIVATE_CLAIM`] does.
const AUDIT_PRIVATE_HOW: &str = "In a scratch root, run the case `the_audit_is_private_to_the_account` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it writes one entry, `chmod 644` on `audit.log` in the scratch root, and opens the log again, which refuses with `is not private`. `chmod 600` on the same file in the same scratch root makes the same log open and the entry readable.";

/// The claim about the audit's privacy being re-checked on every append.
const AUDIT_PRIVATE_ON_WRITE_CLAIM: &str = "the audit log re-checks its privacy on every append, on the descriptor it writes through, so a log another account can read refuses the next append naming the file, and restoring its owner-only mode lets the one after it land";

/// What a host that can produce [`AUDIT_PRIVATE_ON_WRITE_CLAIM`] does.
const AUDIT_PRIVATE_ON_WRITE_HOW: &str = "In a scratch root, run the case `the_audit_rechecks_privacy_on_every_append` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it opens the log and appends one entry, `chmod 644` on `audit.log` in the scratch root, and appends again, which refuses with `is not private` and names the file. `chmod 600` on the same file in the same scratch root makes the next append land and the entry readable.";

/// The claim about a record that is there and cannot be read.
const UNREADABLE_RECORD_CLAIM: &str = "a peer record that is present and cannot be read is refused as its own cause, naming the file, and is never reported as a machine this one never paired; the handshake fails closed over it too";

/// The claim about a message queue and its directory being private to the account.
const MESSAGES_PRIVATE_CLAIM: &str = "a message file and its directory are private to the account the product runs as: a directory another account can write, a linked directory and a queue another account can read are each refused with the file named, and restoring the owner-only mode reads the same queue";

/// What a host that can produce [`MESSAGES_PRIVATE_CLAIM`] does: the mode is unix's, so a
/// unix host runs the case and the procedure only records it.
const MESSAGES_PRIVATE_HOW: &str = "In a scratch root, run the case `a_message_file_is_private_to_the_account` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it opens the message layer on an empty root, which creates `messages/` mode 0700, and queues one message; `chmod 777` on the `messages/` directory in the scratch root makes the next open refuse with `is not private`, and `chmod 700` on the same directory opens it again; `chmod 644` on the queue file makes `pending` refuse with `is not private`, and `chmod 600` on the same file reads the queue.";

/// The claim about an action memory and its directory.
const ACTIONS_PRIVATE_CLAIM: &str = "an action memory and its directory are private to the account the product runs as: a directory another account can write, a linked directory and a memory another account can read are each refused with the file named, and restoring the owner-only mode reads the same memory";

/// What a host that can produce [`ACTIONS_PRIVATE_CLAIM`] does: the mode is unix's, so a
/// unix host runs the case and the procedure only records it.
const ACTIONS_PRIVATE_HOW: &str = "In a scratch root, run the case `an_action_file_is_private_to_the_account` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it opens the action layer on an empty root, which creates `actions/` mode 0700, and records one identifier; `chmod 777` on the `actions/` directory in the scratch root makes the next open refuse with `is not private`, and `chmod 700` on the same directory opens it again; `chmod 644` on the memory file makes `unknown` refuse with `is not private`, and `chmod 600` on the same file reads it.";

/// The claim about an unknown trace that cannot be kept.
const ACTIONS_UNTRACED_CLAIM: &str = "an unknown outcome whose trace cannot be kept answers a fault that names both the outcome and the storage refusal, and the receiver's journal still answers a repeat as already executed";

/// What a host that can produce [`ACTIONS_UNTRACED_CLAIM`] does.
const ACTIONS_UNTRACED_HOW: &str = "In a scratch root, run the case `an_untraceable_unknown_names_both_outcomes` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it pairs two machines, holds the receiving machine's execution past its 60-second budget, makes the sender's `actions/` directory readable but not writable with `chmod 500`, and asks one action; the call answers a fault naming both outcomes, and `chmod 700` on the same directory lets a repeat be answered as already executed.";

/// What a host that can produce [`UNREADABLE_RECORD_CLAIM`] does.
const UNREADABLE_RECORD_HOW: &str = "In a scratch root, run the case `an_unreadable_record_is_not_an_unpaired_machine` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it pairs two machines, `chmod 644` on the peer's record file in the scratch root, and dials, which refuses with `not trusted: its record cannot be read` and names the record. `chmod 600` on the same file in the same scratch root makes the same dial connect.";

/// The claim about a record fault the operating system refused just now.
const TRANSIENT_RECORD_CLAIM: &str = "a record read the operating system refused — an I/O fault, not a refusal of the file — defers the dial instead of ending the pair: the keeper keeps running, the state names the record, the dial is not counted against the peer; and a pair whose last dial met a network failure keeps that reason through the fault, in the state and in the answer, whether the caller asked the policy for one dial or dialled once";

/// The claim about the same fault while a connection is up.
const TRANSIENT_RECORD_LIVE_CLAIM: &str = "a record read the operating system refused while a connection is up is a deferral and not a refusal: the dial a caller asks for is answered `Refusal::Momentary` naming the record, the keeper's own rounds defer too rather than stopping the pair, so the connection stays the one the pair holds and still carries while the fault lasts, and it is still there and still carrying once the record is readable again";

/// The claim about the same fault on a person's action.
const DEFERRED_RECORD_CLAIM: &str = "a record read the operating system refused defers an action's dial instead of failing it: the ask waits a round and reads the record again rather than answering at once, a fault that clears while the ask is still reading — inside the budget less one dial — still reaches the dial, with the link showing the ask's own dial once the record is readable and no record or trust failure reported, a fault still unread when the budget's last dial-length begins is answered as `Refusal::Momentary` naming the record and not as a trust decision, with the pair not stopped by it, and over a pair whose last dial met a network failure the same fault is answered with that reason instead of the deferral";

/// Why the three record-fault cases cannot be produced on every host.
const RECORD_FAULT_WHY: &str = "the case produces the fault by putting an empty directory where the records directory belongs and closing it to every account, so a record read through it is refused by the operating system before a byte is seen. A unix host answers that as an I/O fault. Whether a Windows host does the same is unverified: this workspace has no Windows host, and the reader answers only a missing path as \"no record\", so a host that reports this path as one that does not resolve would see a refusal instead of the deferral. The directory that carries the fault is `peers/` itself, not a record's own path: a directory at a record's path is a different state — the reader refuses a non-regular file as insecure before it reads a byte, on every platform, and that is a decision rather than a deferral. The fault cannot be arranged on such a host without an access-list edit, and this suite builds none. The Windows reader and writer are type-checked for both Windows targets by `windows-check`, which any host builds";

/// What a host that can put a queue and a records directory out of reach does.
const LATE_DECISION_HOW: &str = "In a scratch root, run the case `a_decision_outlives_its_round` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it pairs two machines and runs both services; it queues one message on the receiving machine and makes that queue unreadable, so each of the receiving service's rounds ends on the message layer's `Io` and the service sleeps its poll; it moves the receiving machine's `peers` directory aside so a first transfer's stream task meets `RecordError::Gone` and files that fault of the moment; it puts the directory back and replaces the audit log with bytes that are not a log, so a second transfer's stream task meets `TransferError::Audit(AuditError::Malformed)`; and it moves no clock between the two faults, so the next round takes the decision the one cell holds and the peer runner's reading service ends with the transfer layer's refusal. A cell per round would have carried both faults into the round that started the reader, and the service would never end. Nothing in the scratch root is kept";

/// What a host that can produce [`TRANSIENT_RECORD_CLAIM`] does.
const TRANSIENT_RECORD_HOW: &str = "In a scratch root, run the case `a_transient_record_fault_defers_the_dial` (`cargo test -p mahbot-peers-harness` on a unix host runs it): it pairs two machines, replaces the `peers` directory of one machine's scratch root with an empty directory no account may enter, and dials — the answer is `Refusal::Momentary` naming the record, the keeper keeps running, the dial count does not advance, and the directory is put back when the case ends. Nothing in the scratch root is kept.";

/// What a host that can produce [`TRANSIENT_RECORD_LIVE_CLAIM`] does.
const TRANSIENT_RECORD_LIVE_HOW: &str = "In a scratch root, run the case `a_transient_record_fault_keeps_the_connection`: it pairs two machines, connects them, replaces the `peers` directory of one machine's scratch root with an empty directory no account may enter, and asks for a dial — the answer is `Refusal::Momentary` naming the record, the pair keeps the connection it holds and still carries on it, no stop is written, and once the directory is back the same connection still carries. Nothing in the scratch root is kept.";

/// What a host that can produce [`DEFERRED_RECORD_CLAIM`] does.
const DEFERRED_RECORD_HOW: &str = "In a scratch root, run the case `a_transient_record_fault_defers_an_action`: it pairs two machines and replaces the laptop's `peers` directory with an empty directory no account may enter — an ask whose record fault is still unread when the budget's last dial-length begins is answered `ActionError::Refused` with `Refusal::Momentary` naming the record and does not stop the pair; when the directory is put back while a second ask waits, the ask reads trust again and the link shows its own dial; and after a dial that met a silent peer, the fault is answered with that failure rather than the deferral. Nothing in the scratch root is kept.";

/// The claim about the login names a unix ownership refusal adds to the numbers.
const UNIX_NAMES_CLAIM: &str = "a unix ownership refusal names both accounts by login name and number, and reports the number alone when the platform has no name for it";

/// What a host that can produce [`UNIX_NAMES_CLAIM`] does: the account directory is
/// the platform's, so the suite on a unix host is the whole procedure.
const UNIX_NAMES_HOW: &str = "On a unix host, `cargo test -p mahbot-peers-harness` runs the case `unix_account_names_are_exact` itself: each side of the refusal is pinned, with `root` (0) for a resolved account and the number alone — 4000000000 — for an id the directory does not have.";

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
/// The claim about a Windows file created with its final protected list.
const WINDOWS_CREATE_PROTECTED_CLAIM: &str = "a file the library creates on Windows is created with its final protected access list in the creating call itself — the owner, SYSTEM and Administrators — and is never hardened after it exists, so there is no instant in which a fourth account can read the bytes";

/// What a Windows host that can watch the creating call does.
const WINDOWS_CREATE_PROTECTED_HOW: &str = concat!(
    "On a Windows host, where the harness's Windows half would run if it could build there. ",
    build_once!(),
    "(1) A scratch root, never the product's own: `set root=%TEMP%\\peers-scratch`, `mkdir \"%root%\"` and `set key=%root%\\identity.key`. ",
    "(2) Start Process Monitor with a filter on the path `%key%` for the operations `CreateFile`, `SetSecurityInfo` and `SetNamedSecurityInfo`. ",
    "(3) Run `target\\debug\\mahbot-beacon-server.exe --listen 127.0.0.1:0 --root \"%root%\"`: it prints `identity …`. In the trace, the `CreateFile` that makes `identity.key` carries the protected list naming the owner, SYSTEM and Administrators, and no `SetSecurityInfo` or `SetNamedSecurityInfo` follows it — the file never exists with the directory's inherited list, not even for an instant. ",
    "(4) `icacls \"%key%\"` shows the protected list, and the server command prints the same `identity …` line again; a file created without that list is refused as inherited by `library.identity.key_file.windows_dacl`. ",
    "Ctrl-C, then `rmdir /s /q \"%root%\"`.",
);

/// The claim about the buffers that hold key material.
const BUFFER_WIPED_CLAIM: &str = "the buffers that hold a key file's bytes — the bytes a key file is read into and the bytes written out when one is created — are wiped as soon as they have been used, whatever the outcome, and the identity wipes its own seed when it goes away";

/// Why a case cannot observe a wipe.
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
    Capability::witnessed(
        "library.identity.digest_fingerprint",
        "a generated identity is a 1334-byte ML-DSA-44 SubjectPublicKeyInfo, its name is the SHA-256 digest of exactly those bytes and not the bytes themselves, and the parser accepts that shape and no other",
    ),
    Capability::witnessed(
        "library.identity.post_quantum_key",
        "an identity signs 2420 bytes, its signature verifies against its own 1334-byte public key and against no other, a message it was not made over does not verify, and a signature with one byte changed does not either",
    ),
    Capability::witnessed(
        "library.identity.distinct",
        "two generated identities differ in fingerprint",
    ),
    Capability::witnessed(
        "library.tls.pinned_handshake",
        "two endpoints that pin each other's fingerprint complete a TLS 1.3 raw-public-key handshake and carry application data",
    ),
    Capability::witnessed(
        "library.tls.untrusted_peer_refused",
        "a peer whose fingerprint is not pinned is refused at the handshake",
    ),
    Capability::witnessed(
        "library.beacon.alpn",
        "the beacon speaks its own ALPN: a client that pins the beacon's key but offers the peer layer's protocol gets no answer",
    ),
    Capability::witnessed(
        "library.beacon.lookup",
        "two clients registered on a fresh beacon find each other by id, each at the address the beacon observes on its path",
    ),
    Capability::witnessed(
        "library.beacon.address",
        "a client learns its own address as observed on the path it uses for peers, a peer reaches it there, and a session on another socket reports that socket instead",
    ),
    Capability::witnessed(
        "library.beacon.state_volatile",
        "a restarted beacon remembers nothing and its old sessions answer the beacon unavailable — the memory is the process — and both clients recover by registering again; what a connected machine and a carried pair see of the close is stated by `library.peer.presence.departure_notice`, `library.peer.presence.rearms` and `library.peer.connect.tunnel_lost_on_departure`",
    ),
    Capability::witnessed(
        "library.beacon.orderly_shutdown",
        "a beacon told to stop finishes with its connections: the server's run answers only after the transport has drained, within the beacon's shutdown bound, rather than cutting the closes off with the process",
    ),
    Capability::unproducible(
        "library.beacon.stop_signal",
        "the service manager's stop signal runs that close and carries the drain's outcome in the exit status, and a second signal ends the process without waiting for the transport",
        "the suite starts no process and sends no signal, so the delivery of the signal and the exit status have no verdict here; nor can a drain that will not finish be staged — quinn drains even a frozen peer in milliseconds — so the branch that abandons it has no case on any host; the close and the bounded wait are `library.beacon.orderly_shutdown`, and what a client does with the close is `library.beacon.state_volatile`'s to say",
        "on two hosts, as in `library.peer.connect.real_network`: start a beacon from this repository, run the client on each with its own storage root, receive directory, send directory and declared address, the same `--assistant` label, and the beacon given with `--beacon` and `--pin`, pair them by the six symbols, then force the pair onto the carried route — block what each client sends from its peer port to everything but the beacon's port, as the two-host check's step 8 spells it, and type `reconnect` on either client until the block reads `route via the beacon`. Stop the beacon with SIGTERM: each client's block shows the registration gone after one failed dial rather than a refresh interval later, and the carried pair loses its connection at once, while the beacon's own output shows `stopping: telling every connection the beacon is going away` and then `stopped`, and its exit status is zero, without the service manager having to kill it. Start it again with the same command: both registrations return and the pair is carried again with no person and no restart. A second SIGTERM sent straight after the first often lands while the drain is still running and ends the process at once with a non-zero status — the check shows that as well as the orderly stop — and one sent after the drain finds the process already gone",
    ),
    Capability::witnessed(
        "library.beacon.register_identity",
        "a registration is bound to the key the handshake proved: a third party registers only itself, and a frame that asserts an address is refused and changes nothing",
    ),
    Capability::witnessed(
        "library.beacon.register_ttl",
        "a registration is answered for its documented lifetime, forgotten after it, and live again after a refresh",
    ),
    Capability::witnessed(
        "library.beacon.introduction_authenticated",
        "an introduction is signed by its sender over its public key, the addressee's name and the payload; a beacon holding the pinned key cannot pass one off with an altered payload, and what arrives is the sender's key, the addressee and the payload that were sent",
    ),
    Capability::witnessed(
        "library.beacon.introduction_carries_the_key",
        "an introduction carries the sender's full public key, and the receiving side verifies it from exactly the bytes the beacon relays — the push encoded and decoded back into an introduction — while a relay that swaps in another machine's key or changes one byte of the signature is refused as an unauthenticated introduction, and one that forwards a genuine introduction addressed to a third machine is refused as addressed elsewhere rather than as malformed",
    ),
    Capability::witnessed(
        "library.beacon.introduction_live_only",
        "an introduction is delivered only while the addressee is registered: a closed or expired registration collects nothing, and nothing is stored for a later registration to collect",
    ),
    Capability::witnessed(
        "library.beacon.introduction_opaque",
        "the beacon relays an introduction payload byte for byte and remembers none of it: its whole memory is the registrations, plus the tunnel requests and carried tunnels, and neither holds a byte",
    ),
    Capability::witnessed(
        "library.beacon.wire_closed",
        "the message set is closed: an unknown kind, an answer or a push sent as a request, a wrong body length, a trailing frame and an oversized frame are all refused",
    ),
    Capability::witnessed(
        "library.beacon.wire_version",
        "every frame carries the version: a request under another version is refused with the version named, and a client reading another version reports a mismatch instead of misreading the body",
    ),
    Capability::witnessed(
        "library.beacon.pin",
        "a client pointed at an impostor that does not hold the beacon's pinned key gets no usable answer",
    ),
    Capability::witnessed(
        "library.beacon.auth",
        "an unauthenticated caller gets nothing: a client that presents no key is refused and nothing is registered",
    ),
    Capability::witnessed(
        "library.beacon.address_codec",
        "an observed address round-trips through the wire exactly as it was given, including an IPv6 scope id",
    ),
    Capability::witnessed(
        "library.beacon.session_liveness",
        "a session whose beacon was killed reports the loss within the request bound instead of waiting on a session that looks open, and the next need recovers by connecting and registering again",
    ),
    Capability::witnessed(
        "library.beacon.relay_bounded",
        "a recipient that never reads its pushes cannot stall the sender: the push gives up within the server's bound, the sender's own registration stays served, and the recipient stays registered — a third party cannot use a failed push to evict it; a tunnel's copy is bounded separately by the beacon's rate and quota, which `library.beacon.tunnel_limits` states",
    ),
    Capability::witnessed(
        "library.beacon.exchange_bounded",
        "a peer that opens a stream and does not finish its frame is answered `Slow` within the server's bound, and the same connection keeps serving complete requests",
    ),
    Capability::witnessed(
        "library.beacon.deadline_ordering",
        "an introduction's three sequential server exchanges fit strictly inside the client's request bound, which fits strictly inside the idle timeout, so a live but slow beacon is not reported as dead",
    ),
    Capability::witnessed(
        "library.beacon.handshake_bounded",
        "a half-open handshake gives its connection slot back within the server's bound instead of holding it until the idle timeout, so a stalled dialer cannot occupy the cap",
    ),
    Capability::witnessed(
        "library.beacon.wire_tunnel",
        "the tunnel's request and its answer round-trip through the wire unchanged, the four tunnel refusals do too, and the whole set travels under the beacon protocol's one version — where a signature is 2420 bytes",
    ),
    Capability::witnessed(
        "library.beacon.tunnel_pairing",
        "two clients that ask the beacon for each other at once are both answered `Tunneled`, bytes written by one arrive at the other byte for byte in both directions, and the registry renders one carried tunnel naming the pair and the two connections it joins while holding no byte of what it carried",
    ),
    Capability::witnessed(
        "library.beacon.tunnel_consent",
        "a request with no peer asking is held for `TUNNEL_CONSENT` and then refused as not asked, leaving nothing in the registry; a request whose signature is not the caller's consent for the peer it names is refused as a signature failure before anything is held, and carries nothing",
    ),
    Capability::witnessed(
        "library.beacon.tunnel_capacity",
        "one identity may be a side of at most its share of the carried tunnels — a sixty-fourth of what the beacon serves, which is `MAX_CARRIED_PER_CALLER` at the fixed ceiling — whichever side it asked from: the pairing past its share is answered as the beacon having no room while the other side's request stays waiting, another caller still gets a place, and a party that mints enough identities can still take every carried place — the share stops one machine with the one key it has, which is the honest residual",
    ),
    Capability::witnessed(
        "library.beacon.tunnel_caller_share",
        "the carried places are charged to both identities a place joins, not to the beacon and not to the one that asked second: an identity that asks first for its share of peers is charged the same way, and the pairing past its share is refused `TunnelFull` while the other side's request is left waiting rather than carried",
    ),
    Capability::witnessed(
        "library.beacon.tunnel_share_residual",
        "the share is of identities, not of machines: a party that mints enough keys fills every carried place with pairs of its own, and a fresh pair is then refused as full",
    ),
    Capability::witnessed(
        "library.beacon.tunnel_self_pair",
        "a machine asking the beacon for itself is refused as one nobody asked for and holds nothing; the first request for a peer waits; and the same machine asking again for that peer is refused as one nobody asked for rather than paired with its own waiting request, so one request waits afterwards and no tunnel is carried",
    ),
    Capability::witnessed(
        "library.beacon.tunnel_pending",
        "a machine may have its share of the waiting requests at once — a sixteenth of what the beacon serves, which is `MAX_PENDING_PER_CALLER` at the fixed ceiling: each is held, the next from that machine is refused as full, and the refusal leaves exactly its share waiting — the global `MAX_PENDING_TUNNELS` is reached only by many machines, and the one after it is refused the same way, so one machine cannot fill the beacon by itself",
    ),
    Capability::witnessed(
        "library.beacon.tunnel_limits",
        "a tunnel's direction is paced by the beacon's rate, so four kilobytes at a kilobyte a second take seconds of virtual time rather than an instant, and a direction that passes the beacon's quota is reset with `TUNNEL_LIMIT_CODE` so the pair can name the limit",
    ),
    Capability::witnessed(
        "library.beacon.tunnel_carried",
        "a pair the beacon already carries is answered as that fact and not as a shortage of places: a second request for the same pair, from either side and in either direction, is `TunnelCarried`, the registry still carries one tunnel for the pair, and a tunnel that ends frees the place so the same pair is held again rather than answered as carried for ever",
    ),
    Capability::witnessed(
        "library.beacon.tunnel_abandoned",
        "a request whose machine has gone is dropped with its connection: a peer that asks afterwards is held rather than paired with streams nobody will read, the registry carries no tunnel for the pair, and the place is not spent — the machine that came back asks again and the two are paired",
    ),
    Capability::witnessed(
        "library.beacon.tunnel_nothing_stored",
        "when a tunnel ends the beacon holds nothing about it: no carried entry, no waiting request and no registration — the registry is back to empty, and the waiting streams that live beside it rather than in it go with the connections that own them",
    ),
    Capability::witnessed(
        "library.beacon.full_fact",
        "the beacon's answer that it has no room reaches the product as a capacity fact of its own: the beacon's error and a dial that met one both read `Refusal::BeaconFull`, a person's act is a beacon on a machine with more memory, and neither is shown as the beacon being unreachable; a tunnel stage that opens a session of its own, and any request made on a session the beacon closed for capacity, reads the same fact rather than reporting the beacon as unaskable",
    ),
    Capability::witnessed(
        "server.transport_advertisement",
        "the beacon advertises only what it serves: no unidirectional stream and no QUIC datagram, so a peer cannot pin receive window on a channel the server would never drain, and the connection still answers requests",
    ),
    Capability::witnessed(
        "library.net.injected_seams",
        "an endpoint is built over a caller-supplied datagram socket and clock: it reports the socket's address and needs no real socket",
    ),
    Capability::witnessed(
        "library.net.idle_timeout_bounds",
        "an idle timeout that does not fit a QUIC variable integer is refused with a typed error and a readable message",
    ),
    Capability::witnessed(
        "library.net.default_idle_timeout",
        "a transport carries the documented idle timeout, and a connection built on it with no keep-alive stays open until that virtual instant and no longer",
    ),
    Capability::witnessed(
        "library.net.keep_alive",
        "a transport with a keep-alive shorter than its idle timeout keeps a quiet connection open past the instant the timeout would otherwise close it",
    ),
    Capability::witnessed(
        "library.net.quiet_pair_default",
        "the default transport carries a keep-alive, so a quiet pair with nothing to carry stays connected for twice the idle timeout, and data crosses the connection that survived",
    ),
    Capability::witnessed(
        "library.beacon.payload_limit",
        "an introduction is built only through a checked constructor: exactly the documented size is accepted and one byte more is refused as `PayloadTooLarge`, by the client before it sends and by the server if it arrives anyway",
    ),
    // The peer layer: the durable record, the ceremony and the manager.
    Capability::witnessed(
        "library.peer.window.floor",
        "every service's own throttle names at least `MIN_THROTTLE_WAIT`: the delay is a whole-second remainder of the window, so a window one second from turning still names a second rather than \"ask now\"",
    ),
    Capability::witnessed(
        "library.peer.record.root_required",
        "opening the store refuses a missing storage root with a typed error naming it, and creates neither the root nor its parents: a mistyped or deleted root cannot pass for a machine that knows nobody",
    ),
    Capability::witnessed(
        "library.peer.record.drops_expired_attempts",
        "dropping expired attempts removes a record left holding nothing and keeps a pairing and a failure count, while an attempt that has not expired — including one another process restarted after the load, because the prune re-reads the file and checks the expiry again — survives the drop and an open of the store, and one record that cannot be read does not stop the sweep: the rest are still pruned and the refusal names the file",
    ),
    Capability::witnessed(
        "library.peer.record.round_trip",
        "a peer record is written beside the identity, read back by a second open of the same root with its pairing moment, address and failure count intact, an IPv4 address and both an IPv6 address and a link-local one with its scope and flow info survive, the record stores the peer's full 1334-byte public key whose digest is the name the record is filed under, and a record file whose key field is replaced with another machine's valid key is refused as a digest mismatch rather than trusted",
    ),
    Capability::witnessed(
        "library.peer.record.malformed",
        "an empty file, a foreign magic, version zero, a body with no name, a record naming a field this build does not write, a name that is not the file's, a pairing with no public key, a field only a pair holds with no pairing moment, a record with no failure count, a field this build writes once appearing twice, an address repeated inside one list, a listed address with no moment, a moment for an address the record does not list, a disproved address still in the address list, a withdrawal with no last-withdrawal moment beside it, a withdrawal beside a default marker, a withdrawal beside a right and a last-withdrawal moment earlier than the withdrawal are each refused as `Malformed`, distinct from an unreadable file and from an insecure one, none is read as a record, and the refusal names the file so a person can act on it: the repair is deleting that file and pairing again",
    ),
    Capability::witnessed(
        "library.peer.record.version",
        "a record of another version is refused naming the path and both versions and is never rewritten, and a record carrying a field this build does not write — a claim whose own fact is another version, or one whose fact is a shape this build does not write — is refused the same way: a store opened over the root refuses rather than answering a record for the peer",
    ),
    Capability::witnessed(
        "library.peer.record.never_unpairs",
        "a later write of the address or a failure never removes the pairing or re-dates it, and the store keeps trusting the peer",
    ),
    Capability::witnessed(
        "library.peer.record.survives_restart",
        "a record written before a restart of the machine holding it is read after the restart, with the same identity, the same address and an unfinished attempt with the expiry it was given — the attempt still guards the peer and its expiry still ends it",
    ),
    Capability::witnessed(
        "library.peer.record.self_update_reload",
        "two stores over one root see each other's writes after a reload: a pairing written by one is seen by the other, and a write by the other re-reads the file first, so the pairing survives and the address it added is seen after a reload; a record another process removed is answered as absent by the store's own copy as well as by a re-read, so a write that must not create it leaves the peer absent, and a write that refuses — a re-pairing of a pair the other store closed — leaves the store answering the record the file holds rather than the one it read before",
    ),
    Capability::witnessed(
        "library.peer.record.lock",
        "a record write takes the records' one lock file for the whole read-modify-publish: a proof write whose lock another handle holds answers `RecordError::Busy`, which is deferrable, and once it is released the write lands and the record is intact; a disproof that meets the same lock is not waited for: the address leaves the list a dial reads at once, a re-read answers it as disproved, and once the lock is released the write that follows lands it, so a store that reads nothing but the files sees it too",
    ),
    Capability::witnessed(
        "library.peer.record.person_write_locked_writes_nothing",
        "a person's grant takes the records' lock before it writes anything: while another writer holds `peers/lock` it answers `Busy` within a bounded time, leaves no right and leaves no entry, and the same grant lands once the lock is released",
    ),
    Capability::witnessed(
        "library.peer.record.pair_only_fact_refused",
        "a withdrawal on a record with no pairing moment is refused as `RecordError::Unpaired`, naming the peer and the fact it would have written; its message says that fact was not written, and the file is left as it was",
    ),
    Capability::witnessed(
        "library.peer.record.disproved_is_disjoint_at_read",
        "a record that lists one address in both the address list and the disproved list — what a hand edit leaves — is refused naming the file rather than read with the address in the disproved list alone, so no dial ever reads a record holding both, while a disproof of this build's leaves the address out of the list a dial reads and keeps it as disproved",
    ),
    Capability::witnessed(
        "library.peer.record.disproved",
        "`forget_address` remembers an address that answered with another machine's key, the list survives a reopen, a completed handshake at the address removes it, and a record whose attempt ends holding only disproved addresses is removed as holding nothing",
    ),
    Capability::witnessed(
        "library.peer.record.proof_beats_a_disproof",
        "a handshake that proves an address strictly after it was disproved beats the disproof whatever order the two arrive in: a proof whose own write cannot land is held, and the next write of the record carries it into the file a store opened afresh reads, an older disproof is neither applied nor published over it, and a disproof that lands when it is the strictly newer news wins even over a held proof; a disproof older than the proof on file is neither applied to the record the store answers from nor published, even when the same write carries another held fact, and a disproof older than a proof the store is holding is refused by the merge even though its own write lands; two facts of one whole second are neither newer than the other, so the record keeps the fact written last — a disproof written after a proof of the same moment removes the address and a proof written after a disproof of the same moment brings it back; and a disproof strictly newer than the proof on file removes the address when it lands, with a proof bringing it back whichever of the two was learned first",
    ),
    Capability::witnessed(
        "library.peer.record.held_facts_bounded",
        "the address facts held in memory waiting for a write — a disproof or a proof — are bounded by a constant and not by the peers a machine knows: everything within the bound is carried by the next write of its peer's record, which a store opened afresh reads from the file, and a fact about one peer beyond it is dropped rather than held, so the next write of that peer's record does not carry it; no more than `MAX_REMEMBERED_ADDRESSES` facts about one peer are kept, the one held first being the one that goes; a dropped disproof leaves the address in the list a dial reads, and a dropped proof leaves the record's older moment, so a disproof newer than that moment removes an address the machine had since proved",
    ),
    Capability::witnessed(
        "library.peer.record.address_moment",
        "`record_address` writes the moment the handshake proved the address and `learned_at` reads it back through the file, an address the record does not hold has no moment, and a record that lists an address without a moment, or names a moment for an address it does not list, is refused naming the file rather than read with an unknown age; a proof strictly older than the address's own moment changes nothing — not its moment and not the head of the list",
    ),
    Capability::witnessed(
        "library.peer.record.oversized_write",
        "a record left near the size cap — the default markers of a machine bound to many assistants fill it — is refused with `TooLarge` before the next write would cross it; the file is left byte for byte as it was and still opens",
    ),
    Capability::witnessed(
        "library.peer.record.cap",
        "nine accumulated pairs at the longest label a person can supply are what the record's cap must hold: one peer record holds nine pairs — the number of assistants a machine rebinds the same peer to, each with all five capabilities granted by a person whose name is the longest a label may be, which is the largest a pair can produce — every write succeeds, the file stays inside `MAX_RECORD_BYTES`, the record reopens holding nine pairs' rights and nine default markers, and one more right for the ninth pair in the largest form a right takes still fits",
    ),
    Capability::witnessed(
        "library.peer.record.empty_attempt",
        "an attempt recorded on a peer this machine remembers nothing else about is removed when it ends, so a ceremony with a stranger leaves no file; a clear on that peer creates nothing and removes a record whose only facts were the failures and the attempt, and a record holding a pairing is kept",
    ),
    Capability::witnessed(
        "library.peer.pairing.same_string",
        "two machines pairing through the beacon compute the same six RFC 4648 base32 symbols from the whole transcript in the same attempt, each showing exactly one comparison, both record the pair, and the outcome carries the peer's beacon-observed address while the record stores no address until a connection authenticates one",
    ),
    Capability::witnessed(
        "library.peer.pairing.both_confirm",
        "a pair is recorded only when both people confirmed: one rejection leaves both sides unpaired, counts one failure on the side that saw it and none on the other, and the side that confirmed keeps no record at all",
    ),
    Capability::witnessed(
        "library.peer.pairing.one_sided",
        "a one-sided record does not wedge the pair: the side that holds it keeps it and compares again, both then hold it, and a third ceremony answers `AlreadyPaired` without showing a comparison",
    ),
    Capability::witnessed(
        "library.peer.pairing.own_identity",
        "a ceremony whose peer fingerprint is this machine's own is refused before anything is written",
    ),
    Capability::witnessed(
        "library.peer.pairing.attempt_limit",
        "three rejections close the pair on that machine, a fresh open of the same root still sees it closed, a ceremony is refused while it is closed, a dial reports `NotTrusted` with the closure as its cause rather than a missing record, and a person's clear reopens it",
    ),
    Capability::witnessed(
        "library.peer.pairing.flight_timeout",
        "a peer that is registered and reachable but never answers a ceremony flight ends the attempt as a flight timeout, naming the wait that ended and no cause beyond it — the sentence is not a beacon failure and claims nothing about why nothing arrived — with the attempt counted against nobody and cleared",
    ),
    Capability::witnessed(
        "library.peer.pairing.attempt_expired",
        "a comparison nobody answered ends the attempt as expired when its lifetime passes, distinct from a beacon failure, and the expired attempt is cleared",
    ),
    Capability::witnessed(
        "library.peer.pairing.person_wait",
        "a person who never answers the comparison expires the attempt at its lifetime instead of parking the ceremony, distinct from a beacon failure, and the expired attempt is cleared",
    ),
    Capability::witnessed(
        "library.peer.pairing.attempt_expiry",
        "an unfinished attempt is recorded with its expiry, refuses a second attempt while it is live, and stops blocking once its lifetime has passed without a person doing anything",
    ),
    Capability::witnessed(
        "library.peer.pairing.failure_leaves_no_attempt",
        "a ceremony that fails before its first flight — the beacon is gone, its connection closed or nothing answering — leaves no attempt behind, so the retry a person makes when the beacon is back is not refused for the attempt's lifetime",
    ),
    Capability::witnessed(
        "library.peer.pairing.beacon_departure_refunded",
        "a ceremony interrupted by the beacon's departure is refunded: no failed comparison is booked against the peer and no unfinished attempt is left behind, so the retry a person makes is not refused for an attempt's lifetime",
    ),
    Capability::witnessed(
        "library.peer.pairing.string_not_carried",
        "every ceremony flight is parsed by the side that receives it — the case fails if any does not — and the message schema has no field for the comparison, so none of the bytes the ceremony sends carries the string; that the beacon stores no part of the ceremony is the claim of `library.beacon.introduction_opaque`, which this case does not inspect",
    ),
    Capability::witnessed(
        "library.peer.pairing.flight_bytes",
        "a flight byte outside the two values this build writes — the opening's paired flag and the confirmation's accepted bit — is refused as malformed rather than read as true, and the ceremony that met it does not finish: only a flight written the way this build writes one is recognised at all, so what a person compares and confirms is never guessed from a byte this build never sends",
    ),
    Capability::witnessed(
        "library.peer.pairing.comparison_covers_keys",
        "the six symbols name the pair: the same machine comparing with two peers that hold different keys shows two different strings, and the two sides of one ceremony always derive the same one, so two people who compare against different machines see different symbols",
    ),
    Capability::witnessed(
        "library.peer.pairing.foreign_opening",
        "an opening flight from a machine that is not the one this ceremony is with is dropped: a third machine cannot end a pairing or have an attempt booked against it, and the pair still completes with one comparison each",
    ),
    Capability::witnessed(
        "library.peer.pairing.respond_waits",
        "a machine waiting to be paired is not bound by the beacon's request timeout: an introduction that arrives a minute later still starts the ceremony, and the pair completes",
    ),
    Capability::witnessed(
        "library.peer.pairing.bound_flights",
        "a confirmation or an already-paired flight replayed from an earlier attempt is refused as `BindingMismatch`, and a machine that holds no record refuses an already-paired claim as `NotPaired`: the flights after the reveal are bound to this attempt's transcript or to its commitment, so a relay cannot make a machine record a pairing the other machine did not confirm",
    ),
    Capability::witnessed(
        "library.peer.pairing.respond_ignores_strangers",
        "a machine waiting to be paired is not handed a malformed payload or a well-formed non-opening flight from a stranger — the presence holds only openings — so it keeps waiting and still pairs with the real initiator, with one comparison each and no record for the stranger",
    ),
    Capability::witnessed(
        "library.peer.pairing.version",
        "a ceremony flight of another version arriving through the beacon is answered as that fact and not as a wait that times out: the responder's `pair` answers `PairError::Version` naming both numbers, no comparison is shown and nothing is booked against the sender; the version byte is outside the signature, so it counts nothing toward the failed comparisons that close a pair, and a genuine ceremony after it still pairs",
    ),
    Capability::witnessed(
        "library.peer.pairing.mediator",
        "a party with its own key between two machines produces a different string on each side, so two people who see the difference reject and the pair is recorded on neither side",
    ),
    Capability::witnessed(
        "library.peer.pairing.simultaneous",
        "when both machines start at once, the attempt of the smaller fingerprint wins, both people see one comparison each, the pair is recorded on both sides, and the dropped attempt counts against nobody",
    ),
    Capability::witnessed(
        "library.peer.pairing.reordered_opening",
        "the loser's opening flight delivered after the winner revealed changes nothing — it produces no flight, no comparison and no outcome, the ceremony still completes, and both people see the one comparison it produced — so a reordered flight does not cost the pair its comparison or make it compare twice; a flight from a third machine is refused as the wrong sender, an opening addressed to another machine as the wrong addressee, one that carries the peer's key without being signed by it as malformed, and one the peer signed under another version of the peer protocol as that version disagreement, naming both numbers",
    ),
    Capability::witnessed(
        "library.peer.connect.direct",
        "after pairing, two machines connect at the address the beacon names for the peer — the beacon is asked once because the pairing stored none, and the data path that follows touches no beacon — and carry data machine to machine",
    ),
    Capability::witnessed(
        "library.peer.connect.hint_first",
        "a fresh address carried in an introduction is dialed before the remembered one, and the stale remembered address is not touched when the hint works",
    ),
    Capability::witnessed(
        "library.peer.connect.remembered_first",
        "a reconnect dials the remembered address first and does not consult the beacon when it works, and the accepting side records the address authenticated data arrived from",
    ),
    Capability::witnessed(
        "library.peer.connect.beacon_second",
        "when the remembered address is stale the beacon is asked after it, in that order, the fresh address it answers is dialed, and the address that dial completed at is written to the record — a completed authenticated handshake is authenticated data — so the next dial reaches the peer without asking the beacon",
    ),
    Capability::witnessed(
        "library.peer.connect.stops",
        "one call to the manager's connect makes one direct attempt and, only when it fails and a beacon is configured, one tunnel stage — still one dial of the recovery episode: after the remembered address and the tunnel both fail it reports the tunnel's refusal as itself, naming why the beacon would not carry the pair, and moves nothing afterwards — the retry belongs to the keeper and the pair's policy, not to the call",
    ),
    Capability::witnessed(
        "library.peer.connect.recovery_state",
        "the pair's recovery is readable at any time and names what it is doing: nothing yet (`Unwatched`), dialling, waiting until a stated moment after a stated failure, an episode used up with its last failure, or stopped with the reason — and a pair that was off comes back to `Connected` with nobody acting; the sentence a product may show states a condition and never a schedule, so a used-up episode says it is used up instead of predicting when the next dial will be",
    ),
    Capability::witnessed(
        "library.peer.connect.nowhere",
        "a pair with no beacon configured and no remembered address stops with `Nowhere` and sends nothing: configuration, not a network state that can pass; the keeper stops on its first round, and a service path that meets the same state makes the same stop rather than counting it as a failed dial — except where the pair last met a build disagreement, an address or an incoming connection that answered with another build, which is the version fact and not this stop",
    ),
    Capability::witnessed(
        "library.peer.connect.nowhere_failure",
        "a pair whose record holds no address and whose manager has no beacon reports `Refusal::Nowhere` — configuration, not a network failure — from a direct dial through the machine runner, from a waiting message's dial, and from an action asked for that pair, which answers the same reason instead of a bare unprepared; a stop a service's ask only found rather than wrote is answered with its cause too, so no caller is told only that nothing happened",
    ),
    Capability::witnessed(
        "library.peer.connect.a_stop_reopens_when_its_cause_goes",
        "a stop outlives nothing: a hint that reaches the peer re-opens a pair stopped with `Nowhere` — read with that connection gone, because a live pair answers connected whatever the policy says — an address another handle writes to the record re-opens it for good because the ask after a round reads the file rather than a cached record, an address the peer's own connection taught the record re-opens it, and a keeper the caller starts afterwards brings the pair up with nobody handing it an address",
    ),
    Capability::witnessed(
        "library.peer.connect.not_trusted_never_retried",
        "a pair this machine does not trust is never retried: the live connection is closed, the keeper returns the refusal naming the cause, the state is stopped, and no dial is made however much time passes; when the record behind the stop is removed, the next ask answers and stores the cause the file now gives rather than the one the state remembered",
    ),
    Capability::witnessed(
        "library.peer.connect.ensure_stops_and_reopens",
        "a service's dial to a pair this machine does not trust is answered with the refusal and the pair is stopped naming the same cause, so the answer and the readable state never name two reasons, and a trust a person restores is dialled by the next call: the restored pair is live and carries data; a stop a keeper left for the withdrawal is re-opened by that next call, and a plain a direct dial through the machine runner that reaches the peer re-opens it too, because the record and the handshake have both disproved its cause",
    ),
    Capability::witnessed(
        "library.peer.connect.watched",
        "who makes the next dial is readable beside what the policy is doing: a pair a keeper runs for reads watched while its state is the wait the keeper will act on, and a keeper whose task is cancelled — mid-dial or mid-wait — leaves the pair reading `watched` false with the episode it had used up still on record, so a product can say that nothing will dial it next rather than looking as though a retry is coming",
    ),
    Capability::witnessed(
        "library.peer.connect.beacon_restart",
        "a pair whose beacon went down recovers by itself when the beacon comes back: while it is down both sides report the beacon as unreachable rather than silence, and afterwards the pair reconnects and carries data with no person and no restart",
    ),
    Capability::witnessed(
        "library.peer.connect.tunnel_lost_on_departure",
        "a pair carried through the beacon loses the tunnel with the beacon's close — its own connection ends at once rather than at its liveness bound — and the keeper's next dial carries it again within the six seconds the README's restart section states, the direct stages being spent before the fallback, rather than at the slow re-check",
    ),
    Capability::witnessed(
        "library.peer.connect.moved_address",
        "a peer that restarted on a new port is found again through the beacon by the other machine's own re-check: the stale address is tried, the beacon answers the new one, the pair connects at it and carries data, and the accepting side records the address authenticated data arrived from",
    ),
    Capability::witnessed(
        "library.peer.presence.rearms",
        "this machine's own registration comes back by itself when the beacon does: while the beacon is gone the state names it as unreachable with the count of failed registration dials, once it returns the registration is held again with no person and no restart — within one recovery gap when the stop was seen, and on the slow re-check when the beacon was away for longer than a recovery episode — and dropping the presence closes its session so the beacon forgets the registration",
    ),
    Capability::witnessed(
        "library.peer.presence.departure_notice",
        "a beacon that is asked to stop tells every connection it is going away, so a client learns at once: a request on the session it held answers `Unavailable` on the spot rather than after its own request bound, and the machine's registration reaches `Unreachable` after one failed dial instead of after a whole refresh interval",
    ),
    Capability::witnessed(
        "library.peer.connect.vanish_bound",
        "the bound is stated in this machine's own terms and kept: with a keep-alive a peer that has gone silent is noticed within this machine's liveness bound — `VANISH_BOUND`, or twice the keep-alive when that is longer — plus the two keeper rounds that cover the manager's own liveness poll and the round that closes the connection, the connection is closed by this machine and dialled again, and the loss is not counted as a failure against the pair",
    ),
    Capability::witnessed(
        "library.peer.connect.vanish_bound_without_keep_alive",
        "without a keep-alive the stated bound is the transport's own idle timeout plus the one keeper round it takes to see the close — nothing this machine sends would make a silent peer answer — and that bound is kept too: a pair that says nothing at all is noticed gone inside it, the connection ends with the transport's timeout rather than a goodbye, the loss is a redial and not a strike, and the pair comes back with nobody acting",
    ),
    Capability::witnessed(
        "library.peer.connect.quiet_pair_outlives_the_bound",
        "a healthy pair that carries nothing is not declared gone by its own keeper: with the default transport, both keepers run over a quiet connection for longer than `vanish_bound()`, the connection is the same one afterwards, the state reads connected, the keeper is still running, and data still crosses",
    ),
    Capability::witnessed(
        "library.peer.connect.shorter_timeout",
        "a peer built with a shorter idle timeout than this machine's does not turn an ordinary quiet drop into a failure counted against the pair: the timeout is a redial and not a strike, and the pair comes back",
    ),
    Capability::witnessed(
        "library.peer.connect.unmeasured_silence",
        "a machine that cannot measure a peer's silence does not conclude it: with a keep-alive but a liveness reader that cannot be heard from, `vanish_bound` answers `Vanish::Unmeasured` and no connection is closed or re-dialled however long the peer stays quiet, while a machine whose reader runs answers `Vanish::Measured` and states the fixed bound plus two keeper rounds",
    ),
    Capability::witnessed(
        "library.peer.connect.recheck_spread",
        "the slow re-check is this machine's own and never longer than `RECOVERY_RECHECK`, so two machines that lost the same beacon do not come back at the same instant and the stated bound is still the bound: a used-up episode names a wait no longer than the bound, the same machine names the same wait every time, and two machines name different ones",
    ),
    Capability::witnessed(
        "library.peer.connect.fresh_wins",
        "a connection that has stopped answering does not keep a working one out: a held connection that has shown no sign of life for the vanish bound loses the tie-break to a fresh one, which the pair keeps and which carries data; the sign of life is sampled by the manager's own reader, so the rule holds for a pair nobody is watching and does not depend on how often anybody reads the connection",
    ),
    Capability::witnessed(
        "library.peer.connect.accept_burst",
        "a burst of half-finished handshakes does not stop the machine accepting new ones: with several stalled handshakes in flight a properly paired peer still connects and carries data",
    ),
    Capability::unproducible(
        "library.peer.connect.outcomes_extensible",
        "the outcome vocabulary the retry policy has to express — `Refusal`, `Recovery`, `Registration` and `MachineError` — is non-exhaustive, so a consumer compiled against an earlier version still builds when a variant is added and must match with a wildcard arm",
        "a non-exhaustive enum is a compile-time property: the compiler refuses an exhaustive match in a downstream crate, so no case inside this workspace can observe it, and nothing here is a downstream crate",
        "in a checkout of this crate, write `fn f(r: mahbot_peers::peer::Refusal) { match r { mahbot_peers::peer::Refusal::Nowhere => {} } }` in a separate crate that depends on it: the build fails with `non-exhaustive patterns`, which is the property; then add `_ => {}` and it builds",
    ),
    Capability::witnessed(
        "library.peer.connect.failures",
        "the failures — beacon unreachable, the tunnel's refusal, nowhere to dial and not trusted — are reported as themselves, each with its own words, and none as another; a wrong key is the subject of `library.peer.traverse.wrong_key`, and the direct-layer answers the tunnel hides are `library.peer.tunnel.no_beacon`'s",
    ),
    Capability::witnessed(
        "library.peer.connect.unwatchable_transport",
        "a transport whose idle timeout is not longer than the keeper's settle window is refused when the manager is built, with a typed error naming the timeout, so a caller cannot turn an ordinary silent drop into a strike by configuring this machine's transport; a keep-alive that is not shorter than its idle timeout — one that could never fire — is refused the same way, naming both; one second above the window with a keep-alive just below the timeout builds a manager",
    ),
    Capability::witnessed(
        "library.peer.connect.slow_keep_alive_raises_the_bound",
        "a keep-alive slower than half of `VANISH_BOUND` is accepted and raises this machine's own liveness bound to twice the keep-alive, which `vanish_bound()` states, so a live quiet peer is never declared gone between two pings; with such a transport a keeper runs over a pair that carries nothing for longer than the fixed bound, the connection stays the one the pair holds, and the state reads connected",
    ),
    Capability::witnessed(
        "library.peer.connect.one_per_pair",
        "when both machines dial at once each keeps the connection started by the smaller fingerprint, both sides keep the same connection, each keeper reaches the other machine at the address its record remembers, and data crosses it",
    ),
    Capability::witnessed(
        "library.peer.connect.asymmetric_liveness",
        "a connection one side has closed and the other has not observed is not replaced by a connection the two sides would hold differently; once the stale one times out, the next dial reconnects the pair and data crosses it",
    ),
    Capability::witnessed(
        "library.peer.connect.closed_not_trusted",
        "a record that was paired and then closed by rejections is not trusted: the manager refuses it with the closure as its cause, the handshake refuses the peer, and a person's clear reopens it",
    ),
    Capability::witnessed(
        "library.peer.connect.same_starter",
        "when both connections are started by the same machine, both sides keep the one whose TLS exporter is smaller — a value both endpoints derive identically — and data crosses the keeper",
    ),
    Capability::witnessed(
        "library.peer.connect.tie_break_closes",
        "the connection the tie-break does not keep is closed with the tie-break's reason and reports that close to its own side, while the kept connection carries data: the pair is left with one connection, not two",
    ),
    Capability::witnessed(
        "library.peer.connect.tie_break_teaches_no_address",
        "a dial whose connection loses the tie-break writes no address of its own: the record keeps the address the pair's kept connection is at — written by whichever reach adopted it — and the address the losing dial completed at is never copied over it",
    ),
    Capability::witnessed(
        "library.peer.connect.closed_not_live",
        "a connection that has closed is not reported by the manager's live or started-by query; its entry is replaced or dropped by the next adoption for that peer, so a peer never dialled again keeps a dead handle until the manager is dropped",
    ),
    Capability::witnessed(
        "library.peer.connect.keep_connected",
        "the manager's keeper re-dials the pair when its connection is gone, with no caller dialling: it keeps the new connection, the old one is gone, and data crosses the replacement",
    ),
    Capability::witnessed(
        "library.peer.connect.keeper_failed",
        "a keeper whose dial fails while the pair holds no connection does not stop: the failure keeps its own name in the pair's state — the remembered address that did not answer, with no beacon configured — the pause before each next dial is the gap that dial earned, read as the distance from the end of one dial to the start of the next, and the episode is used up at the stated cap, where the pair reads `Exhausted` with that cap's dial count; one re-check adds at most one dial and never restarts the episode",
    ),
    Capability::witnessed(
        "library.peer.connect.keeper_bound",
        "a peer that accepts a fresh connection and closes it at once does not turn the keeper into a handshake loop and does not end the pair either: after the stated number of dials that produced a connection which carried nothing and ended inside the settle window, the episode is used up, the pair waits a stated re-check, the keeper is still running, and when the peer stops closing the pair comes back with nobody acting",
    ),
    Capability::witnessed(
        "library.peer.connect.keeper_settle",
        "a connection the pair used restarts the episode, so ordinary churn never adds up to the slow state: six closes across two settled connections are re-dialled inside the settle window and the pair never reads an episode used up",
    ),
    Capability::witnessed(
        "library.peer.connect.cancelled_dial",
        "a dial whose task is dropped mid-handshake gives the pair its next dial back instead of leaving it marked as dialling: the state is one a dial is due from, and that holds even after the pair has already had and lost a connection the keeper judged, and whether the task dropped was a caller's dial or a keeper's; a pair left with no keeper reads unwatched, and one started again dials it",
    ),
    Capability::witnessed(
        "library.peer.connect.inbound_keeps_the_episode",
        "an authenticated inbound connection from the peer does not restart a used-up episode: it takes the next dial number and the count stays at the cap, so a peer that accepts and drops and also dials in cannot escape the bound; and a one-shot a direct dial through the machine runner on a pair no keeper runs for promises nothing — once its connection is gone the pair reads `Unwatched` when no dial had run before it, and `watched` says no keeper will make the next one",
    ),
    Capability::witnessed(
        "library.peer.connect.one_episode_per_pair",
        "a second keeper started for a pair one already watches does not hand it a second episode, whether it starts between dials or while one is in flight: the dial count stays where the running keeper left it — the dial that was running finishes as that episode's dial and not as the first of a new run — so a peer that keeps dropping a connection cannot be given a fresh run of dials by starting another keeper, and the pair keeps reading watched while either keeper lives",
    ),
    Capability::witnessed(
        "library.peer.connect.keeper_supersession",
        "two keepers that start together each dial before either can adopt the other's connection — the link is silenced and the trace shows one datagram from each side — the pair converges on the connection the smaller fingerprint started, and neither keeper stops on the collision",
    ),
    Capability::unproducible(
        "library.peer.connect.keeper_strike_cleared",
        "a connection that dies carrying nothing is counted against the peer even when another dialer has connected by then, so a peer that accepts and drops cannot escape the bound by racing a second dial; a dial that fails outright while the pair is connected is not counted, because a pair that is connected has nothing to recover from",
        "the rig cannot land the second adoption between the death of one connection and the keeper's judgement of it: its accept loop and the keeper share one simulated clock, and the keeper judges the connection in the same poll that sees it closed",
        "on two machines on a real network, pair them and make the peer accept a connection and drop it inside the settle window while a second dial from this machine is in flight — a peer script that closes every accepted connection at once does it, and so does a breakpoint in the connection manager's adoption of the accepted connection held between the close and the keeper's judgement; the pair's recovery then counts the dropped connection as a dial that carried nothing even though the second dial connected, which the peer's state shows as the dial count growing after a connection was kept",
    ),
    Capability::witnessed(
        "library.peer.connect.transient_adoption",
        "a dial that fails while an inbound connection has already been accepted does not stop the keeper: it asks whether the pair is connected before it reports the dial failure, and the pair it took carries data",
    ),
    Capability::witnessed(
        "library.peer.connect.keeper_link_failure",
        "a connection the peer kept past the settle window is ordinary churn: when an idle timeout on both sides of a transport with no keep-alive ends it, the keeper re-dials after each of three such losses and is still running, and the pair carries data afterwards",
    ),
    Capability::witnessed(
        "library.peer.connect.keeper_carried",
        "a connection that carried data and then died inside the settle window is a link failure, not a strike: a peer that carries data once and closes each connection more times than the episode's cap of dials leaves the keeper running",
    ),
    Capability::witnessed(
        "library.peer.connect.keeper_after_restart",
        "a pair made by a real ceremony and then broken by a restart of one machine reconnects with no caller dialling and no second ceremony: the restarted machine's own start is the trigger, its keeper dials the remembered address by itself, data crosses the new connection, and the pairing is unchanged",
    ),
    Capability::witnessed(
        "library.peer.connect.remembered_cause",
        "when the remembered address fails and no beacon is configured, the failure is `BeaconUnreachable` whose cause names the address and its dial failure and says no beacon is configured, not a claim that no address was remembered, and whose rendered sentence says the peer could not be reached rather than asserting a beacon that does not exist",
    ),
    Capability::witnessed(
        "library.peer.connect.reconnect_after_restart",
        "two machines that ran a real ceremony reconnect after one restarts over its own root: the pairing survives, no new ceremony runs, and the beacon's answer supplies the fresh address",
    ),
    Capability::witnessed(
        "library.peer.connect.empty_connection_is_paced",
        "a connection that completes, carries nothing and outlives the settle window is not re-dialled at handshake rate: each such loss waits the growing stall gap — 1, 2, 4 seconds and so on up to the slow re-check — it leaves the episode's count where it was, so it never uses the episode up, and the pair comes back by itself once the peer keeps a connection",
    ),
    Capability::witnessed(
        "library.peer.connect.last_dial_is_not_a_recheck",
        "the last dial of a live episode that brings up a connection the peer drops unused gives that dial back: the pair waits the stall gap with the count it had before the dial, and never reports the cap or the used-up episode's slow re-check for a dial that produced a connection",
    ),
    Capability::witnessed(
        "library.peer.connect.used_up_episode_keeps_its_recheck",
        "a used-up episode whose slow re-check dial produces a connection the pair never uses stays used up: the count keeps the cap, the state never reports a count below it, and the next dial comes after the slow re-check rather than after the stall gap — the stall axis delays a dial and never refunds one",
    ),
    Capability::witnessed(
        "library.peer.connect.network_change_does_not_refund_an_episode",
        "`network_changed` restarts a waiting or used-up pair's episode and leaves a used-up episode whose re-check dial is in flight used up, with its count and its slow re-check: the news that this machine's address moved is not a reason to give an episode back while its dial's outcome is still coming",
    ),
    Capability::witnessed(
        "library.peer.connect.recheck_nobody_judges_waits",
        "a used-up episode dialled by a product that runs no keeper waits its slow re-check after a re-check dial whose connection nobody judges: the wait runs from the dial and not from the close, so the connection dying is not a reason to dial again until the re-check, and the next dial comes at the re-check rather than at the settle window's rate",
    ),
    Capability::witnessed(
        "library.peer.connect.punch_rearm_after_an_episode",
        "a coordination payload from the peer moves a waiting or used-up episode's next dial to now, at most once per `PUNCH_REARM` — a duplicate inside the interval does nothing — and the episode keeps its count, with the next wait measured from the dial it made rather than the moment it replaced",
    ),
    Capability::witnessed(
        "library.peer.connect.disproved_addresses",
        "a pair whose remembered address answered with another machine's key is answered `WrongPeer` on that dial and keeps the address as disproved, not offered to a dial again; the dial after it is `Nowhere` with no beacon configured, and a configured beacon answers the tunnel's refusal instead — the record still holds the disproved address and answers exactly one handshake in all",
    ),
    Capability::witnessed(
        "library.peer.connect.stale_address_beside_the_beacon",
        "a remembered address a handshake last proved longer ago than `ADDRESS_FRESH` is dialled in the punch stage beside the beacon's answer rather than before it, a fresh one is dialled before the beacon is asked, and a manager with no beacon configured still dials an old address instead of answering `Nowhere`",
    ),
    Capability::witnessed(
        "library.peer.connect.stale_address_without_a_beacon",
        "a pair whose last completed handshake is older than `ADDRESS_FRESH` and whose beacon cannot be reached still dials the address that worked and connects: freshness decides the order an address is dialled in and never whether it is dialled",
    ),
    Capability::witnessed(
        "library.peer.connect.disproved_address_names_its_own_state",
        "a record that remembers both a disproved address and one that is still this machine's own is answered `BeaconUnreachable` naming the address it dialled and the missing beacon, not a refusal claiming this machine has nowhere left to dial while it still has somewhere; the record does not offer the disproved address to a dial again",
    ),
    Capability::witnessed(
        "library.peer.connect.disproved_address_tried_once_more",
        "an address the record holds as disproved is not barred for good: with no address of its own left to dial, the pair comes up at the address the beacon names, because a fresh statement is new knowledge and is dialled once more, and the completed handshake there writes the address back as one a dial reads and out of the disproved list",
    ),
    Capability::witnessed(
        "library.peer.connect.offers_its_observed_address",
        "the coordination payload this machine sends carries the address the beacon observed for it ahead of everything the product declared, so a peer whose own lookup failed still dials it and connects",
    ),
    Capability::witnessed(
        "library.peer.connect.punch_window_covers_the_peer",
        "the wait for the peer's list covers the two dials the peer may still be working through — the dial budget leaves at least that much after this machine's own two dials and the beacon's two exchanges — and a list that arrives after the wait is still used by the dial the payload re-arms",
    ),
    Capability::witnessed(
        "library.peer.connect.network_changed",
        "the product's news that this machine's network changed re-registers it, so the address the beacon observes for it changes, and closes what is live without counting it a strike; a pair that is waiting starts a fresh episode with its next dial due now; the state it reports stops saying the machine is registered until the fresh registration answers; a pair a person stopped stays stopped, and a pair with no episode behind it — one whose only dial was abandoned and which no keeper watches — is left alone, because it already answers that its next dial is due now",
    ),
    Capability::witnessed(
        "library.peer.connect.bookkeeping_released",
        "the per-peer bookkeeping and the dead connection of a pair nothing asked about for longer than the stated period are released — its state reads `Unwatched` again — a peer that comes back starts a fresh episode, a keeper running for the pair keeps its entry, and a keeper running for another pair releases it: the bound does not depend on the product calling anything but the peer runner the README tells it to run",
    ),
    Capability::witnessed(
        "library.peer.access.binding",
        "the machine that decides the connection level records which account on which instance and which assistant it bound the peer to — whether the assistant came from a person or from the far side's claim — durably across a restart, and each side learns the other's fact only as a claim over the direct connection, which names the pair and grants nothing",
    ),
    Capability::witnessed(
        "library.peer.access.claim_not_authority",
        "a claim names the pair for the other machine's person and allows nothing on its strength: a decision on that pair refuses for want of a right for a capability this machine's own policy did not issue, so nothing is allowed because the far side said so",
    ),
    Capability::witnessed(
        "library.peer.rights.put_files",
        "\"put files on me\" is byte five, a right distinct from \"take files from me\": the two read differently, and the five capabilities are the whole list with no byte named twice",
    ),
    Capability::witnessed(
        "library.peer.rights.default_write",
        "a pair's acquaintance issues exactly one right, `write to me` by the default, and no other capability of the five — `put files on me` among them, so a default never grants file ingress — and the audit's last entry records that grant as created",
    ),
    Capability::witnessed(
        "library.peer.rights.default_once",
        "the default acts once per pair: a second acquaintance issues nothing, and neither a right a person withdrew nor one whose term passed is re-created by it",
    ),
    Capability::witnessed(
        "library.peer.rights.guest_widened",
        "the default is one right for every assistant — the guest floor, so a guest is never defaulted `work on me` or `see the screen` — and a person may widen it with a right the log records as issued by that person; the crate stores the assistant's name and not the product's guest declaration, which changes no decision it makes",
    ),
    Capability::witnessed(
        "library.peer.rights.withdrawn",
        "a right a person withdrew refuses the next question with the withdrawal's exact moment at the right step, stays on file as withdrawn, and is recorded with the person's name",
    ),
    Capability::witnessed(
        "library.peer.rights.ended",
        "a right whose term passed refuses with the term's moment at the right step however often it is asked, the ending is recorded once by the question and not again by the sweep, and a person's later grant restores it as a restore",
    ),
    Capability::witnessed(
        "library.peer.rights.floor",
        "the host's floor refuses a right that exists without withdrawing it, is recorded as a refusal rather than a withdrawal, keeps a right it does not name, and cannot add a right the pair never held",
    ),
    Capability::witnessed(
        "library.peer.rights.not_supplied_grant",
        "a person's grant of a capability this machine cannot carry out is refused as `RightsError::NotSupplied` before anything is written — no row and no log entry — for each of the four supplies (no delivery sink, no file sink, no capture, no executor), while `take files from me` is always served because nothing serves it and the rule deliberately does not apply",
    ),
    Capability::witnessed(
        "library.peer.rights.not_supplied_at_use",
        "a right granted earlier on a machine that had the supply is refused at use on one that has none, as `Refusal::NotSupplied` at the floor step — decided before the row's own standing, so a withdrawn or ended row never hides the machine's inability — recorded like every other refusal, and reported by the machine's state as a row on file that is not live",
    ),
    Capability::witnessed(
        "library.peer.rights.live_view",
        "one rule answers what a pair holds, under two names: `Rights::rights` is every row on file — a live one, one a person withdrew, one a term ended, one whose capability this machine cannot serve — and `Rights::live` is the subset that is live here, so a withdrawn row stays on file and is not live, while a live one is in both",
    ),
    Capability::witnessed(
        "library.peer.rights.floor_blocks_one_caller",
        "the floor is asked with no act lock held, so a floor that blocks delays only its own caller: another peer's decision completes while the first is inside the floor",
    ),
    Capability::witnessed(
        "library.peer.rights.floor_broken",
        "a floor that panics is answered as `Refusal::FloorBroken` — the floor step, which no person can mend — the refusal is recorded, and the layer survives: the next decision on the same value is allowed and the act lock was never poisoned",
    ),
    Capability::witnessed(
        "library.peer.rights.change_while_the_floor_is_asked",
        "a withdrawal, a rebind or a record that vanishes while the floor is being asked wins over the floor's answer: the record is read again, and the answer is the withdrawal's moment, the right step's want of a right for a rebind, and the right step's want of a right for a record that is gone",
    ),
    Capability::witnessed(
        "library.peer.rights.untrusted",
        "a machine the store holds no record for is refused at the authenticate step, and so is a paired machine whose trust was withdrawn, whose record says so",
    ),
    Capability::witnessed(
        "library.peer.rights.unauthenticated",
        "a question with no completed handshake behind it is refused at the authenticate step, and so is a question whose key is not the pair's machine",
    ),
    Capability::witnessed(
        "library.peer.rights.survive_restart",
        "rights granted on both machines of a pair are still allowed after both stores and logs are reopened from their roots, so the decision reads the files and not a process's memory",
    ),
    Capability::witnessed(
        "library.peer.rights.trust_withdrawn",
        "withdrawing trust removes every right the machine held, answers how many, leaves no default marker, refuses the next question as untrusted, and is recorded with the count and the person",
    ),
    Capability::witnessed(
        "library.peer.rights.trust_restored",
        "restoring trust reissues only the default `write to me` right, issued for the pair the binding names whatever pair the caller passed, leaves a person's earlier right gone, and is recorded with the return and the default's grant",
    ),
    Capability::witnessed(
        "library.peer.rights.file_grant_withdrawn",
        "a withdrawal of trust removes a person's \"put files on me\" grant with every other right, and the return reissues only the default `write to me`: the pair holds no file permission afterwards, the log names the withdrawal, the return and the default's grant and no grant of the file permission after the return, and a second return answers that the trust was not withdrawn",
    ),
    Capability::witnessed(
        "library.peer.rights.restore_binding",
        "restoring trust and a new acquaintance issue the default for the pair the record's binding names, so a caller that passes a claim-derived pair after a rebind cannot write a right for a pair this machine never bound the machine to",
    ),
    Capability::witnessed(
        "library.peer.rights.moved_pair",
        "a machine bound to a new assistant starts from the new pair's default and inherits nothing, while the pair it left keeps the right a person granted it",
    ),
    Capability::witnessed(
        "library.peer.rights.bound_pair_only",
        "a question naming a pair this machine did not bind the machine to is refused for want of a right and recorded against that pair, while the pair it left keeps its row as a record and the new pair's default allows `write to me`",
    ),
    Capability::witnessed(
        "library.peer.rights.attempt_lock",
        "clearing a closed pair's attempt lock reopens it and is recorded with the person and the moment",
    ),
    Capability::witnessed(
        "library.peer.rights.attempt_lock_open",
        "clearing an attempt lock that holds nothing changes nothing and records nothing, while a machine this one never paired is refused as unpaired",
    ),
    Capability::witnessed(
        "library.peer.rights.return_idempotent",
        "a call that finds the trust back and the default not yet issued finishes the act instead of reporting that it is over, and only a return whose default has acted answers that there is nothing to restore; the state a return that failed after clearing the trust is in has the same record shape",
    ),
    Capability::witnessed(
        "library.peer.rights.unserved_return",
        "a return on a machine that serves no \"write to me\" answers `DefaultAct::Unserved` and marks nothing, so the default's one act is still owed and a return through a handle that does serve it issues the default afterwards — the act is finished, not lost",
    ),
    Capability::witnessed(
        "library.peer.rights.return_closed",
        "a return from a withdrawal on a machine whose pairing attempt lock is also closed issues the default and reports the lock it left standing, rather than answering a right the machine cannot use; the second, separate act reopens it",
    ),
    Capability::witnessed(
        "library.peer.audit.torn_tail",
        "opening a log whose last entry was cut short keeps every complete entry, cuts the file back to the last one, and leaves a real entry's bytes untouched",
    ),
    Capability::witnessed(
        "library.peer.audit.torn_tail_on_append",
        "an append finds a torn tail another process left — a length word and part of a body, with nothing after them — cuts it before writing past it, and leaves the log whole and readable",
    ),
    Capability::witnessed(
        "library.peer.audit.person_room",
        "the log's two parts have their own byte budgets inside the file's cap, and neither takes a byte of the other's: with the peer-driven part full, a refusal is written by giving that part's own older entries away, a second peer's activity and every person's act stay, and a person's grant is written whatever that part holds",
    ),
    Capability::witnessed(
        "library.peer.audit.peer_fairness",
        "the peer-driven part evicts the entries written by the peer whose behaviour caused the overflow before any other, and takes from the rest of the part only when that peer has nothing left, and only as far as the entry needs: a flood pushes its own evidence out first, the file stays inside its cap, and what gave way is counted in the header",
    ),
    Capability::witnessed(
        "library.peer.audit.peer_fallback",
        "a peer whose overflow the part cannot charge to its own history takes only what its entry needs: with the peer-driven part at its budget and filled by another peer's entries, the oldest give way only as far as the new entry needs, not a quarter of the part's budget, no person's act gives way, and the entry that caused it is written",
    ),
    Capability::witnessed(
        "library.peer.audit.person_ring",
        "the person's part is a ring only a person's own act may push an entry out of: a peer's refusal written into a full peer-driven part gives away nothing of a person's, and a person's next act makes room in their own part and counts it",
    ),
    Capability::witnessed(
        "library.peer.audit.removed_counts",
        "what gave way is counted in the header, which no frame and no eviction can reach: `removed()` answers how many entries each part has given way over the log's life, and `entries()` answers what is left",
    ),
    Capability::witnessed(
        "library.peer.audit.read_never_refused",
        "a read of the log is not refused by an absent lock file: the log is read unlocked and answers, and the next write creates the lock file again",
    ),
    Capability::witnessed(
        "library.peer.audit.compaction_order",
        "a compaction publishes the survivors of the frames it read in their own order under the lock file beside the log, so a log that made room reads back as the entries it kept, oldest first, followed by the one it made room for",
    ),
    Capability::witnessed(
        "library.peer.audit.never_jams",
        "the log can never jam: a part with no room for the entry being written makes room, so no peer's flood and no amount of ordinary work can make an action, a transfer or a view unrecordable, and an append never fails for want of room",
    ),
    Capability::witnessed(
        "library.peer.audit.no_room_removed",
        "there is no `NoRoom` refusal left to answer: a log that is full of a part's entries is not a log that cannot take one, and the only refusals an append makes are about a file that cannot be read, cannot be written, or is not this build's",
    ),
    Capability::witnessed(
        "library.peer.audit.over_cap_repaired",
        "a log another hand left over the cap its header states is brought back under it by the next append, whatever part that append belongs to: the part over its budget gives way, a quarter of it, and the entry being written lands, so the file never creeps on to a read that would refuse it and no person's act is among the candidates",
    ),
    Capability::witnessed(
        "library.peer.audit.missing_is_empty",
        "a log that is not there is an empty one: reading it answers no entries and nothing given away, the next act creates the file again with a header of its own, and a log another handle created after a deletion — the same generation zero, framed differently — is walked from its header rather than from the boundary a stale cache remembers, so a stale cache costs a walk and never an entry or a refusal, and the append lands in the file that is there",
    ),
    Capability::witnessed(
        "library.peer.audit.stale_generation",
        "a handle whose cache describes the log before another compacted it is told so by the header's generation: its next append walks the log that is there and lands after the survivors instead of over them",
    ),
    Capability::witnessed(
        "library.peer.audit.torn_tail_past_cap",
        "a half-written entry that pushes a log just past its cap is cut before the cap is judged, so the log opens and comes back under the cap instead of becoming unopenable for ever",
    ),
    Capability::witnessed(
        "library.peer.audit.ending_room",
        "a question that notices an ending with the peer-driven part full writes the ending anyway, marks the row with the moment it names and counts what gave way; the sweep over every pair then counts nothing for that row, because a row and its entry are written together or not at all",
    ),
    Capability::unproducible(
        "library.peer.audit.private_on_create",
        "the log carries the privacy rule before its first byte lands: it is created as a private temporary file and published without replacing, so no instant exists in which another account can open it",
        "no case can observe an instant that does not exist: the window was a race between creating the file and tightening its mode, and the suite holds one account, so it cannot watch a second one open the file between the two; what a case can show is the final rule, which `library.peer.audit.private` does",
        "on a host with a second account, run the process that opens the log on an empty root in a loop, and from the second account loop opening the same path: every open either fails with `ENOENT` before the publish or with `EACCES` after it, never succeeds, and `ls -l` on the file shows `-rw-------` from the instant it exists",
    ),
    Capability::witnessed(
        "library.peer.audit.torn_header",
        "opening a log whose first write was cut inside the header completes the header rather than refusing it, a header whose version byte is not this build's — whole or cut short — is refused naming the path and both versions and is never rewritten, and a file whose bytes are not that header's prefix is refused as malformed",
    ),
    Capability::witnessed(
        "library.peer.audit.entry_shape",
        "an entry carrying bytes after a label's value, a capability byte outside the five, or a field this build writes once appearing twice is refused as a malformed entry rather than read as something this build meant: a log is either this build's or it is not, and deleting it discards the history it holds",
    ),
    Capability::witnessed(
        "library.peer.rights.steps",
        "the six refusals each report the step they belong to — authenticate, right, or the floor — and no two refusals are the same",
    ),
    Capability::witnessed(
        "library.peer.audit.every_act",
        "one run's grant, refusal, ending, withdrawal, trust withdrawal, trust return and attempt-lock clearing each appear in the log at the machine's own moment, with the person's name where a person acted",
    ),
    Capability::witnessed(
        "library.peer.audit.refusal_codes",
        "the authenticate step's four untrusted reasons are kept apart in the log: a decision that finds no record, a closed pair or a withdrawn trust each writes its own reason byte and reads back as that same refusal, and a row carrying the unreadable reason reads back as `Refusal::RecordUnusable` with no detail, because the log records the act and not the record's words",
    ),
    Capability::witnessed(
        "library.peer.audit.already_held",
        "a default that finds the pair already holds the capability a person granted records the grant as already held, naming that person and that person's term, and leaves the row on file unchanged",
    ),
    Capability::witnessed(
        "library.peer.audit.default_peer_driven",
        "the grant the default issues on acquaintance and the marker that the pair already held the right are peer-driven: on a full peer-driven part each makes room in that part, the person's part gives nothing away for a person's act beside them, and the person's act is still in the log afterwards",
    ),
    Capability::witnessed(
        "library.peer.record.ending_without_term",
        "a right field that names an ending and no term is refused as that field, naming the missing term, so no row the decision reads is without the moment its refusal reports",
    ),
    Capability::witnessed(
        "library.peer.record.unknown_capability",
        "a right for a capability this build does not know is refused as a malformed field naming that capability, not kept out of the pair's rights: the record is never rewritten, and no store can be opened over the file to answer a right or a question beside it",
    ),
    Capability::witnessed(
        "library.peer.record.claim_rename_no_default",
        "an unbound pair's default marker is filed under the peer, not the assistant: a far side that renames its assistant after a person withdrew \"write to me\" earns no fresh default, the withdrawn row stays the pair's only row, and the renamed pair holds nothing",
    ),
    Capability::witnessed(
        "library.peer.record.bound_default_once",
        "an unbound pair bound later gets the bound pair's default exactly once: the per-peer marker neither blocks it nor grants a second row on top of it, and the unbound pair's row is left as it was",
    ),
    Capability::witnessed(
        "library.peer.access.claim_newest",
        "a claim keeps the far side's newer decision: a re-delivered older fact changes nothing, and a newer fact replaces the claim on file, while a claim is filed only on a record this machine holds as a pair — a peer it holds no record for is left without one, and a record holding only a stranger's failures is left as it is, so neither becomes a record holding a claim and no key",
    ),
    Capability::witnessed(
        "library.peer.access.fact_version",
        "a fact whose version byte is not the peer protocol's this build speaks is refused as that version, naming both numbers, and so is a fact carrying a field this build does not write, while a version of zero, bytes that are not a fact and a fact naming no assistant are each refused by their own error; a fact of another build is a person's to mend, as a record's or a key file's version fault is, and the rest are not",
    ),
    Capability::witnessed(
        "library.peer.access.label_rules",
        "a label that says nothing, runs too long or carries a control character or a direction mark is refused with its own error, and a fact field with bytes after its label is refused as that field rather than read as the value's prefix",
    ),
    Capability::witnessed(
        "library.peer.access.fact_malformed",
        "a fact this build cannot read is refused as `RecordError::Claim` naming the machine that sent the bytes, not this machine's record, and the claim already on file is unchanged",
    ),
    Capability::witnessed(
        "library.peer.binding.no_fact",
        "a peer with no binding writes nothing: the empty body is kept as no fact, no claim is written, the pairing's record stays as it was, the connection stands, and an empty body handed to the store is answered `Ok` with nothing written rather than refused",
    ),
    Capability::witnessed(
        "library.peer.binding.version",
        "a peer speaking another version of the peer protocol is refused as that fact in both directions: the dial answers `ConnectFailure::Version` and spends the pair's episode at once, so the state names the two versions and the pair waits the re-check rather than dialling a different build at handshake rate, while the accept refuses and closes the connection and spends nothing, and neither adopts it; each writes one `Act::VersionRefused` naming both versions to the audit log",
    ),
    Capability::witnessed(
        "library.peer.binding.version_not_a_path",
        "a connection-level version disagreement is reported as that fact and not as no path: the refusal is `Refusal::Version` naming both versions rather than `Refusal::NoPath`, and it is one a person can act on, because a person runs the same version on both machines",
    ),
    Capability::witnessed(
        "library.peer.binding.version_unread",
        "a peer that completes the handshake and says nothing on the version exchange is not adopted in either direction: the connection is closed with the exchange's own cause, the dial names the exchange rather than the tie-break or a blocked network, and no version refusal is logged because no number was read",
    ),
    Capability::witnessed(
        "library.peer.binding.version_unreadable",
        "an exchange that cannot be read — a stream the far side resets, or a frame past the exchange's own limit — is not adopted either: the dial names the exchange, nothing is kept, and no version refusal is logged because no number was read",
    ),
    Capability::witnessed(
        "library.peer.binding.version_forgotten",
        "an address that answers with the peer's key and another build is not a route to the peer: it is closed, forgotten like an address that answered with another key, and left out of the record, while the address that speaks this build's version in the same set is adopted — one `Act::VersionRefused` row for the dial and no episode spent, because the dial reached the peer",
    ),
    Capability::witnessed(
        "library.peer.binding.version_clears",
        "the episode a version refusal spends is cleared by the peer's own connection once it is updated: the connection is adopted, the pair reads `Connected` with no version in the state, nothing restarts a runner for it, and the update writes no second row",
    ),
    Capability::witnessed(
        "library.peer.binding.version_inbound",
        "an inbound connection from a copy of the peer on another build is refused and recorded once, and it does not disturb a pair that is live: the connection stays, the pair reads `Connected`, and the recovery state names no version — the one row is in the audit log, where every refusal is recorded; on a pair that is down it keeps the fact and moves neither the episode nor its re-check, because an arrival is not a dial of the pair",
    ),
    Capability::witnessed(
        "library.peer.binding.version_once",
        "one dial at a set of addresses that all answer with another build writes one row and spends one episode, whatever the number of addresses, and a pair left with no route at all reads the version fact rather than the configuration stop, so an updated peer's own connection can still re-open it",
    ),
    Capability::witnessed(
        "library.peer.binding.version_nowhere",
        "a pair whose only address was forgotten because it answered with another build is not the `Nowhere` stop: the next ask has nowhere to dial, is counted like any other dial that produced nothing, answers the version fact, and writes no second row",
    ),
    Capability::witnessed(
        "library.peer.connect.binding_not_traffic",
        "a connection that only exchanged its binding carried nothing: the keeper counts it as a dial that carried nothing, so a peer that keeps doing it uses the episode up instead of the pair being re-dialled in a loop, and the exchange left the claim it sent",
    ),
    Capability::witnessed(
        "library.peer.connect.withdrawn_stops",
        "a machine whose trust was withdrawn is closed by the manager on its next round, refused by the keeper with the withdrawal as its cause, and its next handshake is refused as untrusted because resumption is off and the pin runs",
    ),
    Capability::witnessed(
        "library.peer.connect.withdrawn_any_store",
        "a withdrawal written through one store over a root stops a manager built over another store of it — the live connection closed and the keeper stopped naming the withdrawal — with nothing asked of the caller, the manager will not dial the machine again, and the handshake's own trust question, asked of a handle opened before the withdrawal, refuses the key it trusted a moment before",
    ),
    Capability::witnessed(
        "library.tls.resumption_off",
        "neither TLS configuration offers resumption and the server sends no tickets, so a session cannot be resumed past the raw-key pin; the handshake after a withdrawal is the case beside this one",
    ),
    Capability::witnessed(
        "library.peer.access.rebind",
        "a binding changed while the connection is up takes effect at the next connection, whose claim names the new assistant while still allowing nothing on its strength",
    ),
    Capability::witnessed(
        "library.peer.rights.withdrawn_while_connected",
        "a right withdrawn while the connection is up refuses the next question with the withdrawal's own step and moment, and the connection stays live",
    ),
    Capability::witnessed(
        "library.peer.rights.ended_while_connected",
        "a right whose term passes while the connection is up refuses the next question naming the term's end, and the connection stays live",
    ),
    Capability::witnessed(
        "library.peer.rights.fresh_view",
        "a decision reads the record afresh, so a right withdrawn through another store over the same root refuses the next question on this one",
    ),
    Capability::witnessed(
        "library.peer.presence.refresh",
        "a registration that is never refreshed is forgotten on the beacon's own lifetime while its session stays open, and a registration refreshed by `Presence` outlives that lifetime",
    ),
    Capability::witnessed(
        "library.peer.presence.version_mismatch",
        "a beacon answering under another version of the beacon protocol is that fact and not an unreachable service: the presence's state reads `Registration::VersionMismatch` naming both versions rather than `Registration::Unreachable`",
    ),
    Capability::witnessed(
        "library.peer.presence.one_registration",
        "a machine has one registration at the beacon and a ceremony runs over it: the beacon holds the machine at the same address before the ceremony and after it, and a peer looking it up gets that address, so the machine stays findable through a ceremony it does not register for",
    ),
    Capability::witnessed(
        "library.peer.presence.refresh_during_a_ceremony",
        "a registration refreshed while two people compare does not take the flight the ceremony is waiting for: both sides confirm and the pair is written, and the beacon still holds both machines afterwards",
    ),
    Capability::witnessed(
        "library.peer.presence.outlives_the_lifetime",
        "a comparison that takes longer than the registration's own lifetime pairs with no loop of the case's own: the machine's presence refreshes the registration while the people look, and both sides finish",
    ),
    Capability::witnessed(
        "library.peer.presence.flight_held",
        "an opening that arrives before the other machine's person starts the ceremony is held rather than dropped: the person starts once, the comparison is shown once on each side, and the pair is written",
    ),
    Capability::witnessed(
        "library.peer.presence.delivery_and_lookup_told_apart",
        "the crate reports the call it made: a flight the beacon did not hand over says so and claims nothing about the peer's state; a lookup that missed answers nothing, while a registered peer's lookup answers its address; and neither answer is a delivery failure",
    ),
    Capability::witnessed(
        "library.peer.presence.two_ceremonies",
        "one machine pairs with two peers at once: each ceremony receives only its own peer's flights, both pairs are written, and each ceremony shows its person exactly one comparison — the two comparisons differ",
    ),
    Capability::witnessed(
        "library.peer.presence.claim_released",
        "a cancelled ceremony takes its waiting slot with it: after a ceremony is dropped, the next flight from that peer reaches the ceremony that waits for it and the pair is written",
    ),
    Capability::witnessed(
        "library.peer.presence.claim_takes_the_held_opening",
        "a claim takes in the opening held for its peer: an opening that arrived while no ceremony waited on its sender is handed to the first claim on that peer as its first flight, and it is no longer in the hold, so a person who starts with that peer after the other machine did is not left waiting for a flight that is sitting in the hold",
    ),
    Capability::witnessed(
        "library.peer.presence.hold_bounded",
        "the hold for peers no ceremony waits on is bounded, newest-first and openings-only: five openings are pushed to one machine, it hands out the four newest newest first, the oldest is not among them, no fifth arrives beside them, and a payload that cannot start a ceremony is not held at all",
    ),
    Capability::witnessed(
        "library.peer.presence.hold_one_per_peer",
        "an opening is held once per peer: a machine that starts a second time before anyone waits on it replaces the opening held for it, so the person is handed the attempt still running and the abandoned one is not kept beside it for a second responder",
    ),
    Capability::witnessed(
        "library.peer.presence.flights_in_order",
        "a peer's flights reach its ceremony in the order they were sent: the opening, reveal and confirmation one attempt's initiator sends, pushed while its ceremony has claimed the peer and is not taking them, are handed over in that order, so below the bound a newer flight never displaces an undelivered older one",
    ),
    Capability::witnessed(
        "library.peer.presence.pending_bounded",
        "one peer's flights wait in a stated number at most: one more than `MAX_PENDING` real openings are pushed to a claimed peer, the slot hands over the newest `MAX_PENDING` — the oldest was the one dropped — and no further flight is kept",
    ),
    Capability::witnessed(
        "library.peer.presence.waiter_dropped",
        "a handle that is dropped takes its waiting with it: a dropped handle waiting for any opening is not woken by the opening that follows, while a live one beside it is, so no wake goes to a handle nobody holds and nothing accumulates on a machine that receives no further pushes; and the last claim on a peer takes its slot with it, so a later flight for that peer wakes nobody and is not kept",
    ),
    Capability::witnessed(
        "library.peer.presence.handles_share_the_slot",
        "two handles on one peer share that peer's slot: a flight that arrived for the peer is still taken by the handle that remains after the other is dropped, and only the last handle to go takes the slot with it",
    ),
    Capability::witnessed(
        "library.peer.presence.stale_opening_dropped",
        "a flight whose sender has given up is not delivered, on either path: an opening held for a peer nobody waits on is not handed to a person who starts later than `PAIR_FLIGHT_TIMEOUT`, and a machine flight sitting in the slot of a peer a ceremony has already claimed is not handed over either",
    ),
    Capability::witnessed(
        "library.peer.presence.requests_never_dial",
        "a request never dials the beacon: with the beacon stopped and the registration loop's episode used up, a lookup waits out its own request bound, answers `Unavailable`, and puts no datagram on the wire to the beacon in the whole window — a request that dialled would be the only thing sending there",
    ),
    Capability::witnessed(
        "library.peer.presence.drop_ends_the_wait",
        "a presence dropped while the registration loop waits out its slow re-check does not wait the re-check out: the endpoint handle the presence held is released, so the restart a machine rebinds with succeeds inside its own budget",
    ),
    Capability::witnessed(
        "library.peer.presence.stale_confirmation_refused",
        "a confirmation from an attempt that ended is not obeyed in a claimed peer's slot: the ceremony that claimed the peer refuses it as a binding mismatch, writes no pair on its own side, and shows its person no second comparison — the sender's side is a race and is not asserted",
    ),
    Capability::witnessed(
        "library.peer.presence.confirmation_not_aged",
        "a confirmation is not aged by the machine-flight timeout: it waits in the peer's slot for as long as the person comparing takes, in either direction, and the ceremony that claimed the peer takes it when they answer, so a slow comparison does not cost the pair its flight",
    ),
    Capability::witnessed(
        "library.peer.presence.confirmation_not_held",
        "a confirmation is never held for a person who has not started: it belongs to an attempt already under way, so a machine with no ceremony for its sender drops it, and a ceremony that later claims that peer is not handed it",
    ),
    Capability::witnessed(
        "library.peer.presence.reader_not_stalled",
        "a frame the reader refuses costs it nothing: the beacon relays what a stranger hands it without checking the signature, and the reader takes such a frame and is ready for the next one, so a legitimate flight still arrives inside the machine-flight wait",
    ),
    Capability::witnessed(
        "library.peer.presence.concurrent_waiters",
        "one installed session releases every request that was waiting for one: two requests parked with no session both answer the beacon's own answer, so the second is not left waiting for the next refresh — its own request bound would have run out first, and it would have answered that no session could be had",
    ),
    Capability::witnessed(
        "library.peer.presence.every_waiter_woken",
        "a flight from a peer wakes every handle waiting on that peer, not only the last one to file a waker: two handles on one peer, each polled once with a waker of its own, are both woken by one flight, so a second ceremony on the same peer is not left sleeping until its own deadline",
    ),
    // The message layer: the queue a sender keeps, the offer it makes, the answers a
    // receiver gives, and the rights around both.
    Capability::witnessed(
        "library.peer.messages.compose",
        "a message is durable in the sender's queue before any connection, with an identifier unique for that sender, a count within the pair and the composed moment",
    ),
    Capability::witnessed(
        "library.peer.messages.body_stored_as_written",
        "a body is stored and handed over exactly as composed, never escaped or rendered",
    ),
    Capability::witnessed(
        "library.peer.messages.queue_bounded",
        "a pair's queue is bounded and a full queue is refused rather than dropping an older message",
    ),
    Capability::witnessed(
        "library.peer.messages.too_large",
        "a queue that would grow past its file cap is refused and left exactly as it was, so nothing is truncated",
    ),
    Capability::witnessed(
        "library.peer.messages.body_bounded",
        "a body of exactly the cap is queued and one byte more is refused before anything is written",
    ),
    Capability::witnessed(
        "library.peer.messages.composed_moment",
        "the machine stamps a message's composed moment from its own clock, and the queue orders by count and measures retention from that same moment",
    ),
    Capability::witnessed(
        "library.peer.messages.closed_pair",
        "a message for a pair closed by three failed comparisons is refused before it is written, and a withdrawn trust is still answered as withdrawn",
    ),
    Capability::witnessed(
        "library.peer.messages.queue_survives_restart",
        "a sender's queue survives its restart",
    ),
    Capability::witnessed(
        "library.peer.messages.retention",
        "a message untaken after 72 hours is dropped at the layer and the drop is recorded",
    ),
    Capability::witnessed(
        "library.peer.messages.trust_withdrawn",
        "withdrawing trust drops that pair's queue and records it",
    ),
    Capability::witnessed(
        "library.peer.messages.withdrawn_not_waiting",
        "a pair whose trust was withdrawn refuses an offered message at the authenticate step and records the refusal, rather than being deferred as a pair nothing has named yet",
    ),
    Capability::witnessed(
        "library.peer.messages.taken_once",
        "the same envelope offered three times reaches the receiver's caller once",
    ),
    Capability::witnessed(
        "library.peer.messages.dedup_survives_restart",
        "the receiver's memory of taken identifiers survives its restart",
    ),
    Capability::witnessed(
        "library.peer.messages.taken_retention",
        "a taken identifier is remembered for a week and then forgotten: a retry inside it is answered `already taken`, one after it is delivered again, and a fresh identifier under a count already used is delivered with the rewind declared — a sender whose queue was lost is never wedged for the pair's life",
    ),
    Capability::witnessed(
        "library.peer.messages.receipt",
        "a message the far side takes leaves a receipt — its identifier and the moment this machine recorded the take — written in the same publish that removes the message from the queue, and the log gains nothing; a message the far side refused, one dropped at the end of its life and one never answered leave none",
    ),
    Capability::witnessed(
        "library.peer.messages.unreadable_answer_no_receipt",
        "an answer this build cannot read drops the message and records the refusal, and leaves no receipt: nothing took it",
    ),
    Capability::witnessed(
        "library.peer.messages.receipt_gone_message",
        "a take answer for a message the queue no longer holds — one another writer dropped while the offer was in flight — writes no receipt: the receipt belongs to the removal",
    ),
    Capability::witnessed(
        "library.peer.messages.receipt_survives_restart",
        "a receipt is the queue file's, not the layer's: a layer restarted over the same root reads the same receipts",
    ),
    Capability::witnessed(
        "library.peer.messages.receipt_idempotent",
        "an identifier that already has a receipt keeps it: a repeated already-taken answer, however much later, changes neither the list nor the moment",
    ),
    Capability::witnessed(
        "library.peer.messages.receipt_bounded",
        "receipts are bounded by the newest 2048 and by the taken identifiers' seven days, oldest first, and a withdrawn peer's are bounded too; the worst case this build writes fits the file's cap, and a publish with no room sheds the oldest receipts rather than refuse the message",
    ),
    Capability::witnessed(
        "library.peer.messages.receipt_read",
        "the receipts are read by peer from the public surface, newest last, empty for a peer with no queue, the queue's own refusal for a file that is not one, and readable for a withdrawn peer with no running service",
    ),
    Capability::witnessed(
        "library.peer.messages.delivery_declined",
        "a caller that cannot store is handed the message again and nothing is recorded as taken until it says it kept it",
    ),
    Capability::witnessed(
        "library.peer.messages.rewind",
        "a count that does not move forward is declared as a rewind and its message is delivered: only a remembered identifier suppresses a message, and a drop is never written for one that reached a caller",
    ),
    Capability::witnessed(
        "library.peer.messages.offered_when_connected",
        "a message composed while the peer was away arrives when it returns",
    ),
    Capability::witnessed(
        "library.peer.messages.waiting_for_pair",
        "a pair with neither this machine's binding nor the far side's claim is not spoken to, and the queue says so; a message composed while no claim ever arrives waits there and expires with the sender's own drop entry",
    ),
    Capability::witnessed(
        "library.peer.messages.order",
        "messages from one machine arrive in the order of the sender's count, and two peers' orders are independent",
    ),
    Capability::witnessed(
        "library.peer.messages.gap",
        "a count that jumps forward is declared as the number of missing messages instead of being renumbered or silently continued",
    ),
    Capability::witnessed(
        "library.peer.messages.authorship",
        "the sender is the transport's attested peer; a body's claim about its author is text",
    ),
    Capability::witnessed(
        "library.peer.messages.write_is_inbound_only",
        "a \"write to me\" row is an inbound grant and never a permission to send: a machine whose own row a person withdrew still reports `Ready` and still offers, and the peer takes the message under its own live row",
    ),
    Capability::witnessed(
        "library.peer.messages.floor",
        "the machine's own floor can refuse a message a right gives, and the host's words stay on the receiver while the right stays live",
    ),
    Capability::witnessed(
        "library.peer.messages.no_delivery_sink",
        "a machine with a binding and no delivery sink issues no default for the pair, because a machine with nowhere to put a message issues nothing and spends nothing, so a message to it is refused as `Refusal::NotSupplied` — this machine's own inability, asked before the row's standing — and the far side drops it once and records the refusal while the receiver records it once",
    ),
    Capability::witnessed(
        "library.peer.messages.sinkless_can_send",
        "a machine with no delivery sink still sends: taking is what the supply governs, so a message it composes is offered and taken by a peer that has one, while the message the peer sends it is refused at use as `Refusal::NotSupplied`",
    ),
    Capability::witnessed(
        "library.peer.messages.no_delivery_sink_across_retention",
        "a message a sinkless machine refused is never offered again: across the whole retention window, with a reconnect, the sender records one drop and the receiver one refusal, the queue stays empty and the sender's sweep expires nothing — witnessed on a machine that hosts no assistant, where the far side's claim names the pair",
    ),
    Capability::witnessed(
        "library.peer.messages.refusal_is_final",
        "a refusal is recorded, the message is dropped at the sender, and the queue moves on",
    ),
    Capability::witnessed(
        "library.peer.messages.peer_cannot_fill_the_log",
        "a peer's refusal is written into the receiver's log as that peer's own act, beside the person's acts already there: the message is still answered and still dropped at the sender, nothing reaches the receiver's caller, and a person's withdrawal is neither removed nor counted as given way",
    ),
    Capability::witnessed(
        "library.peer.messages.unreadable_answered",
        "a frame the receiver cannot read — bytes that are not a message, or a frame longer than any message this build writes — is answered `unreadable`, so the sender drops it instead of keeping it for the retention",
    ),
    Capability::witnessed(
        "library.peer.messages.held_queue",
        "another writer holding a queue is not a fault: the service keeps the message, waits a round, and the message leaves when the writer lets go, delivered once; a refusal repeated while the queue is held is written once a second, not once an offer",
    ),
    Capability::witnessed(
        "library.peer.messages.delivery_panic",
        "a caller whose delivery panics ends the service with that bug named, and the message stays queued, rather than the pair going silent",
    ),
    Capability::witnessed(
        "library.peer.messages.answer_write_bounded",
        "writing an answer back is bounded like every other wait this crate makes: a peer whose stream window will not take it costs one budget and an ended stream, and the receiving task takes the next offer instead of parking the pair for the connection's life",
    ),
    Capability::witnessed(
        "library.peer.messages.taken_is_not_a_drop",
        "a message the receiver took is never recorded as a drop: offered again — after a removal another writer held, or from a restored queue — it is answered `already taken`, the sender drops its copy, and the log gains nothing",
    ),
    Capability::witnessed(
        "library.peer.messages.busy",
        "a queue another writer holds — the second process a self-update leaves on one root — answers `busy` and the same call is worth making again, rather than waiting unboundedly",
    ),
    Capability::witnessed(
        "library.peer.messages.service_sweeps",
        "a running service sweeps its own peer, so a retention and a trust withdrawn while it runs drop that queue and record it without the caller sweeping by hand",
    ),
    Capability::witnessed(
        "library.peer.messages.unanswered_offer",
        "an offer nobody answers costs one round a second, so a peer that resets each offer stream cannot make the sender spin through its queue files",
    ),
    Capability::witnessed(
        "library.peer.messages.reconnect",
        "after the pair's connection is replaced — a reconnection, a tie-break — the pair still receives: the layer attaches a receiving task to the new connection. A case cannot force a dropped connection's address to be handed out again, so the rule that tells the two apart is not mutation-checked; the behaviour is",
    ),
    Capability::witnessed(
        "library.peer.messages.throttle",
        "a flood is throttled, the sender is told, and a throttle is not a refusal",
    ),
    Capability::witnessed(
        "library.peer.messages.retry_after_bounded",
        "a throttle a peer names is read as between `MIN_THROTTLE_WAIT` and one `MESSAGE_WINDOW`: a delay of nothing is a second, and one past the window is the window",
    ),
    Capability::witnessed(
        "library.peer.messages.not_on_the_beacon",
        "the beacon carries no message",
    ),
    Capability::witnessed(
        "library.peer.messages.queued_causes_dial",
        "a message waiting to be delivered causes a dial with no keeper and no caller dialling, and the ask keeps the episode rather than starting a fresh one: the queue's poll does not become a dial per second, the gaps between the dials it causes do not shrink and grow as the failures accumulate, and a peer that keeps dropping a connection while the message waits is still bounded by the episode's cap",
    ),
    Capability::witnessed(
        "library.peer.messages.queued_capped_by_the_episode",
        "a message standing in the queue does not let a peer that accepts every connection and drops it escape the episode's bound: with the queue the only thing dialling, the peer's accept-and-drop costs it the episode's stated dials and no more, and the peer really took each of them",
    ),
    Capability::witnessed(
        "library.peer.messages.already_taken_is_traffic",
        "an `already taken` answer counts as the pair having carried traffic: by the peer's own account the message reached it, so the connection that carried that answer is a used connection and not a dial that carried nothing",
    ),
    Capability::witnessed(
        "library.peer.messages.offering_is_not_traffic",
        "offering a message does not count as the pair's traffic for the keeper, so a connection closed with an offer still unanswered is one dial of the pair's recovery — counted, with the connection that carried nothing as its cause — and not a pair that was used",
    ),
    Capability::witnessed(
        "library.peer.messages.body_cannot_reach_a_capability",
        "the message layer names no capability, so no body can select one or reach a grant",
    ),
    Capability::witnessed(
        "library.peer.messages.format",
        "a message queue of another version is refused naming the file and both versions, and so is one carrying a field this build does not write — at the queue's own level and nested inside a queued message, a taken identifier and a receipt — and the file is never rewritten; a queue missing a field this build always writes and one carrying a scalar field twice, at the queue's own level or inside a queued message, are refused the same way; a queue this build cannot read is a person's to clear or repair, whichever fault it is, as a record's is",
    ),
    Capability::witnessed(
        "library.peer.messages.malformed",
        "a file that is not a message file, one missing a required field, or one carrying a scalar field twice is refused, not believed",
    ),
    // The action layer: the identifier the caller names, the at-most-once memory, the answer
    // that never guesses, the right, and the one connection it shares with messages.
    Capability::witnessed(
        "library.peer.actions.identifier_from_caller",
        "the crate never mints an operation's identifier: the caller names it, a repeat under it is answered already executed, and a new identifier is a new operation that runs",
    ),
    Capability::witnessed(
        "library.peer.actions.identifier_is_one_operation",
        "an identifier belongs to one operation: the same identifier with a different body is answered already executed, and the second body never reaches the machine's own code",
    ),
    Capability::witnessed(
        "library.peer.actions.at_most_once",
        "the same operation offered three times is executed once, and the two repeats are answered already executed without a result",
    ),
    Capability::witnessed(
        "library.peer.actions.memory_survives_restart",
        "the receiving machine's journal of executed identifiers survives its restart",
    ),
    Capability::witnessed(
        "library.peer.actions.memory_retention",
        "an executed identifier is remembered for a week and then forgotten: a repeat after the week runs again, which is the honest cost of remembering",
    ),
    Capability::witnessed(
        "library.peer.actions.unknown_mark",
        "an action whose result never came back is marked unknown, and the mark is durable and read back by the caller",
    ),
    Capability::witnessed(
        "library.peer.actions.unknown_survives_restart",
        "the unknown mark survives the sender's restart, so the one trace that something may have run is not lost",
    ),
    Capability::witnessed(
        "library.peer.actions.never_retried",
        "the same identifier is never offered again after its outcome is unknown: a repeat is a person's new operation with a new identifier",
    ),
    Capability::witnessed(
        "library.peer.actions.trust_withdrawal_clears",
        "a person's trust withdrawal clears that peer's executed identifiers and unknown marks, which is the way out of a full journal; the record keeps the withdrawal's moment, so the clearing works even when the peer's service is stopped for the whole withdrawal, and the same identifier runs again once the trust is back",
    ),
    Capability::witnessed(
        "library.peer.actions.in_flight_repeat",
        "a repeat that arrives while the first execution is still running is answered already executed and is not run",
    ),
    Capability::witnessed(
        "library.peer.actions.memory_full",
        "a full journal refuses a new action rather than forgetting an old identifier, and an identifier already there is still answered already executed",
    ),
    Capability::witnessed(
        "library.peer.actions.expired_cleared_first",
        "expired identifiers are cleared before the journal is called full, so a week-old memory does not refuse a new action",
    ),
    Capability::witnessed(
        "library.peer.actions.result_bounded",
        "a result too large to carry is answered as ran-but-not-carried, never truncated, and the identifier stays remembered; a result of exactly the cap is carried whole",
    ),
    Capability::witnessed(
        "library.peer.actions.body_stored_as_written",
        "a body is handed to the machine's own code exactly as composed, never escaped or rendered",
    ),
    Capability::witnessed(
        "library.peer.actions.body_bounded",
        "a body of exactly the cap is carried and one byte more is refused before anything is sent",
    ),
    Capability::witnessed(
        "library.peer.actions.format",
        "an action memory of another version is refused naming the file and both versions, and so is one carrying a field this build does not write — at the top of the file and nested inside an executed identifier — and one whose executed identifier carries a scalar field twice; the file is never rewritten and no action runs over it; a memory this build cannot read is a person's to clear, whichever fault it is, and the refusal says what deleting it costs — the operation identifiers it remembered go with it, so a caller repeating one of them would run a second time",
    ),
    Capability::witnessed(
        "library.peer.actions.malformed",
        "a file that is not an action memory, one past its byte cap, or one carrying a scalar field inside an entry twice is refused, not believed",
    ),
    Capability::witnessed(
        "library.peer.actions.right",
        "an action is decided by the pair's work-on-me right and the host's floor, in the order a decision takes, and a refusal names the step that refused it",
    ),
    Capability::witnessed(
        "library.peer.actions.refusal_not_remembered",
        "a refused action is not remembered: the same identifier runs once the right is given",
    ),
    Capability::witnessed(
        "library.peer.actions.declined",
        "an action the receiving machine's own code declines is answered as not run and is not remembered, and the decline is answered before a memory that cannot release the identifier ends the service, so it never becomes an unknown",
    ),
    Capability::witnessed(
        "library.peer.actions.not_ready",
        "a pair nothing has named — neither this machine's binding nor the far side's claim — is answered as not ready, which is neither a refusal nor an execution, and the same identifier runs once the pair has a name",
    ),
    Capability::witnessed(
        "library.peer.actions.closed_pair",
        "a pair closed by three failed comparisons is refused before the dial",
    ),
    Capability::witnessed(
        "library.peer.actions.body_cannot_reach_a_capability",
        "nothing in an action body chooses a right: a body that looks like a grant runs under the fixed work-on-me right and changes nothing",
    ),
    Capability::witnessed(
        "library.peer.actions.source_has_no_capability",
        "the summary scan proves the action layer's sources name no `Capability` value and ask no question of their own, so no path leads from a body to a right; the capability the layer records is the one the decision returned, and the case pins the checker's controls",
    ),
    Capability::witnessed(
        "library.peer.actions.kind_closed",
        "an action of a kind this build does not know is answered unsupported rather than run as a command, even when it carries a tool's name field; the kinds it does know are a command and a named tool call; the right is settled before the kind, so a peer without it is refused at the right whatever kind it names",
    ),
    Capability::witnessed(
        "library.peer.actions.one_budget",
        "one request has one total ACTION_BUDGET: a dial that spends its connect bound leaves the answer only the rest, so the request resolves at the budget's end rather than after another full one",
    ),
    Capability::witnessed(
        "library.peer.actions.connect_failure",
        "an action a person asks for against a peer that is not there is answered with the pair's own failure — `Connect` naming the peer and what the dial met — rather than a bare `unprepared`, and the ask makes one dial rather than a dial a second, so the wait is the retry policy's pace",
    ),
    Capability::witnessed(
        "library.peer.actions.audit_first",
        "the execution is recorded before it runs, and an action that cannot be recorded does not run",
    ),
    Capability::witnessed(
        "library.peer.actions.audit_full_stops",
        "a log that cannot be written — its path not the log at all — stops the peer from acting visibly: the sender hears `not recorded`, the identifier is not remembered for an execution that did not run, and the service keeps serving the pair",
    ),
    Capability::witnessed(
        "library.peer.actions.audit_entry",
        "the execution entry names the peer, the pair, the right it ran under and the identifier",
    ),
    Capability::witnessed(
        "library.peer.actions.audit_no_body",
        "the audit log never carries the action's body: what the command was is the product's own record, keyed by the identifier",
    ),
    Capability::witnessed(
        "library.peer.actions.busy",
        "a second writer on the root is answered busy, nothing runs and nothing is remembered, and the same call succeeds once the writer lets go",
    ),
    Capability::witnessed(
        "library.peer.actions.sweep_busy",
        "the public sweep of the action memory answers `busy` when another writer holds it, and the same call compacts the file once the writer lets go",
    ),
    Capability::witnessed(
        "library.peer.actions.shared_connection",
        "messages and actions share the pair's connection, and each is taken for itself under a link that drops and reorders",
    ),
    Capability::witnessed(
        "library.peer.messages.shared_connection",
        "a message is never taken for an action on the shared connection",
    ),
    Capability::witnessed(
        "library.peer.inbox.dispatch",
        "one reader decides by the frame's magic which layer owns a stream, so a message is never taken for an action, an action for a message, or a listing of the catalogue for either, in either direction",
    ),
    Capability::witnessed(
        "library.peer.inbox.one_reader",
        "the summary scan proves the pair's connection is accepted in two files and no third — the binding exchange and the inbox, the only two the exemption table excuses — and that each of them has at most one `accept_bi` call site, held to at least one by the exemption test, with the exemption table and the acceptor list pinned to name the same files; the case pins both checkers' controls",
    ),
    Capability::witnessed(
        "library.peer.inbox.decision_ends_the_service",
        "a decision ends the peer runner's reading service with the layer's own refusal — a queue file this build cannot read answers the message layer's `Malformed` naming the file — and the same future is over rather than waiting a round and reading the file again",
    ),
    Capability::witnessed(
        "library.peer.actions.unreadable_answered",
        "a malformed action frame is answered unreadable rather than executed or ignored",
    ),
    Capability::witnessed(
        "library.peer.actions.throttle",
        "a peer that sends too many actions is told to slow down rather than ignored, and the crate never re-offers by itself",
    ),
    Capability::witnessed(
        "library.peer.actions.separate_window",
        "the action window is its own, so a flood of actions cannot throttle the same peer's messages",
    ),
    Capability::witnessed(
        "library.peer.actions.slow_down_not_traffic",
        "a slow-down means the receiving side took nothing, so it is not the pair's traffic and a connection that drops after one is not a link failure",
    ),
    Capability::witnessed(
        "library.peer.actions.retry_after_bounded",
        "a peer's slow-down delay is read as between `MIN_THROTTLE_WAIT` and one `ACTION_WINDOW`: a delay of zero is the floor rather than a spin, and the largest a u32 can hold is one window",
    ),
    Capability::witnessed(
        "library.peer.actions.not_on_the_beacon",
        "the beacon never carries an action and never holds one, and an action still runs with the beacon gone",
    ),
    Capability::witnessed(
        "library.peer.actions.dial_on_demand",
        "an action asked for while the pair is away waits for the dial and then runs",
    ),
    Capability::witnessed(
        "library.peer.actions.no_queue",
        "a failed dial holds nothing: there is no action queue and no store-and-forward",
    ),
    Capability::witnessed(
        "library.peer.actions.execution_bounded",
        "a slow execution is reported as unknown and its identifier stays remembered, because the action may have run",
    ),
    Capability::witnessed(
        "library.peer.actions.one_pair_at_a_time",
        "a slow execution holds its own pair and no other",
    ),
    Capability::witnessed(
        "library.peer.actions.service_reports_a_broken_memory",
        "an action memory whose bytes are not a memory ends the service with that refusal rather than being stepped over, instead of running the action as if nothing had been executed here; a memory the operating system will not read or write this instant is a fault of the moment and is retried instead",
    ),
    Capability::witnessed(
        "library.peer.actions.offering_is_not_traffic",
        "an action in flight does not count as the pair's traffic for the keeper, so a connection closed with the request still unanswered is one dial of the pair's recovery — counted, with the connection that carried nothing as its cause — and not a pair that was used",
    ),
    Capability::witnessed(
        "library.peer.actions.answered_is_traffic",
        "only an answer that means the receiving side accepted the operation — it ran, ran with a result too large to carry, or the identifier was already spent — is the pair's traffic; a refusal or a slow-down is not, so a machine holding one unanswered action is not re-dialled for ever",
    ),
    Capability::witnessed(
        "library.peer.actions.execution_panic",
        "a panicking executor ends the service with the bug named; the sender keeps the identifier's durable unknown mark and the crate never offers it again",
    ),
    Capability::witnessed(
        "library.peer.actions.execution_panic_eager",
        "an executor that panics before it returns its future ends the service with the bug named, exactly as one that panics while running does",
    ),
    Capability::witnessed(
        "library.peer.actions.identifier_hex",
        "an identifier has one lowercase-hex spelling, and `ActionId::from_hex` reads exactly that text back; uppercase, the wrong length and non-hex are refused",
    ),
    Capability::witnessed(
        "library.peer.actions.audit_fault",
        "a log the machine cannot write at all — the operating system refusing the path, not the cap's refusal — stops the action from running and answers the sender `not recorded`; the refusal is a fault of the moment, so the service goes on serving the pair rather than ending under it",
    ),
    Capability::witnessed(
        "library.peer.actions.not_sent_not_spent",
        "a request that never left the machine whole — the stream could not be opened before the budget passed, or the write did not finish — is answered `not sent`, the identifier is not marked unknown, and the same operation runs once the connection can carry a frame again",
    ),
    Capability::witnessed(
        "library.peer.actions.answer_behind_failed_write",
        "a slow-down the receiver wrote before a request's write broke is the request's answer, so a cut-short write reports the receiver's decision rather than `not sent`",
    ),
    // The tools: the catalogue a product declares, the listing a peer holding the right asks
    // for, and the named call that runs as an action.
    Capability::witnessed(
        "library.peer.tools.declared",
        "a product declares tools in the machine's configuration, and a peer holding the right that covers acting lists them by name and description in declaration order — a name exactly at the cap, an empty description and a description declared with spaces around it, which it lists without them — spending no action, no journal entry and no audit row",
    ),
    Capability::witnessed(
        "library.peer.tools.listing_is_a_read",
        "a listing is a read: it runs nothing, leaves no audit row of its own and writes no action memory for the asking pair, so a peer can see what this machine offers without acting on it",
    ),
    Capability::witnessed(
        "library.peer.tools.empty",
        "a machine that declares no tools answers an empty catalogue, not an error, so a peer holding the right sees the emptiness the product declared",
    ),
    Capability::witnessed(
        "library.peer.tools.bound",
        "a catalogue exactly at MAX_CATALOGUE_BYTES is accepted at declaration and returned whole by one listing, with its encoded length still the bound",
    ),
    Capability::witnessed(
        "library.peer.tools.not_ready",
        "a listing of a pair the receiving machine has neither bound nor received a claim for is answered not ready, which is neither a refusal nor a catalogue, and the same listing answers the catalogue once a person binds the pair and grants the right",
    ),
    Capability::witnessed(
        "library.peer.tools.dials",
        "a listing asked while the pair is away waits for the dial and then answers the catalogue, exactly as an action's request dials",
    ),
    Capability::witnessed(
        "library.peer.tools.not_reached",
        "a listing whose request or answer never completes answers not reached within LISTING_BUDGET, and nothing is held, so the catalogue comes back once the far side serves its requests",
    ),
    Capability::witnessed(
        "library.peer.tools.answer_unreadable",
        "a listing answer that arrives and is not a frame this build reads answers not reached rather than a fault, and nothing is held, so the catalogue comes back once the machine's own service answers instead",
    ),
    Capability::witnessed(
        "library.peer.tools.receiver_record",
        "a listing whose receiver cannot read its own record answers not reached rather than a refusal: a fault that may pass leaves that service retrying while the caller's budget runs out and keeps serving once the record is back, and a record whose bytes are not one this build reads ends the service with the record's own refusal — either way without an answer",
    ),
    Capability::witnessed(
        "library.peer.tools.dial_failure",
        "a listing whose dial comes back with a reason names that failure in the one Refusal vocabulary, exactly as an action's request does, and the ask costs one dial rather than a dial a second",
    ),
    Capability::witnessed(
        "library.peer.tools.record_gone",
        "a listing for a pair whose record went away under the live connection is refused at the authenticate step and writes no audit row — there is no pair to record against — and the record back answers the catalogue again",
    ),
    Capability::witnessed(
        "library.peer.tools.record_refusals",
        "a listing for a pair this machine's record refuses fails locally with the record's own refusal — a withdrawal, a closed pair or a record it cannot read — before any request leaves the machine",
    ),
    Capability::witnessed(
        "library.peer.tools.right",
        "listing and invoking are covered by the one work-on-me right, so a pair without it is refused a listing at the right step and the same listing answers the catalogue once a person grants it",
    ),
    Capability::witnessed(
        "library.peer.tools.floor",
        "the host's floor is asked freshly on every listing, with the pair and the work-on-me capability only, and its refusal is answered at the floor step",
    ),
    Capability::witnessed(
        "library.peer.tools.throttle",
        "a peer that asks for too many listings in one LISTING_WINDOW is slowed with a delay no longer than that window, and the same peer's messages are unaffected and every token of its action window is still there because the listing window is the tools layer's own",
    ),
    Capability::witnessed(
        "library.peer.tools.delay_bounded",
        "a peer's slow-down delay is read as between `MIN_THROTTLE_WAIT` and one `LISTING_WINDOW`, so a peer that names no wait cannot turn the caller's retry into a spin and one that names more than the window cannot park it past the window",
    ),
    Capability::witnessed(
        "library.peer.tools.traffic",
        "a catalogue answer counts as the pair using its connection, measured as one take, so a pair that lists is not mistaken for an idle one",
    ),
    Capability::witnessed(
        "library.peer.tools.malformed_request",
        "a listing request this build cannot read is answered nothing rather than served: the stream ends with no answer, nothing runs and nothing is recorded",
    ),
    Capability::witnessed(
        "library.peer.tools.invoke",
        "a named tool call is an action: it runs under the work-on-me right and the pair's journal, the executor is handed the tool's name beside the body under the pair the call ran for, and a body exactly at MAX_ACTION_BODY_BYTES arrives whole",
    ),
    Capability::witnessed(
        "library.peer.tools.repeat",
        "a repeated tool call under the same identifier is answered already executed and is not run again, exactly as a repeated command is",
    ),
    Capability::witnessed(
        "library.peer.tools.undeclared",
        "a name this machine does not declare is answered no-such-tool before anything runs and without spending the identifier, so the same identifier runs a declared tool afterwards",
    ),
    Capability::witnessed(
        "library.peer.tools.outcome_unknown",
        "a tool call the receiver cannot say it finished — its own code outlives EXECUTION_BUDGET — is answered unknown and marked unknown on the caller's machine, and a repeat of the identifier is answered unknown without being offered to the executor again",
    ),
    Capability::witnessed(
        "library.peer.tools.declined",
        "a declared tool the executor declines is answered not run and is not remembered, so the same identifier is offered to the executor again",
    ),
    Capability::witnessed(
        "library.peer.tools.name_exact",
        "a tool's name is matched exactly: the same letters in another case name no tool, and only the declared spelling runs",
    ),
    Capability::witnessed(
        "library.peer.tools.frame_shape",
        "a tool call of the tool kind with no name field is a frame this build cannot read and is answered unreadable rather than run",
    ),
    Capability::witnessed(
        "library.peer.tools.name_local",
        "a name that cannot name a tool — empty, past MAX_TOOL_NAME_BYTES, or holding a character a name may not — is refused on the caller's own machine before anything is sent, with a typed reason, and a tool call asked for through the command verb is refused with its own use-invoke reason",
    ),
    Capability::witnessed(
        "library.peer.tools.audit_tool",
        "the audit row for a tool call names the pair, the right, the tool and the identifier and never the body, which stays on the wire and in the executor's hands",
    ),
    Capability::witnessed(
        "library.peer.tools.refusal_recorded",
        "a refused listing is recorded as a listing refusal, naming the pair, the capability and the step, so a person can tell a peer that tried to enumerate this machine's tools from one that tried to run something",
    ),
    Capability::witnessed(
        "library.peer.tools.invoke_right",
        "a tool call under a withdrawn work-on-me right is refused at the right step and does not run, and the same identifier runs once a person grants the right",
    ),
    Capability::witnessed(
        "library.peer.tools.peer_driven",
        "a tool execution is recorded as a `tool executed` row and runs, a person's withdrawal lands beside it, and a listing the record refuses is recorded as a listing refusal rather than answered and forgotten",
    ),
    Capability::witnessed(
        "library.peer.tools.seam_declared",
        "a product declares tools through the published seam, a peer lists them by name and description in declaration order, and a listing of the other machine returns the empty catalogue it declared",
    ),
    Capability::witnessed(
        "library.peer.tools.seam_invoke",
        "a product invokes a declared tool through the published seam, the receiving machine's executor is handed the tool's name, and a repeat under the same identifier is answered already executed",
    ),
    Capability::witnessed(
        "library.peer.tools.bad_catalogue",
        "a catalogue that breaks a declaration rule fails Machine::open with a reason naming the entries at fault, before the root's key is minted or anything else is written or bound",
    ),
    Capability::witnessed(
        "library.peer.tools.seam_not_paired",
        "a listing for a peer this machine never paired fails locally with the one Refusal vocabulary before any request leaves the machine, so nothing is dialled and no runner appears for it",
    ),
    Capability::unproducible(
        "library.peer.connect.real_network",
        "a direct path over a real network, punched where the networks translate: two machines behind ordinary home routers reach each other by dialling the address the beacon observed for the other while each sends its own candidate list inside the signed payload the beacon relays, the completed authenticated handshake being the connectivity check — no tunnel in the path when the punch works, and the beacon's tunnel only as the fallback when it does not",
        "the suite opens no socket and starts no process, so no real path exists here; the simulated link proves the topology, the translation model and the order the dials go in, not what a real router does, and the classes that do not connect are refused by construction rather than observed",
        "on two hosts behind different home routers, start a beacon from this repository on one of them and run the client on each with its own `--root`, `--receive`, `--send`, `--assistant` (the same label on both machines) and `--listen` (that machine's own address and port), pointed at the beacon with `--beacon` and `--pin`; pair the two machines by comparing the six symbols, and read the block each client prints: the pair comes up with `route direct` where the punch works and `route via the beacon` where it cannot. To force the carried route, block what each client sends from its peer port to everything but the beacon's port — by port, not by host, as the two-host check's step 8 spells it — and type `reconnect` on either client: the block settles on `route via the beacon`, with messages still delivered over it (it is reprinted only when it changes, so a `route none` or `dialling` line may or may not be seen on the way). Stop the beacon with SIGTERM and start it again: each registration returns and the pair is carried again with no person and no restart. Lift the block and type `reconnect` again: a carried connection is not converted into a direct one while it lives, so ending it is what lets the next dial punch through — where the punch works on this topology the block then reads `route direct`, and where it cannot the pair comes back carried, which is not a failure. The record learns an address from a completed direct handshake and none from a carried connection — a rule the library keeps and the block does not print — and nothing the beacon prints says which route a pair took: its output is its identity, its listening address, its memory and share, the count of connections it serves, and its stop",
    ),
    Capability::unproducible(
        "library.peer.record.crash_mid_publish",
        "a crash between writing a record beside its path and publishing it leaves the previous record in place, never a partial one",
        "the suite starts no process, so it cannot kill one at the instant between the write and the rename; every publish is flushed before the rename, so what a crash can still lose is the directory entry, not the file's contents",
        "in a scratch root, run a process that rewrites one peer record in a loop and kill it with SIGKILL at a random instant; reopen the store — the record is the previous one or the new one, never a partial file, and a leftover `.peer.` temporary file is ignored because it is not a `*.record`",
    ),
    Capability::unproducible(
        "library.peer.record.windows_dacl",
        "a peer record or the `peers/` directory reachable by an account other than the product's, SYSTEM and Administrators is refused loudly on Windows",
        "no case builds the access-list state the Windows reader refuses: granting a second account read access needs an elevated prompt and a second account, and the suite spawns no process and holds one account; the rule is type-checked for both Windows targets and witnessed as data (`library.identity.access.dacl_rule`), and the first run on Windows is the operator's. The first open on an empty root is not a refusal: the store gives the `peers/` directory it creates the explicit three-account list, with inheritance switched off, before it reads it",
        "in a scratch root on Windows, open the store once on an empty root — it creates `peers/`, and `icacls \"%peers%\"` shows the owner, SYSTEM and Administrators with no `(I)` entries — then run `icacls` to grant a second account read access to one `*.record` file and reopen the store: the refusal names the file and the account; repeat on the `peers/` directory itself, which the store checks on every open; `icacls \"%record%\" /inheritance:r /grant:r \"%USERNAME%\":F` restores it and the same store opens",
    ),
    Capability::unproducible(
        "library.peer.audit.crash_mid_append",
        "a crash between appending an entry and the act it describes leaves the entry on file and never an act nobody recorded, and a half-written entry is cut back on the next open",
        "the suite starts no process, so it cannot kill one between the append's flush and the record's write; the order is what the case can prove — the entry is flushed before the record changes — and what a crash can still leave is a recorded act that did not happen",
        "in a scratch root, run a process that grants and withdraws one right in a loop and kill it with SIGKILL at a random instant; reopen the log — every complete entry is there, at most the last is cut back, and every grant on file has either the right it names or a later refusal of it",
    ),
    Capability::unproducible(
        "library.peer.audit.windows_dacl",
        "an audit log reachable by an account other than the product's, SYSTEM and Administrators is refused loudly on Windows",
        "no case builds the access-list state the Windows reader refuses: granting a second account read access needs an elevated prompt and a second account, and the suite spawns no process and holds one account; the rule is type-checked for both Windows targets and witnessed as data (`library.identity.access.dacl_rule`)",
        "in a scratch root on Windows, open the log once on an empty root — it creates `audit.log`, and `icacls \"%audit%\"` shows the owner, SYSTEM and Administrators with no `(I)` entries — then run `icacls` to grant a second account read access and reopen: the refusal names the file and the account; `icacls \"%audit%\" /inheritance:r /grant:r \"%USERNAME%\":F` restores it and the same log opens",
    ),
    // The harness: machines, the link, the clock, the beacon rig, the raw
    // client, the connect helper and the checks themselves.
    Capability::witnessed(
        "harness.inventory.procedures_are_runnable",
        "every recorded procedure fills in no `<placeholder>`, quotes no repair that ends in `it`, and one that changes a key file says its root is a scratch one — judged on every host, including the procedures whose capability this host witnesses, and carried by the entry it belongs to, so a procedure cannot name a capability the inventory does not hold",
    ),
    Capability::witnessed(
        "harness.check.inventory_two_way",
        "the inventory check reports an empty inventory, a duplicate entry or case, an entry with no witness, a witness with no entry, an entry unproducible without a reason, one without a procedure, one whose procedure has an unfilled placeholder, one whose procedure changes a key file without saying its root is a scratch one, one whose procedure quotes a repair ending in `it`, and a case for an unproducible entry",
    ),
    Capability::witnessed(
        "harness.check.case_bound",
        "the case runner passes a case that holds, reports a case that fails and a case that panics with its message, abandons a case that waits on something no clock will wake at the bound it was given, naming the case, and asks each entry once, in table order",
    ),
    Capability::witnessed(
        "harness.check.case_budget",
        "a case that costs more than the budget the run was given is named once, whatever the number of claims it speaks for, and a run given no budget names none",
    ),
    Capability::witnessed(
        "harness.check.abandoned_limit",
        "a run that has abandoned its limit of cases stops asking instead of paying the bound for every case left, and its report counts the cases it asked rather than the cases it was handed",
    ),
    Capability::witnessed(
        "harness.check.invariant_two_way",
        "the invariant check reports an empty scan, an empty list, an uncaught control, a duplicate id, an out-of-scope invariant and a violated invariant",
    ),
    Capability::witnessed(
        "harness.machine.disjoint_roots_and_identities",
        "two machines in one process have distinct roots, distinct identities and distinct addresses",
    ),
    Capability::witnessed(
        "harness.machine.root_isolation",
        "another machine's root is refused by the storage capability, and a name that tries to leave a root is refused too",
    ),
    Capability::witnessed(
        "harness.machine.independent_disposal",
        "a machine is created and disposed of on its own: dropping one leaves the other working",
    ),
    Capability::witnessed(
        "harness.machine.dead_root_refused",
        "a machine whose simulation is gone refuses to write or read instead of quietly recreating its root",
    ),
    Capability::witnessed(
        "harness.pair.mediator",
        "the rig's mediator is a party with its own key, its own address and its own registration at the beacon — checked by the interposition case — so the two transcripts it sits between genuinely differ",
    ),
    Capability::witnessed(
        "harness.machine.restart",
        "a machine restarts over its own root: the identity and the record survive, the address is new, and the transport has let go of the old socket before the new one is attached",
    ),
    Capability::witnessed(
        "harness.machine.no_path_on_handle",
        "the file holding the machine handle names no filesystem path type",
    ),
    Capability::witnessed(
        "harness.link.address_exclusivity",
        "no two live sockets can share an address: attaching or rebinding onto a taken one is refused and leaves both where they were",
    ),
    Capability::witnessed(
        "harness.link.scripted_faults",
        "drop, delay, reorder, duplicate and reroute are applied from a script and each is recorded in the trace; a dropped datagram releases nothing held, and the next datagram that is sent does",
    ),
    Capability::witnessed(
        "harness.link.seeded_reproducibility",
        "the same seed over the same traffic produces the same trace, and a recorded trace replays to itself",
    ),
    Capability::witnessed(
        "harness.link.address_change",
        "a machine's apparent address can change mid-run, and later datagrams and connections use the new one",
    ),
    Capability::witnessed(
        "harness.clock.monotonic",
        "the clock never moves backwards: a timer armed for an instant already behind it, and an explicit move to the past, both leave the reading where it was",
    ),
    Capability::witnessed(
        "harness.connect.dead_link_times_out",
        "a dial over a link that drops everything ends at a deterministic virtual instant instead of hanging",
    ),
    Capability::witnessed(
        "harness.clock.drives_transport_timers",
        "a quinn idle timeout fires only after the test advances the clock",
    ),
    Capability::unproducible(
        "harness.clock.no_wall_clock_wait",
        "no case in the suite waits on wall time to pass: the time a case observes is virtual",
        "no single case can prove an absence across the suite, and measuring elapsed wall time inside one would need the clock this harness forbids, and would be flaky besides; the absence is enforced structurally instead — in a default build the harness's tokio has no `time` feature, so a timer sleep does not compile, the runtime it builds has no timer driver, so a sleep that did compile would panic, and the single-source-of-time invariant forbids a thread sleep or a real-time wait outside `clock.rs`. The one real-time wait in the rig is the runner's bound on a case (`clock::bounded`), which no case waits on to make time pass: it is what abandons a case that waits on nothing wakable",
        "read `harness/Cargo.toml` for the absent `time` feature, and run the default suite; a change that adds the feature or a driver fails the review of that file, and a thread sleep or a real-time wait anywhere outside `harness/src/clock.rs` fails `workspace.single_source_of_time`",
    ),
    Capability::witnessed(
        "harness.beacon.in_process_server",
        "the real server runs in-process over the simulated link: it answers while running and serves no request once stopped",
    ),
    Capability::witnessed(
        "server.config",
        "the command line is read into a listening address and a key directory, `--help` is its own outcome, and an unknown or incomplete argument is refused with the usage",
    ),
    Capability::witnessed(
        "server.connection_cap",
        "a server at its connection limit refuses a further connection instead of accepting it, and the refusal is the beacon being full rather than a silence",
    ),
    Capability::witnessed(
        "server.capacity",
        "the beacon's capacity is a quarter of the memory it is told the machine has, at one connection's charge, capped by the fixed ceiling — a machine with enough memory still serves every connection the ceiling allows, a half-gigabyte host serves 62 — and a share that cannot hold one connection is no capacity at all, while an explicit limit caps the derived figure rather than replacing it",
    ),
    Capability::witnessed(
        "server.memory_capacity",
        "a beacon told the machine has little memory admits the connections its share allows, refuses the next as full, and keeps both connections it already serves answering — nothing admitted is dropped to make room",
    ),
    Capability::witnessed(
        "server.full_is_a_fact",
        "a machine turned away by a full beacon reads `Registration::Full`, never `Unreachable`, keeps the place of the machine already admitted, and registers as soon as a place comes free on the pacing it already had",
    ),
    Capability::witnessed(
        "harness.sim.no_shared_state",
        "two simulations in one process share no clock, no link and no storage",
    ),
    Capability::witnessed(
        "harness.invariant.ambient_forms",
        "the ambient-configuration scanner catches every way the process environment can be read, and leaves look-alikes alone",
    ),
    Capability::witnessed(
        "harness.invariant.global_state_forms",
        "the process-global-state scanner catches a `static` under every visibility, attribute and keyword form, and leaves look-alikes alone",
    ),
    Capability::witnessed(
        "harness.invariant.transfer_permission",
        "the claim that the transfer layer names no capability, asks no question of its own, and that the module deciding a transfer reads no meaning into a name can fail: its own control is flagged, the snippets of the layer's one decision and of a name carried and compared are left alone, and every source under its scope is clean",
    ),
    Capability::witnessed(
        "harness.invariant.transfer_name",
        "the claim that the module deciding a transfer never turns a name into a path and never touches a file, and that the one file keeping received files proves a name is one path component before it builds a path, can fail: its own control is flagged, a snippet that only reads a name is left alone, and every source under its scope is clean",
    ),
    Capability::witnessed(
        "harness.clock.deadline_order",
        "each deadline fires at its own virtual instant, even when a callback queues another for the instant just visited",
    ),
    Capability::witnessed(
        "harness.clock.poll_budget",
        "a case that never parks is stopped by the poll budget and reported, instead of hanging the suite",
    ),
    Capability::witnessed(
        "harness.clock.walk_is_bounded",
        "a callback that keeps scheduling another deadline inside one advance stops the walk with a message instead of crawling through every instant",
    ),
    Capability::witnessed(
        "harness.clock.drive_bounds_await",
        "an await that never resolves is bounded by a virtual budget, so a case waiting on a datagram that never arrives fails instead of hanging",
    ),
    Capability::witnessed(
        "harness.connect.concurrent_dialers",
        "two machines dialing one machine at once each receive the connection they dialed, not the other's",
    ),
    Capability::witnessed(
        "harness.connect.retry_after_abandoned",
        "a dial abandoned mid-handshake leaves nothing behind: the next dial on the same pair refuses the aborted connection and completes",
    ),
    Capability::witnessed(
        "harness.connect.retry_after_timeout",
        "a dial that timed out can be retried on the same pair at once: the retry is a working connection, and the server keeps at most one filed connection per dialer",
    ),
    Capability::witnessed(
        "harness.connect.custom_endpoint",
        "an endpoint the caller built serves one dial: a closed endpoint is reported as closed instead of timing out",
    ),
    Capability::witnessed(
        "harness.link.oversized_datagram_dropped",
        "a datagram larger than the receiver's buffer is dropped rather than delivered truncated",
    ),
    // The key file: one identity per root, created once, readable only by the
    // accounts the rule allows, and never replaced.
    Capability::witnessed(
        "library.identity.key_file.one_identity_per_root",
        "one root is one identity: two loads agree, a copy of the root gives the same identity back, and deleting the root is the only deliberate way to become a new machine",
    ),
    Capability::witnessed(
        "library.identity.key_file.root_owner_wording",
        ROOT_OWNER_WORDING_CLAIM,
    ),
    Capability::witnessed(
        "library.identity.key_file.refused_machine_leaves_nothing",
        "a machine refused for its limits or its transport is refused before anything is created, so its root holds no `identity.key`, no `audit.log`, no `peers/`, no `messages/` and no `actions/` — and the same root opens a machine once the configuration is one a machine can run with",
    ),
    Capability::witnessed(
        "library.peer.record.limits_refused",
        "a limit no machine can run with is refused with the typed error naming the fact: a failure limit of zero, which would close every pair from its first read, and an attempt lifetime under the second a comparison needs",
    ),
    Capability::witnessed(
        "library.identity.key_file.created_once",
        "two creators racing on one root end with one identity, the key is published atomically so no reader ever observes a partial file, and the root is left holding nothing but the key — a crash between writing and publishing can leave only a `.identity.key.*` temporary, holding the same private half under the access the key file was about to be given",
    ),
    Capability::witnessed(
        "library.identity.key_file.malformed",
        "a zero-length key file, a file that is not a key at all, a container with bytes after it, a container under a version this build does not read — refused as that version, not as a file that is not a key — a container cut short of its length, and the container's own bytes damaged one at a time — the seed flipped so it no longer expands to the public key beside it, and the public key flipped so it is not the one the seed makes — are each refused as malformed, a container whose public-key header no longer parses is refused as a damaged key of this build's own format, and no new key is written in their place, while the intact bytes are the same machine again",
    ),
    Capability::witnessed(
        "library.identity.access.unix_rule",
        "the unix rule refuses group and other bits on a file before ownership and accepts owner-only modes including read-only, refuses a directory another account may write in or one its owner cannot read and search, accepts a sticky directory that holds a storage root, refuses another owner as ownership, and reports the more useful of the two facts when both hold; the mode refusals — a file's `chmod 600`, a directory's `chmod 700` and the holder's `chmod go-w` — the two shapes both readers refuse (a symbolic link and a non-regular file) and the storage root's unix clauses print the documented wording on every host, including a root whose access list the platform would not read, which is called unjudged and given no repair",
    ),
    Capability::witnessed(
        "library.identity.access.extended_rule",
        "the extended-access-list rule accepts a deny entry and an allow entry naming the owner, and refuses any other allow entry for a file; a directory is judged by what another account could do to it, so there an entry that grants only read is accepted and one that grants write is refused with the directory's own words; on macOS the reader that feeds the rule reads a real directory's list, so a storage root carrying a read entry is accepted and one carrying a write entry is refused, naming the root and `chmod -N`",
    ),
    Capability::witnessed(
        "library.identity.access.dacl_rule",
        "the Windows rule accepts a protected list whose entries name at most the owner, SYSTEM and Administrators, refuses an inherited list, an absent one, an allowed fourth account and an entry it cannot attribute to an account as access-list problems, refuses as a foreign owner — naming the account — any file whose owner is not the account the product runs as, and refuses a file with no owner at all without inventing one; a storage root's clauses for the account a new file belongs to and for a new file with no owner print the documented wording with no command appended",
    ),
    Capability::witnessed(
        "library.identity.one_rendering",
        "an identity has one rendering — the 64 lowercase hex characters of its 32-byte digest — which reads back to the same bytes, and `Debug` prints that same string",
    ),
    Capability::unproducible(
        "library.identity.key_file.foreign_owner",
        "on unix, a key file owned by another account is refused with that account and this one named by login name and number (the number alone when the platform has no name for it); on Windows the refusal names the owning account and the repair hands the file back to `%USERNAME%` — the account the product runs as",
        "the case needs a file owned by a second account, and the suite runs as one unprivileged account that spawns no processes; the decision itself is witnessed as data (`library.identity.access.unix_rule`), and the wording that names the two accounts is pinned in `library.identity.access.unix_account_names`. On Windows the same fact is pinned by `library.identity.access.dacl_rule` (`windows_dacl_rule_is_exact`): the refusal names the owning account, and the command hands the file to `%USERNAME%`",
        UNIX_OWNER_HOW,
    ),
    Capability::unproducible(
        "library.identity.key_file.windows_dacl",
        "on Windows a key file whose DACL is inherited, absent, names an account outside the owner, SYSTEM and Administrators, or carries an entry this reader cannot attribute to an account — or whose owner is not the account the product runs as, or is absent — is refused, and a new key file is written with a protected DACL and this process's account as owner",
        "no case produces a refusing access-list state: an inherited list, an absent list and an allowed fourth account each needs an access-list edit, a foreign owner needs another account or a privileged write, and this suite spawns no process and holds one account. Two shapes the procedure cannot show being produced — a file with no owner and an entry this reader cannot attribute — are named as unproducible beside the rule that decides them. The rule those states feed is witnessed on every host as data (`library.identity.access.dacl_rule`), and the writer and reader are exercised by the all-host key-file cases wherever the harness runs: the key file's writer sets the protected list, sets the owner and reads both back before a key byte is written. The Windows reader and writer are type-checked for both Windows targets by `windows-check`, which any host builds; the first run of this harness on Windows is the operator's, and its output is not recorded here",
        WINDOWS_DACL_HOW,
    ),
    Capability::witnessed(
        "library.tls.own_identity_refused",
        "a peer that presents this machine's own key is refused at the handshake, with a reason distinguishable from the one an untrusted peer gets",
    ),
    Capability::witnessed(
        "library.tls.pinned_value",
        "the 1334 bytes the handshake pins on each side are the peer's public key, the name the trusting policy is asked about is their SHA-256 digest, and that name reads back from the 64 characters a human is shown",
    ),
    Capability::witnessed(
        "library.tls.hybrid_only",
        "the provider every configuration is built from offers exactly one key-exchange group — the hybrid X25519MLKEM768 — so a peer that offers only classical groups has no group in common and nothing to fall back to; and a peer's key is ML-DSA-44 or nothing, because the parser admits exactly that SubjectPublicKeyInfo, so ML-DSA-44 is the one signature scheme a connection can verify",
    ),
    Capability::witnessed(
        "harness.invariant.no_key_rotation",
        "the three source-scan invariants that forbid replacing, renaming or re-minting a key are in the table; the replacement claim judges every shipped source for a renamed or copied path and a removed directory, and the identity module for single-file writes; the name claim judges every shipped source, the mint claim the whole tree; and the name the crate writes is the name the scan looks for",
    ),
    Capability::witnessed(
        "library.peer.transfer.arrives",
        "a whole file offered over the pair's connection arrives at the receiving machine's sink byte for byte, its SHA-256 matching the one the sender offered, and the sender's transfer ends `Finished`",
    ),
    Capability::witnessed(
        "library.peer.transfer.not_a_message",
        "a completed transfer leaves the receiving machine's message queue and delivery sink untouched and takes no part of the message window, so a message composed afterwards still arrives, and the sending machine never queued the file",
    ),
    Capability::witnessed(
        "library.peer.transfer.no_transfer_layer",
        "a machine with no transfer layer in its inbox answers an offer with the message layer's `unreadable`, and with `throttled` once its message window is used up, so the sender ends `not understood`, never refused at a step and never a store failure",
    ),
    Capability::witnessed(
        "library.peer.transfer.resume",
        "a transfer whose connection goes away waits for the pair, resumes from the offset the receiver states, and lands byte-exact with one write a chunk and nothing re-sent; an outage longer than `TRANSFER_STALL` is still a wait, because the stall bound is measured afresh on a live connection",
    ),
    Capability::witnessed(
        "library.peer.transfer.wait_anchor",
        "a transfer that has been moving bytes for longer than `TRANSFER_WAIT` still waits in full when its connection goes away there, is still waiting after a further `TRANSFER_STALL` with the pair gone, and then resumes and lands whole",
    ),
    Capability::witnessed(
        "library.peer.transfer.wait_ends",
        "a transfer that waits longer than `TRANSFER_WAIT` for a pair that never comes back is reported by the receiving machine as `no pair` rather than as waiting, and the sending machine's handle ends the same way",
    ),
    Capability::witnessed(
        "library.peer.transfer.cadence_ends",
        "a transfer that has waited `TRANSFER_WAIT` for its pair is ended by the machine runner's own cadence, with no product call at all: its sink is told `unfinished` and the transfer is not told to it earlier, while nothing here asks the receiving machine for its view or stops the transfer",
    ),
    Capability::witnessed(
        "library.peer.transfer.record_unreadable",
        "a sending machine whose own record for the peer becomes unreadable mid-transfer ends the transfer `no progress` after `TRANSFER_WAIT`, never `no pair`, rather than retrying for ever and holding one of this machine's places for the peer",
    ),
    Capability::witnessed(
        "library.peer.transfer.retry_not_running",
        "a sender retrying a name the receiving machine's own earlier attempt still holds waits for it to let go, and ends on the receiving side's own failure or the stall bound, never `already running`",
    ),
    Capability::witnessed(
        "library.peer.transfer.digest_unanswerable",
        "a sink that cannot say what it assembled after every byte arrived is answered `store failed` on both sides, never `digest mismatch`",
    ),
    Capability::witnessed(
        "library.peer.transfer.unbound",
        "an offer to a pair with no binding and no claim is answered nothing — not refused at a step — and is neither stored nor authorised; each such offer spends a start, and the throttle it eventually meets is answered as a throttle with the delay the receiving machine named, not as an end; once the receiving machine decides the binding the same transfer proceeds and lands, and one that never binds ends `no pair` at the wait bound rather than as the limit its offers spent",
    ),
    Capability::witnessed(
        "library.peer.transfer.retry_gap",
        "the wait between offers a pair left unanswered starts at a second, doubles, and is capped at eight: a case reads every gap against that schedule, and an offer the pair answers without pacing the transfer puts the wait back to a second",
    ),
    Capability::witnessed(
        "library.peer.transfer.split_answer",
        "an answer frame the look at it cuts in half is kept and continued by the next look rather than read from its tail as a new frame: the sending side takes the file from a peer that writes its `resume` in two parts two seconds apart — all of it but the last byte, then the last byte — where a reader that started over would see a body byte where the answer's magic should be and end the transfer `not understood`",
    ),
    Capability::witnessed(
        "library.peer.transfer.partial_answer",
        "an answer frame the stream ends inside is a lost attempt and not a refusal: the sender asks again, and the answer it then gets is the one that counts, rather than a terminal `not understood` over a word the receiving side never finished",
    ),
    Capability::witnessed(
        "library.peer.transfer.repeated_offset",
        "a progress word counts only when the offset it states has grown: a peer that answers `resume` and then keeps stating the same offset on one open stream is abandoned one stall bound after the last real progress, exactly as a silent one is, instead of parking the transfer and one of this machine's places for the peer for ever",
    ),
    Capability::witnessed(
        "library.peer.transfer.limit_not_pair",
        "a pair that is there and answering, and whose start window is full before it ever took the transfer, is reported as the start limit it met with the delay the peer last named — never as a pair that was not there: the two readings of a throttle are told apart by whether the window it meets is one this machine's own unanswered offers filled",
    ),
    Capability::witnessed(
        "library.peer.transfer.spent_wait",
        "a connection that comes back and moves nothing gives the transfer no fresh wait budget: half the wait bound spent with the pair gone, then a live connection that answers every offer with nothing — offers that provably reached it after the pair returned — ends the transfer as `no pair` inside what is left of one wait bound rather than inside two, because waiting is a budget a transfer spends and not an episode that restarts",
    ),
    Capability::witnessed(
        "library.peer.transfer.terminal_limit",
        "a limit on running transfers is terminal and carries no delay: a frame that names a wait beside it reaches the product as `limit { which: transfers }` with nothing to wait for, because the answer ends the transfer rather than pacing it — one answer, one meaning",
    ),
    Capability::witnessed(
        "library.peer.transfer.answered_progress",
        "an offset the receiving side keeps growing in its answers to successive offers is progress and keeps the transfer alive: the stall bound runs from the last time that offset grew, so a receiver that holds the name and states a further offset every time is waited for past the bound itself, and then takes the file",
    ),
    Capability::witnessed(
        "library.peer.transfer.verdict_margin",
        "the sending side's bound is the receiver's own stall bound plus a stated margin, `TRANSFER_GRACE`, whose own doc states what that margin covers and what lies outside it, so a receiving machine that spends its whole bound before it answers is heard as the answer it gave — a `store failed` while the sending side is parked on a write, and a verdict arriving past the bound with every byte already written — instead of being timed out as `no progress` and the file offered again",
    ),
    Capability::witnessed(
        "library.peer.transfer.stop_throttle",
        "a stop during a throttle ends the transfer at once rather than when the peer's delay runs out: the throttle is the longest wait the layer has, it is slept in polls, and the stopped task gives one of this machine's places for the peer back, which two further transfers to that peer prove",
    ),
    Capability::witnessed(
        "library.peer.transfer.stop_answer",
        "a stop while the transfer waits for the answer to its offer is noticed within a poll or two rather than at the end of the thirty-second answer budget: the handle reads `stopped` at once and the place it held for the peer is back, which two further transfers to that peer prove — a task still parked in the answer wait would refuse the second of them",
    ),
    Capability::witnessed(
        "library.peer.transfer.stop_dial",
        "a stop made while this machine is dialling the pair takes effect when that dial returns: the handle reads `stopped` at once, the dial completes and the pair connects, and the place the task held for the peer is back by the time the later offers are made, which two further transfers to the same peer show",
    ),
    Capability::witnessed(
        "library.peer.transfer.stop_tail",
        "a stop reaches the tail as well as the bytes: a transfer whose every byte is written, waiting for a slow sink's verdict, ends `stopped` at its next look and gives one of this machine's places for the peer back, which two further transfers to that peer prove — a task still reading the tail would still hold it",
    ),
    Capability::witnessed(
        "library.peer.transfer.store_failed",
        "a sink that refuses the bytes is answered as the receiving side's own failure: the sender ends `store failed`, never `no progress` and never `digest mismatch`, and the sink keeps nothing",
    ),
    Capability::witnessed(
        "library.peer.transfer.ended",
        "the sink is told how a transfer it wrote into ended, exactly once: a file that arrives is `matched`, a repeat of it is answered already complete without the sink being told again, and a file whose bytes do not match the digest it was offered under is `mismatched`",
    ),
    Capability::witnessed(
        "library.peer.transfer.ended_unfinished",
        "a transfer that took bytes from the sink and ended with no verdict tells it `unfinished` exactly once, whether the receiving machine's person stopped it or the sending machine's source failed",
    ),
    Capability::witnessed(
        "library.peer.transfer.publish_failed",
        "a sink that answers `failed` to a matched transfer makes the sender end `store failed` and never `finished`, so a file the product could not put in place is not reported as delivered",
    ),
    Capability::witnessed(
        "library.peer.transfer.replaced_tells_sink",
        "a transfer that took bytes and then waited for a lost pair is told `unfinished` exactly once when a fresh offer of the same name replaces it, and not before that offer is answered `conflict`",
    ),
    Capability::witnessed(
        "library.peer.transfer.size_bound",
        "an offer larger than `MAX_TRANSFER_BYTES` is answered at the offer with the size refusal before the name, the right and the sink, so no transfer is remembered, no `transfer allowed` entry is written and the sink is handed nothing; the sending machine refuses the same size locally before writing an offer, and a file exactly at the bound is accepted",
    ),
    Capability::witnessed(
        "library.peer.transfer.directory",
        "the shipped directory sink writes a received file into the directory it was built over, under the name the sender sent and byte-exact, and leaves nothing in its unfinished place",
    ),
    Capability::witnessed(
        "library.peer.transfer.bare_name",
        "a transfer name that is not one bare file name is refused: a separator, a drive designator or the name `.` or `..` is refused as a path when the name is read, a NUL and every other control character by the label rule, and a trailing dot or space or a device name Windows reserves in any case and before any extension at the sink's first write — so the sender ends `store failed` and neither the directory nor the parent an escape would land in gains a file",
    ),
    Capability::witnessed(
        "library.peer.transfer.resume_rate",
        "a resume is the same transfer and does not spend a start, but it has a rate of its own: a peer that loops resumes is answered with a wait naming the resume rate and a delay inside the window, a fresh offer after the loop still takes a start, and a transfer that reconnects twice over a flaky link is not throttled and finishes",
    ),
    Capability::witnessed(
        "library.peer.transfer.unfinished_bound",
        "the shipped sink's unfinished place is bounded: an offer that would take it past `MAX_UNFINISHED_BYTES` is refused with `TransferFailure::Limit { which: Unfinished }` before a byte moves, nothing already kept is evicted, and a resume of a file the place already holds is not counted twice — it finishes byte-exact",
    ),
    Capability::witnessed(
        "library.peer.transfer.panicking_source",
        "a product's source that panics ends the transfer as `SourceUnreadable` rather than leaving the handle waiting for ever, and the machine's service survives: the next file arrives",
    ),
    Capability::witnessed(
        "library.peer.transfer.panicking_sink",
        "a product's sink that panics ends the transfer as `StoreFailed`, never as a completed transfer, and the machine's service survives: the next file arrives",
    ),
    Capability::witnessed(
        "library.peer.transfer.crash_left",
        "a full unfinished file a crash left under `Unfinished::Keep` is put in place by the next offer: the sink hashes what it kept, publishes it under its final name, the offer is answered already complete, and the unfinished place empties",
    ),
    Capability::witnessed(
        "library.peer.transfer.no_replace",
        "on a sink that has published nothing in this process — what a restart leaves — a name the directory already holds is reported as taken, so the offer is answered `conflict` before a byte moves, the file's bytes are unchanged, no unfinished file is made, and no `transfer allowed` entry is written",
    ),
    Capability::witnessed(
        "library.peer.transfer.already_published",
        "a repeat of a file the sink published is answered already complete while the file is still there with the length it published, and a product that deletes the file gets the next offer delivered again, byte-exact",
    ),
    Capability::witnessed(
        "library.peer.transfer.published_memory",
        "the memory of published names is bounded at `MAX_PUBLISHED_NAMES`: a name past that bound is accepted at the offer, uploaded, and refused at the end where the sink finds the file in the way, so the sender ends `store failed`, while the newest names are still remembered with their digest and length, and a sink that has published nothing refuses such a name at the offer instead",
    ),
    Capability::witnessed(
        "library.peer.transfer.mismatch_discards",
        "a file whose digest does not match the one it was offered with is discarded from the sink's unfinished place, so the sender ends `digest mismatch` and the same name offered again with the correct digest lands byte-exact",
    ),
    Capability::witnessed(
        "library.peer.transfer.two_peers",
        "two peers offering one name cannot overwrite each other: the second peer's offer of a name the first peer published is answered `conflict`, and the directory still holds the first peer's bytes",
    ),
    Capability::witnessed(
        "library.peer.transfer.publish_race",
        "a name that appears in the directory while a transfer is in the middle of the file is never replaced: the digest matches but the hard link cannot be made, so the sender ends `store failed`, the name still holds the bytes the other writer put there, and the finished file is discarded under `Remove` and kept under `Keep`",
    ),
    Capability::witnessed(
        "library.peer.floor.by_permission",
        "the host's floor is asked which permission is at stake, so a machine can allow a peer's messages while refusing its files: the message arrives, the file is refused at the floor rather than at the right, and the refusal is recorded naming the permission and the step",
    ),
    Capability::witnessed(
        "library.peer.transfer.restart",
        "the crate keeps no transfer state across a process restart on either side: a transfer interrupted by both machines restarting is gone from the transfer layer, the product's own sink still holds the bytes it took, and a fresh offer of the same name, length and digest resumes from the offset that sink states and lands byte-exact",
    ),
    Capability::witnessed(
        "library.peer.transfer.restart_keep",
        "a partial file a crash left is kept by `Unfinished::Keep`, so a sink opened over the same directory after a restart still holds it and the next offer of that name resumes from where it stopped: the file lands byte-exact, and the unfinished place is empty once it does",
    ),
    Capability::witnessed(
        "library.peer.transfer.restart_remove",
        "`Unfinished::Remove` sweeps what a crash left when the sink is built, so a sink opened over the same directory after a restart finds the unfinished place empty and the next offer of that name starts from zero and lands byte-exact",
    ),
    Capability::witnessed(
        "library.peer.transfer.stall",
        "a transfer on a live connection that moves no byte for `TRANSFER_STALL` ends `no progress`, and the receiving machine records the same cause rather than showing it as waiting for the pair",
    ),
    Capability::witnessed(
        "library.peer.transfer.no_pair",
        "a transfer whose pair never comes back within `TRANSFER_WAIT` ends `no pair`: the receiving machine is paired and trusted, and no dial reaches it, so the transfer waits its own bound and names the pair rather than a refusal",
    ),
    Capability::witnessed(
        "library.peer.transfer.answered_pair",
        "the count of offers a pair left unanswered is cleared by any answer that is not a bare limit: a pair that lost a whole start window of offers and then answered one with a name it already holds is a pair that is there, so the throttle it meets afterwards ends as the start limit it names — the delay the peer last gave — and never as `no pair`",
    ),
    Capability::witnessed(
        "library.peer.transfer.answered_then_silent",
        "a pair that answers one offer with a `running` answer at an offset that has not grown and then stops answering altogether ends as `no pair` once the wait bound is spent — the cause `TransferFailure::NoPair`'s doc names — rather than at the first offer it left unanswered",
    ),
    Capability::witnessed(
        "library.peer.transfer.first_offer",
        "an attempt that could not open a stream never left this machine, so the attempt after it is still the transfer's first offer: a `running` answer to it names a transfer another of this machine's transfers holds there and ends the sender `already running`, rather than being read as this machine's own earlier attempt and waited out until the stall bound ends it `no progress`",
    ),
    Capability::witnessed(
        "library.peer.transfer.wait_attempt",
        "the wait bound is charged the time an attempt itself spends being answered with nothing, not only the pause between attempts: an offer the peer never answers costs the transfer one answer budget a round, so the bound is reached in a handful of rounds rather than the sixty a bound charged only for the pause would need",
    ),
    Capability::witnessed(
        "library.peer.transfer.stall_attempt",
        "the stall bound measures the time an attempt itself spends being answered with nothing, not only the pause between two attempts: a pair that answers every offer with the same offset after a long delay is abandoned one stall bound after the last real progress, after a handful of offers rather than one per second of the bound",
    ),
    Capability::witnessed(
        "library.peer.transfer.already_complete",
        "an offer of a file the receiving machine already holds whole and matching is answered complete, the sender ends `finished`, the sink is not written again, and no `transfer allowed` entry is written for a transfer that moved nothing",
    ),
    Capability::witnessed(
        "library.peer.transfer.conflict",
        "a name the receiving machine already holds with a different digest is answered `conflict`, the sender ends `conflict`, and the bytes it holds are left as they were; a name it holds part of but cannot name the digest for is a conflict too, and no byte is appended",
    ),
    Capability::witnessed(
        "library.peer.transfer.running_name",
        "a second offer of a name whose first stream is still being answered is answered `running` on the wire with how many bytes the receiver has stored, the receiving machine's sink takes no write for it, the machine still holds one transfer under that name, and the first transfer finishes undisturbed",
    ),
    Capability::witnessed(
        "library.peer.transfer.digest_mismatch",
        "a file the receiving machine holds whole with one byte damaged is answered `digest mismatch`, and the sender is never told it arrived; a sink that holds every byte toward the offered digest but cannot say what it assembled is answered `store failed` instead, never `digest mismatch`",
    ),
    Capability::witnessed(
        "library.peer.transfer.offset_after_right",
        "a peer with no `PUT_FILES` right is refused at the right step, and the sink is never asked what it holds",
    ),
    Capability::witnessed(
        "library.peer.transfer.right_withdrawn",
        "a right withdrawn while a transfer runs does not stop it, and a transfer offered afterwards is refused at the right step",
    ),
    Capability::witnessed(
        "library.peer.transfer.binding_recheck",
        "a transfer whose receiving machine is moved to another assistant before the pair comes back is refused at the right step on the resume, even when the new pair holds the same capability",
    ),
    Capability::witnessed(
        "library.peer.transfer.trust_withdrawn",
        "trust withdrawn in the peer ends a running transfer `trust withdrawn`",
    ),
    Capability::witnessed(
        "library.peer.transfer.stopped",
        "a transfer the sending machine's own person stops ends `stopped` and the receiving machine reads the sending side's reset as `stopped`, and the name is free afterwards: the same file offered again is a fresh transfer that lands rather than the receiving person's stop, which they never made; one the receiving machine's person stops ends the sender `stopped by the receiver`, including while that sink is answering `not now`, where the stop is answered instead of the sink's own store failure",
    ),
    Capability::witnessed(
        "library.peer.transfer.stop_final",
        "a stop the sending machine's own product makes is final: a transfer whose transport write is parked for the stall bound ends `stopped` rather than `no progress`, the handle stays `stopped` after the task that moves the file has ended, and nothing the task writes afterwards puts it back on its feet",
    ),
    Capability::witnessed(
        "library.peer.transfer.stop_through_a_stalled_sink",
        "a receiving machine whose sink has answered `not now` past its own bound reads the stream once more before concluding anything, so a stop from the sending side reaches it as `stopped` and never as `store failed`",
    ),
    Capability::witnessed(
        "library.peer.transfer.dead_visible",
        "a receiving-side transfer whose sender never comes back is reported as `no pair` once the wait bound passes, stays visible rather than going from failed to absent, and is no longer stoppable; the one expiry that decides it sweeps every peer's entries, not only the one being asked about",
    ),
    Capability::witnessed(
        "library.peer.transfer.local_refusals",
        "a zero-length file is refused `empty` and an empty or 129-byte name is refused, all before anything is offered, so the receiving machine's sink is never asked and never written",
    ),
    Capability::witnessed(
        "library.peer.transfer.malformed_offer",
        "an offer with an empty name, one whose name is a path (a separator, a drive designator, `.`, `..` or a NUL), one of no length, one shorter than the bytes the sink already holds under that name and one whose stream ends before the body it states are each answered `malformed`, an offer of different content under a held name is answered `conflict`, nothing is appended to the sink, and a shorter file the sending machine's own layer offers under a held name ends the sender `malformed` — its own answer, never `not understood`",
    ),
    Capability::witnessed(
        "library.peer.transfer.unknown_answer",
        "a receiving side that answers an offer with a status this build does not know — 200, or 14 — or with a body carrying no status at all, leaves the sender `not understood`, never refused at a step and never a store failure",
    ),
    Capability::witnessed(
        "library.peer.transfer.no_sink",
        "a receiving machine whose transfer layer was built with no sink is refused at the layer's own floor while it holds the file permission — and that refusal is recorded, naming the permission and the step — and at the right step once that permission is withdrawn: no sink is never the same answer as no right",
    ),
    Capability::witnessed(
        "library.peer.transfer.product_without_sink",
        "a product that declares no sink, so the machine runner attaches no transfer layer, still delivers a message and runs an action, answers an offer from the peer `not understood`, and delivers the next message within the bound the message cases use and no later than the one sent before the offer, measured to one step of the message rig's wait",
    ),
    Capability::witnessed(
        "library.peer.transfer.source_unreadable",
        "a source that ends before the length it offered, and one that fails mid-file, each end the transfer `source unreadable` — the sending side's own answer, never the peer's",
    ),
    Capability::witnessed(
        "library.peer.transfer.backpressure",
        "a sink that takes nothing holds the sender still without ending the transfer or blocking the pair's messages, and the transfer finishes once the sink takes bytes again",
    ),
    Capability::witnessed(
        "library.peer.transfer.progress",
        "a transfer that keeps moving a byte inside `TRANSFER_STALL` finishes however long it takes overall, and a slow sink is progress too: the receiving side states its offset chunk by chunk while its sink stores, and the sender credits nothing else — bytes it handed to the transport and an attempt that timed out are not progress, and nothing takes progress back: an offset stated in an attempt that ended in a throttle is kept, so a later attempt restating it is not growth and clears neither bound — read in the verdict after the bytes and in the write loop while a write is parked, and a case pins each",
    ),
    Capability::witnessed(
        "library.peer.transfer.state",
        "a transfer's handle shows `waiting`, then `running`, then `finished`, and the receiving machine's `incoming` shows the same transfer while it runs",
    ),
    Capability::witnessed(
        "library.peer.transfer.not_an_action",
        "a transfer offer frame offered over the pair's connection is answered by the transfer layer and never handed to the action layer's executor",
    ),
    Capability::witnessed(
        "library.peer.transfer.round_trips",
        "a 100 MiB file arrives byte-exact within thirty round trips of a link with a constant 5 ms one-way delay — the handshake and the offer's authorisation inside the count, and nothing but the file on the connection — counted on the link's own trace with the windows aligned to the run's first delivered datagram, so an idle gap costs no round trip and a shift in the run's start does not move the count",
    ),
    Capability::witnessed(
        "library.peer.transfer.one_go",
        "a file four times the connection's window arrives in one transfer, byte-exact, in one write a chunk and with no restart, while the link keeps its trace off and still carries the file",
    ),
    Capability::witnessed(
        "library.net.buffer_bound",
        "a peer can make this machine buffer at most 32 MiB on one connection and 8 MiB on one stream, and at most 16 streams are open at once; quinn also retains at most `MAX_BUFFERED_BYTES` of this machine's own writes whatever the peer advertises — the crate's own numbers, since the transport's buffers cannot be read back",
    ),
    Capability::witnessed(
        "library.net.streams_only",
        "the pair's connection advertises no QUIC datagram and no unidirectional stream, and still carries a bidirectional one; the beacon's own endpoint is configured separately and is not changed",
    ),
    Capability::witnessed(
        "library.peer.transfer.two_running",
        "a third transfer to one peer is refused by the sending machine as `limit`, and a third offer while two are authorised and held is answered `limit` with the running-transfers limit; the receiving side counts the peer's running transfers and records the new one as one decision under one lock, so the limit holds when offers arrive together — a single-threaded rig cannot race the two, so that half is a structural guarantee and no case produces it",
    ),
    Capability::witnessed(
        "library.peer.transfer.start_limit",
        "`MAX_TRANSFER_STARTS` refused offers are each answered at the right step and each writes one refusal, and the next is answered the start limit with a wait inside `TRANSFER_START_WINDOW` and no entry: the limit is checked before the decision, and every offer that is not a resume spends a start",
    ),
    Capability::witnessed(
        "library.peer.transfer.resume_not_counted",
        "a transfer that resumes after a reconnect finishes with the start window already spent and writes no refusal, so a seventh start is what meets the start limit — and that limit is a throttle, not an end: the handle reads `throttled` with the wait the receiving machine named, no longer than its window, and the same transfer finishes once the window turns",
    ),
    Capability::witnessed(
        "library.peer.transfer.audit",
        "a transfer that is about to move bytes writes exactly one `transfer allowed` entry naming the pair, the permission, the name's bytes, the length, the digest, the issuer and the term, before the first byte moves, and a person's grant lands beside it",
    ),
    Capability::witnessed(
        "library.peer.transfer.not_recorded",
        "a full peer-driven part is not an authorisation that cannot be written — the transfer's entry makes room and the file still arrives — while a log that cannot be written is: the sender ends `not recorded` and the receiving machine's sink is never written",
    ),
    Capability::witnessed(
        "library.peer.transfer.carried",
        "a dialled connection that carried only a refused transfer offer is a dial that carried nothing and spends the pair's episode, while one that moved a byte is ordinary churn the keeper re-dials at once — including a transfer that moved a byte and then ended on its own side, and one that was still in flight when the connection went, which is the pair being used all the same",
    ),
    Capability::witnessed(
        "library.peer.transfer.causes_dial",
        "offering a file to a pair that is down makes the manager dial through the beacon, a second offer joins that episode instead of starting a fresh one, and both transfers finish once the peer is findable",
    ),
    Capability::witnessed(
        "library.peer.transfer.slow_sink",
        "a file one stream window wide offered into a sink that stores one chunk every nine polls arrives whole: the sender's writes fill the window and the write after them parks past the stall bound, the receiving machine reports its offset chunk by chunk while its sink stores, and the sender credits that offset rather than its own parked write — a slow sink slows the sender instead of dropping the file, and the receiving machine reads `finished` too",
    ),
    Capability::witnessed(
        "library.peer.transfer.stopped_waiting",
        "a receiving transfer whose connection goes away while it is in flight reads `waiting`, is stopped there, and answers every later offer under that name `stopped` until the wait bound passes, so the sender ends `stopped by the receiver` and the sink is handed no byte",
    ),
    Capability::witnessed(
        "library.peer.transfer.stop_visible",
        "a receiving transfer that waited for its pair long enough for the last moment it moved to be old is stopped there, and stays visible to the product as `stopped` for a whole `TRANSFER_WAIT` measured from the stop rather than from the last chunk",
    ),
    Capability::witnessed(
        "library.peer.transfer.resume_without_progress",
        "a receiving side that answers `resume` with nothing held and then throws every stream away moves no byte and states no offset, so the sender ends `no progress` after the stall bound instead of retrying for ever and holding one of this machine's places for the peer",
    ),
    Capability::witnessed(
        "library.peer.transfer.offset_past_the_end",
        "an answer that resumes past the file's own end is a state this crate never produces, so the sender ends `not understood` rather than trusting the offset and re-sending the file",
    ),
    Capability::witnessed(
        "library.peer.transfer.throttle_bound",
        "a start limit from the wire is clamped to `TRANSFER_THROTTLE_CAP` when it names a wait longer than that and to one second when it names none, so a peer cannot park a transfer for years or make it retry without pausing; a peer that keeps throttling for `TRANSFER_WAIT` ends the transfer with the limit it kept meeting rather than parking it for ever, unless the offset it states keeps growing — that ends the streak, because a peer throttling while it takes bytes is pacing a transfer that is moving, and a case of its own shows such a peer finishing instead",
    ),
    Capability::witnessed(
        "library.peer.transfer.throttle_growth",
        "a throttle that arrives with the receiving machine's stated offset grown ends the streak: eleven rounds of the whole throttle cap, each stating an offset further than the last, are six hundred and sixty seconds of throttling — past the `TRANSFER_WAIT` a streak counted without growth would end at — and the transfer is then taken and finishes, where the bound would have ended it as the start limit it kept meeting",
    ),
    Capability::witnessed(
        "library.peer.transfer.frame_bound",
        "a frame dribbled a byte at a time is answered `malformed` once the answer budget passes, because the read is bounded as a whole rather than re-armed on every read, so a peer cannot hold a stream slot for as long as it cares to dribble",
    ),
    Capability::witnessed(
        "library.peer.transfer.partial_without_digest",
        "a sink that holds part of a name but cannot name the digest it was assembling toward is answered `conflict`, and the sink is handed no byte",
    ),
    Capability::witnessed(
        "library.peer.transfer.clean_end",
        "a sending side that finished writing while the sink was still answering \"not now\" is the receiving machine's own store failure — answered `store failed`, not a failed peer source — and the sink holds nothing",
    ),
    Capability::unproducible(
        "library.peer.transfer.ended_required",
        "a sink that does not implement `Sink::ended` does not compile, so no existing sink keeps compiling while silently leaving a mismatched name unusable",
        "a compile failure is not a runtime case: the rig can only run what compiles, so the absence of a method is decided by the compiler and by the consumer-view gate, not by a witness",
        "In a scratch root, make a crate whose manifest depends on the published `mahbot-peers` by path, and give it one source file that imports `Sink`, `Held`, `Stored`, `Digest` and `TransferName` from `mahbot_peers::peer` and declares `struct S` with an `impl Sink for S` that answers what the sink holds, takes the bytes and names the digest it assembled, and has no `ended`. Running cargo check on that crate must fail with `E0046`, naming `ended` as the method the impl is missing. Adding `ended`, which records the outcome and answers `Settled::Done`, makes the same command pass, so the failure is about the missing method and nothing else.",
    ),
    Capability::unproducible(
        "library.net.transfer_throughput",
        "a transfer between two hosts on a real path runs at the rate the path allows and not at the rate the crate can hash, with the socket's buffers sized by the caller",
        "no host here can produce a real link: the rig has no bandwidth model. The harness delivers every datagram through an in-memory socket on a clock the test moves, so a transfer's rate is the number of scheduler turns the case gave it, and no case can say what a gigabit path or a 100 ms round trip does to it. What the rig can pin is the part that decides the rate — the windows `MAX_BUFFERED_BYTES` and `MAX_STREAM_BYTES` and the one chunk the sender holds — and that is `library.net.buffer_bound` and `library.peer.transfer.round_trips`",
        "On two hosts with a 1 Gbit/s path between them, run the client on each with its own `--root`, `--receive` and `--send`, the same `--assistant` label, that machine's own address and port as `--listen`, and the beacon as `--beacon`/`--pin`; pair the two machines, and on the receiving one grant the file right (put-files) to the sender with `grant`, naming the sender's fingerprint. Put a 1 GiB file in the sender's `--send` directory and type `offer` with the receiving machine's fingerprint and the file's name. The client sets 4 MiB send and receive buffers on the socket before binding it, so the run measures the path and not the kernel's default. While bytes move, the block reprints a `transfer sending` line for the file every two seconds with the bytes moved so far and the file's total, and the sender prints one `transfer sending … finished` line carrying the byte count when the transfer ends; neither line has a timestamp, so time the run by hand — the rate is the bytes between two printed counts over the two seconds between them, or, when the first moving line already reports some bytes, the file's length minus that count over the interval from that line to the finished one. With the path shaped to a 100 ms round trip it must be at least 50 MB/s, and at 200 ms at least 25 MB/s. Shape it on Linux with `sudo tc qdisc add dev eth0 root netem delay 50ms`, naming the interface that carries the path in place of `eth0`, and on macOS with `sudo dnctl pipe 1 config delay 50` plus `sudo pfctl -e` and a `pfctl` rule that sends the peer port's traffic into pipe 1, written as a `dummynet out quick proto udp from any to` clause naming the other machine's address and peer port and ending in `pipe 1`, undone with `sudo pfctl -f /etc/pf.conf` and `sudo dnctl -q flush`. What the two runs must show is that the rate follows the path and the window, not the hashing",
    ),
    Capability::witnessed(
        "library.peer.traverse.punch",
        "a pair behind two ordinary home routers connects on the first dial by both sides dialling each other's beacon-observed address at once, the connection carries application data, the address each side reached is the other's external one, the rig shows each side's filter admitting a source it had itself sent to — a punch, not a lucky redial — and each side's record then holds the address the punch completed from, so the next dial needs no beacon",
    ),
    Capability::witnessed(
        "library.peer.traverse.outcome_table",
        "the mapping × filtering × pooling table in `connect`'s documentation states the direct punch outcome row for row: a row that states a direct connection ends with exactly one direct connection, names `Route::Direct`, and teaches the record the address it completed from, while a row that states none is carried by the beacon's tunnel instead — `Route::Beacon` on both sides, with neither record learning an address — and every row, the tunnel included, answers within the public `DIAL_BUDGET`",
    ),
    Capability::witnessed(
        "library.peer.traverse.local_network",
        "two machines behind one network connect at each other's declared local address, with the hairpin never used, because the product declared where its machine is",
    ),
    Capability::witnessed(
        "library.peer.traverse.hairpin",
        "two machines behind one network with no declared address connect through the network's hairpin when it has one, and with no hairpin the same pair connects through the beacon's tunnel instead: the rig records no hairpin, both sides name `Route::Beacon`, the peer's observed address is still the one the direct attempt dialled, and neither record learns an address",
    ),
    Capability::witnessed(
        "library.peer.traverse.double_translation",
        "a machine behind two networks in a row reaches, and is reached by, a machine behind one",
    ),
    Capability::witnessed(
        "library.peer.traverse.udp_blocked_peer",
        "a network that blocks UDP towards one peer only is still a pair that connects: the beacon answers, the blocked address is the one the direct attempt dialled, and the tunnel carries the pair with `Route::Beacon` on both sides while neither record learns an address",
    ),
    Capability::witnessed(
        "library.peer.traverse.udp_blocked_beacon",
        "a machine whose UDP is blocked entirely is reported as a beacon that cannot be reached, and the sentence names the other cause it cannot rule out",
    ),
    Capability::witnessed(
        "library.peer.traverse.beacon_answered",
        "a beacon that refused the lookup is reported as itself, never as a beacon that could not be reached, and never with the clause about a network that may block UDP, because the answer has just ruled that out",
    ),
    Capability::witnessed(
        "library.peer.traverse.beacon_version",
        "a dial that meets a beacon speaking another version of the beacon protocol answers `Refusal::BeaconVersion`, naming both versions, rather than `Refusal::BeaconUnreachable`: the beacon answered, and a person updates it rather than the network",
    ),
    Capability::witnessed(
        "library.peer.traverse.wrong_key",
        "an address that completed a handshake proving a key which is not the peer's is reported as `Refusal::WrongKey`, naming the peer asked for, the key that answered and the address, and outranking the beacon and network answers the dial went on to collect; the fact survives the pair coming up while the dial was still trying — `connect_with` answers it even when the pair is already up, and `ensure` answers it beside `Recovery::Connected` when its own dial met it, because the pair being up says nothing about that address — and the address is then dropped from the record, so the next dial does not meet it again",
    ),
    Capability::witnessed(
        "library.peer.traverse.not_audited",
        "a punch is not a person's decision: a completed punch writes nothing to either machine's audit log",
    ),
    Capability::unproducible(
        "library.peer.traverse.ipv6_candidate",
        "a candidate list carrying an IPv6 address is carried, filtered by the same rule and dialled, so a pair whose only family is IPv6 forms and carries data",
        "the rig models IPv4 only: the link hands out IPv4 addresses and nothing in it produces or routes an IPv6 one, so no case here can put an IPv6 candidate on the wire. The crate itself carries any family — the candidate payload and the peer record use the same family-tagged address codec the ceremony does — and the filter refuses IPv6 loopback, link-local and multicast and gates a unique-local address on a declared one in the same block.",
        "On two hosts with global IPv6 addresses, run the client on each with its own `--root`, `--receive` and `--send`, the same `--assistant` label, and `--listen` given that machine's global IPv6 address and a port. The client binds exactly the address it declares, and whether that socket also carries IPv4 is the platform's — an IPv6 bind is IPv6-only on macOS and dual-stack by default on Linux — so nothing here rests on it. The beacon's IPv6 address is what both platforms reach: start the beacon on `[::]:4433`, which answers an IPv6 dial on either platform (a `0.0.0.0:4433` bind answers none), and give `--beacon` that address and port in brackets, with `--pin`. Pair them by the six symbols. Both blocks must then read `route direct` and a message must cross. On this pair the declared address, the beacon-observed address and the peer's candidates are all IPv6, so which of them completed the dial is not something the client reports — the library exposes no live connection address — but a pair that forms at all has carried the peer's IPv6 candidate on the wire and the punch has dialled it. A global address needs no declaration to be admitted: the filter's fallback takes it, while a unique-local candidate is the one gated on this machine having declared a unique-local address in the same block, which is `library.peer.traverse.candidate_filter`'s case. A pair that reads `route via the beacon` instead means the candidate was refused or unreachable.",
    ),
    Capability::witnessed(
        "library.peer.traverse.candidate_filter",
        "a candidate that arrived from the peer is refused when it is loopback, and a private one is refused unless the product declared this machine's own address in the same block — the whole RFC 1918 block or the carrier-shared 100.64/10; the caller's hint is dialled as it stands",
    ),
    Capability::witnessed(
        "library.peer.record.address_list",
        "the record remembers up to four addresses newest first and the list survives a fresh open, while a hand-written record that lists an address with no moment is refused naming the file rather than read with an unknown age for that address",
    ),
    Capability::witnessed(
        "library.peer.presence.dispatch_by_kind",
        "the one reader dispatches by payload kind: a coordination payload and an unrecognised payload wake no ceremony, and a ceremony flight still reaches the ceremony waiting for that peer",
    ),
    Capability::witnessed(
        "library.peer.traverse.one_connection",
        "both sides dial every candidate at once, each side's own dials and the peer's together, and the pair still ends with exactly one connection, which carries application data",
    ),
    Capability::witnessed(
        "library.peer.traverse.many_completed_dials",
        "more than two handshakes complete at once — one identity answering at three remembered addresses — and the pair still ends with exactly one connection: the left keeps one and closes the other two, and the two machines whose connections it closed hold nothing afterwards, which is what proves three went through the rule rather than two",
    ),
    Capability::witnessed(
        "library.peer.traverse.one_dial",
        "a punch that tries the maximum candidates and reaches none counts one dial of the recovery episode, not one per candidate",
    ),
    Capability::witnessed(
        "library.peer.traverse.candidate_ceiling",
        "a payload naming the maximum candidates makes the punch dial no more than `MAX_CANDIDATES` addresses, a payload naming one more is refused whole so the punch dials only the beacon's observed address",
    ),
    Capability::witnessed(
        "library.peer.presence.coordination_quiet",
        "a candidate list is never sent to a peer while a ceremony with that peer is running, because a ceremony has the peer's attention and a payload outside it has no place there — as far as this machine can see; a payload that arrives before the opening does is the one window the crate cannot close and the docs name",
    ),
    Capability::witnessed(
        "library.peer.traverse.stale_opening",
        "a pairing that was started and never finished does not hold the punch off: a held opening whose sender has given up is not a running ceremony, and it is retired when the manager asks, so the candidate exchange resumes after one attempt's worth of waiting instead of never happening again for that peer",
    ),
    Capability::witnessed(
        "library.peer.traverse.completed_not_kept",
        "a handshake that completed and whose connection the pair did not keep is not a network failure: with a beacon configured the dial's answer is the tunnel's refusal — the peer was not asking — and it carries no advice to change networks and no clause about a blocked network, because the network is what worked",
    ),
    Capability::witnessed(
        "library.peer.traverse.withdrawn_payload",
        "a peer this machine no longer trusts cannot turn a coordination payload into a dial: the same push that ends a trusted pair's wait and makes the keeper dial puts no datagram on the wire once trust is withdrawn, and the pair stops naming the withdrawal instead",
    ),
    Capability::witnessed(
        "library.peer.traverse.refusal_beside_a_connection",
        "a refusal is answered as itself even when the pair holds a connection — a live connection does not change a decision this machine made — and the refusal does not take that connection down",
    ),
    Capability::witnessed(
        "library.peer.tunnel.fallback",
        "two machines whose direct path is blocked and whose beacon is reachable connect through the beacon's tunnel inside the same dial: both dials answer a connection, both sides name `Route::Beacon`, the blocked address is still the one the direct attempt dialled, and neither record learns an address",
    ),
    Capability::witnessed(
        "library.peer.tunnel.never_when_direct",
        "a pair that can reach each other directly connects directly: the route is `Route::Direct`, the connection reached the peer's own address, and the beacon's registry holds no tunnel at all — the fallback is never the first choice",
    ),
    Capability::witnessed(
        "library.peer.tunnel.carries_everything",
        "over one tunnelled connection the whole seam works: a message reaches the far side's sink with its author named, an action runs and answers, a whole file arrives and its digest verifies, a tool listing answers with the far side's catalogue, and a screen view delivers a frame — the beacon is a link, not a party, so nothing above it changes. The file is larger than the tunnel's own buffers and the frame is larger still, so a tunnelled transfer and a tunnelled screen view both cross the queue that paces them; the largest file the transfer layer allows is not moved here — at the beacon's pace it would cost minutes — and what stands for it is the compile-time assert that the quota is four times that file and that the file crosses in under ten minutes at the beacon's pace, beside the transfer layer's own path, which the tunnel does not touch",
    ),
    Capability::witnessed(
        "library.peer.tunnel.teaches_no_address",
        "a tunnelled connection writes no address to either record: the remembered set is exactly what it was before, the synthetic address a tunnel reports appears in no record and no refusal, and the next dial — with neither side's keeper asking for a tunnel — starts with the direct path and is answered a refusal rather than a connection",
    ),
    Capability::witnessed(
        "library.peer.tunnel.teardown",
        "a tunnelled pair's own connection ending closes the beacon's side of the tunnel: the beacon stops showing a carried tunnel for the pair, and a later dial of the same two machines is carried again instead of being answered as full — a carried slot is freed by the teardown and not by a restart",
    ),
    Capability::witnessed(
        "library.peer.tunnel.version",
        "a version disagreement met through the tunnel is the same fact as one met at an address: the dial answers `ConnectFailure::Version` naming both versions, nothing is adopted, the episode is spent, one `Act::VersionRefused` row is written, and the refusal a product reads is `Refusal::Version` worded for a connection, because a tunnel teaches no address to forget",
    ),
    Capability::witnessed(
        "library.peer.tunnel.direct_wins",
        "a direct connection that arrives while a tunnel is live replaces it on both sides: a live direct connection always wins, so the route both machines report is `Route::Direct`, the tunnel's own connection is closed rather than converted, the beacon stops carrying the pair, and the record learns the address the direct handshake proved — a pair is never carried by the beacon while a direct path works",
    ),
    Capability::witnessed(
        "library.peer.tunnel.floor",
        "the host's floor holds over the tunnel exactly as over a direct connection: a machine whose floor refuses \"write to me\" is handed nothing, records the refusal at the floor's step in its own words, and the sender records the class of the refusal — the tunnel is a link, not a way around the receiver's own policy",
    ),
    Capability::witnessed(
        "library.peer.tunnel.close_is_not_blamed",
        "a tunnel the pair itself ends is not reported as the beacon's doing: the link records the first end it learns, so a connection the pair closes names what happened to it and neither side's state says the beacon stopped carrying the pair — and the pair is carried by the same beacon again, which is what proves the beacon was never what ended it",
    ),
    Capability::witnessed(
        "library.peer.tunnel.reasons",
        "the beacon's answers to a tunnel request reach the product as their own facts with their own words: `NotAsked`, `AtCapacity` and `Refused` are three refusals, each named by `TunnelReason`, and the beacon's answer that it already carries the pair is the status `ConnectFailure::Carried` describes, which reaches the product as a moment and not as a refusal; no two of the four answers read the same, and the capacity reason answers a person's to enlarge while the other two answer nobody's",
    ),
    Capability::witnessed(
        "library.peer.tunnel.carried_no_dial",
        "the beacon's answer that it already carries this pair is a status and not a failed dial: the attempt spends no dial of the recovery episode, is never the pair's last failure and leaves the reason the pair already had where it was, and after more attempts than an episode holds the pair is still waiting to dial with the count the earlier failure left, one keeper round away each time, and the answer is the carried status every time rather than a refused tunnel — so a beacon that keeps answering it cannot use an episode up",
    ),
    Capability::witnessed(
        "library.peer.tunnel.asks_apart",
        "the two machines need not ask at the same instant: one dials, the beacon holds its request, and a peer that asks two seconds later is paired with it inside the same attempt — both dials answer a connection carried by the beacon",
    ),
    Capability::witnessed(
        "library.peer.tunnel.stalled_transfer",
        "a transfer over the tunnel that stops moving bytes is abandoned at the stall bound on both machines, naming no progress: the tunnel's own keep-alives hold the pair's connection open while nothing moves, so the transfer ends under the transfer layer's rule instead of being reported as a pair that went away or hanging until the tunnel idles out",
    ),
    Capability::witnessed(
        "library.peer.tunnel.withdrawal",
        "the tunnel is never a way around a decision: with the direct path blocked both ways and a beacon reachable, the machine whose trust was withdrawn refuses at its own record before it asks, the other side's dial reaches the tunnel stage and finds nobody to pair with, and neither side holds a connection for the other afterwards",
    ),
    Capability::witnessed(
        "library.peer.tunnel.state_names_the_beacon",
        "the product's own state names the route: `Some(Route::Beacon)` while a tunnelled connection is live, `None` once the beacon goes and the connection with it, and `Some(Route::Direct)` again once the direct path comes back, with nothing about the tunnel left in the state — a tunnel's refusal is not kept as `last` while a direct path carries the pair; a lost tunnel names the beacon and leaves the recovery retrying rather than stopped",
    ),
    Capability::witnessed(
        "library.peer.tunnel.beacon_gone",
        "when the beacon goes while a tunnelled pair is up, the pair's connection ends at once, the recovery names the beacon and keeps trying instead of stopping, and a direct pair on the same manager keeps carrying traffic — a beacon's death is not the pair's network",
    ),
    Capability::witnessed(
        "library.peer.tunnel.no_beacon",
        "with no beacon configured there is no tunnel: a pair with no remembered address is `Nowhere`, a remembered address that answers nothing is `BeaconUnreachable` naming it and the missing beacon, no route is named, and the beacon's registry holds no tunnel",
    ),
    Capability::witnessed(
        "library.peer.tunnel.wrong_peer",
        "a beacon that pairs this machine with a machine it never asked for cannot make it adopt that machine: the tunnel's own handshake proves a key that is not the peer's, the pairing is refused as the tunnel's wrong-key answer, and no connection is adopted for either peer",
    ),
    Capability::witnessed(
        "library.peer.tunnel.hold_expires",
        "a carried place that earns no hold is spent: a tunnel that carries nothing for `TUNNEL_HOLD` is reset, the pair reads the beacon's place running out rather than a pair failure, and its recovery dials again on a fresh tunnel",
    ),
    Capability::witnessed(
        "library.peer.tunnel.hold_credit",
        "a tunnel that carries bytes keeps its place past `TUNNEL_HOLD`: every whole `TUNNEL_CREDIT_BYTES` it carries moves the hold on, so a pair that is moving bytes is not charged away, and the credit is one more hold rather than for ever",
    ),
    Capability::witnessed(
        "library.peer.tunnel.limit_is_named",
        "a tunnel that passes the beacon's byte limit ends: the pair's connection closes, the pair is not stopped and keeps dialling, and the next dial brings it back on a fresh tunnel because the quota is per tunnel and not per pair; the limit's own code is the beacon's message on the stream, which `library.beacon.tunnel_limits` proves at the beacon",
    ),
    Capability::witnessed(
        "library.peer.seam.machine_runner",
        "one machine runner and one runner per paired peer do the whole job — the presence, the accept loop, a keeper and a reader per peer — so a product that runs only them pairs two machines that each have a binding and carries a message with no other long-running piece; a peer that refuses this machine's key is a dial outcome the runner retries, not a decision that ends it, and of the dial outcomes only a set of addresses with nothing left to dial ends the runner, beside the decisions that end it too: a person's stop, a record that has gone and a record it cannot read",
    ),
    Capability::witnessed(
        "library.peer.seam.claim_before_default",
        "a pair a claim has named but whose default this machine has not issued yet is answered once and not held: a message offered then is refused with no right, so the sender drops its copy and records the drop and the receiver records the refusal",
    ),
    Capability::witnessed(
        "library.peer.seam.never_named_expiry",
        "a message on a pair that never gets a name waits in the sender's queue and is expired by the machine runner's cadence once its retention has passed, with the sender's own drop entry naming the count and the identifier",
    ),
    Capability::witnessed(
        "library.peer.seam.unbound_ceremony",
        "a machine that hosts no assistant pairs a peer and the ceremony succeeds without inventing one: the pair is listed with no assistant and nothing is bound locally",
    ),
    Capability::witnessed(
        "library.peer.seam.claim_read",
        "the far side's claim is readable through the machine's own call, with no claim told apart from a claim naming a pair: before any connection carries a fact the read answers `None`, and afterwards it names the assistant the far side bound this machine to, while the pair still reports only what is bound locally",
    ),
    Capability::witnessed(
        "library.peer.seam.unbound_messages",
        "an unbound machine with a delivery sink exchanges messages under the default its own policy issues for the pair the claim names, so a machine with no binding is not a machine without rights",
    ),
    Capability::witnessed(
        "library.peer.seam.bind_from_claim",
        "a product that started unbound reads the claim and binds itself to the assistant it names — its own account and instance, no second ceremony — and then holds the pair under that assistant and a person's grant beyond the default for it, with the claim and the binding both durable in a fresh store",
    ),
    Capability::witnessed(
        "library.peer.seam.claim_fault",
        "a claim read over a record this machine cannot read answers the record's own refusal in the one vocabulary, so a fault is never read as a pair nothing has named yet",
    ),
    Capability::witnessed(
        "library.peer.seam.claim_redelivered",
        "a claim whose write met another writer's lock is carried again by the pair's next connection: the read answers `None` while the record is held, and the fact names the pair once a later connection carries it",
    ),
    Capability::witnessed(
        "library.peer.seam.withdrawal_stops",
        "a person's withdrawal stops the pair on its own: the connection is closed and the peer runner ends naming the withdrawal, with no separate close call",
    ),
    Capability::witnessed(
        "library.peer.seam.run_without_machine",
        "a peer runner asked to run after the machine it belongs to has been dropped answers `None` — nothing to report about a machine that is gone — instead of a fabricated reason",
    ),
    Capability::witnessed(
        "library.peer.seam.run_single_shot",
        "a second concurrent run for the same peer answers `None` and starts no second keeper or reader, while the one runner keeps carrying messages",
    ),
    Capability::witnessed(
        "library.peer.seam.cancel_lets_go",
        "a peer runner whose future the product drops closes the pair's connection, stops its state claiming a link, and releases its claim, so a fresh runner starts and the pair carries a message again",
    ),
    Capability::witnessed(
        "library.peer.seam.cancel_dial_idle",
        "a peer runner cancelled while it is dialling does not leave the pair claiming a dial: the state reads `Idle` with no link, and a fresh runner makes the dial the pair was waiting for",
    ),
    Capability::witnessed(
        "library.peer.seam.machine_run_single_shot",
        "a second concurrent machine run answers at once and starts no second accept loop or cadence",
    ),
    Capability::witnessed(
        "library.peer.seam.cadence_fault",
        "a fault the machine's cadence meets — a peer's record it cannot read — is shown in the machine's state instead of being swallowed, and the next round clears a fault that has gone",
    ),
    Capability::witnessed(
        "library.peer.seam.cadence_continues",
        "one peer's unreadable record does not stop the machine's cadence for another peer: the corrupt record is the one the sweep visits first, and the lapsed right on the peer after it is still ended",
    ),
    Capability::witnessed(
        "library.peer.seam.startup_expiry",
        "a right whose term passed while the machine was off is marked ended when the machine starts again, so a person's grant cannot outlive its term across a restart",
    ),
    Capability::witnessed(
        "library.peer.seam.startup_prune_fault",
        "a start-up prune a momentary fault refused — the records' lock another writer holds — is shown in the machine's state instead of ending the machine or being dropped",
    ),
    Capability::witnessed(
        "library.peer.seam.restart_after_decision",
        "a peer runner that ended on a decision starts again once the person has acted, and the pair carries a message",
    ),
    Capability::witnessed(
        "library.peer.seam.recovery_idle_after_restore",
        "a peer runner stopped by a withdrawal reads `Idle` once the trust is restored, before any restart, rather than a stop whose cause is gone",
    ),
    Capability::witnessed(
        "library.peer.seam.stop_survives_an_unreadable_record",
        "a stop whose record can no longer be read is still a stop — the read failed, so nothing says a person's act has gone — and the peer's state reports the unreadable record beside it",
    ),
    Capability::witnessed(
        "library.peer.seam.machine_state_per_peer",
        "the machine's state reads every record on its own: one unreadable record is listed beside the peers a person paired with its own trouble instead of hiding the peers after it",
    ),
    Capability::witnessed(
        "library.peer.seam.machine_state",
        "the machine's state names its beacon registration and the peers a person paired with the assistant each is bound to, true when it is read",
    ),
    Capability::witnessed(
        "library.peer.seam.peer_state",
        "the peer's state shows the route, the recovery — `Connected` while live and a `Waiting` with how long until the next try and the last refusal while the peer is away — the rights the pair holds per assistant with which of them are live here, and how much is waiting to be sent",
    ),
    Capability::witnessed(
        "library.peer.seam.one_vocabulary",
        "the seam presents one reason per fact in one vocabulary — a send to a peer this machine has no record of, to a pair three rejected comparisons closed and to a pair whose trust was withdrawn are each answered with that reason and nothing else — says for every reason whether a person's act can help, and names a peer with the one 64-character rendering of its key",
    ),
    Capability::witnessed(
        "library.peer.seam.one_answer",
        "every failure a host can hold answers `person_can_help` exactly as the refusal it converts to answers it — every variant of the record, message, action, transfer and rights layers' errors — and each fact this crate decides answers that no person's act changes it: a missing storage root or log, a body past its cap, a full queue, a tool's or a transfer's name, a label, a destination whose access the platform would not judge, and a message the receiver refused. A cause that could not be judged is still a moment rather than a fault to repair, reaching the product as `Refusal::Momentary`; the two names a host can pass and this machine cannot use print one sentence; and a right whose term passed answers the same in the state it leaves and in the refusal that names it",
    ),
    Capability::witnessed(
        "library.peer.seam.paths",
        "the path-naming calls name every file a backup or a repair must copy under a root, and naming them on a root that does not exist creates nothing",
    ),
    Capability::witnessed(
        "library.peer.seam.persons_acts",
        "a person's grant, withdrawal, trust withdrawal, return, choice of another assistant and clearing of a locked attempt are calls on the seam's rights handle, are visible in the machine's or peer's state or in the seam's next answer, and are recorded in the audit",
    ),
    Capability::witnessed(
        "library.peer.seam.action",
        "an action is requested through the machine runner and answered by the receiving machine's executor, with the pair's right and the default issued by the ceremony",
    ),
    Capability::witnessed(
        "library.peer.seam.transfer",
        "a whole file is offered through the machine runner and lands in the receiving machine's sink, with the pair's right issued through the seam",
    ),
    Capability::witnessed(
        "library.peer.seam.right_lapses",
        "a right whose term passes is ended by the machine runner's own cadence, with no product call",
    ),
    Capability::witnessed(
        "library.peer.seam.recovery",
        "a pair whose connection moved comes back by itself through the peer runner's keeper, with no product dial",
    ),
    Capability::witnessed(
        "library.peer.seam.record_gone",
        "a pair whose record has gone away ends its peer runner with the one vocabulary's not-paired reason, and the product does not restart it",
    ),
    Capability::witnessed(
        "library.peer.seam.drop_stops_registration",
        "dropping the machine runner stops everything it owns, including the beacon registration, so the machine does not stay findable",
    ),
    Capability::witnessed(
        "library.peer.seam.stopped_run_stops_registration",
        "stopping the machine runner's future with its handle still held stops the beacon registration, so a machine nothing is accepting for is not left findable, and a later run registers again",
    ),
    Capability::witnessed(
        "library.peer.seam.stop_during_a_dial",
        "a stop that lands while the beacon is being dialled wins: the task that outlived its presence does not go on to report an outage for a machine whose runner has ended, while the same beacon makes a running machine report one",
    ),
    Capability::witnessed(
        "library.peer.seam.stopped_run_does_not_renew",
        "a network change reported to a machine whose runner has ended does nothing: the state stays idle instead of claiming a renewal nothing will make",
    ),
    Capability::witnessed(
        "library.peer.seam.network_changed",
        "this machine's own news that its network changed renews the registration, and the state reads `Renewing` while that is in flight; a beacon dial that was in flight when the change landed is not registered on — the machine registers on a fresh session, never on the one the attempt before the change opened",
    ),
    Capability::witnessed(
        "library.peer.seam.startup_prune",
        "opening the machine prunes an attempt whose lifetime passed, with no start-up call a product can forget",
    ),
    Capability::witnessed(
        "library.peer.seam.wrong_key_keeps_trying",
        "a wrong key at an address is not a verdict about the pair while a beacon can carry it: a pair every remembered address answered with another machine's key keeps trying, its last refusal names the tunnel it could not ask, and its peer runner is still running; the wrong key itself is arranged through the rig's one mechanism, so this entry is reached through it",
    ),
    Capability::witnessed(
        "library.peer.screen.view",
        "a view carries the watched machine's whole frames, in the order they were captured, to the viewer's sink, both ends count them, the watched machine's own surface names the peer, the direction, the applied size and pace and the count, and its person is told once when the view starts",
    ),
    Capability::witnessed(
        "library.peer.screen.clamp",
        "the ask a viewer makes is lowered to the machine's own ceiling and never raised — a frame larger than `MAX_FRAME_BYTES` arrives as `MAX_FRAME_BYTES`, a pace faster than `MIN_INTERVAL` as `MIN_INTERVAL` and one slower than `MAX_INTERVAL` as `MAX_INTERVAL` — and what the watched machine applies is what it asks its own capture supply for",
    ),
    Capability::witnessed(
        "library.peer.screen.gate",
        "a frame is in flight until the viewer's sink takes it: a sink answering `NotNow` is offered the same frame again while the watched machine captures nothing more, and its acceptance is what lets the next capture happen",
    ),
    Capability::witnessed(
        "library.peer.screen.one_frame",
        "at most one frame is outstanding per view, so a sink that takes nothing stops the capture rather than costing a backlog",
    ),
    Capability::witnessed(
        "library.peer.screen.no_storage",
        "a view writes nothing under either machine's root but the watched machine's `audit.log`: no file appears, every other file is byte for byte what it was, and the viewer's own root does not grow at all",
    ),
    Capability::witnessed(
        "library.peer.screen.allowed_entry",
        "an allowed view is written to the watched machine's log before the first capture — the entry names the pair, `SEE_SCREEN` and the size and pace that were applied — and no such entry exists before the view is asked for",
    ),
    Capability::witnessed(
        "library.peer.screen.refused_no_entry",
        "a view refused at the right leaves no screen act in the watched machine's log — the rights layer's own refusal is there and nothing the screen layer would have written — and no frame is captured",
    ),
    Capability::witnessed(
        "library.peer.screen.preflight",
        "a machine whose screen is locked, that has no screen, or that the platform refuses to let capture answers `Locked`, `NoScreen` or `NotPermitted` once the right is there, and leaves no allowed view in the log",
    ),
    Capability::witnessed(
        "library.peer.screen.no_capture",
        "a machine that never had a capture supply is refused by its own rights decision — the recorded `not supplied` reaches the viewer as a refusal at the floor step — and no allowed view is left",
    ),
    Capability::witnessed(
        "library.peer.screen.not_connected",
        "a pair with no live connection answers `NotConnected` without spending a millisecond of the simulation's time, so a start fails at once rather than queueing a picture",
    ),
    Capability::witnessed(
        "library.peer.screen.no_sink",
        "a machine built with no frame sink refuses its own start as `NoSink` before any request reaches the far machine, and the far machine neither captures nor records",
    ),
    Capability::witnessed(
        "library.peer.screen.not_trusted",
        "a pair whose record the watched machine no longer holds is refused at the authenticate step on a connection that was live when the request was made, and nothing is captured or recorded",
    ),
    Capability::witnessed(
        "library.peer.screen.no_right",
        "a pair that holds no `SEE_SCREEN` right is refused at the right step, and nothing is captured",
    ),
    Capability::witnessed(
        "library.peer.screen.floor",
        "a host whose floor refuses the screen answers the floor step after the right is there, leaves no allowed view, captures nothing, and keeps the person's grant live",
    ),
    Capability::witnessed(
        "library.peer.screen.already_running",
        "a second start for a pair already running a view in that direction is answered `AlreadyRunning`, and the first view is left running",
    ),
    Capability::witnessed(
        "library.peer.screen.starts",
        "the six starts one peer may make in one `SCREEN_START_WINDOW` are each answered with a running view, and the seventh is refused with a delay inside the window it is measured in",
    ),
    Capability::witnessed(
        "library.peer.screen.retry_after_bounded",
        "a too-many-starts delay a peer names is read as between `MIN_THROTTLE_WAIT` and one `SCREEN_START_WINDOW`: a delay of nothing is a second, and one past the window is the window",
    ),
    Capability::witnessed(
        "library.peer.screen.capture_failed",
        "a capture supply that answers `Failed` ends the view as `CaptureFailed`, and both machines' surfaces are emptied of it",
    ),
    Capability::witnessed(
        "library.peer.screen.no_picture",
        "a supply that answers `NotNow` for ever ends the view as `NoPicture` once `SCREEN_STALL` has passed with nothing carried: the class says no picture was carried, and not why the supply was quiet",
    ),
    Capability::witnessed(
        "library.peer.screen.capture_waiting",
        "a supply that answers `Waiting` suspends the stall bound: a person being asked for longer than `SCREEN_STALL` keeps the view running, and the frame the prompt finally allows is carried",
    ),
    Capability::witnessed(
        "library.peer.screen.sink_refused",
        "a sink that refuses a frame ends the view as `SinkRefused`, and the watched machine stops serving it",
    ),
    Capability::witnessed(
        "library.peer.screen.sink_quiet",
        "a sink that takes nothing for `SCREEN_STALL` ends the view as `SinkQuiet`, and the watched machine captured nothing beyond the one frame still in flight",
    ),
    Capability::witnessed(
        "library.peer.screen.frame_incomplete",
        "a picture that begins arriving and stops ends the view as `FrameIncomplete` once `SCREEN_STALL` has passed, rather than leaving a half frame in front of every later one",
    ),
    Capability::witnessed(
        "library.peer.screen.silence",
        "a watched machine whose view answers and then says nothing, on a connection that stays live, ends the view as `Unanswered` at `SCREEN_SILENCE`: the class names the silence the viewer observed, not a cause it inferred",
    ),
    Capability::witnessed(
        "library.peer.screen.dropped",
        "a dropped connection ends the view as `Dropped`, and the view does not resume: the pair reconnects with nothing running on either machine",
    ),
    Capability::witnessed(
        "library.peer.screen.peer_gone",
        "the watched machine's half of the stream ending without a word, on a connection that stays live, ends the view as `PeerGone`: the class names the half that went, not the pair",
    ),
    Capability::witnessed(
        "library.peer.screen.ended",
        "a right granted with a term ends the view as `RightEnded { at }` within the round the watched machine re-reads its own right in, naming the moment the term passed",
    ),
    Capability::witnessed(
        "library.peer.screen.rebound",
        "a pair the watched machine rebinds to another assistant ends the view as `Rebound` within `TRUST_POLL`",
    ),
    Capability::witnessed(
        "library.peer.screen.direction",
        "a pair that watches and is watched at once names two views on each machine, one per `Direction`, each at the size and pace the machine on the other side applied, and a stop naming one direction ends that view alone",
    ),
    Capability::witnessed(
        "library.peer.screen.surface",
        "each machine's person is told of their own `Watched` view starting and ending, with the peer and the pace that was applied",
    ),
    Capability::witnessed(
        "library.peer.screen.no_starve",
        "while the viewer's sink holds a frame, a message still crosses the pair and is delivered, an action asked of the watched machine runs and answers, a file offered to it arrives whole, and the view is still running: the gate costs a stale picture and never the pair's traffic",
    ),
    Capability::witnessed(
        "library.peer.screen.fault_is_outcome",
        "a view that ends by a capture failing, and one that ends by its own sink refusing a frame, each leave both peer runners running and the pair carrying messages both ways",
    ),
    Capability::witnessed(
        "library.peer.screen.restart",
        "a machine restarted over its own root comes back running no view, and nothing dials one after the pair reconnects",
    ),
    Capability::witnessed(
        "library.peer.screen.unauthorised",
        "with the watched machine's log unwritable, the entry an allowed view writes cannot be made: the start answers `Unauthorised`, no frame is captured and no `ScreenAllowed` entry is written, and the same start runs a view once the log is back",
    ),
    Capability::witnessed(
        "library.peer.screen.silent",
        "a live connection whose reader is gone answers `Silent` after `SCREEN_START_BUDGET`, and nothing is captured",
    ),
    Capability::witnessed(
        "library.peer.screen.withdrawn",
        "a person withdrawing the right under a running view ends it as `RightWithdrawn` within `TRUST_POLL` of the withdrawal, without the viewer asking anything",
    ),
    Capability::witnessed(
        "library.peer.screen.stop_by_viewer",
        "the viewer's own product stopping a view ends it as `Stopped`, empties the watched machine's surface of it, and tells the watched machine's person it ended",
    ),
    Capability::witnessed(
        "library.peer.screen.stop_by_watch",
        "the watched machine's person stopping a view ends it as `StoppedByWatch` and records one `ScreenStopped`, and leaves the right alone: the pair still holds it and a fresh start runs",
    ),
    Capability::witnessed(
        "library.peer.screen.stop_full_log",
        "a person's stop of a view is written even when the peer-driven part of the log is full: the entry lands in the person's own part, neither part gives anything away for it, the view ends as `StoppedByWatch`, and the file stays under its cap",
    ),
    Capability::witnessed(
        "library.peer.screen.stop_nothing",
        "a stop for a pair with no view of this machine's screen running is answered as nothing to stop, on either machine, rather than as a fault",
    ),
    Capability::witnessed(
        "library.peer.screen.stop_reaches_waiting",
        "a viewer's own stop reaches the watched machine while its capture supply is answering `Waiting` — a person is being asked — within a second of the stop: the view ends as `Stopped`, the watched machine stops naming it and its person is told once, without waiting for a frame that the prompt may never produce",
    ),
    Capability::witnessed(
        "library.peer.screen.stop_held_frame",
        "a viewer's own stop taken while its sink holds a frame ends the view at once as `Stopped`, rather than waiting out the sink's stall bound as `SinkQuiet`: the watched machine stops naming the view and its person is told once",
    ),
    Capability::witnessed(
        "library.peer.screen.stop_by_watch_held",
        "a watched person's stop taken while the viewer's sink holds a frame ends the view as `StoppedByWatch` within `TRUST_POLL`: both machines' surfaces are emptied of it and the watched person is told once",
    ),
    Capability::witnessed(
        "library.peer.screen.withdrawn_held",
        "a right withdrawn while the viewer's sink holds a frame ends the view as `RightWithdrawn { at }` within `TRUST_POLL` of the withdrawal, naming the moment it was withdrawn",
    ),
    Capability::witnessed(
        "library.peer.screen.oversized_dropped",
        "a capture larger than the size the watched machine applied is dropped before a byte of it is written: it is never offered to the sink, the view's own frame count stays at zero, and a supply that produces nothing else ends the view as `NoPicture` at `SCREEN_STALL`",
    ),
    Capability::witnessed(
        "library.peer.screen.frame_over_clamp",
        "the viewer holds the watched machine to the clamp it published: a frame body larger than the size this view applied ends the view as `Unreadable` without the sink being offered it, although the wire's own cap would have allowed the body",
    ),
    Capability::witnessed(
        "library.peer.screen.frame_exact",
        "a frame of exactly the size the view applied is a whole frame: it reaches the sink and is counted, rather than being taken for one over the clamp",
    ),
    Capability::witnessed(
        "library.peer.screen.frame_empty",
        "a frame whose body is empty is a whole frame: it reaches the sink as nothing at all and is counted, rather than being taken for a frame that never arrived",
    ),
    Capability::witnessed(
        "library.peer.screen.failed",
        "a capture supply that panics when it is asked whether it can capture answers `Failed` — the class names the supply that failed, not a screen the machine never said it lacked — and nothing is captured or recorded for it",
    ),
    Capability::witnessed(
        "library.peer.screen.unknown",
        "a view whose own task is dropped with the machine ends as `Unknown`, the class for a view this layer cannot name the end of, and leaves no view behind on the surface",
    ),
    Capability::witnessed(
        "library.peer.screen.starts_first_bytes",
        "a start is counted when the request's first bytes arrive: a peer spends one start per request this build cannot decode, and its seventh request is answered `TooManyStarts` while the rest of that request is still missing",
    ),
    Capability::witnessed(
        "library.peer.screen.clamp_held",
        "the watched machine may lower a size and slow a pace and may raise neither: a peer that answers the largest frame this build allows at its fastest pace is held to the viewer's ask, and `View::applied` reports the ask rather than the peer's claim",
    ),
    Capability::witnessed(
        "library.peer.screen.locked",
        "a screen that locks after the view's first frame ends the view as `ScreenLocked`, the frame the screen still had having been carried",
    ),
    Capability::witnessed(
        "library.peer.screen.no_screen",
        "a screen that goes away after the view's first frame ends the view as `ScreenGone`",
    ),
    Capability::witnessed(
        "library.peer.screen.not_permitted",
        "a platform permission withdrawn after the view's first frame ends the view as `NotPermitted`",
    ),
    Capability::witnessed(
        "library.peer.screen.pair_gone",
        "the watched machine's record for the viewer removed under a running view ends it as `PairGone` within `TRUST_POLL`, as a decision the view reports rather than a dropped connection",
    ),
    Capability::witnessed(
        "library.peer.screen.unauthorised_reading",
        "a record that is no longer a record under a running view ends it as `Unauthorised` within `TRUST_POLL`: the watched machine cannot read the file that authorises the view and says so rather than guessing either way",
    ),
    Capability::witnessed(
        "library.peer.screen.two_viewers",
        "two peers watching one machine at once are two views on the watched machine, one per peer and both `Watched`; both sinks carry a frame, and the watched machine's supply captured at least as many frames as the two sinks took together",
    ),
    Capability::witnessed(
        "library.peer.screen.unreadable",
        "an answer this build cannot read — a status no build writes, a magic no build writes, or the watched machine answering that it could not read the request — is `Unreadable`, the class the viewer words itself rather than a guess and never silence",
    ),
    Capability::witnessed(
        "library.peer.screen.slow_sink_round",
        "a viewer whose sink holds each frame just under the round cannot stretch the watched machine's re-read of the right: a withdrawal taken while a frame is held ends the view within one round of the last re-check, and the watched machine's surface and the person's notice keep the same round",
    ),
    Capability::witnessed(
        "library.peer.screen.callback_panic",
        "a product callback that panics — the viewer's sink or the watched machine's capture supply — is an outcome and not a decision: the view ends with its own class, neither machine keeps a phantom view in `running()`, and a later start for the same pair runs",
    ),
    Capability::witnessed(
        "library.peer.screen.panicking_watcher",
        "a watched machine's `Watcher` that panics on every call is a notice and not a decision: the view runs on and its frames reach the sink, a person's stop still ends it, and the pair's runner is still there",
    ),
    Capability::witnessed(
        "library.peer.screen.unsent",
        "a viewer whose acknowledgement the stream will not take ends the view as `Unsent` — the class for this machine's own failed write, not the far side going away — after its sink took the frame that was waiting for it",
    ),
    Capability::witnessed(
        "library.peer.screen.unreadable_wherever",
        "a word this build cannot read is `Unreadable` wherever it arrives: at the top of the loop, and while the viewer is listening past an acknowledgement it could not write — one fact, one class",
    ),
    Capability::witnessed(
        "library.peer.screen.reset_ends_watched",
        "a viewer that ends a view by resetting its half, as the library's own viewer does when its acknowledgement cannot be written, ends the watched machine's view at once: its person is told once and its surface stops naming it, without waiting out the stall bound",
    ),
    Capability::witnessed(
        "library.peer.screen.not_connected_mid_ask",
        "a start whose connection goes before any of the answer arrived is `NotConnected`, not `Silent`: the pair's own fact outranks the silence the start would otherwise name",
    ),
    Capability::witnessed(
        "library.peer.screen.unreadable_answer",
        "a start whose answer began arriving and stopped because the connection went is `Unreadable`, not `NotConnected`: the start path applies the precedence the running path does, and what arrived outranks what closed behind it",
    ),
    Capability::witnessed(
        "library.peer.screen.word_incomplete",
        "a word that begins arriving and stops ends the view as `FrameIncomplete`, not `PeerGone`, wherever it is read — at the top of the loop, and behind a picture whose acknowledgement this machine could not write: the class covers a half that went in the middle of a word, and `PeerGone` is left for a half that went with no word on it at all",
    ),
    Capability::unproducible(
        "library.peer.screen.watcher_order",
        "a `Watcher`'s `ended` can arrive before its `started` for one view: a stop taken between the view being listed by `Views::running` and its start being announced ends the view first, and the two notices are one view that is over",
        "which notice comes first is the scheduler's, and every case in this rig is deterministic by construction — a fault is clean, seeded, scripted or a latency, and a trace replays to itself — so a case that asserted the order would fail on a passing implementation. The registration and the start notice are one uninterrupted step on the rig's current-thread runtime, so the window is not even reachable there",
        "on a multi-threaded runtime, poll `Views::running()` on one thread and call `Views::stop(peer, person)` as soon as a new view is listed, then read what the `Watcher` was told: `ended` arrives before `started`, for the one view",
    ),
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
/// A case runs them over every recorded procedure, not only the ones this host cannot
/// produce: the check itself only sees the entries unproducible here, and a stale
/// procedure for the host that produces its case would otherwise go unread.
#[must_use]
pub(crate) fn procedure_violations(capability: &'static str, how: &'static str) -> Vec<Violation> {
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

/// Check the inventory against the witness table. Both directions are checked: an entry with no
/// witness and a witness with no entry are each a violation.
///
/// A witness names every capability its case speaks for — the rig's mediator speaks for both the
/// ceremony's interposition and the harness capability — and an entry declared unproducible here
/// cannot be witnessed on this host.
///
/// This is the table check: it refuses a duplicate entry or case, an entry with no case, a case for
/// an entry that does not exist, an unproducible entry without a reason and a procedure, a
/// procedure with an unfilled placeholder, one that changes a key file outside a scratch root, a
/// pathless command, or a name the published surface keeps private — and it runs no case. [`run`]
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
        report
            .violations
            .extend(converting_failure_violations(surface, REFUSAL_WITNESS));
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
    // The completeness of the witness's hand-written list: one type's variant is witnessed under
    // its own name while another type's same-named variant is not, so a check that looks for the
    // bare name would pass. The reported names are asserted, not their count.
    let bodies: Vec<(&str, String)> = CONVERTING_FAILURES
        .iter()
        .map(|(module, name)| {
            (
                *module,
                format!("pub enum {name} {{\n    Own,\n    Shared,\n}}\n"),
            )
        })
        .collect();
    let sources: Vec<(&str, &str, bool)> = bodies
        .iter()
        .map(|(module, text)| (*module, text.as_str(), true))
        .collect();
    // Variants are reported in name order, so `Own` comes before `Shared`: the first type's
    // `Shared` is witnessed and every other type's is not.
    let expected: Vec<Violation> = CONVERTING_FAILURES
        .iter()
        .enumerate()
        .flat_map(|(index, (_, name))| {
            let mut held = vec![Violation::VariantNotWitnessed {
                name,
                variant: "Own".to_owned(),
            }];
            if index > 0 {
                held.push(Violation::VariantNotWitnessed {
                    name,
                    variant: "Shared".to_owned(),
                });
            }
            held
        })
        .collect();
    if converting_failure_violations(&ClosedSurface::scan(&sources), "ActionError::Shared")
        != expected
    {
        report.violations.push(Violation::VariantRuleBlind);
    }
    for (index, capability) in inventory.iter().enumerate() {
        if inventory[..index]
            .iter()
            .any(|earlier| earlier.id == capability.id)
        {
            report
                .violations
                .push(Violation::DuplicateCapability(capability.id));
        }
        if let Some(why) = capability.unproducible {
            if why.trim().is_empty() {
                report.violations.push(Violation::NoReason {
                    capability: capability.id,
                });
            }
            match capability.procedure {
                Some(how) if !how.trim().is_empty() => {
                    report
                        .violations
                        .extend(procedure_violations(capability.id, how));
                }
                _ => report.violations.push(Violation::NoProcedure {
                    capability: capability.id,
                }),
            }
        }
        if let Some(how) = capability.procedure
            && let Some(surface) = &surface
        {
            for name in surface.private_names(how) {
                report.violations.push(Violation::ProcedureNamesPrivate {
                    capability: capability.id,
                    name,
                });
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
pub(crate) fn workers() -> usize {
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
