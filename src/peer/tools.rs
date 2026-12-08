//! The tools one machine offers: a catalogue its product declares, the listing a peer asks for,
//! and the name a tool call carries.
//!
//! # The catalogue
//!
//! A catalogue is the tools this machine offers, in the order its product declared them. It
//! arrives in [`MachineConfig::tools`](crate::peer::MachineConfig::tools), lives in memory for
//! the process's life, and is not a durable format: there is no runtime registration, no removal
//! and no per-peer difference, so two processes on one root may serve different catalogues. A
//! peer holding the right sees the whole catalogue; only execution can be filtered per pair.
//!
//! A name is 1 to [`MAX_TOOL_NAME_BYTES`] bytes of ASCII letters, digits, `-` and `_`. Names are
//! matched exactly, and two entries whose names are the same letters in the same case or another
//! are refused, so no two entries look alike to a person. A description may be empty, and its
//! leading and trailing whitespace carries no meaning; what remains holds nothing that would break
//! or reorder the line a person reads it on — the same rule a label's line is held to. It is the
//! far side's declared text, shown as such: a listing carries it, which is the whole point of a
//! catalogue.
//!
//! [`MAX_CATALOGUE_BYTES`] bounds the catalogue and [`Catalogue::encoded_len`] answers a declared
//! catalogue's size, so a product can compute before starting whether it fits; a catalogue
//! accepted at declaration is always returned in one listing.
//!
//! An empty catalogue is legal, and a peer holding the right sees it as empty rather than as an
//! error. A catalogue that breaks a rule fails [`Machine::open`](crate::peer::Machine::open) with
//! a reason naming what is wrong, before anything is written or bound, so a bad catalogue leaves
//! nothing behind.
//!
//! # The right
//!
//! Listing and invoking are both covered by the right that covers acting on this machine —
//! [`Capability::WORK`](crate::peer::Capability::WORK), "work on me". Merely being paired is not
//! enough, because pairing grants only the default right to write, so a listing right after a
//! ceremony is refused at the right step until a person grants "work on me". One grant covers
//! both, so a peer bound to a restricted assistant sees every tool name the machine declares.
//!
//! The floor is asked freshly on every request, exactly as it is for an action, and with
//! the pair and the capability only. It therefore cannot say "may run tools but may not see the
//! catalogue"; a machine that needs that distinction must not declare tools it would not show.
//!
//! # A listing is a read
//!
//! A listing spends no action, writes no journal entry and leaves no audit row of its own: it is
//! a question about this machine, not a request to act. A refused listing is recorded like every
//! other refusal, within the room the log keeps for a peer's acts; its row says it was a listing,
//! so a person can tell a peer that tried to enumerate this machine's tools from one that tried
//! to run something. The one exception is a request that arrives with no record for the pair at
//! all: there is no pair to record against, so no row is written. An undeclared tool's call writes
//! no row either: no act is authorised and nothing runs.
//!
//! It reaches the peer the same way an action does: it dials if the pair is down, because an
//! idle pair and a restart are the ordinary case. A failed listing therefore spends a recovery
//! dial, and a product that polls a down peer can exhaust that pair's episode — the caller-side
//! cost of a read that reaches. A catalogue answer counts as the pair using its connection, so a
//! pair that only lists is not mistaken for an idle one; the connection manager's traffic rule
//! says which answers count.
//!
//! Its answers are closed: the catalogue; not ready, because the receiving machine has neither
//! decided a binding for the pair nor received a claim; not reached, when no connection became
//! ready or the exchange did not come through whole, as [`Listing::NotReached`] names; slowed,
//! with a delay; or refused, with the step the caller can word itself. No sentence from the far
//! side crosses for a refusal — the caller never learns the receiver's own words. Everything a
//! listing answers *before* a request leaves this machine — a pair this machine does not remember,
//! one whose trust it withdrew, one closed by failed comparisons, a record it cannot read or whose
//! read is still failing, or a dial that named its own failure — is the one [`Refusal`] vocabulary,
//! exactly as an action's is. A dial's named failure is never "not reached": a wrong key, or a
//! beacon that would not carry the pair, is the answer the caller is shown.
//!
//! A listing has its own per-peer window, `LISTING_WINDOW` and `MAX_LISTINGS_PER_WINDOW`, so
//! a peer that asks too often is slowed rather than served without limit; its own caller-side
//! wait is `LISTING_BUDGET`. A flood of listings cannot throttle the same peer's messages,
//! actions or transfers.
//!
//! # A tool call is an action
//!
//! [`Machine::invoke`](crate::peer::Machine::invoke) is the verb. The caller names the
//! operation's identifier, the receiver remembers what it ran, a repeat of one that ran answers
//! "already executed", an unknown outcome is marked durably and never retried by this crate.
//! Every bound is the action layer's, stated once in [`peer::actions`](crate::peer::actions):
//! `ACTION_BUDGET`, `ACTION_WINDOW`,
//! `MAX_ACTIONS_PER_WINDOW`,
//! [`MAX_ACTION_BODY_BYTES`](crate::peer::MAX_ACTION_BODY_BYTES),
//! [`MAX_RESULT_BYTES`](crate::peer::MAX_RESULT_BYTES),
//! `EXECUTION_BUDGET` and
//! `ACTION_MEMORY_RETENTION` — which is what "already
//! executed" is actually worth.
//!
//! The executor is handed the tool's name and the body. The name travels beside the body, never
//! inside it, so a name this machine does not declare is answered
//! [`ActionAnswer::NoSuchTool`](crate::peer::ActionAnswer::NoSuchTool) before anything runs and
//! nothing in the body can change that; the identifier is not remembered, so asking again answers
//! the same.
//! That is neither [`ActionAnswer::Unsupported`](crate::peer::ActionAnswer::Unsupported), which is
//! a kind this build does not know, nor [`ActionAnswer::NotRun`](crate::peer::ActionAnswer::NotRun),
//! which is a declared tool the executor declined: a decline is not remembered, so a repeat is
//! offered to the executor again.
//!
//! What a tool does is the product's responsibility. The library authorises "work on me", hands
//! the body over and never looks inside it; declaring a tool that reads the screen or lands a file
//! does not make it legitimate, and a tool is covered by that one right and no other.

mod wire;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::{Connection, Endpoint, RecvStream, Runtime, SendStream};

use crate::identity::Fingerprint;
use crate::peer::access::breaks_a_line;
use crate::peer::audit::AuditLog;
use crate::peer::connect::{Connections, DIAL_BUDGET, REQUEST_RECORD_READ, Unvouched};
use crate::peer::moment::Moment;
use crate::peer::record::RecordStore;
use crate::peer::refusal::{Refusal, Step};
use crate::peer::rights::{Admission, Floor, Rights, RightsError, Supplies};
use crate::peer::stream;
use crate::peer::tlv;
use crate::peer::window::Windows;

/// The most bytes a tool's name may have.
pub const MAX_TOOL_NAME_BYTES: usize = 32;

/// The most bytes a catalogue's own fields may occupy.
///
/// It counts every tool's name field and description field, each a tag, a `u16` length and its
/// text, and nothing else. The wire's own framing bound and the check beside it own the answer's
/// bytes above this bound, so a catalogue exactly at the bound is still returned whole in one
/// listing. [`Catalogue::encoded_len`] answers the number for a declared catalogue.
pub const MAX_CATALOGUE_BYTES: usize = 32 * 1024;

/// How long a listing may take from the caller's ask to its answer.
///
/// One listing has one bound, and everything the crate waits for on the person's behalf is inside
/// it: reading the record, reaching the pair and reading the answer. It is the record read's own
/// window plus one dial, exactly as `ACTION_BUDGET` is, because a
/// listing is the same shape of request.
pub const LISTING_BUDGET: Duration = Duration::from_secs(185);
// The published total is the two halves, as the action budget's is: a stage added to either
// without re-arguing the total fails the build here rather than quietly making a caller wait
// longer than the number it was given.
const _: () = assert!(
    LISTING_BUDGET.as_secs() == REQUEST_RECORD_READ.as_secs() + DIAL_BUDGET.as_secs(),
    "the listing budget is not the record read's window plus one dial"
);
const _: () = assert!(
    DIAL_BUDGET.as_nanos() < LISTING_BUDGET.as_nanos(),
    "the listing budget is not longer than the dial its record read reserves"
);
// The catalogue travels as one field, and a field's length is a `u16`.
const _: () = assert!(
    MAX_CATALOGUE_BYTES <= u16::MAX as usize,
    "a catalogue longer than a field can name cannot travel in one field"
);

/// The window a receiver counts one peer's listings in.
pub const LISTING_WINDOW: Duration = Duration::from_secs(60);

/// How many listings one peer may ask for per `LISTING_WINDOW`.
pub const MAX_LISTINGS_PER_WINDOW: u32 = 30;

/// The most bytes a listing request may occupy on the wire.
///
/// This build writes the magic and its form byte and nothing else, so the room is a cap with
/// headroom rather than a shape: a longer request is refused without being decoded, and its sender
/// is answered nothing.
const LISTING_REQUEST_BYTES: usize = 64;

/// How many bytes of a listing answer this build reads.
///
/// An answer is a magic, its form byte, a status and at most a catalogue of [`MAX_CATALOGUE_BYTES`],
/// or a four-byte delay or a one-byte step instead. The room this cap leaves above the catalogue's
/// bound is more than the answer's own framing needs — the wire asserts it — which is what lets a
/// catalogue at the bound come back whole; an answer longer than this is not read whole, which is
/// no answer at all.
pub(crate) const LISTING_ANSWER_BYTES: usize = MAX_CATALOGUE_BYTES + 256;

pub(crate) use wire::LISTING_MAGIC;

/// One tool this machine offers: a name a peer asks for and the description its person reads.
#[derive(Clone, PartialEq, Eq)]
pub struct Tool {
    name: String,
    description: String,
}

impl Tool {
    /// Declare one tool.
    ///
    /// The description's leading and trailing whitespace carries no meaning and is removed here.
    /// Nothing else is checked: a catalogue is validated when the machine is opened, so a
    /// product declares its tools plainly and learns at [`Machine::open`](crate::peer::Machine::open)
    /// what is wrong with them, before anything is written or bound.
    #[must_use]
    pub fn new(name: impl Into<String>, description: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            description: description.into().trim().to_owned(),
        }
    }

    /// The name a peer asks for, exactly as declared.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The description a peer's person reads, as the catalogue holds it: the declared text with
    /// its leading and trailing whitespace removed.
    #[must_use]
    pub fn description(&self) -> &str {
        &self.description
    }
}

impl fmt::Debug for Tool {
    /// The name and the description's length, never the description itself.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tool")
            .field("name", &self.name)
            .field("description_len", &self.description.len())
            .finish()
    }
}

/// A catalogue's field tags, inside the listing answer's catalogue field.
mod tool_tag {
    pub const NAME: u8 = 0x01;
    pub const DESCRIPTION: u8 = 0x02;
}

/// The tools one machine offers, in the order its product declared them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Catalogue(Vec<Tool>);

impl Catalogue {
    /// A catalogue of `tools`, in declaration order.
    ///
    /// A catalogue of nothing — `Catalogue::new(Vec::new())` — is legal: a peer holding the
    /// right sees it empty rather than as an error.
    #[must_use]
    pub const fn new(tools: Vec<Tool>) -> Self {
        Self(tools)
    }

    /// The tools, in declaration order.
    pub fn iter(&self) -> std::slice::Iter<'_, Tool> {
        self.0.iter()
    }

    /// The tool `name` declares, matched exactly.
    #[must_use]
    pub(crate) fn get(&self, name: &str) -> Option<&Tool> {
        self.0.iter().find(|tool| tool.name == name)
    }

    /// The number [`MAX_CATALOGUE_BYTES`] bounds, counted as that constant counts it. A product
    /// computes its fit with this before it starts.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        self.0
            .iter()
            .map(|tool| 2 * tlv::HEADER_BYTES + tool.name.len() + tool.description.len())
            .sum()
    }

    /// Refuse a catalogue that breaks one of the declaration's rules.
    pub(crate) fn validate(&self) -> Result<(), ToolError> {
        let mut seen: BTreeMap<String, usize> = BTreeMap::new();
        for (index, tool) in self.0.iter().enumerate() {
            let entry = index + 1;
            check_name(&tool.name).map_err(|reason| ToolError::Name { entry, reason })?;
            if let Some(first) = seen.insert(tool.name.to_ascii_lowercase(), entry) {
                return Err(ToolError::Duplicate {
                    entry,
                    first,
                    name: tool.name.clone(),
                });
            }
            if let Some(character) = tool
                .description
                .chars()
                .find(|character| breaks_a_line(*character))
            {
                return Err(ToolError::Description { entry, character });
            }
        }
        let bytes = self.encoded_len();
        if bytes > MAX_CATALOGUE_BYTES {
            return Err(ToolError::TooLarge {
                bytes,
                limit: MAX_CATALOGUE_BYTES,
            });
        }
        Ok(())
    }

    /// The catalogue's bytes, as a listing carries them: every tool's name field and description
    /// field, in declaration order.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.encoded_len());
        for tool in &self.0 {
            tlv::put_short(&mut bytes, tool_tag::NAME, tool.name.as_bytes());
            tlv::put_short(
                &mut bytes,
                tool_tag::DESCRIPTION,
                tool.description.as_bytes(),
            );
        }
        bytes
    }

    /// One catalogue, from the bytes a listing carried; `None` when they are not one.
    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        let mut tools = Vec::new();
        let mut name = None;
        for field in tlv::Fields::new(bytes) {
            let (tag, body) = field.ok()?;
            match tag {
                tool_tag::NAME => {
                    if name.is_some() {
                        return None;
                    }
                    name = Some(std::str::from_utf8(body).ok()?.to_owned());
                }
                tool_tag::DESCRIPTION => {
                    let name = name.take()?;
                    tools.push(Tool::new(name, std::str::from_utf8(body).ok()?));
                }
                _ => {}
            }
        }
        if name.is_some() {
            return None;
        }
        let catalogue = Self(tools);
        catalogue.validate().ok()?;
        Some(catalogue)
    }
}

// The companion `IntoIterator` for `iter`: clippy's `iter_without_into_iter` requires it once
// the by-reference iterator is public, and a catalogue is read by reference.
impl<'a> IntoIterator for &'a Catalogue {
    type Item = &'a Tool;
    type IntoIter = std::slice::Iter<'a, Tool>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Why a name cannot name a tool.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToolNameError {
    /// It is empty.
    Empty,
    /// It is longer than [`MAX_TOOL_NAME_BYTES`].
    TooLong {
        /// How many bytes it has.
        bytes: usize,
    },
    /// It holds a character that is not an ASCII letter, digit, `-` or `_`.
    Character {
        /// The character that cannot be there.
        character: char,
    },
}

impl fmt::Display for ToolNameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("a tool's name cannot be empty"),
            Self::TooLong { bytes } => write!(
                f,
                "a tool's name of {bytes} bytes is longer than {MAX_TOOL_NAME_BYTES}"
            ),
            Self::Character { character } => write!(
                f,
                "a tool's name cannot hold {character:?}: a name is ASCII letters, digits, '-' \
                 and '_'"
            ),
        }
    }
}

impl std::error::Error for ToolNameError {}

/// Why a declared catalogue cannot be served.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToolError {
    /// One entry's name cannot name a tool.
    Name {
        /// The entry's position, counting from one.
        entry: usize,
        /// What is wrong with the name.
        reason: ToolNameError,
    },
    /// Two entries have the same name, in the same case or another, so no person could tell
    /// them apart.
    Duplicate {
        /// The entry's position, counting from one.
        entry: usize,
        /// The first entry's position, counting from one.
        first: usize,
        /// The entry's name, as declared.
        name: String,
    },
    /// One entry's description holds a character that would break or reorder its line.
    Description {
        /// The entry's position, counting from one.
        entry: usize,
        /// The character that cannot be there.
        character: char,
    },
    /// The catalogue's encoded size is past [`MAX_CATALOGUE_BYTES`].
    TooLarge {
        /// How many bytes it would occupy.
        bytes: usize,
        /// The bound.
        limit: usize,
    },
}

impl fmt::Display for ToolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name { entry, reason } => write!(f, "tool {entry}: {reason}"),
            Self::Duplicate { entry, first, name } => write!(
                f,
                "tool {entry}'s name `{name}` is tool {first}'s, in the same case or another"
            ),
            Self::Description { entry, character } => write!(
                f,
                "tool {entry}'s description cannot hold {character:?}: it is read by another \
                 machine's person"
            ),
            Self::TooLarge { bytes, limit } => write!(
                f,
                "the catalogue's encoded size is {bytes} bytes, more than {limit}"
            ),
        }
    }
}

impl std::error::Error for ToolError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Name { reason, .. } => Some(reason),
            Self::Duplicate { .. } | Self::Description { .. } | Self::TooLarge { .. } => None,
        }
    }
}

/// Why a name cannot name a tool, or `Ok` when it can.
pub(crate) fn check_name(name: &str) -> Result<(), ToolNameError> {
    if name.is_empty() {
        return Err(ToolNameError::Empty);
    }
    if name.len() > MAX_TOOL_NAME_BYTES {
        return Err(ToolNameError::TooLong { bytes: name.len() });
    }
    match name
        .chars()
        .find(|character| !(character.is_ascii_alphanumeric() || matches!(character, '-' | '_')))
    {
        Some(character) => Err(ToolNameError::Character { character }),
        None => Ok(()),
    }
}

/// The answer to one listing: what the receiving machine tells the sender, and what
/// [`Machine::list_tools`](crate::peer::Machine::list_tools) returns.
///
/// Every variant is itself — a catalogue, a pair not yet bound, a pair that could not be reached,
/// a slow-down and a refusal are never merged into one "no". The reasons a request fails before it
/// leaves this machine — a pair this machine does not remember, one whose trust it withdrew, one
/// closed by failed comparisons, a record it cannot read — are not among them: they are the one
/// [`Refusal`] vocabulary [`Machine::list_tools`](crate::peer::Machine::list_tools) answers.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Listing {
    /// The catalogue, in declaration order.
    Catalogue(Catalogue),
    /// Neither a binding the receiving machine decided for the pair nor a claim from the caller
    /// has reached it: the caller may ask again once one has.
    NotReady,
    /// The pair could not be reached: no connection was ready within `LISTING_BUDGET`, the
    /// request or its answer did not complete, an answer that arrived is not one this build
    /// reads, or the receiver said nothing — a request it cannot read, or a record it cannot
    /// read. Nothing is held, so the same call is worth making again. A dial that came back with a
    /// reason is not this answer: it is the one [`Refusal`] vocabulary, as an action's is.
    NotReached,
    /// Too many listings in the window; wait this long before asking again.
    SlowDown {
        /// How long until the receiver's window turns: at least
        /// [`MIN_THROTTLE_WAIT`](crate::peer::MIN_THROTTLE_WAIT), at most
        /// `LISTING_WINDOW`.
        retry_after: Duration,
    },
    /// The receiving machine refused it, at this step. The step is all the sender is told: why is
    /// that machine's business, and its words stay there.
    ///
    /// A request arrives on a connection this machine adopted, so a pair in good standing is
    /// refused at [`Step::Right`] — the sender holds no "work on me", or the one it held was
    /// withdrawn or ended — or at [`Step::Floor`], when the floor or the machine's own supply
    /// refuses. [`Step::Authenticate`]
    /// is reached when the record stopped vouching for the pair under the live connection: it went
    /// away, a person withdrew trust, or three failed comparisons closed the pair.
    Refused {
        /// The step that refused.
        step: Step,
    },
}

impl Listing {
    /// The catalogue, when this answer is one.
    #[must_use]
    pub fn catalogue(&self) -> Option<&Catalogue> {
        match self {
            Self::Catalogue(catalogue) => Some(catalogue),
            _ => None,
        }
    }

    /// Whether a person's act can change this answer: the one question every failure answers the
    /// same way.
    ///
    /// `None` when the answer is not a failure: a catalogue that arrived is what happened, not a
    /// refusal. A refusal answers its step. A not-ready answers true, because a person names the
    /// assistant the pair belongs to and the listing may then be made. A slow-down and a pair that
    /// was not reached are failures no person's act changes.
    #[must_use]
    pub fn person_can_help(&self) -> Option<bool> {
        match self {
            Self::Catalogue(_) => None,
            Self::Refused { step } => Some(step.person_can_help()),
            Self::NotReady => Some(true),
            Self::NotReached | Self::SlowDown { .. } => Some(false),
        }
    }
}

/// The tools layer of one machine: the catalogue it serves and the window it answers in.
///
/// Built once per storage root, beside the layers it reads, and handed to the inbox so a peer's
/// listing is answered by the same reader that answers its messages and actions. No product holds
/// it: a product declares the catalogue in
/// [`MachineConfig::tools`](crate::peer::MachineConfig::tools) and asks through
/// [`Machine::list_tools`](crate::peer::Machine::list_tools) and
/// [`Machine::invoke`](crate::peer::Machine::invoke).
pub(crate) struct Tools {
    catalogue: Arc<Catalogue>,
    rights: Rights,
    floor: Arc<dyn Floor>,
    moment: Arc<dyn Moment>,
    runtime: Arc<dyn Runtime>,
    /// The receiver's token buckets, one per peer, in memory only.
    windows: Windows,
}

impl fmt::Debug for Tools {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tools")
            .field("catalogue", &self.catalogue)
            .finish_non_exhaustive()
    }
}

impl Tools {
    /// Build the layer over a catalogue, the records and the log it decides from, and the runtime
    /// it answers on.
    ///
    /// The records and the log are the machine's own, so the decision about a peer and the record
    /// of it come from one root, as every layer's do. The catalogue is validated here and again
    /// by [`Machine::open`](crate::peer::Machine::open): the same check twice, deliberately, so
    /// the start refuses before anything is written and a layer the rig opens on its own cannot
    /// serve a catalogue that would have failed it.
    ///
    /// # Errors
    ///
    /// [`ToolError`] naming what is wrong with the catalogue.
    pub(crate) fn open(
        records: RecordStore,
        audit: AuditLog,
        floor: Arc<dyn Floor>,
        moment: Arc<dyn Moment>,
        work: bool,
        catalogue: Arc<Catalogue>,
        runtime: Arc<dyn Runtime>,
    ) -> Result<Self, ToolError> {
        catalogue.validate()?;
        let supplies = Supplies {
            work,
            ..Supplies::NONE
        };
        Ok(Self {
            catalogue,
            rights: Rights::new(records, audit, supplies, Arc::clone(&moment)),
            floor,
            moment,
            runtime,
            windows: Windows::new(),
        })
    }

    /// Ask `peer` for its catalogue, and answer what became of it.
    ///
    /// The record is read first: a peer this machine no longer remembers, one whose trust it
    /// withdrew, or a pair closed by three failed comparisons is refused before anything is
    /// sent. A pair that is not up is dialled, exactly as an action's request dials: a dial that
    /// names its own failure is that refusal, and one that names nothing is
    /// [`Listing::NotReached`]. A catalogue answer is the pair's traffic; every other answer takes
    /// nothing, as the connection manager's rule says.
    ///
    /// # Errors
    ///
    /// The record's refusals — [`Refusal::NotPaired`], [`Refusal::TrustWithdrawn`],
    /// [`Refusal::Closed`] and [`Refusal::RecordUnusable`] — a record whose read is still failing
    /// when the read's own window ends, and the dial's own named failures, in the same vocabulary.
    /// A request or answer that does not complete is [`Listing::NotReached`], and so is an answer
    /// that arrived and is not one this build reads, or a receiver that cannot read its own
    /// record: a fault that may pass leaves the receiver retrying while this budget runs out, and
    /// one that may not ends the pair's service there, either way without an answer. Nothing is
    /// held in any of them.
    pub(crate) async fn list(
        &self,
        connections: &Connections,
        endpoint: &Endpoint,
        peer: &Fingerprint,
    ) -> Result<Listing, Refusal> {
        let now = self.runtime.now();
        let deadline = now + LISTING_BUDGET;
        // The read has its own window, and the dial its own: the budget is their sum, checked at
        // compile time, so the read cannot be why the dial did not happen.
        let reading = now + REQUEST_RECORD_READ;
        match connections.vouched(peer, reading).await {
            Ok(_) => {}
            Err(Unvouched::Unreadable(error)) => return Err(error.into()),
            Err(Unvouched::Refused(refusal)) => return Err(refusal),
        }
        let traffic = match connections.reach(endpoint, peer, deadline).await {
            Ok(traffic) => traffic,
            // A dial that came back with a reason names it, in the one vocabulary, exactly as an
            // action's does: a record that stopped vouching for the pair between the read above
            // and the dial, a wrong key, or a beacon that would not carry the pair is that reason,
            // not "the same call is worth making again".
            Err(unreached) => match unreached.refusal() {
                Some(refusal) => return Err(refusal),
                // Nothing was named: no connection became ready within the budget.
                None => return Ok(Listing::NotReached),
            },
        };
        let offered = {
            let _round = traffic.round();
            offer(&*self.runtime, traffic.connection(), deadline).await
        };
        let Some(answer) = offered else {
            // The request or its answer did not complete: nothing was taken and nothing is held,
            // so the read answers "not reached" rather than a fault a person could mend.
            return Ok(Listing::NotReached);
        };
        // Only an answered catalogue means the receiver served the request; every other answer
        // means nothing was taken, so a slow-down followed by a dropped connection is not a link
        // failure to be re-dialled.
        if matches!(answer, Listing::Catalogue(_)) {
            traffic.took();
        }
        Ok(answer)
    }

    /// Answer one listing request on `send`/`recv`, whose first bytes are `prefix`.
    pub(crate) async fn receive(
        &self,
        peer: Fingerprint,
        send: SendStream,
        mut recv: RecvStream,
        prefix: Vec<u8>,
    ) -> Result<(), RightsError> {
        let now = self.moment.now();
        let bytes = match stream::read_request(
            &*self.runtime,
            &self.windows,
            &peer,
            now,
            LISTING_WINDOW,
            MAX_LISTINGS_PER_WINDOW,
            &mut recv,
            prefix,
            LISTING_REQUEST_BYTES,
        )
        .await
        {
            stream::Request::Frame(bytes) => bytes,
            stream::Request::SlowDown(retry_after) => {
                let answer = wire::slow_down(retry_after);
                stream::write_reply(&*self.runtime, send, &answer, stream::REQUEST_BUDGET).await;
                return Ok(());
            }
            // A frame this layer cannot read is answered nothing: nothing ran and nothing is
            // held, so the stream ends and the caller's own read answers "not reached".
            stream::Request::TooLong | stream::Request::Stopped => return Ok(()),
        };
        if !wire::decodes_request(&bytes) {
            return Ok(());
        }
        let answer = match self.rights.may_list_tools(&peer, &*self.floor, now)? {
            // The catalogue is this machine's, whole and in declaration order: a peer holding
            // the right sees all of it, and only execution can be filtered per pair.
            Admission::Allowed { .. } => wire::catalogue(&self.catalogue),
            Admission::Unbound => wire::not_ready(),
            Admission::Refused(refusal) => wire::refused(refusal.wire_step()),
        };
        stream::write_reply(&*self.runtime, send, &answer, stream::REQUEST_BUDGET).await;
        Ok(())
    }
}

/// Offer one listing over `connection` and read the answer.
///
/// `None` when no stream was opened, the write did not finish and nothing was answered behind it,
/// no answer came within the budget, or the answer is not one this build reads. A listing is a
/// read: nothing may have run, so there is no outcome to mark.
async fn offer(
    runtime: &dyn Runtime,
    connection: &Connection,
    deadline: Instant,
) -> Option<Listing> {
    let bytes = stream::exchange(
        runtime,
        connection,
        &wire::request(),
        LISTING_ANSWER_BYTES,
        deadline,
    )
    .await;
    match bytes {
        stream::Exchange::Sent {
            answer: Some(bytes),
        }
        | stream::Exchange::Answered(bytes) => wire::decode_listing(&bytes),
        stream::Exchange::Sent { answer: None } | stream::Exchange::NotSent => None,
    }
}

impl ToolError {
    /// Whether a person's act can change this: the one question every failure answers the same way.
    ///
    /// A catalogue the host declared is the host's to correct, so no person's act changes it.
    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        false
    }
}

impl ToolNameError {
    /// Whether a person's act can change this: the one question every failure answers the same way.
    ///
    /// A tool name the host declared is the host's to correct, so no person's act changes it.
    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        false
    }
}
