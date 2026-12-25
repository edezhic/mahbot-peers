//! The tools one machine offers: a catalogue its product declares, and a tool call's name.
//!
//! A catalogue lives in memory only and is not a durable format. A name is 1 to
//! `MAX_TOOL_NAME_BYTES` bytes of ASCII letters, digits, `-` and `_`, matched exactly, and two
//! names that are the same letters in any case are refused. Listing and invoking are both covered
//! by `Capability::WORK`, and a listing spends no action; an allowed listing writes no audit row,
//! and a refusal is recorded as `Act::ListingRefused`. A catalogue answer is charged to the peer's
//! shared in-flight budget before it is encoded, and a listing the budget cannot admit is answered
//! with the service's slow-down.

mod wire;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::{Connection, Endpoint, RecvStream, Runtime, SendStream};

use crate::identity::Fingerprint;
use crate::peer::access::breaks_a_line;
use crate::peer::audit::{Act, AuditLog};
use crate::peer::budget::{BUDGET_RETRY, Budget, Direction};
use crate::peer::connect::{Connections, ReachFault};
use crate::peer::listings::Listings;
use crate::peer::moment::Moment;
use crate::peer::record::RecordStore;
use crate::peer::refusal::{Refusal, Step};
use crate::peer::rights::{Admission, Floor, Rights, RightsError, Supplies};
use crate::peer::stream;
use crate::peer::tlv;
use crate::peer::window::Windows;
use crate::retry::Retry;

pub const MAX_TOOL_NAME_BYTES: usize = 32;

/// The most bytes a catalogue's own fields may occupy: every tool's name and description fields.
pub const MAX_CATALOGUE_BYTES: usize = 32 * 1024;

// The catalogue travels as one field, and a field's length is a `u16`.
const _: () = assert!(
    MAX_CATALOGUE_BYTES <= u16::MAX as usize,
    "a catalogue longer than a field can name cannot travel in one field"
);

pub const LISTING_WINDOW: Duration = Duration::from_secs(60);

pub const MAX_LISTINGS_PER_WINDOW: u32 = 1024;

/// The most bytes a listing request may occupy; a longer one is refused without being decoded.
const LISTING_REQUEST_BYTES: usize = 64;

/// How many bytes of a listing answer this build reads; a catalogue at the bound comes back whole.
pub(crate) const LISTING_ANSWER_BYTES: usize = MAX_CATALOGUE_BYTES + 256;

pub(crate) use wire::LISTING_MAGIC;

#[derive(Clone, PartialEq, Eq)]
pub struct Tool {
    name: String,
    description: String,
}

impl Tool {
    /// Declare one tool; the description's leading and trailing whitespace is removed here.
    #[must_use]
    pub fn new(name: impl Into<String>, description: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            description: description.into().trim().to_owned(),
        }
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The description a peer's person reads, with its leading and trailing whitespace removed.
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

mod tool_tag {
    pub const NAME: u8 = 0x01;
    pub const DESCRIPTION: u8 = 0x02;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Catalogue(Vec<Tool>);

impl Catalogue {
    /// A catalogue of `tools`, in declaration order; an empty one is legal.
    #[must_use]
    pub const fn new(tools: Vec<Tool>) -> Self {
        Self(tools)
    }

    pub fn iter(&self) -> std::slice::Iter<'_, Tool> {
        self.0.iter()
    }

    #[must_use]
    pub(crate) fn get(&self, name: &str) -> Option<&Tool> {
        self.0.iter().find(|tool| tool.name == name)
    }

    /// The number [`MAX_CATALOGUE_BYTES`] bounds, counted as that constant counts it.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        self.0
            .iter()
            .map(|tool| 2 * tlv::HEADER_BYTES + tool.name.len() + tool.description.len())
            .sum()
    }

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

    /// The catalogue's bytes: every tool's name field and description field, in declaration order.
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

    /// One catalogue, from the bytes a listing carried; `None` when they are not one, including a
    /// tool field with an unknown tag.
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
                _ => return None,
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

// clippy's `iter_without_into_iter` requires this once the by-reference iterator is public.
impl<'a> IntoIterator for &'a Catalogue {
    type Item = &'a Tool;
    type IntoIter = std::slice::Iter<'a, Tool>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToolNameError {
    Empty,
    TooLong { bytes: usize },
    Character { character: char },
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

#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToolError {
    Name {
        entry: usize,
        reason: ToolNameError,
    },
    /// Two entries have the same name in any case, so no person could tell them apart.
    Duplicate {
        entry: usize,
        first: usize,
        name: String,
    },
    /// One entry's description holds a character that would break or reorder its line.
    Description {
        entry: usize,
        character: char,
    },
    TooLarge {
        bytes: usize,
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

/// The answer to one listing, composed by the receiving machine: a catalogue, a pair not yet
/// bound, a pair not reached, a slow-down or a refusal; no two are merged into one "no".
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Listing {
    Catalogue(Catalogue),
    /// Neither a binding nor a claim has reached the receiver; the caller may ask again.
    NotReady,
    /// The pair could not be reached: no connection was ready within the reach budget, or the
    /// request or its answer did not complete.
    NotReached,
    /// An answer arrived that this build does not read; nothing was taken.
    Unreadable,
    SlowDown {
        /// How long until the receiver's window turns or local capacity has room, at least
        /// `MIN_THROTTLE_WAIT`.
        retry_after: Duration,
    },
    /// The receiving machine refused it at this step and with this retry; the step and retry are
    /// all the sender is told. A request arrives on an adopted connection, so a good pair is
    /// refused at [`Step::Right`] or [`Step::Floor`], and [`Step::Authenticate`] only when the
    /// record stopped vouching for it.
    Refused {
        step: Step,
        retry: Retry,
    },
    /// The receiving machine's product refused the listing; a person cannot mend it.
    RefusedByProduct,
    /// The receiving machine could not record its decision.
    Unauthorised {
        retry: Retry,
    },
}

impl Listing {
    #[must_use]
    pub fn catalogue(&self) -> Option<&Catalogue> {
        match self {
            Self::Catalogue(catalogue) => Some(catalogue),
            _ => None,
        }
    }

    /// Whether trying the same listing again later, with nobody changing anything, may succeed, and
    /// the shortest relative wait the library knows; `None` when the answer is not a failure.
    #[must_use]
    pub fn retry(&self) -> Option<Retry> {
        match self {
            Self::Catalogue(_) => None,
            Self::NotReady => Some(Retry::Later),
            Self::NotReached => Some(Retry::Now),
            Self::SlowDown { retry_after } => Some(Retry::After(*retry_after)),
            Self::Refused { retry, .. } | Self::Unauthorised { retry } => Some(*retry),
            Self::RefusedByProduct | Self::Unreadable => Some(Retry::Never),
        }
    }

    /// Whether a person's act can change this: `None` when the answer is not a failure, a refusal's
    /// step when it is, and true for a pair not yet named.
    #[must_use]
    pub fn person_can_help(&self) -> Option<bool> {
        match self {
            Self::Catalogue(_) => None,
            Self::Refused { step, .. } => Some(step.person_can_help()),
            Self::NotReady | Self::Unauthorised { .. } => Some(true),
            Self::RefusedByProduct
            | Self::NotReached
            | Self::SlowDown { .. }
            | Self::Unreadable => Some(false),
        }
    }
}

/// The tools layer of one machine: the catalogue it serves and the window it answers in.
pub(crate) struct Tools {
    catalogue: Arc<Catalogue>,
    pub(crate) rights: Rights,
    floor: Arc<dyn Floor>,
    moment: Arc<dyn Moment>,
    runtime: Arc<dyn Runtime>,
    listings: Option<Arc<dyn Listings>>,
    /// The receiver's token buckets, one per peer, in memory only.
    windows: Windows,
    /// The bytes this peer holds in flight across every service, shared with the other layers.
    budget: Arc<Budget>,
}

impl fmt::Debug for Tools {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tools")
            .field("catalogue", &self.catalogue)
            .finish_non_exhaustive()
    }
}

impl Tools {
    /// Build the layer over a catalogue, the records and the log, and the runtime it answers on.
    /// The catalogue is validated here and again by `Machine::open`, deliberately.
    #[expect(
        clippy::too_many_arguments,
        reason = "one supply per product surface, named at the one call site that wires them"
    )]
    pub(crate) fn open(
        records: RecordStore,
        audit: AuditLog,
        floor: Arc<dyn Floor>,
        moment: Arc<dyn Moment>,
        work: bool,
        catalogue: Arc<Catalogue>,
        listings: Option<Arc<dyn Listings>>,
        runtime: Arc<dyn Runtime>,
        budget: Arc<Budget>,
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
            listings,
            windows: Windows::new(),
            budget,
        })
    }

    /// Ask `peer` for its catalogue. The record is read first, so a forgotten, untrusted or closed
    /// pair is refused before anything is sent; a pair that is not up is dialled, and a dial that
    /// names its own failure is that refusal. A catalogue answer is the pair's traffic.
    pub(crate) async fn list(
        &self,
        connections: &Connections,
        endpoint: &Endpoint,
        peer: &Fingerprint,
    ) -> Result<Listing, Refusal> {
        let now = self.runtime.now();
        let (traffic, deadline) = match connections.reach_vouched(endpoint, peer, now).await {
            Ok(reached) => reached,
            Err(ReachFault::Unusable(error)) => return Err(error.into()),
            Err(ReachFault::Refused(refusal)) => return Err(refusal),
            // Nothing was named: no connection became ready within the budget.
            Err(ReachFault::NotReached) => return Ok(Listing::NotReached),
        };
        // Held through the answer and its decoding, until the listing leaves this layer.
        let Some(_charge) = self
            .budget
            .charge(peer, Direction::Outbound, LISTING_ANSWER_BYTES)
        else {
            return Ok(Listing::SlowDown {
                retry_after: BUDGET_RETRY,
            });
        };
        let offered = {
            let _round = traffic.round();
            offer(&*self.runtime, traffic.connection(), deadline).await
        };
        let answer = match offered {
            Offered::Answer(answer) => answer,
            Offered::Unreadable => return Ok(Listing::Unreadable),
            // The request or answer did not complete: nothing was taken, so nothing is held.
            Offered::NotReached => return Ok(Listing::NotReached),
        };
        // Only an answered catalogue means the receiver served the request; others took nothing.
        if matches!(answer, Listing::Catalogue(_)) {
            traffic.took();
        }
        Ok(answer)
    }

    pub(crate) async fn receive(
        &self,
        peer: Fingerprint,
        send: SendStream,
        mut recv: RecvStream,
        prefix: Vec<u8>,
    ) -> Result<(), RightsError> {
        let now = self.moment.now();
        let retry_after = self
            .windows
            .admit(&peer, now, LISTING_WINDOW, MAX_LISTINGS_PER_WINDOW);
        // A throttled request drains its frame and answers SlowDown even if the drain fails.
        let bytes = stream::read_rest(
            &*self.runtime,
            &mut recv,
            prefix,
            LISTING_REQUEST_BYTES,
            if retry_after.is_some() {
                stream::REQUEST_DRAIN
            } else {
                stream::REQUEST_BUDGET
            },
        )
        .await;
        if let Some(retry_after) = retry_after {
            let answer = wire::slow_down(retry_after);
            stream::write_reply(&*self.runtime, send, &answer, stream::REQUEST_BUDGET).await;
            return Ok(());
        }
        let Ok(bytes) = bytes else {
            // A frame this layer cannot read is answered nothing; the caller's own read answers.
            return Ok(());
        };
        if !wire::is_request(&bytes) {
            return Ok(());
        }
        drop(bytes);
        let (answer, _charge) = match self.rights.may_list_tools(&peer, &*self.floor, now)? {
            // The catalogue is this machine's, whole and in declaration order.
            Admission::Allowed { pair, right, .. } => {
                if crate::peer::listings::refuses(self.listings.as_ref(), |listings| {
                    listings.refuses_tools(&peer)
                }) {
                    if let Err(error) = self.rights.audit_refusal(
                        now,
                        Act::ListingRefused {
                            pair,
                            capability: right.capability(),
                            refusal: Refusal::Product,
                        },
                    ) {
                        stream::write_reply(
                            &*self.runtime,
                            send,
                            &wire::unauthorised(error.retry()),
                            stream::REQUEST_BUDGET,
                        )
                        .await;
                        return Err(error);
                    }
                    (wire::product_refused(), None)
                } else {
                    match self
                        .budget
                        .charge(&peer, Direction::Inbound, LISTING_ANSWER_BYTES)
                    {
                        None => (wire::slow_down(BUDGET_RETRY), None),
                        Some(mut held) => {
                            let answer = wire::catalogue(&self.catalogue);
                            held.resize(answer.len());
                            (answer, Some(held))
                        }
                    }
                }
            }
            Admission::Unbound => (wire::not_ready(), None),
            Admission::Refused(refusal) => {
                (wire::refused(refusal.wire_step(), refusal.retry()), None)
            }
        };
        stream::write_reply(&*self.runtime, send, &answer, stream::REQUEST_BUDGET).await;
        Ok(())
    }
}

/// What one listing offer produced: an answer, an answer this build cannot read, or none.
enum Offered {
    Answer(Listing),
    Unreadable,
    NotReached,
}

/// Offer one listing and read the answer; nothing may have run on any failure.
async fn offer(runtime: &dyn Runtime, connection: &Connection, deadline: Instant) -> Offered {
    let bytes = stream::exchange(
        runtime,
        connection,
        &wire::encode_request(),
        LISTING_ANSWER_BYTES,
        deadline,
    )
    .await;
    match bytes {
        stream::Exchange::Sent {
            answer: Some(bytes),
        }
        | stream::Exchange::Answered(bytes) => match wire::decode_listing(&bytes) {
            Some(listing) => Offered::Answer(listing),
            None => Offered::Unreadable,
        },
        stream::Exchange::Sent { answer: None } | stream::Exchange::NotSent => Offered::NotReached,
    }
}

impl ToolError {
    /// Whether trying the same operation again later, with nobody changing anything, may succeed:
    /// a catalogue the host declared stays as declared.
    #[must_use]
    pub const fn retry(&self) -> Retry {
        Retry::Never
    }

    /// Whether a person's act can change this: a catalogue the host declared is the host's to fix.
    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        false
    }
}

impl ToolNameError {
    /// Whether trying the same operation again later, with nobody changing anything, may succeed:
    /// a name the host declared stays as declared.
    #[must_use]
    pub const fn retry(&self) -> Retry {
        Retry::Never
    }

    /// Whether a person's act can change this: a tool name the host declared is the host's to fix.
    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        false
    }
}
