//! The second level of the peer record: the connection, the pair and the rights. A right belongs to
//! one pair — a machine together with the assistant it is connected to — so a machine moved to
//! another assistant never inherits the previous pair's rights. The five capabilities are a closed
//! list, and the two file capabilities are distinct rights: "take files from me" is byte 2 and "put
//! files on me" is byte 5.

use std::fmt;

use crate::identity::Fingerprint;
use crate::peer::record::{MAX_DURATION, Timestamp};
use crate::peer::tlv;
use crate::retry::Retry;

/// Bounded so a peer cannot grow a record with one field, and so a label shown to a person stays a
/// label.
pub const MAX_LABEL_BYTES: usize = 128;

const FACT_MAGIC: &[u8] = b"mahbot-peer-binding";

/// The binding fact's own durable format version, separate from the peer protocol's version: a
/// protocol change must not make every stored binding and claim unreadable.
pub const FACT_VERSION: u8 = 1;

mod fact_tag {
    pub const ACCOUNT: u8 = 0x01;
    pub const INSTANCE: u8 = 0x02;
    pub const ASSISTANT: u8 = 0x03;
    pub const DECIDED_AT: u8 = 0x04;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LabelError {
    Empty,
    TooLong { bytes: usize },
    Control,
}

/// Whether `character` would break or reorder the line a label is shown on, the Arabic letter mark
/// included.
pub(crate) fn breaks_a_line(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            '\u{061c}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{200e}'
                | '\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}'
        )
}

impl fmt::Display for LabelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("a label cannot be empty or only whitespace"),
            Self::TooLong { bytes } => {
                write!(
                    f,
                    "a label of {bytes} bytes is longer than {MAX_LABEL_BYTES}"
                )
            }
            Self::Control => {
                f.write_str("a label cannot hold a character that breaks or reorders the line")
            }
        }
    }
}

impl std::error::Error for LabelError {}

/// Constructed only through `Label::new`, so a label that reaches a record or a wire fact is one a
/// person can be shown.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Label(String);

impl Label {
    pub fn new(text: &str) -> Result<Self, LabelError> {
        if text.trim().is_empty() {
            return Err(LabelError::Empty);
        }
        if text.len() > MAX_LABEL_BYTES {
            return Err(LabelError::TooLong { bytes: text.len() });
        }
        if text.chars().any(breaks_a_line) {
            return Err(LabelError::Control);
        }
        Ok(Self(text.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn encode_into(&self, bytes: &mut Vec<u8>) {
        let length = u16::try_from(self.0.len()).expect("a label is at most 128 bytes");
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(self.0.as_bytes());
    }

    pub(crate) fn decode_from(bytes: &[u8]) -> Result<(Self, &[u8]), String> {
        let (length, rest) = bytes
            .split_first_chunk::<2>()
            .ok_or_else(|| "has no label length".to_owned())?;
        let length = usize::from(u16::from_be_bytes(*length));
        let (text, rest) = rest
            .split_at_checked(length)
            .ok_or_else(|| "a label runs past the end".to_owned())?;
        let text = std::str::from_utf8(text).map_err(|_| "a label is not UTF-8".to_owned())?;
        let label = Self::new(text).map_err(|error| error.to_string())?;
        Ok((label, rest))
    }

    /// Bytes after the value are refused rather than read as the value's prefix: a field's shape is
    /// fixed once.
    pub(crate) fn decode_whole(bytes: &[u8]) -> Result<Self, String> {
        let (label, rest) = Self::decode_from(bytes)?;
        if rest.is_empty() {
            Ok(label)
        } else {
            Err("has bytes after its label".to_owned())
        }
    }
}

impl fmt::Display for Label {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A distinct type per role, so an account cannot be passed where an instance is meant; the crate
/// never reads one to decide anything.
macro_rules! label_role {
    ($role:literal, $(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(Label);

        impl $name {
            #[doc = concat!("Read the ", $role, " label.")]
            pub fn new(text: &str) -> Result<Self, LabelError> {
                Label::new(text).map(Self)
            }

            #[doc = concat!("The ", $role, " label.")]
            #[must_use]
            pub fn label(&self) -> &Label {
                &self.0
            }

            pub(crate) const fn from_label(label: Label) -> Self {
                Self(label)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }
    };
}

label_role! {
    "account",
    Account
}

label_role! {
    "instance",
    Instance
}

label_role! {
    "person",
    PersonName
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pair {
    peer: Fingerprint,
    assistant: Label,
}

impl Pair {
    #[must_use]
    pub fn new(peer: Fingerprint, assistant: &Label) -> Self {
        Self {
            peer,
            assistant: assistant.clone(),
        }
    }

    #[must_use]
    pub fn of_binding(peer: Fingerprint, binding: &Binding) -> Self {
        Self::new(peer, binding.fact().assistant())
    }

    #[must_use]
    pub fn of_claim(claim: &Claim) -> Self {
        Self {
            peer: claim.peer,
            assistant: claim.fact.assistant.clone(),
        }
    }

    pub(crate) const fn from_parts(peer: Fingerprint, assistant: Label) -> Self {
        Self { peer, assistant }
    }

    #[must_use]
    pub const fn peer(&self) -> &Fingerprint {
        &self.peer
    }

    #[must_use]
    pub const fn assistant(&self) -> &Label {
        &self.assistant
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Capability(Kind);

/// Each capability's byte, so a value outside the five cannot be held: the discriminants are the
/// encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
enum Kind {
    Write = 1,
    TakeFiles = 2,
    Work = 3,
    SeeScreen = 4,
    PutFiles = 5,
}

impl Capability {
    pub const WRITE: Self = Self(Kind::Write);
    pub const TAKE_FILES: Self = Self(Kind::TakeFiles);
    /// One right covers acting and enumerating, so a peer that may run a tool may also see the
    /// catalogue. The floor is asked with the pair and this capability only, so it cannot say "may
    /// run tools but may not see the catalogue".
    pub const WORK: Self = Self(Kind::Work);
    /// This build serves watching only. The floor refuses the whole of the capability either way,
    /// and a machine with no capture supply must not grant it.
    pub const SEE_SCREEN: Self = Self(Kind::SeeScreen);
    pub const PUT_FILES: Self = Self(Kind::PutFiles);

    pub const ALL: [Self; 5] = [
        Self::WRITE,
        Self::TAKE_FILES,
        Self::WORK,
        Self::SEE_SCREEN,
        Self::PUT_FILES,
    ];

    #[must_use]
    pub const fn from_byte(byte: u8) -> Option<Self> {
        let mut index = 0;
        while index < Self::ALL.len() {
            let capability = Self::ALL[index];
            if capability.as_byte() == byte {
                return Some(capability);
            }
            index += 1;
        }
        None
    }

    #[must_use]
    pub const fn as_byte(self) -> u8 {
        self.0 as u8
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.0 {
            Kind::Write => "write to me",
            Kind::TakeFiles => "take files from me",
            Kind::Work => "work on me",
            Kind::SeeScreen => "see the screen",
            Kind::PutFiles => "put files on me",
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Issuer {
    Default,
    Person(PersonName),
}

impl fmt::Display for Issuer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Default => f.write_str("the default"),
            Self::Person(person) => write!(f, "{person}"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Standing {
    Live,
    Withdrawn(Timestamp),
    /// The moment is the term's end, never when this machine noticed it, so one ending reads the
    /// same however often it is asked.
    Ended(Timestamp),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Term {
    end: Timestamp,
    ended_at: Option<Timestamp>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Right {
    assistant: Label,
    capability: Capability,
    term: Option<Term>,
    issuer: Issuer,
    withdrawn_at: Option<Timestamp>,
}

impl Right {
    pub(crate) fn new(
        assistant: Label,
        capability: Capability,
        expires_at: Option<Timestamp>,
        issuer: Issuer,
    ) -> Self {
        Self {
            assistant,
            capability,
            term: expires_at.map(|end| Term {
                end,
                ended_at: None,
            }),
            issuer,
            withdrawn_at: None,
        }
    }

    #[must_use]
    pub const fn assistant(&self) -> &Label {
        &self.assistant
    }

    #[must_use]
    pub const fn capability(&self) -> Capability {
        self.capability
    }

    #[must_use]
    pub const fn expires_at(&self) -> Option<Timestamp> {
        match self.term {
            Some(term) => Some(term.end),
            None => None,
        }
    }

    #[must_use]
    pub const fn issuer(&self) -> &Issuer {
        &self.issuer
    }

    #[must_use]
    pub const fn withdrawn_at(&self) -> Option<Timestamp> {
        self.withdrawn_at
    }

    #[must_use]
    pub const fn ended_at(&self) -> Option<Timestamp> {
        match self.term {
            Some(term) => term.ended_at,
            None => None,
        }
    }

    /// A withdrawal is reported before a term that passed while it was already withdrawn: both stop
    /// it, and the person's act is the one that explains why.
    #[must_use]
    pub(crate) fn standing(&self, now: Timestamp) -> Standing {
        if let Some(at) = self.withdrawn_at {
            return Standing::Withdrawn(at);
        }
        match self.term {
            Some(term) if term.ended_at.is_some() || now >= term.end => Standing::Ended(term.end),
            _ => Standing::Live,
        }
    }

    /// A stored term whose end lies farther away than the crate can wait reads as no term: the
    /// right never ends, and no wait is ever derived from the stored expiry.
    #[must_use]
    pub(crate) fn bounded(mut self, now: Timestamp) -> Self {
        if let Some(term) = self.term
            && term.ended_at.is_none()
            && term.end.unix_seconds().saturating_sub(now.unix_seconds()) > MAX_DURATION.as_secs()
        {
            self.term = None;
        }
        self
    }

    pub(crate) fn withdrawn(mut self, at: Timestamp) -> Self {
        self.withdrawn_at = Some(at);
        self
    }

    pub(crate) fn ended(mut self, at: Timestamp) -> Self {
        self.term = self.term.map(|term| Term {
            ended_at: Some(at),
            ..term
        });
        self
    }

    pub(crate) fn regranted(mut self, expires_at: Option<Timestamp>, issuer: Issuer) -> Self {
        self.term = expires_at.map(|end| Term {
            end,
            ended_at: None,
        });
        self.issuer = issuer;
        self.withdrawn_at = None;
        self
    }

    pub(crate) fn encode_body(&self) -> Vec<u8> {
        let mut body = Vec::with_capacity(32);
        body.push(self.capability.as_byte());
        self.assistant.encode_into(&mut body);
        put_moment(&mut body, self.expires_at());
        match &self.issuer {
            Issuer::Default => body.push(1),
            Issuer::Person(person) => {
                body.push(2);
                person.label().encode_into(&mut body);
            }
        }
        put_moment(&mut body, self.withdrawn_at);
        put_moment(&mut body, self.ended_at());
        body
    }

    /// Refusing a capability this build does not know: the record reads exactly the shape it
    /// writes.
    pub(crate) fn decode_body(body: &[u8]) -> Result<Self, String> {
        let (capability, rest) = body
            .split_first()
            .ok_or_else(|| "names no capability".to_owned())?;
        let (assistant, rest) = Label::decode_from(rest)?;
        let (expires_at, rest) = take_moment(rest)?;
        let (&kind, rest) = rest
            .split_first()
            .ok_or_else(|| "names no issuer".to_owned())?;
        let (issuer, rest) = match kind {
            1 => (Issuer::Default, rest),
            2 => {
                let (name, rest) = Label::decode_from(rest)?;
                (Issuer::Person(PersonName::from_label(name)), rest)
            }
            other => return Err(format!("has issuer kind {other}")),
        };
        let (withdrawn_at, rest) = take_moment(rest)?;
        let (ended_at, rest) = take_moment(rest)?;
        if !rest.is_empty() {
            return Err("has bytes after the right".to_owned());
        }
        let capability = Capability::from_byte(*capability)
            .ok_or_else(|| "names a capability this build does not know".to_owned())?;
        let term = match expires_at {
            Some(end) => Some(Term { end, ended_at }),
            None if ended_at.is_none() => None,
            None => return Err("names an ending with no term".to_owned()),
        };
        Ok(Self {
            assistant,
            capability,
            term,
            issuer,
            withdrawn_at,
        })
    }
}

fn put_moment(bytes: &mut Vec<u8>, moment: Option<Timestamp>) {
    match moment {
        Some(moment) => {
            bytes.push(1);
            bytes.extend_from_slice(&moment.unix_seconds().to_be_bytes());
        }
        None => bytes.push(0),
    }
}

fn take_moment(bytes: &[u8]) -> Result<(Option<Timestamp>, &[u8]), String> {
    let (&present, rest) = bytes
        .split_first()
        .ok_or_else(|| "has no moment".to_owned())?;
    match present {
        0 => Ok((None, rest)),
        1 => {
            let (seconds, rest) = rest
                .split_first_chunk::<8>()
                .ok_or_else(|| "has a moment shorter than eight bytes".to_owned())?;
            Ok((
                Some(Timestamp::from_unix_seconds(u64::from_be_bytes(*seconds))),
                rest,
            ))
        }
        other => Err(format!("has moment presence {other}")),
    }
}

/// The binding is this machine's own decision, and it is exactly the `Fact` that travels: one field
/// set, one encoder, one decoder, and the record's body is the fact's bytes. What the other side
/// receives is a `Claim` — never authority, and never the other machine's binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    fact: Fact,
}

impl Binding {
    /// The decision moment is not the caller's: the machine stamps it from the clock it was given.
    #[must_use]
    pub const fn new(account: Account, instance: Instance, assistant: Label) -> Self {
        Self {
            fact: Fact {
                account,
                instance,
                assistant,
                decided_at: Timestamp::from_unix_seconds(0),
            },
        }
    }

    #[must_use]
    pub(crate) const fn stamped(mut self, at: Timestamp) -> Self {
        self.fact.decided_at = at;
        self
    }

    #[must_use]
    pub const fn fact(&self) -> &Fact {
        &self.fact
    }

    pub(crate) fn encode_body(&self) -> Result<Vec<u8>, String> {
        self.fact.encode().map_err(|error| error.to_string())
    }

    pub(crate) fn decode_body(body: &[u8]) -> Result<Self, String> {
        Fact::decode_stored(body).map(|fact| Self { fact })
    }
}

/// A claim names the pair for this machine's person and grants nothing: nothing is allowed because
/// another machine said so.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claim {
    peer: Fingerprint,
    fact: Fact,
}

impl Claim {
    #[must_use]
    pub const fn fact(&self) -> &Fact {
        &self.fact
    }

    #[must_use]
    pub const fn decided_at(&self) -> Timestamp {
        self.fact.decided_at
    }
}

/// The binding as it travels and as a record keeps it: `mahbot-peer-binding`, `FACT_VERSION`,
/// then `[tag][len u16 big-endian][body]` fields: `0x01` the account label, `0x02` the instance
/// label, `0x03` the assistant's name, `0x04` the decision moment (8, seconds). A label is
/// `[len u16][bytes]`. The version byte is the fact format's own, separate from the peer protocol
/// version; an unknown field tag is refused, as there is no additivity and no forward
/// compatibility.
#[derive(Clone, PartialEq, Eq)]
pub struct Fact {
    account: Account,
    instance: Instance,
    assistant: Label,
    decided_at: Timestamp,
}

impl fmt::Debug for Fact {
    /// The decision moment is printed only once the machine stamped it. Unix second zero is the
    /// sentinel, so a machine whose clock reads the epoch itself renders as unstamped.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut held = f.debug_struct("Fact");
        held.field("account", &self.account)
            .field("instance", &self.instance)
            .field("assistant", &self.assistant);
        if self.decided_at != Timestamp::from_unix_seconds(0) {
            held.field("decided_at", &self.decided_at);
        }
        held.finish()
    }
}

impl Fact {
    pub(crate) fn version_of(bytes: &[u8]) -> Option<u8> {
        bytes
            .strip_prefix(FACT_MAGIC)
            .and_then(<[u8]>::first)
            .copied()
    }

    pub fn encode(&self) -> Result<Vec<u8>, FactError> {
        let mut bytes = Vec::with_capacity(32);
        bytes.extend_from_slice(FACT_MAGIC);
        bytes.push(FACT_VERSION);
        put_label_field(&mut bytes, fact_tag::ACCOUNT, self.account.label())?;
        put_label_field(&mut bytes, fact_tag::INSTANCE, self.instance.label())?;
        put_label_field(&mut bytes, fact_tag::ASSISTANT, &self.assistant)?;
        put_fact_field(
            &mut bytes,
            fact_tag::DECIDED_AT,
            &self.decided_at.unix_seconds().to_be_bytes(),
        )?;
        Ok(bytes)
    }

    /// A missing field, a bad label, a field with bytes after its value, an unknown tag, or another
    /// version is a refusal. A repeated field keeps its last value; `decode_stored` requires
    /// canonical bytes instead.
    pub fn decode(bytes: &[u8]) -> Result<Self, FactError> {
        let rest = bytes.strip_prefix(FACT_MAGIC).ok_or(FactError::Magic)?;
        let (&version, rest) = rest.split_first().ok_or(FactError::Magic)?;
        if version != FACT_VERSION {
            return Err(FactError::Version { found: version });
        }
        let mut account = None;
        let mut instance = None;
        let mut assistant = None;
        let mut decided_at = None;
        for field in tlv::Fields::new(rest) {
            let (tag, body) = field.map_err(field_fault)?;
            match tag {
                fact_tag::ACCOUNT => account = Some(Account::from_label(read_label(tag, body)?)),
                fact_tag::INSTANCE => instance = Some(Instance::from_label(read_label(tag, body)?)),
                fact_tag::ASSISTANT => assistant = Some(read_label(tag, body)?),
                fact_tag::DECIDED_AT => {
                    let seconds = tlv::u64_of(tag, body).map_err(field_fault)?;
                    decided_at = Some(Timestamp::from_unix_seconds(seconds));
                }
                _ => {
                    return Err(FactError::Field {
                        tag,
                        detail: "is not a field this build reads".to_owned(),
                    });
                }
            }
        }
        Ok(Self {
            account: account.ok_or(FactError::Missing { field: "account" })?,
            instance: instance.ok_or(FactError::Missing { field: "instance" })?,
            assistant: assistant.ok_or(FactError::Missing { field: "assistant" })?,
            decided_at: decided_at.ok_or(FactError::Missing {
                field: "decision moment",
            })?,
        })
    }

    /// A fact in a record is a field this build wrote, so it is exactly `encode`'s bytes: each
    /// field once, in that order. The check re-encodes what it read, which buys one encoder and one
    /// parser rather than a second parser that could drift from the writer.
    pub(crate) fn decode_stored(bytes: &[u8]) -> Result<Self, String> {
        let fact = Self::decode(bytes).map_err(|error| error.to_string())?;
        let canonical = fact.encode().map_err(|error| error.to_string())?;
        if canonical == bytes {
            Ok(fact)
        } else {
            Err("is not a fact this build writes".to_owned())
        }
    }

    #[must_use]
    pub const fn account(&self) -> &Account {
        &self.account
    }

    #[must_use]
    pub const fn instance(&self) -> &Instance {
        &self.instance
    }

    #[must_use]
    pub const fn assistant(&self) -> &Label {
        &self.assistant
    }

    /// A binding this machine has not stamped yet has no decision moment a host reads.
    #[must_use]
    pub(crate) const fn decided_at(&self) -> Timestamp {
        self.decided_at
    }

    pub(crate) fn claim(self, peer: Fingerprint) -> Claim {
        Claim { peer, fact: self }
    }
}

/// Append one `[tag][len u16][body]` fact field.
fn put_fact_field(bytes: &mut Vec<u8>, tag: u8, body: &[u8]) -> Result<(), FactError> {
    tlv::put(bytes, tag, body).map_err(|error| FactError::Field {
        tag,
        detail: format!("is {} bytes long", error.len),
    })
}

/// Append one fact field holding a label's encoded bytes.
fn put_label_field(bytes: &mut Vec<u8>, tag: u8, label: &Label) -> Result<(), FactError> {
    let mut body = Vec::new();
    label.encode_into(&mut body);
    put_fact_field(bytes, tag, &body)
}

fn field_fault(error: tlv::FieldError) -> FactError {
    FactError::Field {
        tag: error.tag,
        detail: error.detail.to_owned(),
    }
}

/// A value with bytes after it is not this build's shape of the field, so it is refused.
fn read_label(tag: u8, body: &[u8]) -> Result<Label, FactError> {
    Label::decode_whole(body).map_err(|detail| FactError::Field { tag, detail })
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FactError {
    Magic,
    Version { found: u8 },
    Field { tag: u8, detail: String },
    Missing { field: &'static str },
}

impl fmt::Display for FactError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Magic => f.write_str("the bytes are not a connection fact"),
            Self::Version { found } => {
                write!(
                    f,
                    "the fact's version byte is {found}; this build writes {FACT_VERSION}"
                )
            }
            Self::Field { tag, detail } => write!(f, "fact field {tag:#04x} {detail}"),
            Self::Missing { field } => write!(f, "the fact names no {field}"),
        }
    }
}

impl std::error::Error for FactError {}

impl FactError {
    /// Whether trying the same operation again later, with nobody changing anything, may succeed,
    /// and the shortest relative wait the library knows.
    #[must_use]
    pub const fn retry(&self) -> Retry {
        Retry::Never
    }

    /// A fact of another version is one a person mends by running the build that wrote it; the
    /// other faults are bytes this build does not read at all.
    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        matches!(self, Self::Version { .. })
    }
}

impl LabelError {
    /// Whether trying the same operation again later, with nobody changing anything, may succeed,
    /// and the shortest relative wait the library knows.
    #[must_use]
    pub const fn retry(&self) -> Retry {
        Retry::Never
    }

    /// A label is a name the host passed, so no person's act gives this machine a different one:
    /// the host corrects it.
    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        false
    }
}
