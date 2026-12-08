//! The second level of the peer record: the connection, the pair and the rights.
//!
//! # Two levels
//!
//! A peer record has a machine level and a connection level. The machine level is
//! the record's: the key, the pairing, the address, the trust. This
//! module is the connection level's vocabulary: which account on which instance a
//! machine is connected to, which assistant it is bound to, the claim the other
//! side's decision left here, the five capabilities, the rights this machine holds
//! for the pair, and the moments that decide them. The record stores them in the
//! same per-peer file; `rights` is the decision and
//! `audit` is the record of it.
//!
//! # The pair
//!
//! The unit is a machine together with the assistant it is connected to. A right
//! belongs to that pair and to no other, so a machine moved to another assistant
//! starts with the new pair's rights and never inherits the previous pair's. The
//! assistant a machine is connected to is a decision on that machine — its own
//! binding — and the other side is shown that decision as a [`Claim`], which names
//! the pair for its own person and grants nothing. A machine that hosts no assistant
//! of its own may bind itself to the assistant a claim names — a [`Binding`] that is
//! then that machine's own record of the pair, not authority over the far side;
//! [`crate::peer::MachineConfig::binding`] states what a machine without one does.
//!
//! The plan's guest rule is the default's own shape: one capability, "write to me",
//! for every assistant, so a guest is never defaulted "work on me", "see the
//! screen" or "put files on me". Which assistant the product calls a guest therefore
//! changes no decision here, and the crate keeps the assistant's name without the
//! declaration; see [`Binding`].
//!
//! # Labels
//!
//! An account, an instance, an assistant and a person are labels the product
//! supplies, in its own words. The crate never invents one, never derives one from
//! a key, and never reads an account label to decide anything: a peer's name is its
//! key, and a key never becomes an account name. A label is 1 to
//! [`MAX_LABEL_BYTES`] bytes of UTF-8, not only whitespace, and holds nothing that
//! would break or reorder the line a person reads it on: no control character, no
//! line or paragraph separator, no direction mark.
//!
//! # The five capabilities
//!
//! Write to me, take files from me, work on me, see the screen, put files on me. The
//! list is closed: a capability that is not one of the five is never satisfied by
//! anything, and a record carrying one is refused rather than kept, because the durable formats
//! read exactly what this build writes.
//!
//! The two file capabilities are different rights and are named so a person cannot
//! confuse them: "put files on me" is a peer landing a file on this machine, and
//! "take files from me" is a peer fetching one from it. "Put files on me" is byte `5`,
//! distinct from "take files from me" at byte `2`, so the two are never the same right: a
//! reader that does not know the value satisfies nothing with it.
//!
//! The automatic default at a pair's coming-into-being is "write to me" and nothing
//! else: it covers messages and the addressed reply, and it never authorises a file
//! landing here. File ingress is a person's explicit grant, on the machine that bears
//! the effect.
//!
//! # What is not here
//!
//! The plan's scope field. No capability yet names a resource it would narrow —
//! "put files on me" included: it grants an undirected push into a place the product
//! chooses, so there is no resource the crate could name in a right — and
//! an invented vocabulary would fix a permanent format on a guess. The record reads exactly the
//! shape it writes, so a field arrives with a new version and its migration, never as an extra
//! tag a reader tolerates; a binding or a right body this build cannot read whole is a refusal.

use std::fmt;

use crate::identity::Fingerprint;
use crate::peer::PROTOCOL_VERSION;
use crate::peer::record::Timestamp;
use crate::peer::tlv;

/// The most bytes a label may have.
///
/// Bounded so a peer cannot grow a record with one field, and so a label shown to a
/// person stays a label. A hundred and twenty-eight bytes is far more than any
/// account, instance or assistant name the product supplies.
pub const MAX_LABEL_BYTES: usize = 128;

/// The bytes a [`Fact`] opens with.
const FACT_MAGIC: &[u8] = b"mahbot-peer-binding";

/// The fact's field tags.
mod fact_tag {
    pub const ACCOUNT: u8 = 0x01;
    pub const INSTANCE: u8 = 0x02;
    pub const ASSISTANT: u8 = 0x03;
    pub const DECIDED_AT: u8 = 0x04;
}

/// Why a label is not one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LabelError {
    /// The label is empty or holds only whitespace. A name that names nothing a
    /// person can see cannot be shown as one.
    Empty,
    /// The label is longer than [`MAX_LABEL_BYTES`].
    TooLong { bytes: usize },
    /// The label holds a character that would break or reorder the line a person
    /// reads it on: a control character, a line or paragraph separator, or a
    /// direction mark.
    Control,
}

/// Whether `character` would break or reorder the line a label is shown on: a
/// control character, a line or paragraph separator, or a direction mark — including
/// the Arabic letter mark, which reorders a line exactly as the right-to-left mark
/// does.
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

/// A name the product supplies: an account, an instance, an assistant or a person.
///
/// Constructed only through [`Label::new`], so a label that reaches a record or a
/// wire fact is one a person can be shown: not blank, not oversized, and nothing in
/// it that would break or reorder the line it is shown on.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Label(String);

impl Label {
    /// Read a label, refusing one that is empty or only whitespace, oversized, or
    /// carrying a character that breaks or reorders a line.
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

    /// The label's text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The label's bytes, as a record and a wire fact carry them.
    pub(crate) fn encode_into(&self, bytes: &mut Vec<u8>) {
        let length = u16::try_from(self.0.len()).expect("a label is at most 128 bytes");
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(self.0.as_bytes());
    }

    /// Read one `[len u16][bytes]` label, answering it and the rest.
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

    /// Read one label that must be the whole field it sits in.
    ///
    /// Bytes after the value are not this build's shape of the field, so they are
    /// refused rather than read as the value's prefix: a field's shape is fixed once, and
    /// nothing is tolerated inside a version.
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

/// Define a role's label: the product's own word for one role, kept a distinct type so
/// an account cannot be passed where an instance is meant. The crate never reads one to
/// decide anything; a role label is shown, and nothing else.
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

            /// Wrap a label this crate has already validated.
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
    /// The account on an instance, as the machine that decided the fact names it.
    Account
}

label_role! {
    "instance",
    /// The instance the account lives on, as the machine that decided the fact names it.
    Instance
}

label_role! {
    "person",
    /// A person on this machine, as the product names them.
    ///
    /// The crate never invents one: a person is the product's fact, and the record
    /// carries the product's own words for who acted.
    PersonName
}

/// One machine and the assistant it is connected to: the unit a right belongs to.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pair {
    peer: Fingerprint,
    assistant: Label,
}

impl Pair {
    /// The pair of `peer` and the assistant the product names.
    #[must_use]
    pub fn new(peer: Fingerprint, assistant: &Label) -> Self {
        Self {
            peer,
            assistant: assistant.clone(),
        }
    }

    /// The pair the binding names.
    #[must_use]
    pub fn of_binding(peer: Fingerprint, binding: &Binding) -> Self {
        Self::new(peer, binding.fact().assistant())
    }

    /// The pair the claim names.
    ///
    /// A claim names the pair for this machine's own person and grants nothing: the
    /// rights it selects are this machine's, and the other side's word is what
    /// labelled them, not what allowed them.
    #[must_use]
    pub fn of_claim(claim: &Claim) -> Self {
        Self {
            peer: claim.peer,
            assistant: claim.fact.assistant.clone(),
        }
    }

    /// The pair a record's fields name, for a decoder that read them apart.
    pub(crate) const fn from_parts(peer: Fingerprint, assistant: Label) -> Self {
        Self { peer, assistant }
    }

    /// The machine.
    #[must_use]
    pub const fn peer(&self) -> &Fingerprint {
        &self.peer
    }

    /// The assistant's name.
    #[must_use]
    pub const fn assistant(&self) -> &Label {
        &self.assistant
    }
}

/// The five capabilities, as a closed list.
///
/// A value outside the list is not a capability: a name that is not one of the five is satisfied by
/// nothing, and a record carrying one is refused when it is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Capability(Kind);

/// Each capability's byte, so a value outside the five cannot be held. The discriminants are the
/// encoding: `as_byte` reads one and `from_byte` looks it up.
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
    /// Write to me: a message addressed to this machine's assistant, and the addressed
    /// reply. The one capability the default grants.
    pub const WRITE: Self = Self(Kind::Write);
    /// Take files from me. Inert: nothing serves it, and granting it changes nothing
    /// until a peer may ask this machine for a file of its own.
    pub const TAKE_FILES: Self = Self(Kind::TakeFiles);
    /// Work on me: run an action or one of this machine's named tools, act on this machine, and
    /// list the tools it offers.
    ///
    /// One right covers acting and enumerating, so a peer that may run a tool may also see the
    /// catalogue, and a peer bound to a restricted assistant sees every tool name the machine
    /// declares. The floor is asked with the pair and this capability only, so it cannot
    /// say "may run tools but may not see the catalogue".
    pub const WORK: Self = Self(Kind::Work);
    /// See the screen: one capability covering watching this machine and input to it, served by
    /// `screen`. Never granted by the default.
    ///
    /// This build serves watching only. The floor refuses the whole of the capability either
    /// way — it cannot say "watch yes, act no" — and a machine with no capture supply must not
    /// grant it, in the same way a machine with no file sink must not grant "put files on me";
    /// `screen` states what such a machine answers a viewer.
    pub const SEE_SCREEN: Self = Self(Kind::SeeScreen);
    /// Put files on me: a peer lands a file on this machine, through
    /// `transfer`. Never granted by the default; [`Self::TAKE_FILES`] is a
    /// different right.
    pub const PUT_FILES: Self = Self(Kind::PutFiles);

    /// Every capability this build knows, in the order the plan lists them.
    pub const ALL: [Self; 5] = [
        Self::WRITE,
        Self::TAKE_FILES,
        Self::WORK,
        Self::SEE_SCREEN,
        Self::PUT_FILES,
    ];

    /// The capability with this byte, when it is one of the five.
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

    /// The byte a record carries.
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

/// What issued a right: this machine's default policy, or a person on this machine.
///
/// Nothing else can: a right is written only by the default's own moments or by a person on
/// this machine, and a product names the person when it grants one.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Issuer {
    /// The default: one act at a pair's coming-into-being, and the return from a
    /// withdrawn trust.
    Default,
    /// A person on this machine, named by the product.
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

/// How a right stands at a moment, with the moment that decided it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Standing {
    /// The right holds: it was issued, not withdrawn, and its term has not passed.
    Live,
    /// A person withdrew it at this moment.
    Withdrawn(Timestamp),
    /// Its term ended at this moment. The moment is the term's end, never when this
    /// machine noticed it, so one ending reads the same however often it is asked.
    Ended(Timestamp),
}

/// A right's term: when it ends, and when this machine recorded the ending.
///
/// The two are one value because an ending is only ever a term's: a right with no
/// term cannot name one, so no reader has to invent a moment for a shape that cannot
/// exist.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Term {
    end: Timestamp,
    ended_at: Option<Timestamp>,
}

/// One right: a capability, the pair it belongs to, its term, who issued it, and
/// the two ways it stops.
///
/// The plan's row also names a scope; see the module docs on why it waits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Right {
    assistant: Label,
    capability: Capability,
    term: Option<Term>,
    issuer: Issuer,
    withdrawn_at: Option<Timestamp>,
}

impl Right {
    /// A right as a write builds it.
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

    /// The assistant's name.
    #[must_use]
    pub const fn assistant(&self) -> &Label {
        &self.assistant
    }

    /// The capability.
    #[must_use]
    pub const fn capability(&self) -> Capability {
        self.capability
    }

    /// When the right's term passes, if it was given one.
    #[must_use]
    pub const fn expires_at(&self) -> Option<Timestamp> {
        match self.term {
            Some(term) => Some(term.end),
            None => None,
        }
    }

    /// Who issued the right.
    #[must_use]
    pub const fn issuer(&self) -> &Issuer {
        &self.issuer
    }

    /// When a person withdrew it, if they did.
    #[must_use]
    pub const fn withdrawn_at(&self) -> Option<Timestamp> {
        self.withdrawn_at
    }

    /// When the ending was recorded, if it was. Only a right with a term has one.
    #[must_use]
    pub const fn ended_at(&self) -> Option<Timestamp> {
        match self.term {
            Some(term) => term.ended_at,
            None => None,
        }
    }

    /// How the right stands at `now`, with the moment that decided it. A withdrawal is
    /// reported before a term that passed while it was already withdrawn: both stop it,
    /// and the person's act is the one that explains why. An ending reports the term's
    /// end, never when this machine noticed it.
    ///
    /// Crate-internal: a product asks [`Rights::standing`](crate::peer::Rights::standing), which
    /// reads this machine's own clock.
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

    /// The same right, withdrawn at `at`.
    pub(crate) fn withdrawn(mut self, at: Timestamp) -> Self {
        self.withdrawn_at = Some(at);
        self
    }

    /// The same right, with its term's ending recorded at `at`.
    pub(crate) fn ended(mut self, at: Timestamp) -> Self {
        self.term = self.term.map(|term| Term {
            ended_at: Some(at),
            ..term
        });
        self
    }

    /// The same right after a person's grant: no withdrawal, no recorded ending,
    /// the term the grant names, and the person as its issuer. A live row is widened
    /// and a stopped one restored by the same act; the grant kind says which it was.
    pub(crate) fn regranted(mut self, expires_at: Option<Timestamp>, issuer: Issuer) -> Self {
        self.term = expires_at.map(|end| Term {
            end,
            ended_at: None,
        });
        self.issuer = issuer;
        self.withdrawn_at = None;
        self
    }

    /// The body of the record's right field.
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

    /// Read a right's body, refusing a capability this build does not know: the record reads
    /// exactly the shape it writes.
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
        // An ending is what a term does: a row that names one and no term cannot be
        // read, so the moment an ended right reports is always the term's end.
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

/// Append `[present u8][moment u64]`.
fn put_moment(bytes: &mut Vec<u8>, moment: Option<Timestamp>) {
    match moment {
        Some(moment) => {
            bytes.push(1);
            bytes.extend_from_slice(&moment.unix_seconds().to_be_bytes());
        }
        None => bytes.push(0),
    }
}

/// Read `[present u8][moment u64]`.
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

/// The connection level as this machine recorded it: the account on the instance, the
/// assistant it bound the peer to, and when it decided.
///
/// The binding is this machine's own decision — a person's on a machine that hosts an
/// assistant, or the product's on one that binds itself to the assistant a [`Claim`] names —
/// and it is exactly the [`Fact`] that travels: one field set, one encoder, one decoder, and
/// the record's body is the fact's bytes. What the other side receives is a [`Claim`] — never
/// authority, and never the other machine's binding. Its fields are [`Fact`]'s, reached
/// through [`Self::fact`], the way a [`Claim`]'s are.
///
/// The guest declaration the product makes about an assistant is not part of it;
/// [`Fact`] says why, and no decision reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    fact: Fact,
}

impl Binding {
    /// The binding this machine records: the account and instance it calls itself, and the
    /// assistant it holds the pair under.
    ///
    /// The decision moment is not the caller's: the machine stamps it from the clock it was given
    /// when it records the binding, so a product supplies no time.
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

    /// The same binding, decided at `at`: what the machine records when it writes it.
    #[must_use]
    pub(crate) const fn stamped(mut self, at: Timestamp) -> Self {
        self.fact.decided_at = at;
        self
    }

    /// The fact the other side is shown: the binding as it travels.
    #[must_use]
    pub const fn fact(&self) -> &Fact {
        &self.fact
    }

    /// The body of the record's binding field: the fact's own bytes.
    pub(crate) fn encode_body(&self) -> Result<Vec<u8>, String> {
        self.fact.encode().map_err(|error| error.to_string())
    }

    /// Read a binding's body: the fact this build writes.
    pub(crate) fn decode_body(body: &[u8]) -> Result<Self, String> {
        Fact::decode_stored(body).map(|fact| Self { fact })
    }
}

/// What the other side's decision says, as this machine keeps it.
///
/// A claim names the pair for this machine's person and grants nothing: nothing is
/// allowed because another machine said so. [`Pair::of_claim`] is the one reader of it, for that
/// name and for nothing else — it is the pair a decision is made on when this machine has bound
/// none — and the machine it came from is the record's own peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claim {
    peer: Fingerprint,
    fact: Fact,
}

impl Claim {
    /// The fact the other machine sent, as this build read it.
    #[must_use]
    pub const fn fact(&self) -> &Fact {
        &self.fact
    }

    /// When the other machine decided this fact.
    #[must_use]
    pub const fn decided_at(&self) -> Timestamp {
        self.fact.decided_at
    }
}

/// The binding as it travels: the connection level's small, versioned fact.
///
/// # The bytes
///
/// `mahbot-peer-binding`, one version byte, then `[tag][len u16 big-endian][body]`
/// fields: `0x01` the account label, `0x02` the instance label, `0x03` the
/// assistant's name, `0x04` the decision moment (8, seconds). A label is
/// `[len u16][bytes]`. The version byte is the peer protocol's own — `PROTOCOL_VERSION`, the number
/// the exchange opens with — and not a second one: the fact is that protocol's payload, whether it
/// is being sent or kept in a record. The version this build writes is the only one it reads, and a
/// field tag it does not know is refused the same way: there is no additivity and no forward
/// compatibility.
///
/// # What each side keeps
///
/// The two sides keep this differently. The receiver keeps the fact it was sent as a [`Claim`],
/// re-encoded into the bytes this build writes, so the claim on file is a fact this build can
/// read back. The machine that wrote the fact keeps its own decision as a [`Binding`], and
/// rewrites it from the fields it knows on every record publish.
///
/// The guest declaration the product makes about an assistant is not in it: who is a
/// guest is a property of the assistant on the machine that decided, and no peer may
/// state it. It changes no decision either — the default issues one capability, "write
/// to me", for every assistant, which is the plan's guest floor, and a person may widen
/// it explicitly. Storing a declaration nothing reads would freeze it in a permanent
/// body; the format is versioned, so it arrives when a decision depends on it.
#[derive(Clone, PartialEq, Eq)]
pub struct Fact {
    account: Account,
    instance: Instance,
    assistant: Label,
    decided_at: Timestamp,
}

impl fmt::Debug for Fact {
    /// The decision moment is printed only once the machine stamped it: a binding built by
    /// [`Binding::new`] carries none, and a rendering must not state a moment nobody decided.
    ///
    /// Unix second zero is the sentinel, so a machine whose clock reads the epoch itself renders
    /// as unstamped — a second no pairing this crate writes can precede.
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
    /// The fact's bytes.
    ///
    /// The refusal is unreachable — every field body is a label of at most
    /// [`MAX_LABEL_BYTES`] plus its length, or a moment — but it is a refusal and not
    /// a panic, so a field that grew past what a `u16` length can name would be
    /// reported rather than taken down with the process.
    pub fn encode(&self) -> Result<Vec<u8>, FactError> {
        let mut bytes = Vec::with_capacity(32);
        bytes.extend_from_slice(FACT_MAGIC);
        bytes.push(PROTOCOL_VERSION);
        let mut body = Vec::new();
        self.account.label().encode_into(&mut body);
        put_fact_field(&mut bytes, fact_tag::ACCOUNT, &body)?;
        let mut body = Vec::new();
        self.instance.label().encode_into(&mut body);
        put_fact_field(&mut bytes, fact_tag::INSTANCE, &body)?;
        let mut body = Vec::new();
        self.assistant.encode_into(&mut body);
        put_fact_field(&mut bytes, fact_tag::ASSISTANT, &body)?;
        put_fact_field(
            &mut bytes,
            fact_tag::DECIDED_AT,
            &self.decided_at.unix_seconds().to_be_bytes(),
        )?;
        Ok(bytes)
    }

    /// Read a fact. A missing field, a bad label, a field with bytes after its value, a field tag
    /// this build does not read, or a version other than this build's is a refusal. A fact that
    /// arrives on a connection is read here; one kept in a record is held to `Fact::decode_stored`.
    pub fn decode(bytes: &[u8]) -> Result<Self, FactError> {
        let rest = bytes.strip_prefix(FACT_MAGIC).ok_or(FactError::Magic)?;
        let (&version, rest) = rest.split_first().ok_or(FactError::Magic)?;
        if version != PROTOCOL_VERSION {
            return Err(FactError::Version { found: version });
        }
        let mut account = None;
        let mut instance = None;
        let mut assistant = None;
        let mut decided_at = None;
        for field in tlv::Fields::new(rest) {
            let (tag, body) = field.map_err(|error| FactError::Field {
                tag: error.tag,
                detail: error.detail.to_owned(),
            })?;
            match tag {
                fact_tag::ACCOUNT => account = Some(Account::from_label(read_label(tag, body)?)),
                fact_tag::INSTANCE => instance = Some(Instance::from_label(read_label(tag, body)?)),
                fact_tag::ASSISTANT => assistant = Some(read_label(tag, body)?),
                fact_tag::DECIDED_AT => {
                    let seconds: [u8; 8] = body.try_into().map_err(|_| FactError::Field {
                        tag,
                        detail: "is not eight bytes".to_owned(),
                    })?;
                    decided_at = Some(Timestamp::from_unix_seconds(u64::from_be_bytes(seconds)));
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

    /// Read a fact from a stored field: the fact this build writes.
    ///
    /// A fact in a record is a field this build wrote, so it is exactly [`Self::encode`]'s bytes —
    /// each field once, in that order. [`Self::decode`] is the read of a fact that arrives on a
    /// connection, and it takes the last of a repeated field because those bytes are the peer's.
    /// The check re-encodes the fact it just read, which costs an encode per stored fact and buys
    /// one encoder and one parser rather than a second parser that could drift from the writer.
    pub(crate) fn decode_stored(bytes: &[u8]) -> Result<Self, String> {
        let fact = Self::decode(bytes).map_err(|error| error.to_string())?;
        let canonical = fact.encode().map_err(|error| error.to_string())?;
        if canonical == bytes {
            Ok(fact)
        } else {
            Err("is not a fact this build writes".to_owned())
        }
    }

    /// The account label.
    #[must_use]
    pub const fn account(&self) -> &Account {
        &self.account
    }

    /// The instance label.
    #[must_use]
    pub const fn instance(&self) -> &Instance {
        &self.instance
    }

    /// The assistant's name.
    #[must_use]
    pub const fn assistant(&self) -> &Label {
        &self.assistant
    }

    /// When the machine that wrote this fact decided. A binding this machine has not stamped yet
    /// has no decision moment a host reads; [`Claim::decided_at`] is the one public read of it.
    #[must_use]
    pub(crate) const fn decided_at(&self) -> Timestamp {
        self.decided_at
    }

    /// The claim this fact makes about `peer`.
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

/// Read one label field whole: a value with bytes after it is not this build's shape
/// of the field, so it is refused rather than read as its prefix.
fn read_label(tag: u8, body: &[u8]) -> Result<Label, FactError> {
    Label::decode_whole(body).map_err(|detail| FactError::Field { tag, detail })
}

/// Why a fact could not be read.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FactError {
    /// The bytes do not open with the fact magic.
    Magic,
    /// The version byte is not the peer protocol's version this build speaks.
    Version { found: u8 },
    /// A field is malformed.
    Field { tag: u8, detail: String },
    /// The fact lacks a field this build needs.
    Missing { field: &'static str },
}

impl fmt::Display for FactError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Magic => f.write_str("the bytes are not a connection fact"),
            Self::Version { found } => {
                write!(
                    f,
                    "the fact's version byte is {found}; this build writes {PROTOCOL_VERSION}"
                )
            }
            Self::Field { tag, detail } => write!(f, "fact field {tag:#04x} {detail}"),
            Self::Missing { field } => write!(f, "the fact names no {field}"),
        }
    }
}

impl std::error::Error for FactError {}

impl FactError {
    /// Whether a person's act can change this: the one question every failure answers the same way.
    ///
    /// A fact of another version is one a person mends by running the build that wrote it, exactly
    /// as a record's or a key file's version fault is; the other faults are bytes this build does
    /// not read at all, and no person's act changes them.
    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        matches!(self, Self::Version { .. })
    }
}

impl LabelError {
    /// Whether a person's act can change this: the one question every failure answers the same way.
    ///
    /// A label is a name the host passed — an account, an instance, an assistant or a person — so
    /// no person's act gives this machine a different one: the host corrects it.
    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        false
    }
}
