//! The acquaintance ceremony: commit-then-reveal over the beacon, six symbols two
//! people compare, and a record written only after both people confirmed.
//!
//! # The ceremony
//!
//! The side that starts supplies the other machine's fingerprint; the other learns
//! who is calling from the signed introduction it receives. Their addresses and
//! their fresh exchange values travel in the payload the beacon relays. The
//! initiator commits to its fresh value first; the responder sends its own value
//! before it sees the initiator's; the initiator then reveals, bound by its
//! commitment. So neither side can steer the result by choosing its value after
//! seeing the other's, and an intermediary gets one guess per comparison. Both then
//! derive the same six symbols from the whole transcript — both keys and both fresh
//! values — and a person compares them on the two machines. The string is a check,
//! not a secret: the beacon can compute it from what it relays, and what it must
//! never do is carry or store it.
//!
//! Every flight is an introduction the sender signed, and the receiver refuses one
//! whose signature does not verify; the beacon can neither alter nor re-attribute a
//! flight. What it can do is replay an old one: the answer is bound to the
//! initiator's commitment, the reveal is checked against that commitment, and both
//! confirmations carry a value derived from this attempt's transcript. A replayed
//! flight does not match what it is checked against, and the state machine refuses
//! it. An opening is the one flight nothing binds: one that arrives after the opening
//! is either the simultaneous start the fingerprint rule settles or a replay of an
//! attempt that is not this one, which changes nothing. A beacon can stop a pair from
//! forming, but it cannot make a machine record a pairing the other machine did not
//! confirm.
//!
//! A machine writes its record only when its own person confirmed and it has
//! received the other machine's confirmation. Each flight carries whether its
//! sender already holds the pair, so a machine that holds it can say so: if both
//! do, the responder answers "paired" and no comparison is shown; if only one does,
//! both compare again, which is the whole repair rule for a one-sided record.
//!
//! # Both sides starting at once
//!
//! When a machine that started an attempt receives the other machine's opening
//! flight instead of a reply, the attempt of the machine with the smaller
//! fingerprint wins: the smaller one drops the incoming flight and keeps waiting for
//! its reply, and the larger one abandons its own attempt — counting nothing against
//! anybody — and answers the smaller one's. Both compute the same decision, so the
//! people see one comparison, not two. A link that delivers the loser's opening
//! flight late, after the winner has revealed, changes nothing: it is not a flight
//! of the surviving attempt.
//!
//! # What the record holds
//!
//! Nothing about the ceremony is stored except its result: the pairing moment and
//! the attempt's expiry. The comparison is never written, never sent, and never
//! stored by the beacon. An address travels in the flights, but it is a hint the
//! caller may dial; the record learns an address only from an authenticated
//! connection.

// The ceremony's state machine is used by the rig through `internals`; a default build has
// the caller side only.
#![cfg_attr(not(feature = "internals"), allow(dead_code))]

use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

use crate::beacon::{BeaconError, Introduction, sleep, timeout};
use crate::identity::{Fingerprint, Identity, PublicKey};
use crate::peer::PROTOCOL_VERSION;
use crate::peer::address;
use crate::peer::binding::version_disagreement;
use crate::peer::moment::Moment;
use crate::peer::presence::{Flights, Presence};
use crate::peer::record::{RecordError, Timestamp};
use crate::peer::refusal::Refusal;
use crate::peer::rights::RightsError;

/// How many symbols two people compare.
pub const COMPARISON_SYMBOLS: usize = 6;

/// The alphabet RFC 4648 base32 uses, minus padding: the six symbols are letters
/// A–Z and digits 2–7.
const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// The length of one fresh exchange value.
const NONCE_LEN: usize = 32;

/// The length of a commitment to a fresh value, and of every binding derived from
/// an attempt.
const COMMITMENT_LEN: usize = 32;

/// How long one machine-to-machine flight of a ceremony may wait before the
/// attempt is abandoned.
///
/// This is the bound on the cryptographic flights — a commitment, a fresh value —
/// which one machine sends to another. The wait for the other machine's *person*
/// is the attempt's own lifetime instead: a human comparing six symbols may take
/// minutes, and the attempt is what expires. An abandoned attempt counts against
/// nobody; it is left to expire, so a person can start again once its lifetime
/// passes.
pub const PAIR_FLIGHT_TIMEOUT: Duration = Duration::from_secs(30);

/// How many times a record write that met a fault of the moment is tried.
///
/// The ceremony's last write and the bind that follows it must not answer "run the ceremony
/// again": the attempts are a [`PAIR_RECORD_PAUSE`] apart, and the last one's refusal is the
/// answer.
pub(crate) const PAIR_RECORD_TRIES: u32 = 3;

/// The wait between two tries of a record write that met a fault of the moment.
pub const PAIR_RECORD_PAUSE: Duration = Duration::from_millis(100);

/// The domain separator of the transcript, so the six symbols cannot be confused
/// with any other hash of the same keys. It hashes both full keys.
const TRANSCRIPT_DOMAIN: &[u8] = b"mahbot-peers pairing transcript v1";

/// The domain separator of a commitment.
const COMMIT_DOMAIN: &[u8] = b"mahbot-peers pairing commitment v1";

/// The domain separator of the responder's fresh value.
const ANSWER_DOMAIN: &[u8] = b"mahbot-peers pairing answer v1";

/// The domain separator of a confirmation.
const CONFIRM_DOMAIN: &[u8] = b"mahbot-peers pairing confirmation v1";

/// The domain separator of the "already paired" answer.
const PAIRED_DOMAIN: &[u8] = b"mahbot-peers pairing already-paired v1";

/// The six symbols two people compare, in RFC 4648's alphabet.
///
/// It is a rendering, not a secret: a value is six characters long, `Display`
/// prints them, and nothing else has a textual form.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Comparison([u8; COMPARISON_SYMBOLS]);

impl Comparison {
    /// The symbols as the bytes `Display` writes.
    #[must_use]
    pub(crate) const fn bytes(&self) -> &[u8; COMPARISON_SYMBOLS] {
        &self.0
    }

    /// Six symbols from the top thirty bits of a digest, most significant first.
    fn of_digest(digest: &[u8]) -> Self {
        let value = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) >> 2;
        let mut symbols = [0u8; COMPARISON_SYMBOLS];
        for (index, symbol) in symbols.iter_mut().enumerate() {
            let shift = 5 * (COMPARISON_SYMBOLS - 1 - index);
            let slot = u8::try_from((value >> shift) & 0x1f).expect("five bits fit a byte");
            *symbol = ALPHABET[usize::from(slot)];
        }
        Self(symbols)
    }
}

impl fmt::Display for Comparison {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for symbol in self.0 {
            write!(f, "{}", char::from(symbol))?;
        }
        Ok(())
    }
}

impl fmt::Debug for Comparison {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Which side of one ceremony a machine plays.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Role {
    /// This machine supplied the peer's fingerprint and sent the first flight.
    Initiator,
    /// This machine learned who was calling from the introduction it received.
    Responder,
}

/// One ceremony message, as the beacon relays it.
///
/// The type is the schema: the body is one of a closed set, each with the exact
/// bytes its kind carries. There is no field for the comparison, so no message can
/// carry one.
#[derive(Clone, PartialEq, Eq, Debug)]
struct Message {
    already_paired: bool,
    address: Option<SocketAddr>,
    body: Body,
}

/// The closed set of ceremony bodies, and the bytes each carries.
#[derive(Clone, PartialEq, Eq, Debug)]
enum Body {
    /// The initiator's commitment to its fresh value.
    Commitment([u8; COMMITMENT_LEN]),
    /// The responder's fresh value, bound to the initiator's commitment so a
    /// replayed value from an earlier attempt does not match.
    Answer {
        nonce: [u8; NONCE_LEN],
        binding: [u8; COMMITMENT_LEN],
    },
    /// The initiator's fresh value; the responder checks it against the commitment.
    Nonce([u8; NONCE_LEN]),
    /// One side's confirmation, bound to this attempt's transcript.
    Confirmation {
        accepted: bool,
        binding: [u8; COMMITMENT_LEN],
    },
    /// Both sides already hold the pair, bound to the initiator's commitment.
    Paired { binding: [u8; COMMITMENT_LEN] },
}

/// The wire kind of each body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Commit,
    Answer,
    Reveal,
    Confirm,
    Paired,
}

impl Kind {
    const fn byte(self) -> u8 {
        match self {
            Self::Commit => 0x01,
            Self::Answer => 0x02,
            Self::Reveal => 0x03,
            Self::Confirm => 0x04,
            Self::Paired => 0x05,
        }
    }

    const fn of(byte: u8) -> Option<Self> {
        match byte {
            0x01 => Some(Self::Commit),
            0x02 => Some(Self::Answer),
            0x03 => Some(Self::Reveal),
            0x04 => Some(Self::Confirm),
            0x05 => Some(Self::Paired),
            _ => None,
        }
    }
}

impl Body {
    const fn kind(&self) -> Kind {
        match self {
            Self::Commitment(_) => Kind::Commit,
            Self::Answer { .. } => Kind::Answer,
            Self::Nonce(_) => Kind::Reveal,
            Self::Confirmation { .. } => Kind::Confirm,
            Self::Paired { .. } => Kind::Paired,
        }
    }

    fn encode_into(&self, bytes: &mut Vec<u8>) {
        match self {
            Self::Commitment(commitment) => bytes.extend_from_slice(commitment),
            Self::Answer { nonce, binding } => {
                bytes.extend_from_slice(nonce);
                bytes.extend_from_slice(binding);
            }
            Self::Nonce(nonce) => bytes.extend_from_slice(nonce),
            Self::Confirmation { accepted, binding } => {
                bytes.push(u8::from(*accepted));
                bytes.extend_from_slice(binding);
            }
            Self::Paired { binding } => bytes.extend_from_slice(binding),
        }
    }
}

/// Whether `payload` is a ceremony flight — a message this crate's ceremony sends or reads, or one
/// of another build that has this build's shape — and whether it can start a ceremony, which only
/// an opening can: it is the one flight worth holding for a person who has not started yet.
///
/// `None` when the payload is not a ceremony flight at all; `Some(opens)` when it is, where
/// `opens` says whether it can start one.
///
/// The one question an introduction payload that arrived from the network is asked before it is
/// allowed near a ceremony. A payload that is not one of these must never reach a ceremony, so a
/// payload this build does not understand is dropped rather than delivered. A flight of another
/// build written the way this build writes one is one of these: it reaches the ceremony, which
/// refuses it as the version fact, rather than being dropped and leaving a person to wait out a
/// timeout. One written otherwise is not recognised here and is dropped like any other
/// unrecognised payload. Whether it opens cannot be read from another build's number, so it is
/// offered as an opening.
pub(crate) fn ceremony_flight(payload: &[u8]) -> Option<bool> {
    match Message::parse(payload) {
        Ok(message) => Some(message.kind() == Kind::Commit),
        Err(PairError::Version { .. }) if foreign_flight(payload) => Some(true),
        Err(_) => None,
    }
}

/// Whether `payload` is a ceremony message apart from its version byte: everything after that byte
/// parses as this build's message under this build's number.
///
/// The shape is what tells a flight of another build from a payload that is no flight at all; a
/// build whose message shape differs is indistinguishable from an unrecognised payload and stays
/// dropped. The shape is this build's exactly, flags and confirmation bit included: a foreign
/// flight that sets a reserved flag bit or sends a confirmation byte other than 0 or 1 is not
/// recognised as a version disagreement — it is an unrecognised payload, dropped like any other,
/// and the person waits out the ceremony's bound. The sender is unauthenticated here — anyone the
/// beacon introduces can put a payload on a waiting responder's ceremony — so all this decides is
/// whether that payload is refused as a version disagreement; nothing is booked against the
/// sender.
fn foreign_flight(payload: &[u8]) -> bool {
    match payload.split_first() {
        Some((&version, rest)) => version != PROTOCOL_VERSION && Message::body(rest).is_ok(),
        None => false,
    }
}

/// Whether a flight's sender waits for the attempt's own lifetime rather than for one machine
/// flight: a confirmation does, because the peer's person may still be comparing the same string.
pub(crate) fn waits_for_the_attempt(payload: &[u8]) -> bool {
    matches!(Message::parse(payload), Ok(message) if message.kind() == Kind::Confirm)
}

impl Message {
    /// Read a message, refusing anything the closed set does not produce.
    fn parse(bytes: &[u8]) -> Result<Self, PairError> {
        let (&version, rest) = bytes
            .split_first()
            .ok_or(PairError::Malformed("the message is empty"))?;
        if version != PROTOCOL_VERSION {
            return Err(PairError::Version {
                spoken: PROTOCOL_VERSION,
                theirs: version,
            });
        }
        Self::body(rest)
    }

    /// Read the bytes that follow the version byte.
    fn body(rest: &[u8]) -> Result<Self, PairError> {
        let (&kind, rest) = rest
            .split_first()
            .ok_or(PairError::Malformed("the message has no kind"))?;
        let kind = Kind::of(kind).ok_or(PairError::Malformed("the kind is not in the set"))?;
        let (&flags, rest) = rest
            .split_first()
            .ok_or(PairError::Malformed("the message has no flags"))?;
        // This build writes 0 or 1 and nothing else: a reserved bit or a second meaning is a shape
        // it never produces, so it is refused rather than read as "paired".
        let already_paired = match flags {
            0 => false,
            1 => true,
            _ => {
                return Err(PairError::Malformed(
                    "the flags are not one this build writes",
                ));
            }
        };
        let (address, body) = address::decode(rest)
            .ok_or(PairError::Malformed("the message has no address field"))?;
        let body = match kind {
            Kind::Commit => Body::Commitment(array(body, "the commitment is not 32 bytes")?),
            Kind::Answer => {
                let nonce = body
                    .get(..NONCE_LEN)
                    .and_then(|bytes| bytes.try_into().ok())
                    .ok_or(PairError::Malformed("the fresh value is not 32 bytes"))?;
                let binding = body
                    .get(NONCE_LEN..)
                    .and_then(|bytes| bytes.try_into().ok())
                    .ok_or(PairError::Malformed("the binding is not 32 bytes"))?;
                Body::Answer { nonce, binding }
            }
            Kind::Reveal => Body::Nonce(array(body, "the fresh value is not 32 bytes")?),
            Kind::Confirm => {
                let (&accepted, binding) = body
                    .split_first()
                    .ok_or(PairError::Malformed("the confirmation has no bit"))?;
                let accepted = match accepted {
                    0 => false,
                    1 => true,
                    _ => {
                        return Err(PairError::Malformed(
                            "the confirmation is not one this build writes",
                        ));
                    }
                };
                Body::Confirmation {
                    accepted,
                    binding: array(binding, "the confirmation binding is not 32 bytes")?,
                }
            }
            Kind::Paired => Body::Paired {
                binding: array(body, "the paired binding is not 32 bytes")?,
            },
        };
        Ok(Self {
            already_paired,
            address,
            body,
        })
    }

    /// The message's bytes, as the beacon relays them.
    fn encode(&self) -> Vec<u8> {
        // Version, kind and flag, the longest address (an IPv6 one with flow info
        // and scope), and the longest body (a 32-byte nonce and a 32-byte binding).
        let mut bytes = Vec::with_capacity(3 + 27 + 65);
        bytes.push(PROTOCOL_VERSION);
        bytes.push(self.body.kind().byte());
        bytes.push(u8::from(self.already_paired));
        address::encode(&mut bytes, self.address);
        self.body.encode_into(&mut bytes);
        bytes
    }

    /// What kind of message this is.
    const fn kind(&self) -> Kind {
        self.body.kind()
    }
}

/// Exactly `N` bytes, or a malformed message.
fn array<const N: usize>(bytes: &[u8], detail: &'static str) -> Result<[u8; N], PairError> {
    bytes.try_into().map_err(|_| PairError::Malformed(detail))
}

/// What one turn of the ceremony asks its caller to do.
#[derive(Debug, Default)]
pub struct Turn {
    /// Bytes to hand to the peer.
    pub send: Option<Vec<u8>>,
    /// The string to show a person. The caller answers with
    /// [`Ceremony::confirm`].
    pub show: Option<Comparison>,
    /// The ceremony is over.
    pub outcome: Option<Outcome>,
}

/// How a ceremony ended.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    /// Both people confirmed: write the pair. `address` is the peer's own address from its
    /// flight — a hint the caller may dial. `role` is the side this machine played, which tells
    /// a simultaneous start which attempt survived.
    Paired {
        peer: Fingerprint,
        address: Option<SocketAddr>,
        role: Role,
    },
    /// Both sides already held the pair: nothing was compared and nothing written.
    AlreadyPaired { peer: Fingerprint },
    /// This machine's person rejected the comparison: count one failure.
    Rejected { peer: Fingerprint },
    /// The other machine's person rejected: count nothing.
    PeerRejected { peer: Fingerprint },
}

/// One side of one ceremony, as a state machine.
///
/// It holds no I/O: a caller feeds it the peer's flights and sends what it asks for.
pub struct Ceremony {
    own_key: PublicKey,
    peer: Fingerprint,
    peer_key: Option<PublicKey>,
    role: Role,
    own_address: Option<SocketAddr>,
    nonce: [u8; NONCE_LEN],
    peer_commitment: Option<[u8; COMMITMENT_LEN]>,
    peer_nonce: Option<[u8; NONCE_LEN]>,
    peer_address: Option<SocketAddr>,
    already_here: bool,
    accepted: Option<bool>,
    peer_accepted: Option<bool>,
    state: State,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// The initiator has sent its commitment and waits for the responder's answer.
    AwaitAnswer,
    /// The responder has sent its fresh value and waits for the initiator's.
    AwaitNonce,
    /// Both fresh values are known; this machine waits for a person and for the
    /// other machine's confirmation.
    AwaitConfirmation,
    /// The ceremony is over.
    Done,
}

impl fmt::Debug for Ceremony {
    /// The nonce is a fresh value, not a secret that outlives the ceremony, but it
    /// has no place in a log either: this prints the shape and not the values.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ceremony")
            .field("me", &self.me())
            .field("peer", &self.peer)
            .field("role", &self.role)
            .field("state", &self.state)
            .field("already_here", &self.already_here)
            .finish_non_exhaustive()
    }
}

impl Ceremony {
    /// Start a ceremony toward `peer`, supplying this machine's own address and
    /// whether it already holds the pair.
    ///
    /// Returns the ceremony and the first flight's bytes.
    pub fn initiate(
        me: &PublicKey,
        peer: Fingerprint,
        own_address: Option<SocketAddr>,
        already: bool,
    ) -> Result<(Self, Vec<u8>), PairError> {
        if peer == me.fingerprint() {
            return Err(PairError::OwnIdentity);
        }
        let nonce = random_nonce()?;
        let own_commitment = commitment_of(&nonce);
        let ceremony = Self {
            own_key: me.clone(),
            peer,
            peer_key: None,
            role: Role::Initiator,
            own_address,
            nonce,
            peer_commitment: None,
            peer_nonce: None,
            peer_address: None,
            already_here: already,
            accepted: None,
            peer_accepted: None,
            state: State::AwaitAnswer,
        };
        let message = Message {
            already_paired: already,
            address: own_address,
            body: Body::Commitment(own_commitment),
        };
        Ok((ceremony, message.encode()))
    }

    /// Answer an introduction that opens a ceremony.
    ///
    /// The peer is the introduction's sender, as its signature proved. When both
    /// sides already hold the pair the answer is "paired" and no comparison is
    /// shown; otherwise it is this machine's fresh value, bound to the initiator's
    /// commitment.
    pub fn respond(
        me: &PublicKey,
        introduction: &Introduction,
        own_address: Option<SocketAddr>,
        already: bool,
    ) -> Result<(Self, Turn), PairError> {
        Self::answer(
            me,
            introduction,
            &Message::parse(introduction.payload())?,
            own_address,
            already,
        )
    }

    /// Answer an opening flight whose bytes the caller already parsed.
    fn answer(
        me: &PublicKey,
        introduction: &Introduction,
        message: &Message,
        own_address: Option<SocketAddr>,
        already: bool,
    ) -> Result<(Self, Turn), PairError> {
        if introduction.to() != me.fingerprint() {
            return Err(PairError::WrongAddressee {
                expected: me.fingerprint(),
                got: introduction.to(),
            });
        }
        if introduction.from() == me.fingerprint() {
            return Err(PairError::OwnIdentity);
        }
        // The responder takes the peer's key from the flight, so the flight must be the one that
        // key signed; see `receive_message`.
        if !introduction.is_authentic() {
            return Err(PairError::Malformed(
                "the opening flight is not signed by the key it carries",
            ));
        }
        let Body::Commitment(peer_commitment) = &message.body else {
            return Err(PairError::Malformed(
                "the opening flight is not a commitment",
            ));
        };
        let peer_commitment = *peer_commitment;
        let nonce = random_nonce()?;
        let mut ceremony = Self {
            own_key: me.clone(),
            peer: introduction.from(),
            peer_key: Some(introduction.public_key().clone()),
            role: Role::Responder,
            own_address,
            nonce,
            peer_commitment: Some(peer_commitment),
            peer_nonce: None,
            peer_address: message.address,
            already_here: already,
            accepted: None,
            peer_accepted: None,
            state: State::AwaitNonce,
        };
        if already && message.already_paired {
            ceremony.state = State::Done;
            let paired = Message {
                already_paired: true,
                address: None,
                body: Body::Paired {
                    binding: paired_binding(&peer_commitment),
                },
            };
            let peer = ceremony.peer;
            return Ok((
                ceremony,
                Turn {
                    send: Some(paired.encode()),
                    show: None,
                    outcome: Some(Outcome::AlreadyPaired { peer }),
                },
            ));
        }
        let answer = Message {
            already_paired: already,
            address: own_address,
            body: Body::Answer {
                nonce,
                binding: answer_binding(&peer_commitment, &nonce),
            },
        };
        Ok((
            ceremony,
            Turn {
                send: Some(answer.encode()),
                show: None,
                outcome: None,
            },
        ))
    }

    /// Feed one flight from the peer.
    ///
    /// The flight is the introduction the beacon relayed: its sender's key is authenticated by
    /// the signature it carries, and it is the key the six symbols attest. A flight from another
    /// machine, or one the key it carries did not sign, is refused.
    pub fn receive(&mut self, introduction: &Introduction) -> Result<Turn, PairError> {
        self.receive_message(introduction, Message::parse(introduction.payload())?)
    }

    /// Feed one flight whose bytes the caller already parsed.
    fn receive_message(
        &mut self,
        introduction: &Introduction,
        message: Message,
    ) -> Result<Turn, PairError> {
        if introduction.from() != self.peer {
            return Err(PairError::WrongSender {
                expected: self.peer,
                got: introduction.from(),
            });
        }
        // The ceremony takes the peer's key from the flight, so the flight must be the one that
        // key signed. The beacon client refuses an unauthentic push before it reaches here; this
        // check is what makes the ceremony's own contract independent of that path.
        if !introduction.is_authentic() {
            return Err(PairError::Malformed(
                "the flight is not signed by the key it carries",
            ));
        }
        self.peer_key = Some(introduction.public_key().clone());
        match (self.state, message.body) {
            (State::AwaitAnswer, Body::Paired { binding }) => {
                if !self.already_here {
                    return Err(PairError::NotPaired);
                }
                if binding != paired_binding(&commitment_of(&self.nonce)) {
                    return Err(PairError::BindingMismatch);
                }
                self.state = State::Done;
                Ok(Turn {
                    outcome: Some(Outcome::AlreadyPaired { peer: self.peer }),
                    ..Turn::default()
                })
            }
            (State::AwaitAnswer, Body::Answer { nonce, binding }) => {
                if binding != answer_binding(&commitment_of(&self.nonce), &nonce) {
                    return Err(PairError::BindingMismatch);
                }
                self.peer_nonce = Some(nonce);
                if message.address.is_some() {
                    self.peer_address = message.address;
                }
                self.state = State::AwaitConfirmation;
                let comparison = self.transcript()?;
                let reveal = Message {
                    already_paired: self.already_here,
                    address: None,
                    body: Body::Nonce(self.nonce),
                };
                Ok(Turn {
                    send: Some(reveal.encode()),
                    show: Some(comparison),
                    outcome: None,
                })
            }
            (State::AwaitNonce, Body::Nonce(nonce)) => {
                let commitment = self.peer_commitment.ok_or(PairError::Malformed(
                    "no commitment to check the value against",
                ))?;
                if commitment_of(&nonce) != commitment {
                    return Err(PairError::CommitmentMismatch);
                }
                self.peer_nonce = Some(nonce);
                self.state = State::AwaitConfirmation;
                let comparison = self.transcript()?;
                Ok(Turn {
                    send: None,
                    show: Some(comparison),
                    outcome: None,
                })
            }
            (State::AwaitConfirmation, Body::Confirmation { accepted, binding }) => {
                if binding != confirm_binding(&self.transcript_digest()?, accepted) {
                    return Err(PairError::BindingMismatch);
                }
                self.peer_accepted = Some(accepted);
                let outcome = self.settle();
                Ok(Turn {
                    outcome,
                    ..Turn::default()
                })
            }
            // The peer's opening flight after the opening: a reordered or duplicated
            // flight from a simultaneous start, or a replay. The attempt it opened is
            // not this one, so it changes nothing and must not end the ceremony — a
            // link that delivers it late is not a failed comparison.
            (State::AwaitConfirmation | State::AwaitNonce | State::Done, Body::Commitment(_)) => {
                Ok(Turn::default())
            }
            _ => Err(PairError::OutOfOrder),
        }
    }

    /// Answer the comparison this machine showed its person.
    ///
    /// A rejection is terminal here: it counts one failure, and the other side
    /// counts nothing when it hears it. A confirmation waits for the other side's.
    pub fn confirm(&mut self, accepted: bool) -> Result<Turn, PairError> {
        if self.state != State::AwaitConfirmation {
            return Err(PairError::OutOfOrder);
        }
        self.accepted = Some(accepted);
        let message = Message {
            already_paired: self.already_here,
            address: None,
            body: Body::Confirmation {
                accepted,
                binding: confirm_binding(&self.transcript_digest()?, accepted),
            },
        };
        let outcome = self.settle();
        Ok(Turn {
            send: Some(message.encode()),
            show: None,
            outcome,
        })
    }

    /// This machine's id.
    #[must_use]
    fn me(&self) -> Fingerprint {
        self.own_key.fingerprint()
    }

    /// Whether this machine started the ceremony.
    #[must_use]
    const fn started(&self) -> bool {
        matches!(self.role, Role::Initiator)
    }

    /// Whether this machine is still waiting for the reply to its opening flight.
    #[must_use]
    const fn awaits_reply(&self) -> bool {
        matches!(self.state, State::AwaitAnswer)
    }

    /// Whether both fresh values are known and a person's answer is what is left.
    #[must_use]
    const fn awaits_confirmation(&self) -> bool {
        matches!(self.state, State::AwaitConfirmation)
    }

    /// Whether the ceremony is over.
    #[must_use]
    pub const fn finished(&self) -> bool {
        matches!(self.state, State::Done)
    }

    /// The transcript digest: both full public keys and both fresh values, ordered by
    /// name, so both machines hash the same bytes whatever side they play.
    ///
    /// The keys are hashed whole, not by their digests: the six symbols are what attests
    /// the keys a person is about to trust, and a digest would attest less than the key the
    /// connection will verify.
    fn transcript_digest(&self) -> Result<[u8; COMMITMENT_LEN], PairError> {
        let peer_nonce = self
            .peer_nonce
            .ok_or(PairError::Malformed("the peer's fresh value is not known"))?;
        let peer_key = self
            .peer_key
            .as_ref()
            .ok_or(PairError::Malformed("the peer's key is not known"))?;
        let (low, high, low_nonce, high_nonce) = if self.me() < self.peer {
            (&self.own_key, peer_key, &self.nonce, &peer_nonce)
        } else {
            (peer_key, &self.own_key, &peer_nonce, &self.nonce)
        };
        Ok(digest_of(&[
            TRANSCRIPT_DOMAIN,
            low.as_bytes(),
            high.as_bytes(),
            low_nonce,
            high_nonce,
        ]))
    }

    /// The six symbols, once both fresh values are known.
    fn transcript(&self) -> Result<Comparison, PairError> {
        Ok(Comparison::of_digest(&self.transcript_digest()?))
    }

    /// The outcome both answers decide, once both are known.
    fn settle(&mut self) -> Option<Outcome> {
        let accepted = self.accepted;
        let peer = self.peer_accepted;
        let outcome = match (accepted, peer) {
            (Some(false), _) => Some(Outcome::Rejected { peer: self.peer }),
            (Some(true) | None, Some(false)) => Some(Outcome::PeerRejected { peer: self.peer }),
            (Some(true), Some(true)) => Some(Outcome::Paired {
                peer: self.peer,
                address: self.peer_address,
                role: self.role,
            }),
            _ => None,
        };
        if outcome.is_some() {
            self.state = State::Done;
        }
        outcome
    }
}

/// How a machine enters a ceremony.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Opening {
    /// This machine starts, supplying the peer's fingerprint as a person did.
    Initiate(Fingerprint),
    /// This machine waits for an introduction from whoever starts.
    Respond,
}

/// The human comparison, as the ceremony asks it.
///
/// The ceremony awaits the answer, so a person who takes minutes does not block the
/// reactor: a caller with a blocking UI implements this over an async channel. The
/// blanket implementation below is the immediate answer a closure gives.
pub trait Person: Send {
    /// Show the six symbols and answer whether they matched the other machine's.
    fn ask(&mut self, comparison: Comparison) -> impl Future<Output = bool> + Send;
}

impl<F> Person for F
where
    F: FnMut(Comparison) -> bool + Send,
{
    fn ask(&mut self, comparison: Comparison) -> impl Future<Output = bool> + Send {
        std::future::ready(self(comparison))
    }
}

/// Run one ceremony over this machine's registration at the beacon.
///
/// `presence` is the machine's one [`Presence`]: the ceremony neither opens a session of its own
/// nor registers one, because a second registration would displace the machine's and a session
/// nobody reads would take the flights it is waiting for. A flight is delivered to the ceremony
/// for the peer it comes from — this one — and an opening that arrives before this side's
/// person has started is held by the presence, not dropped; any other flight for a peer no
/// ceremony waits on is dropped, because nothing could take it.
///
/// `store` is the machine runner's one record store: the ceremony reads the attempt and the
/// pairing through it and writes its outcome back to it, so the pair it leaves is the pair the
/// runner's layers see. `moment` supplies every moment the record needs — the attempt's start and
/// the pairing's — because the library never reads a clock. `person` is the human comparison: it
/// is given the six symbols and answers whether they matched the other machine's. It is awaited,
/// so a person who takes minutes does not block the reactor; a caller with a blocking UI
/// implements [`Person`] over an async channel.
///
/// A responder waits for the other machine for as long as its person might still start on their
/// side, so this call does not end because nothing has arrived yet, and it never names a cause
/// about the peer: the peer has done nothing the crate observed. A machine whose own registration
/// is not held at the beacon cannot be reached by the other side at all; the machine runner's
/// state says so as [`crate::peer::MachineState::registration`], which is what a product shows.
pub async fn run<P>(
    presence: &Presence,
    me: &Identity,
    opening: Opening,
    store: &crate::peer::record::RecordStore,
    moment: &dyn Moment,
    person: P,
) -> Result<Outcome, PairError>
where
    P: Person,
{
    let mut person = person;
    let me_id = me.fingerprint();
    // The attempt is written once the opening flight is decided: a ceremony that
    // cannot start at all — this machine's own identity, a closed pair — is not an
    // attempt. A flight that then fails ends the attempt, so it blocks no retry.
    let (peer, mut ceremony, first, flights) = match opening {
        Opening::Initiate(peer) => {
            if peer == me_id {
                return Err(PairError::OwnIdentity);
            }
            if store.is_closed(&peer) {
                return Err(PairError::Closed { peer });
            }
            let already = store.is_paired(&peer);
            // The address is a hint the peer may dial, not identity: a beacon that
            // cannot answer it does not stop the ceremony, which fails with a beacon
            // error at its first flight if the beacon is really gone.
            let address = presence.observed_address().await.ok();
            // The claim is taken before the first flight is sent, so the answer cannot arrive
            // before anyone waits for it.
            let flights = presence.flights(peer);
            let (ceremony, first) = Ceremony::initiate(me.public_key(), peer, address, already)?;
            (
                peer,
                ceremony,
                Turn {
                    send: Some(first),
                    ..Turn::default()
                },
                flights,
            )
        }
        Opening::Respond => {
            let openings = presence.openings();
            loop {
                // Waiting to be paired is the caller's wait: a machine that nobody
                // starts with is not a broken ceremony.
                let introduction = openings.next().await;
                let peer_id = introduction.from();
                if peer_id == me_id {
                    return Err(PairError::OwnIdentity);
                }
                // The presence holds only openings, so this flight can start a ceremony; a
                // peer this machine has closed is the one case it cannot know about, and
                // another machine may still start.
                if store.is_closed(&peer_id) {
                    continue;
                }
                let already = store.is_paired(&peer_id);
                // Best effort, like the initiator's: the answer is a hint, and a beacon
                // that cannot give it has not ended this machine's wait.
                let address = presence.observed_address().await.ok();
                let (ceremony, turn) =
                    Ceremony::respond(me.public_key(), &introduction, address, already)?;
                // From here the ceremony is this peer's: every later flight of it arrives on
                // this handle, and no other peer's does. A flight that arrived while the
                // opening was being answered is in the peer's slot only if a ceremony had
                // already claimed it; otherwise only an opening was held, and this claim takes
                // that in.
                let flights = presence.flights(peer_id);
                break (peer_id, ceremony, turn, flights);
            }
        }
    };
    // An opening that already decides the ceremony — both sides hold the pair —
    // writes no attempt: nothing is being attempted.
    if let Some(outcome) = first.outcome {
        if let Some(bytes) = first.send {
            send(presence, peer, &bytes).await?;
        }
        return finish(presence, store, moment, &ceremony, outcome).await;
    }
    let attempt = store
        .begin_attempt(&peer, moment.now())
        .map_err(PairError::Record)?;
    let flight = Flight {
        presence,
        store,
        moment,
        expires_at: attempt.expires_at,
    };
    // Boxed: `drive` is a 16.7 KiB future that `clippy::large_futures` refuses inline, and the rig
    // overflows its 8 MiB case stack without the box (measured). It also halves what a product
    // awaits here — 19.9 KiB instead of 36.6 KiB — for one allocation per ceremony.
    let outcome = Box::pin(drive(
        &mut ceremony,
        first,
        peer,
        &mut person,
        &flight,
        &flights,
    ))
    .await;
    if outcome.is_err() {
        // The ceremony ended without a comparison: it counts against nobody and
        // must not block a retry. A crash is the case the attempt's expiry is for.
        let _ = store.end_attempt(&peer);
    }
    outcome
}

/// Hand one ceremony flight to the peer.
///
/// The beacon's one answer about a delivery is [`BeaconError::UnknownPeer`], which says what
/// became of the flight and nothing about the peer: it covers both a peer the beacon holds no
/// registration for and a connection that could not take the frame, so a sentence naming either
/// would be a cause this machine did not observe.
async fn send(presence: &Presence, peer: Fingerprint, bytes: &[u8]) -> Result<(), PairError> {
    presence
        .introduce(peer, bytes)
        .await
        .map_err(|error| PairError::Beacon(error.into()))
}

/// What the driver and the turn applier share: the machine's presence, the flights it is waiting
/// on, the record, the machine's clock and the instant the attempt stops being one.
struct Flight<'a> {
    presence: &'a Presence,
    store: &'a crate::peer::record::RecordStore,
    moment: &'a dyn Moment,
    expires_at: Timestamp,
}

/// The flights after the opening one, until an outcome or a failure.
///
/// Every wait is measured from the attempt's expiry, never from the moment the last
/// flight arrived: a stranger's introduction, or a peer that keeps sending stale
/// flights, cannot extend the attempt.
async fn drive<P>(
    ceremony: &mut Ceremony,
    first: Turn,
    peer: Fingerprint,
    person: &mut P,
    flight: &Flight<'_>,
    flights: &Flights<'_>,
) -> Result<Outcome, PairError>
where
    P: Person,
{
    if let Some(outcome) = apply(first, ceremony, peer, person, flight).await? {
        return Ok(outcome);
    }
    let moment = flight.moment;
    let expires_at = flight.expires_at;
    loop {
        // A machine flight waits at most PAIR_FLIGHT_TIMEOUT. A confirmation waits for what is
        // left of the attempt: the peer's own person is comparing the same string, and a slow
        // human is not a dropped link.
        let remaining = expires_at.remaining(moment.now());
        if remaining.is_zero() {
            return Err(PairError::AttemptExpired { peer });
        }
        let bound = if ceremony.awaits_confirmation() {
            remaining
        } else {
            PAIR_FLIGHT_TIMEOUT.min(remaining)
        };
        let Some(introduction) = timeout(&**flight.presence.runtime(), bound, flights.next()).await
        else {
            if moment.now() >= expires_at {
                return Err(PairError::AttemptExpired { peer });
            }
            return Err(PairError::FlightTimeout { peer, after: bound });
        };
        let message = Message::parse(introduction.payload())?;
        // Both sides started at once: the smaller fingerprint's attempt wins.
        if ceremony.started() && ceremony.awaits_reply() && message.kind() == Kind::Commit {
            if ceremony.me() > ceremony.peer {
                // Ours yields, counting nothing, and answers theirs: the attempt is
                // restarted in one write.
                flight
                    .store
                    .restart_attempt(&peer, moment.now())
                    .map_err(PairError::Record)?;
                let already = flight.store.is_paired(&peer);
                let (responder, turn) = Ceremony::answer(
                    &ceremony.own_key,
                    &introduction,
                    &message,
                    ceremony.own_address,
                    already,
                )?;
                *ceremony = responder;
                if let Some(outcome) = apply(turn, ceremony, peer, person, flight).await? {
                    return Ok(outcome);
                }
            }
            // The smaller fingerprint's attempt wins: the incoming one is dropped
            // without counting against anybody, and ours keeps waiting.
            continue;
        }
        let turn = ceremony.receive_message(&introduction, message)?;
        if let Some(outcome) = apply(turn, ceremony, peer, person, flight).await? {
            return Ok(outcome);
        }
    }
}

/// Send what a turn asks for, show its comparison, and report an outcome.
///
/// The person's answer is awaited against what is left of the attempt, so a person
/// who walks away expires the attempt instead of parking the ceremony for ever.
async fn apply<P>(
    turn: Turn,
    ceremony: &mut Ceremony,
    peer: Fingerprint,
    person: &mut P,
    flight: &Flight<'_>,
) -> Result<Option<Outcome>, PairError>
where
    P: Person,
{
    if let Some(bytes) = turn.send {
        send(flight.presence, peer, &bytes).await?;
    }
    if let Some(comparison) = turn.show {
        let remaining = flight.expires_at.remaining(flight.moment.now());
        if remaining.is_zero() {
            return Err(PairError::AttemptExpired { peer });
        }
        let Some(accepted) = timeout(
            &**flight.presence.runtime(),
            remaining,
            person.ask(comparison),
        )
        .await
        else {
            return Err(PairError::AttemptExpired { peer });
        };
        let answer = ceremony.confirm(accepted)?;
        if let Some(bytes) = answer.send {
            send(flight.presence, peer, &bytes).await?;
        }
        if let Some(outcome) = answer.outcome {
            return finish(
                flight.presence,
                flight.store,
                flight.moment,
                ceremony,
                outcome,
            )
            .await
            .map(Some);
        }
    }
    match turn.outcome {
        Some(outcome) => finish(
            flight.presence,
            flight.store,
            flight.moment,
            ceremony,
            outcome,
        )
        .await
        .map(Some),
        None => Ok(None),
    }
}

/// Record what an outcome means and hand it back.
async fn finish(
    presence: &Presence,
    store: &crate::peer::record::RecordStore,
    moment: &dyn Moment,
    ceremony: &Ceremony,
    outcome: Outcome,
) -> Result<Outcome, PairError> {
    let runtime = &**presence.runtime();
    let deferrable = crate::peer::record::RecordError::deferrable;
    let written = match &outcome {
        Outcome::Paired { .. } => {
            // `settle` pairs only after a flight from the peer has arrived, and every flight
            // carries the key the comparison attests.
            let key = ceremony
                .peer_key
                .as_ref()
                .expect("a paired ceremony received the peer's key");
            retry_record(
                runtime,
                || store.record_pairing(key, moment.now()),
                deferrable,
            )
            .await
        }
        Outcome::Rejected { peer } => {
            retry_record(runtime, || store.record_failure(peer), deferrable).await
        }
        Outcome::AlreadyPaired { peer } | Outcome::PeerRejected { peer } => {
            retry_record(runtime, || store.end_attempt(peer), deferrable).await
        }
    };
    written.map_err(PairError::Record)?;
    Ok(outcome)
}

/// Run one record write, making up to [`PAIR_RECORD_TRIES`] attempts a [`PAIR_RECORD_PAUSE`] apart.
///
/// The ceremony's last write and the machine runner's bind are the same shape: a write that
/// another process holds for an instant is retried, and a refusal that outlasts the attempts is
/// the layer's own answer. `deferrable` is the layer's rule — [`crate::peer::RecordError::deferrable`]
/// or [`crate::peer::RightsError::deferrable`] — so the two callers share one policy.
pub(crate) async fn retry_record<T, E>(
    runtime: &dyn quinn::Runtime,
    mut write: impl FnMut() -> Result<T, E>,
    deferrable: impl Fn(&E) -> bool,
) -> Result<T, E> {
    let mut attempt = 1;
    loop {
        match write() {
            Ok(value) => return Ok(value),
            Err(error) if deferrable(&error) && attempt < PAIR_RECORD_TRIES => {
                attempt += 1;
                sleep(runtime, PAIR_RECORD_PAUSE).await;
            }
            Err(error) => return Err(error),
        }
    }
}

/// A fresh exchange value.
fn random_nonce() -> Result<[u8; NONCE_LEN], PairError> {
    let mut nonce = [0u8; NONCE_LEN];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut nonce)
        .map_err(|_| PairError::Entropy)?;
    Ok(nonce)
}

/// The commitment to a fresh value.
fn commitment_of(nonce: &[u8; NONCE_LEN]) -> [u8; COMMITMENT_LEN] {
    digest_of(&[COMMIT_DOMAIN, nonce])
}

/// The responder's binding of its fresh value to the initiator's commitment.
fn answer_binding(
    commitment: &[u8; COMMITMENT_LEN],
    nonce: &[u8; NONCE_LEN],
) -> [u8; COMMITMENT_LEN] {
    digest_of(&[ANSWER_DOMAIN, commitment, nonce])
}

/// A confirmation's binding to this attempt's transcript and its bit.
fn confirm_binding(transcript: &[u8; COMMITMENT_LEN], accepted: bool) -> [u8; COMMITMENT_LEN] {
    digest_of(&[CONFIRM_DOMAIN, transcript, &[u8::from(accepted)]])
}

/// The "already paired" answer's binding to the initiator's commitment.
fn paired_binding(commitment: &[u8; COMMITMENT_LEN]) -> [u8; COMMITMENT_LEN] {
    digest_of(&[PAIRED_DOMAIN, commitment])
}

/// SHA-256 over the domain and the parts, as a fixed-size value.
fn digest_of(parts: &[&[u8]]) -> [u8; COMMITMENT_LEN] {
    let mut context = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    for part in parts {
        context.update(part);
    }
    let digest = context.finish();
    let mut value = [0u8; COMMITMENT_LEN];
    value.copy_from_slice(digest.as_ref());
    value
}

/// Why a ceremony could not run or did not finish.
#[derive(Debug)]
#[non_exhaustive]
pub enum PairError {
    /// The peer's fingerprint is this machine's own: a copy of the storage root,
    /// which no ceremony can make into a second machine.
    OwnIdentity,
    /// Failed comparisons have closed the pair on this machine. A person must
    /// clear it here; a restart does not.
    Closed { peer: Fingerprint },
    /// A payload is not a ceremony message this version reads, or a flight is not the authentic
    /// flight it claims to be.
    Malformed(&'static str),
    /// The peer's payload speaks another version of the peer protocol.
    ///
    /// Not [`Self::Malformed`]: the payload is a ceremony message, and what it says is that the two
    /// machines are different builds. The rule is the peer module's *One version* — this build's
    /// number is read and any other refused — so the two people compare again on the same version,
    /// which is why [`Self::person_can_help`] is true.
    Version {
        /// The version this build speaks.
        spoken: u8,
        /// The version the peer speaks.
        theirs: u8,
    },
    /// A revealed value does not match the commitment the peer made.
    CommitmentMismatch,
    /// A flight's binding does not match this attempt: a replayed or foreign
    /// message, not a fresh one.
    BindingMismatch,
    /// The peer answered "already paired" but this machine holds no record of the
    /// pair: the two sides disagree, and the ceremony does not paper over it.
    NotPaired,
    /// A message arrived out of order or after the ceremony ended.
    OutOfOrder,
    /// No flight from the peer arrived within the wait this machine was under: a machine flight
    /// waits `PAIR_FLIGHT_TIMEOUT`, and a confirmation waits what is left of the attempt,
    /// because its sender waits as long as the other person compares. The wait ended with
    /// nothing, which is what this machine observed and no more.
    FlightTimeout { peer: Fingerprint, after: Duration },
    /// The attempt's lifetime passed before the ceremony reached an outcome: a person did not
    /// answer the comparison in time, or a flight did not arrive in what was left of the attempt.
    AttemptExpired { peer: Fingerprint },
    /// The introduction was addressed to another machine.
    WrongAddressee {
        /// This machine, which the introduction had to name.
        expected: Fingerprint,
        /// The machine the introduction names.
        got: Fingerprint,
    },
    /// The flight came from another machine.
    WrongSender {
        /// The peer this ceremony is with.
        expected: Fingerprint,
        /// The machine the flight came from.
        got: Fingerprint,
    },
    /// The system's randomness source is unavailable, so no fresh value could be
    /// made and no ceremony could start.
    Entropy,
    /// The beacon refused, was unreachable, or the payload was too large, in the one vocabulary.
    Beacon(Refusal),
    /// This machine has no beacon, so a ceremony cannot carry a flight.
    NoBeacon,
    /// The record could not be written.
    Record(RecordError),
    /// The pair could not be bound to this machine's assistant after the ceremony.
    Rights(RightsError),
}

impl fmt::Display for PairError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OwnIdentity => {
                f.write_str("the peer's fingerprint is this machine's own identity")
            }
            Self::Closed { peer } => write!(
                f,
                "the pair with {peer} is closed on this machine until a person clears it"
            ),
            Self::Malformed(detail) => write!(f, "the ceremony message is malformed: {detail}"),
            Self::Version { spoken, theirs } => {
                f.write_str("the peer speaks ")?;
                version_disagreement(f, *spoken, *theirs)
            }
            Self::CommitmentMismatch => {
                f.write_str("the revealed value does not match the commitment")
            }
            Self::BindingMismatch => {
                f.write_str("a ceremony flight does not belong to this attempt")
            }
            Self::NotPaired => f.write_str(
                "the peer answered that it holds the pair, but this machine holds no record of it",
            ),
            Self::OutOfOrder => f.write_str("the ceremony message arrived out of order"),
            Self::FlightTimeout { peer, after } => {
                write!(f, "no ceremony flight from {peer} arrived within {after:?}")
            }
            Self::AttemptExpired { peer } => write!(
                f,
                "the attempt with {peer} expired before the ceremony reached an outcome"
            ),
            Self::WrongAddressee { expected, got } => write!(
                f,
                "the introduction was addressed to {got}, not to this machine ({expected})"
            ),
            Self::WrongSender { expected, got } => write!(
                f,
                "the flight came from {got}, not from the peer this ceremony is with ({expected})"
            ),
            Self::Entropy => f.write_str("the system randomness source is unavailable"),
            Self::Beacon(error) => write!(f, "{error}"),
            Self::NoBeacon => f.write_str("this machine has no beacon to carry a ceremony"),
            Self::Record(error) => write!(f, "{error}"),
            Self::Rights(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for PairError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Beacon(error) => Some(error),
            Self::Record(error) => Some(error),
            Self::Rights(error) => Some(error),
            _ => None,
        }
    }
}

impl From<BeaconError> for PairError {
    fn from(error: BeaconError) -> Self {
        Self::Beacon(error.into())
    }
}

impl PairError {
    /// Whether a person's act can change this: the one question every failure answers the same way.
    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::Beacon(refusal) => refusal.person_can_help(),
            Self::Record(error) => error.person_can_help(),
            Self::Rights(error) => error.person_can_help(),
            Self::NotPaired | Self::Closed { .. } | Self::Version { .. } => true,
            Self::OwnIdentity
            | Self::Malformed(..)
            | Self::CommitmentMismatch
            | Self::BindingMismatch
            | Self::OutOfOrder
            | Self::FlightTimeout { .. }
            | Self::AttemptExpired { .. }
            | Self::WrongAddressee { .. }
            | Self::WrongSender { .. }
            | Self::Entropy
            | Self::NoBeacon => false,
        }
    }
}
