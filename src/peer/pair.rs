//! The acquaintance ceremony: commit-then-reveal over the beacon, six symbols two people compare,
//! and a record written only after both people confirmed. The initiator commits first, the
//! responder sends its value before seeing it, so neither side can steer the result. Each flight is
//! a signed introduction: the beacon can replay one but not alter it. When both sides start at
//! once, the smaller fingerprint's attempt wins.

// The ceremony's turns are the rig's; a product runs `machine.pair`.
#![cfg_attr(not(feature = "internals"), allow(dead_code))]

use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

use zeroize::Zeroizing;

use crate::address;
use crate::beacon::{BeaconError, Introduction, sleep, timeout};
use crate::identity::{FINGERPRINT_LEN, Fingerprint, Identity, PublicKey};
use crate::peer::PROTOCOL_VERSION;
use crate::peer::access::Binding;
use crate::peer::forget::Epoch;
use crate::peer::moment::Moment;
use crate::peer::presence::{Flights, JoinGuard, Presence, TakenOpening, WaitGuard};
use crate::peer::record::{AttemptClaim, RecordError, Timestamp};
use crate::peer::refusal::Refusal;
use crate::peer::rendezvous::{SECRET_LEN, Secret, invitation_reply_handles};
use crate::peer::rights::{Rights, RightsError};
use crate::retry::Retry;

pub const COMPARISON_SYMBOLS: usize = 6;

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

const NONCE_LEN: usize = 32;

const COMMITMENT_LEN: usize = 32;

/// The bound on the cryptographic flights, which one machine sends to another; the wait for the
/// other machine's person is the attempt's own lifetime instead, because a human comparing six
/// symbols may take minutes. An abandoned ceremony clears its own attempt and returns an unanswered
/// opening; a process crash or restart leaves the attempt to expire.
pub const PAIR_FLIGHT_TIMEOUT: Duration = Duration::from_secs(30);

/// How old a signed opening may be, judged against the moment it carries: `PAIR_OPENING_WINDOW`
/// plus a `PAIR_CLOCK_SKEW` allowance in either direction. An older opening is retired.
pub const PAIR_OPENING_WINDOW: Duration = PAIR_FLIGHT_TIMEOUT;

/// The clock skew allowed in either direction when judging an opening's moment.
pub const PAIR_CLOCK_SKEW: Duration = Duration::from_secs(5);

/// The one bound on waiting for an incoming opening before a ceremony starts. A stale or malformed
/// opening is retired without extending it; the human comparison keeps the attempt's own lifetime.
pub const PAIR_OPENING_WAIT: Duration = Duration::from_secs(300);

/// The ceremony's last write and the bind that follows it must not answer "run the ceremony again":
/// the attempts are a `PAIR_RECORD_PAUSE` apart, and the last one's refusal is the answer.
pub(crate) const PAIR_RECORD_TRIES: u32 = 3;

pub const PAIR_RECORD_PAUSE: Duration = Duration::from_millis(100);

const TRANSCRIPT_DOMAIN: &[u8] = b"mahbot-peers pairing transcript v1";

const COMMIT_DOMAIN: &[u8] = b"mahbot-peers pairing commitment v1";

const ANSWER_DOMAIN: &[u8] = b"mahbot-peers pairing answer v1";

const CONFIRM_DOMAIN: &[u8] = b"mahbot-peers pairing confirmation v1";

const PAIRED_DOMAIN: &[u8] = b"mahbot-peers pairing already-paired v1";

/// The domain separating the pair's rendezvous secret from the six comparison symbols.
const PAIR_SECRET_DOMAIN: &[u8] = b"mahbot-peers pair secret v1";

/// The prefix of an invitation's one spelling.
const INVITATION_PREFIX: &str = "mahbot-invite:";

/// How long an invitation waits for a joining machine before it expires.
pub const INVITATION_LIFETIME: Duration = Duration::from_secs(300);

/// Whether an invitation expiring at `expires_at` is expired at `now`. An invitation is expired
/// from its expiry moment on: `now == expires_at` is already expired. The waiting and joining
/// sides judge by this one predicate, so equality never lets one side proceed while the other
/// treats the invitation as expired.
pub(crate) fn invitation_expired(expires_at: Timestamp, now: Timestamp) -> bool {
    now >= expires_at
}

/// The bytes an invitation's text carries: secret, host fingerprint and expiry moment.
const INVITATION_BYTES: usize = SECRET_LEN + FINGERPRINT_LEN + 8;

/// A one-time invitation a machine waiting to pair shows its operator. It carries the rendezvous
/// secret, the waiting machine's fingerprint (so the joiner can check the opened key) and when it
/// expires; it is held in memory only and never reaches the beacon.
#[derive(Clone, PartialEq, Eq)]
pub struct Invitation {
    secret: Secret,
    host: Fingerprint,
    expires_at: Timestamp,
}

impl Invitation {
    pub(crate) const fn new(secret: Secret, host: Fingerprint, expires_at: Timestamp) -> Self {
        Self {
            secret,
            host,
            expires_at,
        }
    }

    /// The one text spelling: `mahbot-invite:` followed by the secret, the host fingerprint and
    /// the expiry moment in lowercase hex.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let rest = text.strip_prefix(INVITATION_PREFIX)?;
        let bytes = Zeroizing::new(crate::hex::decode(rest)?);
        if bytes.len() != INVITATION_BYTES {
            return None;
        }
        let secret = Secret::from_slice(&bytes[..SECRET_LEN])?;
        let host_end = SECRET_LEN + FINGERPRINT_LEN;
        let mut host = [0u8; FINGERPRINT_LEN];
        host.copy_from_slice(&bytes[SECRET_LEN..host_end]);
        let mut expiry = [0u8; 8];
        expiry.copy_from_slice(&bytes[host_end..INVITATION_BYTES]);
        Some(Self {
            secret,
            host: Fingerprint::from_digest(host),
            expires_at: Timestamp::from_unix_seconds(u64::from_be_bytes(expiry)),
        })
    }

    #[must_use]
    pub(crate) const fn secret(&self) -> &[u8; SECRET_LEN] {
        self.secret.as_bytes()
    }

    #[must_use]
    pub(crate) const fn host(&self) -> &Fingerprint {
        &self.host
    }

    #[must_use]
    pub(crate) const fn expires_at(&self) -> Timestamp {
        self.expires_at
    }

    #[must_use]
    pub(crate) fn is_expired(&self, now: Timestamp) -> bool {
        invitation_expired(self.expires_at, now)
    }
}

impl fmt::Display for Invitation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut bytes = Zeroizing::new([0u8; INVITATION_BYTES]);
        let host_end = SECRET_LEN + FINGERPRINT_LEN;
        bytes[..SECRET_LEN].copy_from_slice(self.secret());
        bytes[SECRET_LEN..host_end].copy_from_slice(self.host.as_bytes());
        bytes[host_end..INVITATION_BYTES]
            .copy_from_slice(&self.expires_at.unix_seconds().to_be_bytes());
        f.write_str(INVITATION_PREFIX)?;
        crate::hex::write(f, &bytes[..])
    }
}

impl fmt::Debug for Invitation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Invitation")
            .field("host", &self.host)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// It is a rendering, not a secret: six characters long, printed by `Display`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Comparison([u8; COMPARISON_SYMBOLS]);

impl Comparison {
    #[must_use]
    pub(crate) const fn bytes(&self) -> &[u8; COMPARISON_SYMBOLS] {
        &self.0
    }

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

/// What a person is shown before accepting: the six symbols and the fingerprint of the other
/// machine. Accepting grants nothing by itself; the product grants whatever it wants afterwards.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Confirmation {
    comparison: Comparison,
    other: Fingerprint,
    role: Role,
}

impl Confirmation {
    const fn new(comparison: Comparison, other: Fingerprint, role: Role) -> Self {
        Self {
            comparison,
            other,
            role,
        }
    }

    #[must_use]
    pub const fn comparison(&self) -> Comparison {
        self.comparison
    }

    /// The other machine's fingerprint: the asker on the responder side, the machine this one
    /// asked on the initiator side.
    #[must_use]
    pub const fn other(&self) -> Fingerprint {
        self.other
    }
}

impl fmt::Display for Confirmation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let relation = match self.role {
            Role::Responder => "asking",
            Role::Initiator => "pairing with",
        };
        write!(
            f,
            "compare these six symbols with the other operator: {}; {relation}: {}",
            self.comparison, self.other
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Role {
    Initiator,
    Responder,
}

/// The type is the schema: the body is one of a closed set, each with the exact bytes its kind
/// carries. There is no field for the comparison, so no message can carry one.
#[derive(Clone, PartialEq, Eq, Debug)]
struct Message {
    already_paired: bool,
    address: Option<SocketAddr>,
    body: Body,
}

#[derive(Clone, PartialEq, Eq, Debug)]
enum Body {
    Commitment {
        commitment: [u8; COMMITMENT_LEN],
        at: Timestamp,
    },
    Answer {
        nonce: [u8; NONCE_LEN],
        binding: [u8; COMMITMENT_LEN],
    },
    Nonce([u8; NONCE_LEN]),
    Confirmation {
        accepted: bool,
        binding: [u8; COMMITMENT_LEN],
    },
    Paired {
        binding: [u8; COMMITMENT_LEN],
    },
}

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
            Self::Commitment { .. } => Kind::Commit,
            Self::Answer { .. } => Kind::Answer,
            Self::Nonce(_) => Kind::Reveal,
            Self::Confirmation { .. } => Kind::Confirm,
            Self::Paired { .. } => Kind::Paired,
        }
    }

    fn encode_into(&self, bytes: &mut Vec<u8>) {
        match self {
            Self::Commitment { commitment, at } => {
                bytes.extend_from_slice(commitment);
                bytes.extend_from_slice(&at.unix_seconds().to_be_bytes());
            }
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

/// The one question an introduction payload from the network is asked before it is allowed near a
/// ceremony: `None` when it is not a ceremony flight, `Some(opens)` when it is. Only a commitment
/// opens a ceremony; a payload this build cannot parse is not an opening.
pub(crate) fn ceremony_flight(payload: &[u8]) -> Option<bool> {
    Message::parse(payload)
        .ok()
        .map(|message| message.kind() == Kind::Commit)
}

/// The exact body shape this build writes for each kind, parsed once for message parsing.
fn body_shape(kind: Kind, body: &[u8]) -> Result<Body, &'static str> {
    match kind {
        Kind::Commit => {
            let commitment = fixed(body.get(..COMMITMENT_LEN), "the commitment is not 32 bytes")?;
            let at = fixed(body.get(COMMITMENT_LEN..), "the opening has no moment")?;
            Ok(Body::Commitment {
                commitment,
                at: Timestamp::from_unix_seconds(u64::from_be_bytes(at)),
            })
        }
        Kind::Answer => {
            let nonce = fixed(body.get(..NONCE_LEN), "the fresh value is not 32 bytes")?;
            let binding = fixed(body.get(NONCE_LEN..), "the binding is not 32 bytes")?;
            Ok(Body::Answer { nonce, binding })
        }
        Kind::Reveal => Ok(Body::Nonce(fixed(
            Some(body),
            "the fresh value is not 32 bytes",
        )?)),
        Kind::Confirm => {
            let (&accepted, binding) = body.split_first().ok_or("the confirmation has no bit")?;
            let accepted = match accepted {
                0 => false,
                1 => true,
                _ => return Err("the confirmation is not one this build writes"),
            };
            let binding = fixed(Some(binding), "the confirmation binding is not 32 bytes")?;
            Ok(Body::Confirmation { accepted, binding })
        }
        Kind::Paired => Ok(Body::Paired {
            binding: fixed(Some(body), "the paired binding is not 32 bytes")?,
        }),
    }
}

fn fixed<const N: usize>(
    bytes: Option<&[u8]>,
    error: &'static str,
) -> Result<[u8; N], &'static str> {
    bytes.and_then(|bytes| bytes.try_into().ok()).ok_or(error)
}

/// Whether a held flight must wait for the attempt to end instead of ageing out after
/// `PAIR_FLIGHT_TIMEOUT`: a confirmation does, because the peer's person may still be comparing
/// the same string.
pub(crate) fn waits_for_the_attempt(payload: &[u8]) -> bool {
    matches!(Message::parse(payload), Ok(message) if message.kind() == Kind::Confirm)
}

impl Message {
    fn parse(bytes: &[u8]) -> Result<Self, PairError> {
        let (_, rest) = bytes
            .split_first()
            .ok_or(PairError::Malformed("the message is empty"))?;
        Self::body(rest)
    }

    fn body(rest: &[u8]) -> Result<Self, PairError> {
        let Outer {
            kind,
            already_paired,
            address,
            body,
        } = outer(rest)?;
        let body = body_shape(kind, body).map_err(PairError::Malformed)?;
        Ok(Self {
            already_paired,
            address,
            body,
        })
    }

    fn encode(&self) -> Vec<u8> {
        // Placeholder, kind and flag, the longest address, and the longest body (a 32-byte nonce
        // and a 32-byte binding).
        let mut bytes = Vec::with_capacity(3 + 27 + 64);
        bytes.push(PROTOCOL_VERSION);
        bytes.push(self.body.kind().byte());
        bytes.push(u8::from(self.already_paired));
        address::encode(&mut bytes, self.address);
        self.body.encode_into(&mut bytes);
        bytes
    }

    const fn kind(&self) -> Kind {
        self.body.kind()
    }
}

struct Outer<'a> {
    kind: Kind,
    already_paired: bool,
    address: Option<SocketAddr>,
    body: &'a [u8],
}

/// The header after the placeholder byte, shared by every ceremony message: kind, flags, address
/// and body.
fn outer(rest: &[u8]) -> Result<Outer<'_>, PairError> {
    let (&kind, rest) = rest
        .split_first()
        .ok_or(PairError::Malformed("the message has no kind"))?;
    let kind = Kind::of(kind).ok_or(PairError::Malformed("the kind is not in the set"))?;
    let (&flags, rest) = rest
        .split_first()
        .ok_or(PairError::Malformed("the message has no flags"))?;
    let already_paired = match flags {
        0 => false,
        1 => true,
        _ => {
            return Err(PairError::Malformed(
                "the flags are not one this build writes",
            ));
        }
    };
    let (address, body) =
        address::decode(rest).ok_or(PairError::Malformed("the message has no address field"))?;
    Ok(Outer {
        kind,
        already_paired,
        address,
        body,
    })
}

#[derive(Debug, Default)]
pub struct Turn {
    pub send: Option<Vec<u8>>,
    pub show: Option<Comparison>,
    pub outcome: Option<Outcome>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    Paired {
        peer: Fingerprint,
        address: Option<SocketAddr>,
        role: Role,
    },
    AlreadyPaired {
        peer: Fingerprint,
    },
    /// This machine's person rejected the comparison: count one failure.
    Rejected {
        peer: Fingerprint,
    },
    PeerRejected {
        peer: Fingerprint,
    },
}

/// It holds no I/O: a caller feeds it the peer's flights and sends what it asks for.
pub struct Ceremony {
    own_key: PublicKey,
    peer: Fingerprint,
    peer_key: Option<PublicKey>,
    role: Role,
    own_address: Option<SocketAddr>,
    /// The opening's moment, shared by both sides and anchoring the pair's ratchet.
    opened_at: Timestamp,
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
    AwaitAnswer,
    AwaitNonce,
    AwaitConfirmation,
    Done,
}

impl fmt::Debug for Ceremony {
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
    pub fn initiate(
        me: &PublicKey,
        peer: Fingerprint,
        own_address: Option<SocketAddr>,
        already: bool,
        now: Timestamp,
    ) -> Result<(Self, Vec<u8>), PairError> {
        if peer == me.fingerprint() {
            return Err(PairError::OwnIdentity);
        }
        let nonce = random_bytes::<NONCE_LEN>()?;
        let own_commitment = commitment_of(&nonce);
        let ceremony = Self {
            own_key: me.clone(),
            peer,
            peer_key: None,
            role: Role::Initiator,
            own_address,
            opened_at: now,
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
            body: Body::Commitment {
                commitment: own_commitment,
                at: now,
            },
        };
        Ok((ceremony, message.encode()))
    }

    /// The peer is the introduction's sender, as its signature proved. When both sides already hold
    /// the pair the answer is "paired" and no comparison is shown.
    pub fn respond(
        me: &PublicKey,
        introduction: &Introduction,
        own_address: Option<SocketAddr>,
        already: bool,
        now: Timestamp,
    ) -> Result<(Self, Turn), PairError> {
        Self::answer(
            me,
            introduction,
            &Message::parse(introduction.payload())?,
            own_address,
            already,
            now,
        )
    }

    fn answer(
        me: &PublicKey,
        introduction: &Introduction,
        message: &Message,
        own_address: Option<SocketAddr>,
        already: bool,
        now: Timestamp,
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
        if !introduction.is_authentic() {
            return Err(PairError::Malformed(
                "the opening flight is not signed by the key it carries",
            ));
        }
        let Body::Commitment {
            commitment: peer_commitment,
            at,
        } = &message.body
        else {
            return Err(PairError::Malformed(
                "the opening flight is not a commitment",
            ));
        };
        if !opening_is_fresh(*at, now) {
            return Err(PairError::Stale {
                peer: introduction.from(),
            });
        }
        let peer_commitment = *peer_commitment;
        let nonce = random_bytes::<NONCE_LEN>()?;
        let mut ceremony = Self {
            own_key: me.clone(),
            peer: introduction.from(),
            peer_key: Some(introduction.public_key().clone()),
            role: Role::Responder,
            own_address,
            opened_at: *at,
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

    /// The flight's sender's key is authenticated by the signature it carries, and it is the key
    /// the six symbols attest.
    pub fn receive(&mut self, introduction: &Introduction) -> Result<Turn, PairError> {
        self.receive_message(introduction, Message::parse(introduction.payload())?)
    }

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
            // The peer's opening flight after the opening: a reordered or duplicated flight from a
            // simultaneous start, or a replay. The attempt it opened is not this one.
            (
                State::AwaitConfirmation | State::AwaitNonce | State::Done,
                Body::Commitment { .. },
            ) => Ok(Turn::default()),
            _ => Err(PairError::OutOfOrder),
        }
    }

    /// A rejection is terminal here: it counts one failure even when its confirmation cannot be
    /// sent, and the other side counts nothing when it hears it.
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

    #[must_use]
    fn me(&self) -> Fingerprint {
        self.own_key.fingerprint()
    }

    #[must_use]
    const fn started(&self) -> bool {
        matches!(self.role, Role::Initiator)
    }

    #[must_use]
    const fn awaits_reply(&self) -> bool {
        matches!(self.state, State::AwaitAnswer)
    }

    #[must_use]
    const fn awaits_confirmation(&self) -> bool {
        matches!(self.state, State::AwaitConfirmation)
    }

    #[must_use]
    pub const fn finished(&self) -> bool {
        matches!(self.state, State::Done)
    }

    /// The opening's moment, which both sides share and anchor the ratchet on.
    #[must_use]
    pub const fn opened_at(&self) -> Timestamp {
        self.opened_at
    }

    /// The pair's rendezvous secret, derived from the same transcript both people compare. Both
    /// sides compute the same bytes whatever role they played.
    pub(crate) fn pair_secret(&self) -> Result<Zeroizing<[u8; SECRET_LEN]>, PairError> {
        let transcript = self.transcript_digest()?;
        Ok(Zeroizing::new(digest_of(&[
            PAIR_SECRET_DOMAIN,
            &transcript,
        ])))
    }

    /// Both full public keys and both fresh values, ordered by name, so both machines hash the same
    /// bytes whatever side they play. The keys are hashed whole.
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

    fn transcript(&self) -> Result<Comparison, PairError> {
        Ok(Comparison::of_digest(&self.transcript_digest()?))
    }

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

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Opening {
    Initiate(Invitation),
    Respond(Invitation),
}

/// The ceremony awaits the answer, so a person who takes minutes does not block the reactor. `ask`
/// is called inline on whatever thread is running the ceremony, and its returned future is polled
/// on the host's runtime under the attempt's remaining time, with no library lock held; it must
/// not block the runtime that drives the machine.
pub trait Person: Send {
    fn ask(&mut self, confirmation: Confirmation) -> impl Future<Output = bool> + Send;
}

impl<F> Person for F
where
    F: FnMut(Confirmation) -> bool + Send,
{
    fn ask(&mut self, confirmation: Confirmation) -> impl Future<Output = bool> + Send {
        std::future::ready(self(confirmation))
    }
}

/// How a ceremony's flights reach the other side: the invitation's rendezvous handles, and for
/// the waiting machine the joiner's reply handles.
struct Channel {
    invitation: Invitation,
    waiter: bool,
}

struct Opened {
    peer: Fingerprint,
    ceremony: Ceremony,
    first: Turn,
    flights: Flights,
    taken: Option<TakenOpening>,
    channel: Channel,
    wait_guard: Option<WaitGuard>,
    join_guard: Option<JoinGuard>,
    epoch: Epoch,
}

/// Resolves the opening into the ceremony, its first turn and the peer's flight slot; a responder
/// keeps the taken opening until its answer flight is sent.
async fn open(
    presence: &Presence,
    me: &Identity,
    opening: Opening,
    store: &crate::peer::record::RecordStore,
    moment: &dyn Moment,
) -> Result<Opened, PairError> {
    match opening {
        Opening::Initiate(invitation) => {
            open_initiate(presence, me, invitation, store, moment).await
        }
        Opening::Respond(invitation) => {
            Box::pin(open_respond(presence, me, invitation, store, moment)).await
        }
    }
}

/// The joining machine's opening: register its reply handle under the invitation secret and look
/// the waiting machine up by the invitation's handles.
async fn open_initiate(
    presence: &Presence,
    me: &Identity,
    invitation: Invitation,
    store: &crate::peer::record::RecordStore,
    moment: &dyn Moment,
) -> Result<Opened, PairError> {
    let me_id = me.fingerprint();
    let peer = *invitation.host();
    if peer == me_id {
        return Err(PairError::OwnIdentity);
    }
    if store.is_closed(&peer) {
        return Err(PairError::Closed { peer });
    }
    if invitation.is_expired(moment.now()) {
        return Err(PairError::InvitationExpired);
    }
    if presence.invitation_spent(&invitation) {
        return Err(PairError::InvitationSpent);
    }
    let already = store.is_paired(&peer);
    let epoch = store.epoch(&peer);
    let join_guard = presence.join_invitation(&invitation);
    presence
        .wait_registered(|now| invitation_reply_handles(invitation.secret(), &me_id, now))
        .await?;
    if epoch.stale() {
        return Err(stale_pairing(peer));
    }
    if invitation.is_expired(moment.now()) {
        return Err(PairError::InvitationExpired);
    }
    let now = moment.now().unix_seconds();
    let Some(found) = presence.lookup_invitation(&invitation, now, &epoch).await? else {
        if epoch.stale() {
            return Err(stale_pairing(peer));
        }
        if invitation.is_expired(moment.now()) {
            return Err(PairError::InvitationExpired);
        }
        return Err(PairError::Beacon(Refusal::from(
            BeaconError::NoRegistration(peer),
        )));
    };
    if epoch.stale() {
        return Err(stale_pairing(peer));
    }
    // The address is a hint the peer may dial, not identity: a beacon that cannot answer it does
    // not stop the ceremony.
    let address = presence.observed_address().await.ok();
    if epoch.stale() {
        return Err(stale_pairing(peer));
    }
    let flights = presence.flights(peer);
    let (mut ceremony, first) =
        Ceremony::initiate(me.public_key(), peer, address, already, moment.now())?;
    ceremony.peer_key = Some(found.public_key);
    Ok(Opened {
        peer,
        ceremony,
        first: Turn {
            send: Some(first),
            ..Turn::default()
        },
        flights,
        taken: None,
        channel: Channel {
            invitation,
            waiter: false,
        },
        wait_guard: None,
        join_guard: Some(join_guard),
        epoch,
    })
}

/// The refusal a pairing answers when its pair was forgotten mid-flight.
fn stale_pairing(peer: Fingerprint) -> PairError {
    PairError::Record(RecordError::Unpaired {
        peer,
        fact: "pairing",
    })
}

/// The waiting machine's side: claim the invitation and wait for one valid opening on it.
async fn open_respond(
    presence: &Presence,
    me: &Identity,
    invitation: Invitation,
    store: &crate::peer::record::RecordStore,
    moment: &dyn Moment,
) -> Result<Opened, PairError> {
    let me_id = me.fingerprint();
    let wait_guard = presence.begin_wait(&invitation)?;
    let now = moment.now();
    let expires_at = wait_guard.expires_at();
    if invitation.is_expired(now) {
        return Err(PairError::InvitationExpired);
    }
    let remaining = expires_at.remaining(now);
    let bound = PAIR_OPENING_WAIT.min(remaining);
    let runtime = &**presence.runtime();
    let opened = timeout(runtime, bound, async move {
        let openings = presence.openings();
        loop {
            let Some(mut taken) = openings.next_opening().await else {
                return Err(PairError::OpeningTimeout { after: bound });
            };
            let peer_id = taken.introduction().from();
            let epoch = taken.epoch();
            if peer_id == me_id || store.is_closed(&peer_id) || epoch.stale() {
                taken.disarm();
                continue;
            }
            let already = store.is_paired(&peer_id);
            // Every eligible opening is answered only when its sender registered a reply handle for
            // this invitation: a leftover from an earlier invitation the beacon has not expired yet
            // did not join this invitation. A failed probe cannot prove the sender joined, so it is
            // propagated instead of answered.
            let now_unix = moment.now().unix_seconds();
            let registered = presence
                .invitation_reply_registered(&invitation, now_unix, &epoch)
                .await?;
            if epoch.stale() {
                taken.disarm();
                continue;
            }
            if !registered {
                taken.disarm();
                continue;
            }
            let address = presence.observed_address().await.ok();
            if epoch.stale() {
                taken.disarm();
                continue;
            }
            let (ceremony, turn) = match Ceremony::respond(
                me.public_key(),
                taken.introduction(),
                address,
                already,
                moment.now(),
            ) {
                Ok(answer) => answer,
                // A stale, malformed, misaddressed or own-key introduction is retired and the wait
                // goes on: a compromised beacon cannot end a person's pending wait with one.
                Err(PairError::Entropy) => {
                    taken.disarm();
                    return Err(PairError::Entropy);
                }
                Err(_) => {
                    taken.disarm();
                    continue;
                }
            };
            let flights = presence.flights(peer_id);
            return Ok(Opened {
                peer: peer_id,
                ceremony,
                first: turn,
                flights,
                taken: Some(taken),
                channel: Channel {
                    invitation: invitation.clone(),
                    waiter: true,
                },
                wait_guard: Some(wait_guard),
                join_guard: None,
                epoch,
            });
        }
    })
    .await;
    match opened {
        Some(result) => result,
        None if invitation_expired(expires_at, moment.now()) => Err(PairError::InvitationExpired),
        None => Err(PairError::OpeningTimeout { after: bound }),
    }
}

/// Runs one ceremony over the machine's one `Presence`: it opens no session of its own and
/// registers none, because a second registration would displace the machine's. `store` is the
/// runner's one record store and `moment` supplies every moment, because the library never reads a
/// clock. A responder never names a cause about the peer.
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
    run_commit(presence, me, opening, store, moment, person, None).await
}

/// As [`run`], with an optional binding committed with the paired record in one act.
pub(crate) async fn run_commit<P>(
    presence: &Presence,
    me: &Identity,
    opening: Opening,
    store: &crate::peer::record::RecordStore,
    moment: &dyn Moment,
    person: P,
    commit: Option<(&Rights, Binding)>,
) -> Result<Outcome, PairError>
where
    P: Person,
{
    let mut person = person;
    // The attempt is written once the opening flight is decided: a ceremony that cannot start at
    // all is not an attempt.
    let Opened {
        peer,
        mut ceremony,
        first,
        flights,
        mut taken,
        channel,
        wait_guard,
        join_guard,
        epoch,
    } = Box::pin(open(presence, me, opening, store, moment)).await?;
    if epoch.stale() {
        if let Some(taken) = &mut taken {
            taken.disarm();
        }
        return Err(stale_pairing(peer));
    }
    let commit = commit.as_ref().map(|(rights, binding)| (*rights, binding));
    if let Some(outcome) = first.outcome {
        if let Some(bytes) = first.send {
            send(
                presence,
                ceremony.peer_key.as_ref(),
                &bytes,
                moment.now().unix_seconds(),
                &channel,
                &epoch,
            )
            .await?;
        }
        if let Some(taken) = &mut taken {
            taken.disarm();
        }
        return finish(Finish {
            presence,
            store,
            moment,
            ceremony: &ceremony,
            outcome,
            attempt: None,
            commit,
            epoch: &epoch,
        })
        .await;
    }
    let claim = store
        .begin_attempt(moment.now(), &epoch)
        .map_err(PairError::Record)?;
    let mut flight = Flight {
        presence,
        store,
        moment,
        peer,
        epoch,
        attempt: Some(claim),
        decided: None,
        expires_at: claim.expires_at(),
        commit,
        channel,
        wait_guard,
        join_guard,
    };
    // Boxed: `drive` is a large future, kept out of line to keep this state machine small.
    let outcome = Box::pin(async {
        if let Some(bytes) = first.send
            && let Err(error) = flight.send(&ceremony, &bytes).await
        {
            if flight.epoch.stale()
                && let Some(taken) = &mut taken
            {
                taken.disarm();
            }
            return Err(error);
        }
        // The answer flight went out: a later drop must not answer the same opening again.
        if let Some(taken) = &mut taken {
            taken.disarm();
        }
        drive(&mut ceremony, &mut person, &mut flight, &flights).await
    })
    .await;
    match outcome {
        Ok(outcome) => {
            // The guards release the invitation handles when the flight drops, and the next
            // refresh registers only the pair's own handles.
            drop(flight);
            Ok(outcome)
        }
        Err(error) => {
            // A returned error clears the attempt without recording a decided outcome, as before.
            flight.fail();
            Err(error)
        }
    }
}

/// The beacon's one answer about a delivery is `BeaconError::UnknownPeer`, which the sealed
/// introduction maps to `NotDelivered` naming the peer: it covers both a peer the beacon holds no
/// registration for and a connection that could not take the frame.
async fn send(
    presence: &Presence,
    key: Option<&PublicKey>,
    bytes: &[u8],
    now: u64,
    channel: &Channel,
    epoch: &Epoch,
) -> Result<(), PairError> {
    let key = key.ok_or(PairError::Malformed(
        "an invitation flight has no recipient key",
    ))?;
    presence
        .introduce_invitation(crate::peer::presence::InvitationFlight {
            invitation: &channel.invitation,
            recipient: key,
            payload: bytes,
            waiter: channel.waiter,
            now,
            epoch,
        })
        .await
        .map_err(|error| PairError::Beacon(error.into()))?;
    if !channel.waiter {
        presence.note_invitation_used(&channel.invitation);
    }
    Ok(())
}

struct Flight<'a> {
    presence: &'a Presence,
    store: &'a crate::peer::record::RecordStore,
    moment: &'a dyn Moment,
    peer: Fingerprint,
    epoch: Epoch,
    attempt: Option<AttemptClaim>,
    decided: Option<Decided>,
    expires_at: Timestamp,
    commit: Option<(&'a Rights, &'a Binding)>,
    channel: Channel,
    wait_guard: Option<WaitGuard>,
    join_guard: Option<JoinGuard>,
}

/// An outcome the person's answer or the peer's confirmation already decided; a dropped future
/// writes it once instead of leaving the attempt to expire.
struct Decided {
    outcome: Outcome,
    key: Option<PublicKey>,
    secret: Option<Zeroizing<[u8; SECRET_LEN]>>,
    anchor: Timestamp,
}

impl Flight<'_> {
    /// Refused when the peer was forgotten after this ceremony captured its epoch.
    fn stale(&self) -> Result<(), PairError> {
        if self.epoch.stale() {
            return Err(stale_pairing(self.peer));
        }
        Ok(())
    }

    async fn send(&self, ceremony: &Ceremony, bytes: &[u8]) -> Result<(), PairError> {
        self.stale()?;
        send(
            self.presence,
            ceremony.peer_key.as_ref(),
            bytes,
            self.moment.now().unix_seconds(),
            &self.channel,
            &self.epoch,
        )
        .await
    }

    async fn finish(
        &mut self,
        ceremony: &Ceremony,
        outcome: Outcome,
    ) -> Result<Outcome, PairError> {
        self.decide(outcome.clone(), ceremony);
        let result = finish(Finish {
            presence: self.presence,
            store: self.store,
            moment: self.moment,
            ceremony,
            outcome,
            attempt: self.attempt,
            commit: self.commit,
            epoch: &self.epoch,
        })
        .await;
        if result.is_ok() {
            self.disarm();
        }
        result
    }

    fn decide(&mut self, outcome: Outcome, ceremony: &Ceremony) {
        self.decided = Some(Decided {
            outcome,
            key: ceremony.peer_key.clone(),
            secret: ceremony.pair_secret().ok(),
            anchor: ceremony.opened_at(),
        });
    }

    /// A returned error drops a decided outcome and lets the drop clear this ceremony's attempt.
    fn fail(&mut self) {
        self.decided = None;
    }

    fn disarm(&mut self) {
        self.decided = None;
        self.attempt = None;
    }
}

impl Drop for Flight<'_> {
    fn drop(&mut self) {
        // Drop-time cleanup is best-effort: a record that cannot be written leaves the attempt to
        // its expiry, which the person can still clear.
        if let Some(decided) = self.decided.take() {
            let paired = matches!(decided.outcome, Outcome::Paired { .. });
            let _ = record_outcome(
                self.store,
                self.moment,
                &Recording {
                    outcome: &decided.outcome,
                    key: decided.key.as_ref(),
                    secret: decided.secret.as_deref(),
                    anchor: decided.anchor,
                    attempt: self.attempt,
                    commit: self.commit,
                    epoch: &self.epoch,
                },
            );
            if paired {
                // Drop the invitation guards first so the refresh registers the pair's handles
                // without the spent invitation.
                self.wait_guard.take();
                self.join_guard.take();
                self.presence.discard_waiting();
            }
        } else if let Some(claim) = self.attempt.take() {
            let _ = self.store.end_attempt(&self.peer, claim);
        }
    }
}

/// A flight of any kind — opening, answer, nonce or confirmation — that is stale, malformed,
/// misaddressed or a replay of an already-spent flight never ends a pending ceremony on either
/// side: it is retired and the wait continues. Only a local failure of
/// this machine (`Entropy`) is propagated.
fn retired<T>(result: Result<T, PairError>) -> Result<Option<T>, PairError> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(PairError::Entropy) => Err(PairError::Entropy),
        Err(_) => Ok(None),
    }
}

/// Every wait is measured from the attempt's expiry, never from the moment the last flight arrived.
async fn drive<P>(
    ceremony: &mut Ceremony,
    person: &mut P,
    flight: &mut Flight<'_>,
    flights: &Flights,
) -> Result<Outcome, PairError>
where
    P: Person,
{
    let moment = flight.moment;
    loop {
        flight.stale()?;
        // A machine flight waits at most PAIR_FLIGHT_TIMEOUT. A confirmation waits for what is left
        // of the attempt: the peer's own person is comparing the same string.
        let remaining = flight.expires_at.remaining(moment.now());
        if remaining.is_zero() {
            return Err(PairError::AttemptExpired { peer: flight.peer });
        }
        let bound = if ceremony.awaits_confirmation() {
            remaining
        } else {
            PAIR_FLIGHT_TIMEOUT.min(remaining)
        };
        let Some(opened) =
            timeout(&**flight.presence.runtime(), bound, flights.next_opening()).await
        else {
            if moment.now() >= flight.expires_at {
                return Err(PairError::AttemptExpired { peer: flight.peer });
            }
            return Err(PairError::FlightTimeout {
                peer: flight.peer,
                after: bound,
            });
        };
        let Some(mut taken) = opened else {
            flight.stale()?;
            continue;
        };
        if let Err(error) = flight.stale() {
            taken.disarm();
            return Err(error);
        }
        let parsed = retired(Message::parse(taken.introduction().payload()));
        let message = match parsed {
            Ok(Some(message)) => message,
            Ok(None) => {
                taken.disarm();
                continue;
            }
            Err(error) => {
                taken.disarm();
                return Err(error);
            }
        };
        // Both sides started at once: the smaller fingerprint's attempt wins.
        if ceremony.started() && ceremony.awaits_reply() && message.kind() == Kind::Commit {
            if ceremony.me() > ceremony.peer {
                let Some((invitation, guard)) = flight.presence.claim_waiting() else {
                    // Keep the opening available for a responder that can answer it.
                    continue;
                };
                flight.channel = Channel {
                    invitation,
                    waiter: true,
                };
                flight.wait_guard = Some(guard);
                flight.join_guard = None;
                let already = flight.store.is_paired(&flight.peer);
                let answered = retired(Ceremony::answer(
                    &ceremony.own_key,
                    taken.introduction(),
                    &message,
                    ceremony.own_address,
                    already,
                    moment.now(),
                ));
                taken.disarm();
                let Some((responder, turn)) = answered? else {
                    continue;
                };
                let restarted = flight
                    .store
                    .restart_attempt(moment.now(), &flight.epoch)
                    .map_err(PairError::Record)?;
                flight.attempt = Some(restarted);
                flight.expires_at = restarted.expires_at();
                *ceremony = responder;
                if let Some(outcome) = apply(turn, ceremony, person, flight).await? {
                    return Ok(outcome);
                }
            } else {
                taken.disarm();
            }
            continue;
        }
        let received = retired(ceremony.receive_message(taken.introduction(), message));
        taken.disarm();
        let Some(turn) = received? else {
            continue;
        };
        if let Some(outcome) = apply(turn, ceremony, person, flight).await? {
            return Ok(outcome);
        }
    }
}

/// The person's answer is awaited against what is left of the attempt, so a person who walks away
/// expires it instead of parking the ceremony for ever.
async fn apply<P>(
    turn: Turn,
    ceremony: &mut Ceremony,
    person: &mut P,
    flight: &mut Flight<'_>,
) -> Result<Option<Outcome>, PairError>
where
    P: Person,
{
    if let Some(bytes) = turn.send {
        flight.send(ceremony, &bytes).await?;
    }
    if let Some(comparison) = turn.show {
        let remaining = flight.expires_at.remaining(flight.moment.now());
        if remaining.is_zero() {
            return Err(PairError::AttemptExpired { peer: flight.peer });
        }
        let confirmation = Confirmation::new(comparison, flight.peer, ceremony.role);
        let Some(asking) = flight.epoch.call(|| person.ask(confirmation)) else {
            return Err(stale_pairing(flight.peer));
        };
        let Some(accepted) = timeout(&**flight.presence.runtime(), remaining, asking).await else {
            return Err(PairError::AttemptExpired { peer: flight.peer });
        };
        flight.stale()?;
        let answer = ceremony.confirm(accepted)?;
        // The person has answered: a drop during the confirmation send still records the outcome.
        if let Some(outcome) = answer.outcome.clone() {
            flight.decide(outcome, ceremony);
        }
        if let Some(bytes) = answer.send {
            if matches!(&answer.outcome, Some(Outcome::Rejected { .. })) {
                // The local rejection stands and counts its failure even when the peer cannot be
                // told: the confirmation is sent best-effort and its error swallowed on purpose.
                let _ = flight.send(ceremony, &bytes).await;
            } else {
                flight.send(ceremony, &bytes).await?;
            }
        }
        if let Some(outcome) = answer.outcome {
            return flight.finish(ceremony, outcome).await.map(Some);
        }
    }
    match turn.outcome {
        Some(outcome) => flight.finish(ceremony, outcome).await.map(Some),
        None => Ok(None),
    }
}

struct Finish<'a> {
    presence: &'a Presence,
    store: &'a crate::peer::record::RecordStore,
    moment: &'a dyn Moment,
    ceremony: &'a Ceremony,
    outcome: Outcome,
    attempt: Option<AttemptClaim>,
    commit: Option<(&'a Rights, &'a Binding)>,
    epoch: &'a Epoch,
}

async fn finish(parts: Finish<'_>) -> Result<Outcome, PairError> {
    let Finish {
        presence,
        store,
        moment,
        ceremony,
        outcome,
        attempt,
        commit,
        epoch,
    } = parts;
    if epoch.stale() {
        return Err(stale_pairing(ceremony.peer));
    }
    let runtime = &**presence.runtime();
    let secret = match &outcome {
        Outcome::Paired { .. } => Some(ceremony.pair_secret()?),
        _ => None,
    };
    let recording = Recording {
        outcome: &outcome,
        key: ceremony.peer_key.as_ref(),
        secret: secret.as_deref(),
        anchor: ceremony.opened_at(),
        attempt,
        commit,
        epoch,
    };
    retry_record(
        runtime,
        || record_outcome(store, moment, &recording),
        deferrable,
    )
    .await?;
    if matches!(outcome, Outcome::Paired { .. }) {
        presence.discard_waiting();
    }
    Ok(outcome)
}

fn deferrable(error: &PairError) -> bool {
    match error {
        PairError::Record(error) => error.deferrable(),
        PairError::Rights(error) => error.deferrable(),
        _ => false,
    }
}

/// Everything one pairing outcome is written with.
struct Recording<'a> {
    outcome: &'a Outcome,
    key: Option<&'a PublicKey>,
    secret: Option<&'a [u8; SECRET_LEN]>,
    anchor: Timestamp,
    attempt: Option<AttemptClaim>,
    commit: Option<(&'a Rights, &'a Binding)>,
    epoch: &'a Epoch,
}

fn record_outcome(
    store: &crate::peer::record::RecordStore,
    moment: &dyn Moment,
    recording: &Recording<'_>,
) -> Result<(), PairError> {
    match recording.outcome {
        Outcome::Paired { address, .. } => {
            let key = recording.key.ok_or(PairError::Malformed(
                "a paired outcome carries the peer's key",
            ))?;
            let secret = recording.secret.ok_or(PairError::Malformed(
                "a paired outcome carries the pair's rendezvous secret",
            ))?;
            let now = moment.now();
            match recording.commit {
                Some((rights, binding)) => {
                    rights
                        .commit_pairing(key, recording.anchor, secret, binding, recording.epoch)
                        .map_err(PairError::Rights)?;
                }
                None => {
                    store
                        .record_pairing_with(
                            key,
                            recording.anchor,
                            secret,
                            recording.epoch,
                            |_, _| Ok(()),
                        )
                        .map_err(PairError::Record)?;
                }
            }
            // The far side's address is a hint the ceremony learned; keeping it is best effort
            // and never fails a pairing that succeeded.
            if let Some(address) = address {
                let _ = store.record_address(*address, now, recording.epoch);
            }
            Ok(())
        }
        Outcome::Rejected { .. } => store
            .record_failure(recording.epoch)
            .map_err(PairError::Record),
        Outcome::AlreadyPaired { peer } | Outcome::PeerRejected { peer } => match recording.attempt
        {
            Some(claim) => store.end_attempt(peer, claim).map_err(PairError::Record),
            None => Ok(()),
        },
    }
}

/// The ceremony's last write and the machine runner's bind are the same shape: a write another
/// process holds for an instant is retried, and a refusal that outlasts the attempts is the layer's
/// own answer.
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

/// An opening is accepted inside the window, with a small allowance for clock skew on either side;
/// an older one, or one dated past the allowance into the future, is stale.
fn opening_is_fresh(at: Timestamp, now: Timestamp) -> bool {
    let at = at.unix_seconds();
    let now = now.unix_seconds();
    let past = PAIR_OPENING_WINDOW
        .as_secs()
        .saturating_add(PAIR_CLOCK_SKEW.as_secs());
    at <= now.saturating_add(PAIR_CLOCK_SKEW.as_secs()) && at >= now.saturating_sub(past)
}

pub(crate) fn random_bytes<const N: usize>() -> Result<[u8; N], PairError> {
    let mut bytes = [0u8; N];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut bytes)
        .map_err(|_| PairError::Entropy)?;
    Ok(bytes)
}

fn commitment_of(nonce: &[u8; NONCE_LEN]) -> [u8; COMMITMENT_LEN] {
    digest_of(&[COMMIT_DOMAIN, nonce])
}

fn answer_binding(
    commitment: &[u8; COMMITMENT_LEN],
    nonce: &[u8; NONCE_LEN],
) -> [u8; COMMITMENT_LEN] {
    digest_of(&[ANSWER_DOMAIN, commitment, nonce])
}

fn confirm_binding(transcript: &[u8; COMMITMENT_LEN], accepted: bool) -> [u8; COMMITMENT_LEN] {
    digest_of(&[CONFIRM_DOMAIN, transcript, &[u8::from(accepted)]])
}

fn paired_binding(commitment: &[u8; COMMITMENT_LEN]) -> [u8; COMMITMENT_LEN] {
    digest_of(&[PAIRED_DOMAIN, commitment])
}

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

#[derive(Debug)]
#[non_exhaustive]
pub enum PairError {
    OwnIdentity,
    Closed {
        peer: Fingerprint,
    },
    Malformed(&'static str),
    CommitmentMismatch,
    BindingMismatch,
    NotPaired,
    OutOfOrder,
    /// A machine flight waits `PAIR_FLIGHT_TIMEOUT`, and a confirmation waits what is left of the
    /// attempt, because its sender waits as long as the other person compares.
    FlightTimeout {
        peer: Fingerprint,
        after: Duration,
    },
    /// A replayed or clock-skewed opening is refused rather than shown to a person; a responder's
    /// wait goes on.
    Stale {
        peer: Fingerprint,
    },
    AttemptExpired {
        peer: Fingerprint,
    },
    /// A responder waited `PAIR_OPENING_WAIT` for an incoming opening before a ceremony started.
    OpeningTimeout {
        after: Duration,
    },
    /// The invitation's limited lifetime passed before an attempt started.
    InvitationExpired,
    /// The one-time invitation was already used, or is not this machine's active invitation.
    InvitationSpent,
    WrongAddressee {
        expected: Fingerprint,
        got: Fingerprint,
    },
    WrongSender {
        expected: Fingerprint,
        got: Fingerprint,
    },
    Entropy,
    Beacon(Refusal),
    NoBeacon,
    Record(RecordError),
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
            Self::Stale { peer } => write!(
                f,
                "the ceremony opening from {peer} is stale: it was made outside the allowed window"
            ),
            Self::AttemptExpired { peer } => write!(
                f,
                "the attempt with {peer} expired before the ceremony reached an outcome"
            ),
            Self::OpeningTimeout { after } => write!(
                f,
                "no pairing opening arrived within {after:?}; a person can start pairing on the other machine"
            ),
            Self::InvitationExpired => {
                f.write_str("the pairing invitation expired; show a new invitation")
            }
            Self::InvitationSpent => {
                f.write_str("the pairing invitation was already used; show a new invitation")
            }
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
    /// Whether trying the same operation again later, with nobody changing anything, may succeed,
    /// and the shortest relative wait the library knows.
    #[must_use]
    pub fn retry(&self) -> Retry {
        match self {
            Self::OwnIdentity
            | Self::Closed { .. }
            | Self::Malformed(..)
            | Self::CommitmentMismatch
            | Self::BindingMismatch
            | Self::NotPaired
            | Self::InvitationExpired
            | Self::InvitationSpent
            | Self::NoBeacon => Retry::Never,
            Self::FlightTimeout { .. }
            | Self::Stale { .. }
            | Self::AttemptExpired { .. }
            | Self::OpeningTimeout { .. }
            | Self::WrongAddressee { .. }
            | Self::WrongSender { .. }
            | Self::OutOfOrder
            | Self::Entropy => Retry::Now,
            Self::Beacon(refusal) => refusal.retry(),
            Self::Record(error) => error.retry(),
            Self::Rights(error) => error.retry(),
        }
    }

    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::Beacon(refusal) => refusal.person_can_help(),
            Self::Record(error) => error.person_can_help(),
            Self::Rights(error) => error.person_can_help(),
            Self::NotPaired
            | Self::Closed { .. }
            | Self::NoBeacon
            | Self::InvitationExpired
            | Self::InvitationSpent
            | Self::OpeningTimeout { .. } => true,
            Self::OwnIdentity
            | Self::Malformed(..)
            | Self::CommitmentMismatch
            | Self::BindingMismatch
            | Self::OutOfOrder
            | Self::FlightTimeout { .. }
            | Self::Stale { .. }
            | Self::AttemptExpired { .. }
            | Self::WrongAddressee { .. }
            | Self::WrongSender { .. }
            | Self::Entropy => false,
        }
    }
}
