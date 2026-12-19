//! The punch: the candidate set one dial may try, the payload that carries it, and the combinators
//! that poll several dials at once. A punch works only while both machines' packets are in flight,
//! so the whole set goes out at once and each candidate dial is bounded by `PUNCH_DIAL_BUDGET`. A
//! candidate list travels as a signed introduction payload opening with `MAGIC`.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;

use crate::peer::PROTOCOL_VERSION;
use crate::peer::address;
use crate::peer::pair;

/// The most candidates one punch may dial. Bounds both the payload and the dial set.
pub const MAX_CANDIDATES: usize = 8;

/// The count is one byte, so a larger cap would write a payload its own decoder refuses.
const _: () = assert!(MAX_CANDIDATES <= u8::MAX as usize);

/// How long a punch waits for the peer's coordination payload: it covers the peer's two
/// one-address-budget dials plus a quarter margin, and a list that arrives later is stored and
/// re-arms the next dial.
pub(crate) const PUNCH_WINDOW: Duration = Duration::from_secs(25);

/// Shorter than a first dial: a punch that works completes in one round trip, and the budget bounds
/// the whole set because a silent candidate spends all of it.
pub(crate) const PUNCH_DIAL_BUDGET: Duration = Duration::from_secs(5);

/// The least time between two re-arms of the same pair from coordination payloads.
pub const PUNCH_REARM: Duration = Duration::from_secs(5);

/// The bytes every coordination payload opens with; the name carries no version, because the byte
/// after it is the peer protocol's.
const MAGIC: &[u8] = b"mahbot-peers coordinate";

/// The addresses one punch may dial, deduplicated and capped at `MAX_CANDIDATES`.
#[derive(Clone)]
pub(crate) struct Candidates {
    addresses: Vec<SocketAddr>,
}

impl Candidates {
    /// The first `MAX_CANDIDATES` distinct addresses, in the order given; the rule itself is
    /// [`address::distinct`]'s.
    pub(crate) fn new(addresses: impl IntoIterator<Item = SocketAddr>) -> Self {
        Self {
            addresses: address::distinct(addresses, MAX_CANDIDATES),
        }
    }

    pub(crate) fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }

    /// `None` for an empty set: the format refuses a count of zero, so a machine that knows no
    /// address of its own sends nothing.
    pub(crate) fn encode(&self) -> Option<Vec<u8>> {
        if self.addresses.is_empty() {
            return None;
        }
        let mut bytes = Vec::with_capacity(MAGIC.len() + 2 + self.addresses.len() * 27);
        bytes.extend_from_slice(MAGIC);
        bytes.push(PROTOCOL_VERSION);
        bytes.push(
            u8::try_from(self.addresses.len())
                .expect("a candidate set is capped at MAX_CANDIDATES, which fits a byte"),
        );
        for candidate in &self.addresses {
            address::encode(&mut bytes, Some(*candidate));
        }
        Some(bytes)
    }

    /// `None` for every way of not being one: another magic or version, a count of zero or past
    /// `MAX_CANDIDATES`, an address that does not decode, or a byte after the last. The verdict is
    /// the whole payload's, never a prefix's.
    pub(crate) fn decode(payload: &[u8]) -> Option<Self> {
        let rest = payload.strip_prefix(MAGIC)?;
        let (&version, rest) = rest.split_first()?;
        if version != PROTOCOL_VERSION {
            return None;
        }
        let (&count, mut rest) = rest.split_first()?;
        let count = usize::from(count);
        if count == 0 || count > MAX_CANDIDATES {
            return None;
        }
        let mut addresses = Vec::with_capacity(count);
        for _ in 0..count {
            let (candidate, after) = address::decode(rest)?;
            addresses.push(candidate?);
            rest = after;
        }
        if !rest.is_empty() {
            return None;
        }
        Some(Self { addresses })
    }
}

/// What an introduction payload is, decided before it reaches anything that acts on it.
pub(crate) enum Payload {
    /// A ceremony flight, and whether it can start a ceremony: only an opening is worth holding for
    /// a person who has not started yet.
    Ceremony {
        /// Whether it is an opening. A flight of another build is offered as one: its version is
        /// read by the ceremony.
        opens: bool,
    },
    Coordination(Candidates),
    /// Neither; dropped without touching a ceremony or a punch.
    Unknown,
}

/// Coordination is asked first: the magic makes the two structural, so they cannot be confused in
/// either direction. An unrecognised payload must never be allowed to end a ceremony.
pub(crate) fn classify(payload: &[u8]) -> Payload {
    if let Some(candidates) = Candidates::decode(payload) {
        return Payload::Coordination(candidates);
    }
    match pair::ceremony_flight(payload) {
        Some(opens) => Payload::Ceremony { opens },
        None => Payload::Unknown,
    }
}

/// Whether an address this machine did not prove by a completed handshake may be dialled or kept.
///
/// This filters peer candidates, the beacon's lookup answer and stored addresses alike. Loopback,
/// link-local, multicast, the limited broadcast, unspecified and this machine's own endpoints are
/// refused; a private address needs a declaration of the same block — /8, /12, /16, the
/// carrier-shared /10 or fc00::/7 — and an IPv4-mapped address is judged by the IPv4 rules. The
/// socket's own address is no declaration, so a peer or beacon cannot sweep this machine's network.
pub(crate) fn acceptable(
    candidate: SocketAddr,
    declared: &[SocketAddr],
    local: Option<SocketAddr>,
) -> bool {
    if Some(candidate) == local || declared.contains(&candidate) {
        return false;
    }
    match candidate.ip() {
        IpAddr::V4(ip) => {
            if ip.is_loopback()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip.is_unspecified()
            {
                return false;
            }
            match private_block(ip) {
                None => true,
                Some(block) => declared.iter().any(|declared| match declared.ip() {
                    IpAddr::V4(declared) => private_block(declared) == Some(block),
                    IpAddr::V6(_) => false,
                }),
            }
        }
        IpAddr::V6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return acceptable(
                    SocketAddr::from((mapped, candidate.port())),
                    declared,
                    local,
                );
            }
            if ip.is_loopback()
                || ip.is_unicast_link_local()
                || ip.is_multicast()
                || ip.is_unspecified()
            {
                return false;
            }
            if unique_local(ip) {
                return declared.iter().any(|declared| match declared.ip() {
                    IpAddr::V6(declared) => unique_local(declared),
                    IpAddr::V4(_) => false,
                });
            }
            true
        }
    }
}

/// The private block an address belongs to, named by the two octets that decide it: 10/8 is `(10,
/// 0)`, 172.16/12 `(172, 16..=31)`, 192.168/16 `(192, 168)`, 100.64/10 `(100, 64)`.
fn private_block(ip: Ipv4Addr) -> Option<(u8, u8)> {
    let [first, second, ..] = ip.octets();
    match (first, second) {
        (10, _) => Some((10, 0)),
        (172, 16..=31) => Some((172, 16)),
        (192, 168) => Some((192, 168)),
        (100, 64..=127) => Some((100, 64)),
        _ => None,
    }
}

fn unique_local(ip: Ipv6Addr) -> bool {
    ip.octets()[0] & 0xfe == 0xfc
}

/// `Send` because the dial that owns the set runs on whatever task the caller gave it, which may be
/// any runtime's.
pub(crate) type Dial<'a, T, E> = Pin<Box<dyn Future<Output = Result<T, E>> + Send + 'a>>;

pub(crate) enum Either<A, B> {
    First(A),
    Second(B),
}

/// Neither future is dropped early and neither cancels the other; the caller bounds the pair with
/// one deadline.
pub(crate) async fn join2<A, B>(first: A, second: B) -> (A::Output, B::Output)
where
    A: Future,
    B: Future,
{
    let mut first = std::pin::pin!(first);
    let mut second = std::pin::pin!(second);
    let mut done_first = None;
    let mut done_second = None;
    std::future::poll_fn(|context| {
        if done_first.is_none()
            && let Poll::Ready(output) = first.as_mut().poll(context)
        {
            done_first = Some(output);
        }
        if done_second.is_none()
            && let Poll::Ready(output) = second.as_mut().poll(context)
        {
            done_second = Some(output);
        }
        match (done_first.take(), done_second.take()) {
            (Some(one), Some(other)) => Poll::Ready((one, other)),
            (one, other) => {
                done_first = one;
                done_second = other;
                Poll::Pending
            }
        }
    })
    .await
}

/// The loser is dropped and never polled again; a wait dropped this way leaves its waker
/// registered, which costs nothing — the list deduplicates by `Waker::will_wake`.
pub(crate) async fn race2<A, B>(first: A, second: B) -> Either<A::Output, B::Output>
where
    A: Future,
    B: Future,
{
    let mut first = std::pin::pin!(first);
    let mut second = std::pin::pin!(second);
    std::future::poll_fn(|context| {
        if let Poll::Ready(output) = first.as_mut().poll(context) {
            return Poll::Ready(Either::First(output));
        }
        if let Poll::Ready(output) = second.as_mut().poll(context) {
            return Poll::Ready(Either::Second(output));
        }
        Poll::Pending
    })
    .await
}

pub(crate) async fn join_all<F: Future + Unpin>(futures: Vec<F>) -> Vec<F::Output> {
    let mut pending: Vec<Option<F>> = futures.into_iter().map(Some).collect();
    let mut answers: Vec<Option<F::Output>> = pending.iter().map(|_| None).collect();
    std::future::poll_fn(|context| {
        for (index, each) in pending.iter_mut().enumerate() {
            let Some(future) = each.as_mut() else {
                continue;
            };
            if let Poll::Ready(output) = Pin::new(future).poll(context) {
                answers[index] = Some(output);
                *each = None;
            }
        }
        if pending.iter().all(Option::is_none) {
            Poll::Ready(
                std::mem::take(&mut answers)
                    .into_iter()
                    .map(|answer| answer.expect("every future answered before this poll returned"))
                    .collect(),
            )
        } else {
            Poll::Pending
        }
    })
    .await
}

/// Concurrent because a punch only works while both machines' packets are in flight. Every
/// connection a dial completes is handed back rather than dropped: the peer accepts a handshake the
/// moment it completes, so abandoning one could leave the two machines holding different
/// connections.
pub(crate) async fn dial_all<T, E>(
    dials: Vec<(SocketAddr, Dial<'_, T, E>)>,
) -> (Vec<(SocketAddr, T)>, Vec<(SocketAddr, E)>) {
    let addresses: Vec<SocketAddr> = dials.iter().map(|(address, _)| *address).collect();
    let outcomes = join_all(dials.into_iter().map(|(_, dial)| dial).collect()).await;
    let mut reached = Vec::new();
    let mut failures = Vec::new();
    for (address, outcome) in addresses.into_iter().zip(outcomes) {
        match outcome {
            Ok(connection) => reached.push((address, connection)),
            Err(error) => failures.push((address, error)),
        }
    }
    (reached, failures)
}
