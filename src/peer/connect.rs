//! The per-machine connection manager: dialling, accepting, one connection per
//! pair, and the punch.
//!
//! # The order
//!
//! One dial — [`Connections::connect`] — tries, in this order:
//!
//! 1. **The hint**, when the caller has one: an address the peer sent in an introduction, or one
//!    the caller names. One dial of it, bounded by the same budget as any other.
//! 2. **Every address the record remembers** for the peer that a handshake proved within
//!    [`ADDRESS_FRESH`], newest first, all of them dialled at once. They are equally
//!    authenticated — each completed a handshake once — so waiting for four ten-second dials in
//!    turn would spend a budget on an order that says nothing. The order is only the order they
//!    are reported in. An address the record remembers whose moment is older than that is not
//!    dropped: it is dialled in the punch stage, beside the beacon's answer, so an external
//!    address that no longer works cannot delay asking where the peer is now.
//! 3. **The beacon**, and only when nothing above worked: the beacon is not consulted while an
//!    earlier address works, which is what keeps a working pair off it entirely. The addresses
//!    the record remembers but last proved longer ago than [`ADDRESS_FRESH`] are dialled here
//!    with it.
//! 4. **The tunnel**, and only when the direct attempt failed: the beacon carries the pair's own
//!    encrypted connection between them. It is the fallback and never the first choice, so a
//!    pair that can meet directly never uses it; and it is one stage of the same dial, so a pair
//!    that cannot meet directly connects inside the attempt that failed rather than after a wait.
//!
//! Freshness decides the order and never whether an address is dialled at all: the third step's
//! stale addresses are dialled even when the beacon cannot be asked — none configured, a session
//! it would not open, a lookup that failed — because a beacon that is down must not take a pair
//! with it. The beacon's failure is the answer only when those addresses did not work either,
//! and then the tunnel is the last thing tried.
//!
//! A dial that completes a handshake at any of these addresses is the pair's connection, and the
//! address is written to the record: a completed authenticated handshake is authenticated data.
//! An address that arrived only as a claim — the caller's hint, a peer's candidate, the beacon's
//! observation — is never written on the strength of the claim alone. A tunnelled connection
//! writes no address at all: its two ends are placeholders, and the record must not learn one.
//!
//! A handshake that completes is not yet the pair's connection: the peer's version of the protocol
//! is read first, in the exchange [`crate::peer::binding`] carries, and a peer that speaks another
//! version is refused as that fact and never adopted. That check is once per connection and before
//! anything else on it, so no layer ever reads a frame from a build it does not know.
//!
//! # The tunnel
//!
//! The fourth step is [`Connections::tunnel_stage`]: when every direct address failed, the beacon
//! carries the pair's own end-to-end connection. The carrier is
//! [`crate::peer::tunnel`]'s, and the rules of the stage — direct first, both sides ask, no
//! memory, and the guarantee that the beacon is a link rather than a party — are stated once in
//! that module and once in the README's "The tunnel". What is this module's own is where the stage
//! sits and what it adopts:
//!
//! - It runs last, in the same dial, and never outranks a live direct connection: *One connection
//!   per pair* states that rule, and it is what drops a tunnel that completes beside one.
//! - A tunnelled connection writes no address to the record, so the next attempt starts from the
//!   direct path again; and it is never converted into a direct one — a live connection cannot be
//!   moved, and the crate does not try to migrate one.
//! - It ends with the pair's connection, whichever end goes first, so the beacon frees the pair's
//!   slot instead of holding it until its own keep-alive stops.
//!
//! What a product shows is [`Route`]: [`Route::Beacon`] while the pair lives through the beacon,
//! which is why it is slower and why it stops when the beacon does.
//!
//! # A punch
//!
//! The third step is where two machines behind network address translation can meet, and it is
//! called a punch because that is what it is: both sides dial the other's *observed* address — the
//! one the beacon sees on the machine's own registration — at the same time, so the packet that
//! opens one side's mapping is the one the other side's filter admits.
//!
//! The connectivity check is the authenticated handshake itself. There is no STUN exchange, no
//! second socket, no second protocol and no separate check phase: a punch dials addresses with
//! exactly the code a remembered address is dialled with, and the handshake that proves the key
//! is the same handshake that proves the path. What a punch adds is only *which* addresses are
//! dialled and *when*.
//!
//! The set a punch dials is the beacon's observed address first, then the candidate list the peer
//! sent — filtered, deduplicated, and capped at `MAX_CANDIDATES` — and then the
//! addresses the record remembers but last proved longer ago than [`ADDRESS_FRESH`]. Which
//! sources are filtered is [`traverse::acceptable`]'s rule, and the stale set is last because a
//! dead address of this machine's own must not take a slot from one the peer just named. The
//! candidate list travels in the signed, opaque
//! introduction payload the beacon already relays, so the beacon gains no duty and no new frame:
//! it carries a candidate list as it carries a ceremony flight. It is signed and not encrypted, so
//! the beacon *can* read it — that exposure is named here rather than discovered, and it is the
//! price of not adding a protocol the beacon would have to learn. This machine's own list opens
//! with the address the beacon last observed for it, so the peer dials an address this machine
//! itself vouched for and still arrives when its own lookup failed. The whole punch fits inside
//! [`DIAL_BUDGET`]: one beacon session for the lookup and the introduction together, the wait for
//! the peer's list, and five seconds for the candidate dials themselves. A
//! list the presence already holds is dialled at once unless it is older than `COORDINATION_FRESH`:
//! a stale list is worth nothing, and waiting one window for a fresh one is the same punch a
//! moment later. A list that arrives *after* the wait is not lost: the presence stores it, and the
//! payload re-arms the next dial, so the two sides still meet — one dial later, and paced by
//! `PUNCH_REARM`.
//!
//! One rule governs sending a candidate list: it is never sent to a peer while a ceremony with
//! that peer is running — the presence's `busy_with` — because a ceremony is the peer's whole
//! attention and a payload outside it has no place there. A list is worth one dial later; a
//! person's comparison is not worth losing. A ceremony whose opening is still in flight is the
//! one window this cannot see: `busy_with` answers for what this machine already knows, and a
//! payload that arrives before the opening does can still disturb a ceremony. The window is
//! accepted and named in `crate::peer::presence`'s note.
//!
//! # The outcome table
//!
//! Let a side be its mapping, its filtering and its pooling. A punch is both sides dialling each
//! other's beacon-observed address at the same time. A dial from A to B's observed address
//! completes iff B's mapping is endpoint-independent — so the address B registered is valid for
//! any source — **and** B's filtering admits A's mapping, where "admits" means:
//!
//! - endpoint-independent filtering: always;
//! - address-dependent filtering: A's mapping has the same IP address as A's observed address,
//!   which is true when A pools one external address across destinations;
//! - address-and-port-dependent filtering: A's mapping is exactly A's observed address, which is
//!   true only when A's mapping is endpoint-independent.
//!
//! The pair connects iff either direction completes. Each side's mapping therefore decides
//! whether the other side's dial can complete at all, its filtering decides what it admits from
//! the other side, and its pooling decides only what address-dependent filtering admits — so a
//! row names a filtering only on the side whose dial is being admitted, and says "any filtering"
//! where that side's filter never decides. "Destination-dependent mapping" is address-dependent
//! and address-and-port-dependent together: neither is the observed endpoint, and the model does
//! not distinguish them in any row. Every combination of mapping, filtering and pooling the model
//! can be configured with is in one of rows 1–11, and the shapes that are not a mapping and filtering
//! pair are rows 12–18:
//!
//! | # | A | B | outcome |
//! |---|---|---|---|
//! | 1 | endpoint-independent mapping + endpoint-independent filtering | the same | connects on the first dial |
//! | 2 | endpoint-independent mapping + endpoint-independent filtering | endpoint-independent mapping + address-dependent filtering | connects |
//! | 3 | endpoint-independent mapping + endpoint-independent filtering | endpoint-independent mapping + address-and-port-dependent filtering | connects |
//! | 4 | endpoint-independent mapping + address-dependent filtering | the same | connects |
//! | 5 | endpoint-independent mapping + address-dependent filtering | endpoint-independent mapping + address-and-port-dependent filtering | connects |
//! | 6 | endpoint-independent mapping + address-and-port-dependent filtering | the same | connects |
//! | 7 | destination-dependent mapping, any filtering, any pooling | endpoint-independent mapping + endpoint-independent filtering | connects (B's filter admits A) |
//! | 8 | destination-dependent mapping, any filtering, one shared external address | endpoint-independent mapping + address-dependent filtering | connects (A's mapping has the address B wrote to) |
//! | 9 | destination-dependent mapping, any filtering, a different external address per destination | endpoint-independent mapping + address-dependent filtering | no direct path: the address differs from the one B wrote to, so the tunnel carries the pair |
//! | 10 | destination-dependent mapping, any filtering, any pooling | endpoint-independent mapping + address-and-port-dependent filtering | no direct path: A's mapping is not A's observed endpoint, so B's filter refuses it, and B's dial does not survive A's destination-scoped mapping — the tunnel carries the pair |
//! | 11 | destination-dependent mapping, any filtering, any pooling | the same | no direct path (both observed addresses are destination-scoped), so the tunnel carries the pair |
//! | 12 | two machines behind one network, the product declares both local addresses | | connects locally, with no hairpin |
//! | 13 | two machines behind one network, no declared address, hairpin translation on, endpoint-independent mapping and filtering | | connects through the hairpin |
//! | 14 | two machines behind one network, no declared address, no hairpin | | no direct path: the hairpin is what would have carried it, so the tunnel carries the pair |
//! | 15 | one machine behind two networks in a row, endpoint-independent mapping and filtering at each, the other behind one | | connects |
//! | 16 | UDP blocked towards the peer only | | no direct path, so the tunnel carries the pair |
//! | 17 | UDP blocked entirely | | the beacon is unreachable, and with it the tunnel |
//! | 18 | an address of another family (IPv6) | | carried and tried like any other, with no preference stated |
//!
//! Rows 1–6 hold whatever the pooling: an endpoint-independent mapping is the observed endpoint,
//! so all three filters admit it. The classes are named and not counted. Nothing in this crate
//! branches on them: the same dial runs whatever the pair is behind, and the table is what that
//! one dial does. "No direct path" in a row is the direct attempt's answer, not the dial's: the
//! fourth stage follows it, so such a pair connects through the beacon unless the beacon is
//! unreachable or will not carry it (row 17).
//!
//! # What is not attempted, and why
//!
//! - **Interface enumeration.** This crate is handed one socket, so it cannot enumerate the
//!   machine's interfaces portably — and a machine's local addresses are the product's knowledge,
//!   not the library's. The product hands them in with the machine's configuration, the machine
//!   runner passes them to [`Connections::declares`], and they travel in the candidate list.
//! - **Port mapping.** Asking a router to forward a port is a second protocol and a third-party
//!   device, with no portable way to do it without a dependency this crate does not take.
//! - **NAT classification.** The check is the handshake, and the outcome table above shows the
//!   crate's behaviour does not branch on the class: a class would be a guess it cannot act on,
//!   and a guess that costs a probe of its own.
//!
//! # A withdrawn trust, and a changed binding
//!
//! A machine whose trust was withdrawn is not one to keep: the keeper closes what is
//! live and stops with [`NotTrustedCause::Withdrawn`], and the handshake refuses the
//! key before the manager sees it. A binding changed while the connection is up is a
//! reconnection — the peer runner closes the pair's connection when its runner ends, and the
//! keeper dials again — and the next connection carries the new fact. That is also how a claim
//! this machine could not write reaches it: the far side sends its fact on every connection, and
//! a claim is re-sent until it lands.
//!
//! # Whose record the manager reads
//!
//! Every reach — a dial, an accepted connection, a keeper's round — asks the record on
//! disk, not the copy this process loaded. The store is a handle, and the crate holds
//! more than one over one root: the manager one, the rights layer another, a restart a
//! third. A withdrawal written through any of them, or by the other process the
//! self-update window keeps on this root, is therefore seen before the next dial,
//! before the next handshake and — within one keeper round — while a connection is up,
//! and the manager closes it. The round is at most [`TRUST_POLL`] — the settle window
//! only cuts it shorter — so that is the bound while a connection is up. Nothing here
//! depends on the caller reloading, and nothing depends on the manager and the rights
//! layer sharing a handle.
//!
//! # A quiet pair, and how long a vanished peer goes unnoticed
//!
//! A keep-alive on either machine holds a silent pair: QUIC's idle timeout is the
//! smaller of the two machines' and a ping resets it on both, so
//! [`Connections::new`] accepts a transport with no keep-alive at all, and a silent
//! pair then lives only while the peer keeps pinging. With both sides silent the
//! connection closes at the idle timeout and [`Connections::keep_connected`] dials it
//! again — recovery, not a failure of the pair.
//!
//! How long a vanished peer goes unnoticed is stated, and it is this machine's own
//! bound rather than an accident of the two machines' settings: with a keep-alive,
//! [`Connections::vanish_bound`] answers [`Vanish::Measured`] — this machine's liveness
//! bound, [`VANISH_BOUND`], or twice the keep-alive when that is longer, plus the two keeper
//! rounds that cover the manager's own liveness poll (`LIVENESS_POLL`) and the round that
//! acts on the silence — because this machine's own pings make a live peer answer and one
//! that has not answered for the bound is gone; without a keep-alive, or while the reader
//! cannot be heard from, it answers [`Vanish::Unmeasured`], whose bound is the transport's
//! idle timeout plus one keeper round — the two machines' negotiated timeout, which this
//! machine cannot tighten alone. The reading is a [`Vanish`] and not a bare duration so a
//! product can tell a bound that is kept from one that is not measured. Either way the loss is
//! the pair's recovery and not a failure counted against the peer: a connection that ends
//! because it timed out is a peer that went quiet, which is exactly what a NAT mapping expiring
//! or a laptop closing looks like, so it never becomes a strike. It is paced rather than
//! re-dialled at once: a connection that carried nothing and then ended is one of a run of
//! connections the pair did not get to use, and the wait after it grows — the first stall gap,
//! then twice it, up to the slow re-check — so a peer built with a shorter idle timeout than this
//! machine's cannot turn an ordinary quiet drop into a refusal *or* into a dial at handshake rate.
//!
//! The keeper still judges a fresh connection by its own window, [`KEEPER_SETTLE`]: a
//! connection the keeper dialled that ends inside that window having carried nothing,
//! and for any reason other than a timeout, is a strike against the peer. A transport
//! whose idle timeout is not longer than the window would turn each ordinary silent
//! drop into one, which is why [`Connections::new`] refuses it. The check reads this
//! machine's transport only; the timeout rule above is what makes a shorter one on the
//! peer harmless.
//!
//! So the pair is paced on two axes, and they are kept apart on purpose. A *strike* is a dial
//! that produced a connection the pair never used and that ended not by a timeout — inside the
//! window, or at any moment when this machine closed it itself, as the peer runner does when its
//! runner ends (a close this manager makes for silence is a stall, not a strike): it is counted as a dial of the
//! episode, so a peer that accepts and drops is bounded by [`crate::peer::RECOVERY_DIALS`]. A
//! *stall* is a connection the pair never used that ended by a timeout or after the window: it is
//! not counted at all, and the number of stalls in a row sets the wait — 1, 2, 4 seconds and so on
//! up to the slow re-check. A connection the pair got use of ends the episode: the next dial is
//! due at once, because that is recovery rather than a loop.
//!
//! # One connection per pair
//!
//! Two connections between one pair happen when both machines dial at the same
//! moment, and the rule is asymmetric so both sides keep the same one: the
//! connection started by the machine with the smaller fingerprint is kept and the
//! other is dropped. A machine may dial while it believes it is connected, and
//! losing the dropped connection is not a failure of the pair. When both
//! connections were started by the same machine — a machine that dialed twice —
//! the one whose TLS exporter is smaller is kept, a value both sides compute
//! identically.
//!
//! One fact is decided before either of those: a live direct connection always beats a tunnelled
//! one, in both directions, because the tunnel is the fallback and a pair with a working direct
//! path is never kept or shown as tunnelled. A tunnel that completes beside a live direct
//! connection is dropped, and a direct connection that arrives while a tunnel carries the pair
//! replaces it — the tunnel is closed, never converted, because a live connection cannot be moved.
//! Which carrier a connection has is a property of the connection itself, so both machines compute
//! that answer identically.
//!
//! Liveness is read only to drop a connection that has already closed, and to keep a
//! connection that has stopped answering from outranking one that works: a connection
//! that has shown no sign of life for this machine's liveness bound — [`VANISH_BOUND`],
//! or twice the keep-alive when that is slower — is not a candidate beside a fresh one,
//! whatever the rule would otherwise say.
//!
//! That rule is about the peer going quiet, not about this machine's reading cadence, so
//! the manager samples the sign of life itself instead of letting whoever asks date the
//! peer's last datagram to the look: a reading taken only when a keeper or a caller looked
//! would call a connection that has been silent for longer than the bound fresh. One reader
//! of its own runs once a `LIVENESS_POLL` for the manager's whole life, and the manager keeps
//! the moment of its last pass. Finding it out costs no traffic of the crate's own — the
//! reader looks at the datagrams the peer has already sent, and a peer this machine is
//! pinging answers — so the test cannot reset the accounting it is judged by. A reader that
//! cannot be heard from — one that never started, or whose last pass is more than two polls
//! ago — has measured nothing, and [`Connections::vanish_bound`] says so: the reading is
//! [`Vanish::Unmeasured`], not merely a bound the code declines to apply.
//!
//! The choice between two live connections reads only the facts both sides share; when one
//! side has observed a close the other has not, the two may briefly name different
//! connections, and each closes the loser — the next dial re-establishes the pair.
//!
//! A collision needs no second recovery path. Both machines run the manager: when
//! the connection one side kept then dies, the machine whose dial lost re-dials, and
//! the machine that kept it dials again because its connection is gone. Whichever
//! dial wins, both keepers adopt the connection the rule keeps. A machine that runs the
//! peer layer without a keeper dials only when a caller asks and nothing retries for it;
//! [`Connections::recovery`] says so by answering [`Recovery::Unwatched`] for a pair
//! nothing has dialled.
//!
//! # Accepting
//!
//! [`Connections::serve`] is the accept loop, and the machine runner drives it: the crate
//! has no runtime of its own to spawn on, so the runner keeps the future and decides when the
//! loop stops. The loop hands each incoming connection to a task of its own.
//! Accepting records the peer's authenticated source address — one small blocking
//! file read, and a write only when the address changed — on that task, not on the
//! loop: this crate has no blocking pool to hand it to, and that task is the one
//! place a blocking read costs nothing else. A dial writes the address it completed at
//! the same way, on the caller's own task; the rule for what may be written is one rule
//! for both, and it is [`crate::peer::PeerRecord::addresses`]'s.

// The manager's reading surface — the vanish bound, what a connection carried, the keeper's
// watch — is what the rig reaches through `internals`. A default build runs
// `crate::peer::Peer::run`, which owns the keeper, and reads the pair's state; it needs no more.
#![cfg_attr(not(feature = "internals"), allow(dead_code))]

use std::collections::BTreeMap;
use std::fmt;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use quinn::{Connection, ConnectionError, Endpoint, Incoming, Runtime};
use rustls::pki_types::CertificateDer;

use crate::beacon::{BEACON_REQUEST_TIMEOUT, Beacon, BeaconError, Session, sleep, timeout};
use crate::identity::{Fingerprint, Identity, PeerId, PublicKey};
use crate::net::{SERVER_NAME, Transport, TransportError};
use crate::peer::binding;
use crate::peer::presence::Presence;
use crate::peer::record::{PeerRecord, RecordError, RecordStore, Timestamp, Untrusted};
use crate::peer::recovery::{ConnectFailure, NotTrustedCause, Recovery, StopCause, recheck};
use crate::peer::refusal::Refusal;
use crate::peer::stream::either;
use crate::peer::traverse::{self, Candidates, PUNCH_DIAL_BUDGET, PUNCH_REARM, PUNCH_WINDOW};
use crate::peer::tunnel::{self, Tunnelled};
use crate::peer::{Act, Entry, Fact, Moment, PROTOCOL_VERSION};
use crate::tls::PeerPolicy;

/// How long one dial or one handshake may take before it is reported as no path.
pub(crate) const DEFAULT_CONNECT_BUDGET: Duration = Duration::from_secs(10);

/// The least time an accepted connection's version exchange is given, whatever the handshake and
/// the record read before it cost.
///
/// An accepted connection reads the peer's record before it reads the version, and a record read on
/// a busy disk can outlast [`DEFAULT_CONNECT_BUDGET`] on its own, so what is left of that budget is
/// floored here rather than spent to zero: a peer is not closed as one that did not answer the
/// exchange until this much time has been offered it.
///
/// The floor bounds this machine's own spend and nothing else. An [`ACCEPT_IN_FLIGHT`] place is
/// held for the handshake, then the record read, then the exchange; and a peer whose own
/// [`binding::EXCHANGE_BUDGET`] ran out during that read has already given up, so this machine
/// closes the exchange as one it was not answered — which is what it saw.
const EXCHANGE_FLOOR: Duration = Duration::from_secs(2);

// The floor is a part of the exchange's own budget, not a second one: a floor above it would make
// `clamp` panic on the accept path instead of shortening the exchange. Nanoseconds, because a whole
// second of a floor is not the comparison `clamp` makes.
const _: () =
    assert!(EXCHANGE_FLOOR.as_nanos() <= crate::peer::binding::EXCHANGE_BUDGET.as_nanos());

/// The longest one dial can take before it answers.
///
/// The stages are the module's order, and the paths through the last of them are alternatives
/// rather than additions: the punch is the longer one of the direct attempt and this is its sum,
/// and the tunnel is the one stage after it. The hint and then the remembered set are two dials of
/// their own, ten seconds each. The punch path adds the beacon's two exchanges — opening a
/// session, and then the lookup and the introduction, which run together — the wait for the
/// peer's candidates, and the candidate dials. The other path is the one where the beacon cannot
/// be asked: the same two dials, the beacon attempt that failed and is bounded by
/// [`BEACON_REQUEST_TIMEOUT`], and then the addresses older than [`ADDRESS_FRESH`] dialled alone
/// with one of those ten-second dials — forty-five seconds against the punch's eighty. The case
/// `a_stale_address_is_dialled_when_the_beacon_is_down` is what holds that path, so the direct
/// part is the bound for both.
///
/// The tunnel's own bound, `STAGE_BUDGET`, is added once, after it: the tunnel is reached only when
/// the direct attempt failed, and it has a bound of its own — a beacon session, the wait for the
/// peer to ask, and the pair's own handshake through the beacon — so a failed direct attempt
/// cannot eat the fallback's budget and the fallback cannot extend the direct attempt.
///
/// The version exchange every completed handshake owes is added once for each stage that can
/// complete one — the hint, the remembered set, the punch and the tunnel — because the stages run
/// one after another. A set of addresses dialled together shares one exchange (see
/// `adopt_all`), so a set that answers a handshake and then says nothing costs one budget rather
/// than one each; a peer that does not finish its exchange is not adopted, so no stage can skip
/// the read by stalling it.
///
/// `ACTION_BUDGET` and `LISTING_BUDGET` each hold
/// this much back for the dial their record read waits for, so a dial a slow read delayed can
/// still run to its own end. It is also the product-facing bound on one dial: this is how long a
/// caller waits before an honest failure, and every stage fits inside it rather than extending
/// it.
pub const DIAL_BUDGET: Duration = Duration::from_secs(
    (2 * DEFAULT_CONNECT_BUDGET.as_secs())
        + (2 * BEACON_REQUEST_TIMEOUT.as_secs())
        + PUNCH_WINDOW.as_secs()
        + PUNCH_DIAL_BUDGET.as_secs()
        + crate::peer::tunnel::STAGE_BUDGET.as_secs()
        + (4 * crate::peer::binding::EXCHANGE_BUDGET.as_secs()),
);

// The bound is a promise a caller plans against, so it is checked rather than remembered: a stage
// added without re-arguing the sum fails the build here instead of quietly making every dial
// longer than the number its callers were given.
const _: () = assert!(DIAL_BUDGET.as_secs() == 155);

// The wait for the peer's list has to cover the two dials of its own earlier stages: a peer may
// still be working through its hint and its remembered set when this side reaches its punch, and a
// window shorter than that would miss the list it is about to send. The margin is what a peer
// whose own beacon leg and session setup delayed it still has, and the comparison is strict so a
// stage added to either side fails the build instead of eating it.
const _: () = assert!(PUNCH_WINDOW.as_secs() > 2 * DEFAULT_CONNECT_BUDGET.as_secs());

/// How long a connection must stay up before the keeper counts it as one the peer
/// keeps.
///
/// A connection the keeper dialled that ends inside this window without carrying
/// anything is one the pair never got to use, and a run of those is bounded: it is a strike, and
/// the episode's own curve paces the next dial. A connection that outlives the window without
/// carrying anything is not a strike — the pair held it for longer than the window — but it is
/// paced on the other axis, by the growing stall gap, because the pair still got no use of it;
/// one this machine closed itself is counted whatever the window says.
/// The window is the keeper's own, not the transport's: the module's *A quiet pair* note
/// says why a transport whose idle timeout is not longer than this window is refused.
/// It is not a poll interval — nothing is re-dialled while a connection is up.
/// [`Connections::keep_connected`] states what the window decides.
pub const KEEPER_SETTLE: Duration = Duration::from_secs(10);

/// How long a remembered address is preferred over asking the beacon for the peer.
///
/// An address a handshake completed at within this window is dialled before the beacon is asked;
/// an older one is dialled beside the beacon's answer instead, so an external address that no
/// longer works cannot delay asking for ever. It is a preference and never an expiry: an old
/// address is still dialled, because a beacon that is down must not take a pair with it.
pub const ADDRESS_FRESH: Duration = Duration::from_secs(300);

/// How long a connection may go without a sign of life from the peer before this
/// machine treats it as gone.
///
/// A sign of life is a datagram the peer has sent on the connection: with a keep-alive
/// this machine's own pings make a live peer answer, so a peer that has not answered for
/// this long is gone, whatever either machine advertised. It decides two things. A
/// connection that has shown no sign of life for this long does not outrank a fresh one
/// in the tie-break, so a connection that is merely not yet declared dead cannot keep a
/// working one out. And the keeper closes such a connection instead of waiting for the
/// transport's idle timeout, which is how [`Connections::vanish_bound`] can name a bound
/// that is this machine's rather than the two machines' negotiated one.
///
/// This is the floor, not the rule: a live quiet peer must not be declared gone between
/// two pings, so a keep-alive slower than half of this raises the bound to twice the
/// keep-alive — [`Connections::vanish_bound`] answers the one that applies. The default
/// keep-alive is ten seconds, which is exactly half, so the default bound is this one. It
/// is only applied when this machine has a keep-alive at all; without one nothing this
/// machine sends would make a silent peer answer, and the bound is the transport's idle
/// timeout instead.
pub const VANISH_BOUND: Duration = Duration::from_secs(20);

/// How many incoming connections may be in a handshake at once.
///
/// [`Connections::serve`] hands each incoming connection to a task of its own, so a
/// stalled handshake never blocks the next accept. This is the cap on how many of those
/// tasks may exist: a public address that is flooded with half-finished handshakes costs
/// at most this many, and the accept loop stops pulling from the endpoint until one
/// finishes.
///
/// It is not what throttles a punch: a punch dials at most `MAX_CANDIDATES`
/// connections at once, well under this cap, and the cap's argument is about strangers flooding
/// a public address rather than about a pair reaching itself.
pub const ACCEPT_IN_FLIGHT: usize = 64;

/// How often a keeper re-reads the pair's trust while a connection is up.
///
/// A live connection is watched by waiting on it, and a withdrawal leaves no trace on
/// the wire: it is a file. So the wait is cut into rounds of this length, and each
/// round asks the record again. Five seconds is short enough that a withdrawn machine
/// stops being reachable promptly and long enough that a quiet pair costs one small
/// file read per peer per round: a round that watches a connection is at most this long,
/// because [`KEEPER_SETTLE`] only cuts it shorter. A round that dials is the dial's own
/// budget instead — nothing is up to withdraw.
pub const TRUST_POLL: Duration = Duration::from_secs(5);

/// How often the manager's own reader samples whether each live connection's peer is still
/// answering.
///
/// Shorter than a keeper round, which is what makes [`Connections::vanish_bound`]'s two rounds
/// cover it. Not public: a product cannot act on a sampling period, and `vanish_bound` states the
/// total it needs.
const LIVENESS_POLL: Duration = Duration::from_secs(1);

/// How long a pair's dial bookkeeping is kept after the last time anything asked about it.
///
/// Longer than the slowest wait a keeper sits through, so a watched pair never loses its episode,
/// and long enough that a peer that comes back is a peer that was gone: its next episode is a
/// fresh one, which is more eager and never less. Without it the map would grow with every peer
/// the process has ever dialled: it is the longest a pair's state can be shown after nothing has
/// asked about it.
pub const RECOVERY_FORGET: Duration = Duration::from_secs(600);

/// How often the manager walks its two maps to release what [`RECOVERY_FORGET`] left behind.
///
/// The walk is per peer, and it runs from the reads and dials the runner makes on a pair —
/// [`Connections::recovery`], [`Connections::watched`], [`Connections::ensure`] — so it is
/// throttled to one walk a round rather than one a call: a product showing every pair's state
/// once a second costs one walk per five seconds, whatever the number of pairs.
const RECOVERY_SWEEP: Duration = TRUST_POLL;

/// How long a caller's record read may take before a request starts.
///
/// The read is the part of a request's total budget that waits out a fault of the moment — a
/// record another writer holds, a directory that is not there — so it is the window in which a
/// transient fault is waited for rather than reported.
pub(crate) const REQUEST_RECORD_READ: Duration = Duration::from_secs(30);

/// How long a caller waits between rounds while a dial is in progress.
pub(crate) const REQUEST_POLL: Duration = Duration::from_secs(1);

/// The TLS exporter label the same-starter tie-break reads. Both sides of one
/// connection derive the same bytes under it.
const TIE_BREAK_LABEL: &[u8] = b"mahbot-peers connection tie-break v1";

/// Which machine started a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Started {
    /// This machine dialed.
    Here,
    /// The peer dialed and this machine accepted.
    There,
}

/// One live connection, who started it, and what the keeper judges its use by.
struct Live {
    connection: Connection,
    started_by: Started,
    /// Made once per connection and shared with every handle on it: two handles are the
    /// same connection exactly when they share this cell, so nothing has to compare an id
    /// that a dropped connection's address can hand out again.
    watch: Arc<Watch>,
}

/// How a connection is carried, and what a tunnel's own end is known from.
struct Carriage {
    route: Route,
    /// The link a tunnelled connection is carried on, which is where the beacon's reason for
    /// ending it is recorded. A connection's own close reason cannot carry it: this machine's
    /// close reads back as a local close with no text.
    link: Option<Arc<tunnel::Socket>>,
}

impl Carriage {
    /// A connection straight between the two machines.
    const fn direct() -> Self {
        Self {
            route: Route::Direct,
            link: None,
        }
    }

    /// A connection carried by the beacon, over the link that carries it.
    fn tunnel(link: Arc<tunnel::Socket>) -> Self {
        Self {
            route: Route::Beacon,
            link: Some(link),
        }
    }
}

/// Whether the pair's connection is direct or carried by the beacon, as a product shows it.
///
/// A tunnelled connection is a fallback: it is made only after every direct address failed,
/// and it is never converted into a direct one while it lives. A pair that is connected
/// through the beacon is slower because the beacon's own link is in the path, and it stops
/// when the beacon does.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// Straight between the two machines.
    Direct,
    /// Through the beacon, which forwards the pair's own encrypted connection.
    Beacon,
}

/// What the keeper reads to tell the pair's use from the manager's own handshake.
///
/// The frame counters at adoption — which is after the binding exchange — and the frames
/// written since then that belong to the last round: a connection that only exchanged its
/// binding and then died carried nothing.
#[derive(Debug)]
struct Watch {
    carried_from: Frames,
    /// When the manager adopted this connection: the moment [`KEEPER_SETTLE`] is measured
    /// from.
    adopted: Instant,
    /// How the connection is carried, so a loss can name the beacon instead of an address
    /// a tunnel does not have.
    route: Route,
    /// The link a tunnelled connection is carried on. It records why the beacon ended it, which
    /// this machine's own close cannot say.
    link: Option<Arc<tunnel::Socket>>,
    /// How many messages, actions, listings, transfers or views this connection has carried an
    /// accepted answer for, or a byte or a frame of.
    taken: AtomicU64,
    /// The frames up to the end of the last offer, action, listing, transfer or view round; `None`
    /// before one ran.
    quiet: Mutex<Option<Frames>>,
    /// How many offer, action, listing, transfer or view rounds are in flight now.
    rounds: AtomicU32,
    /// The last sign of life the peer gave, sampled by the manager's own reader.
    life: Mutex<Life>,
    /// Whether the keeper has folded this connection's death into the pair's recovery. A
    /// connection is judged once, so its loss cannot be counted twice.
    judged: AtomicBool,
}

/// The manager's own liveness reader: whether it was started, and when it last looked.
struct Reader {
    started: bool,
    pass: Option<Instant>,
}

/// The peer's last sign of life on one connection.
///
/// A datagram the peer has sent is the signal: keep-alives are answered, so a live peer
/// answers this machine's pings, and a peer that has stopped answering sends nothing. Sampled
/// by the manager's own reader, so the answer is the same whoever asks; the module's note on
/// liveness says why it is sampled rather than read on demand.
#[derive(Clone, Copy, Debug)]
struct Life {
    /// The datagrams the peer had sent when `at` was taken.
    datagrams: u64,
    /// When the peer was last seen to have sent one.
    at: Instant,
}

impl Life {
    /// Take a reading: a datagram the peer has sent since the last one moves `at` forward.
    fn sample(&mut self, connection: &Connection, now: Instant) {
        let sent = connection.stats().udp_rx.datagrams;
        if sent > self.datagrams {
            self.datagrams = sent;
            self.at = now;
        }
    }

    /// Whether the peer has shown a sign of life within `bound`.
    ///
    /// True when the manager's reader cannot be heard from — `heard` is false — because a
    /// machine that cannot measure silence must not conclude silence: a reader that never ran
    /// would otherwise make every healthy connection read as vanished once the bound passed,
    /// and the pair would redial a working peer for ever, each loss counted as settled so the
    /// episode cap never bounded it. The transport's own timeout still ends a connection that
    /// is really gone.
    fn shows_life(&self, now: Instant, bound: Duration, heard: bool) -> bool {
        !heard || now.saturating_duration_since(self.at) < bound
    }
}

impl Live {
    /// Adopt `connection`, taking the frame counters the keeper judges it from now.
    fn new(connection: Connection, started_by: Started, now: Instant, carriage: Carriage) -> Self {
        let datagrams = connection.stats().udp_rx.datagrams;
        let watch = Arc::new(Watch {
            carried_from: Frames::of(&connection),
            adopted: now,
            route: carriage.route,
            link: carriage.link,
            taken: AtomicU64::new(0),
            quiet: Mutex::new(None),
            rounds: AtomicU32::new(0),
            life: Mutex::new(Life { datagrams, at: now }),
            judged: AtomicBool::new(false),
        });
        Self {
            connection,
            started_by,
            watch,
        }
    }
}

impl Watch {
    /// Why the beacon ended a tunnelled connection, when the beacon is what ended it.
    fn end(&self) -> Option<String> {
        self.link
            .as_ref()
            .and_then(|link| link.end())
            .map(str::to_owned)
    }
}

/// The four QUIC frame counters the keeper's "carried anything" test reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Frames {
    datagrams_out: u64,
    datagrams_in: u64,
    streams_out: u64,
    streams_in: u64,
}

impl Frames {
    /// The counters as they stand on `connection`.
    fn of(connection: &Connection) -> Self {
        let stats = connection.stats();
        Self {
            datagrams_out: stats.frame_tx.datagram,
            datagrams_in: stats.frame_rx.datagram,
            streams_out: stats.frame_tx.stream,
            streams_in: stats.frame_rx.stream,
        }
    }

    /// What `later` added to `self`, saturating rather than wrapping.
    fn delta(self, later: Self) -> Self {
        Self {
            datagrams_out: later.datagrams_out.saturating_sub(self.datagrams_out),
            datagrams_in: later.datagrams_in.saturating_sub(self.datagrams_in),
            streams_out: later.streams_out.saturating_sub(self.streams_out),
            streams_in: later.streams_in.saturating_sub(self.streams_in),
        }
    }

    /// Whether the connection carried anything the pair used: a datagram or stream
    /// frame either way beyond `from`, less the stream frames `quiet` names.
    fn beyond(self, from: Self, quiet: Self) -> bool {
        self.datagrams_out > from.datagrams_out
            || self.datagrams_in > from.datagrams_in
            || self.streams_out > from.streams_out.saturating_add(quiet.streams_out)
            || self.streams_in > from.streams_in.saturating_add(quiet.streams_in)
    }
}

/// One pair's live connection, as the message, action, listing, transfer and screen layers use it.
///
/// Cheap to clone: the connection is a handle and the watch is shared with the keeper, so
/// what the layers above report — a round begun or ended, a request accepted, a transfer that
/// moved a byte, a view that moved a frame — is what the keeper judges the connection by. An
/// offer, an action request, a listing, a transfer attempt or a view in flight and one that
/// finished are not the pair's traffic; an accepted answer always is.
#[derive(Clone)]
pub struct Traffic {
    connection: Connection,
    watch: Arc<Watch>,
}

impl fmt::Debug for Traffic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Traffic")
            .field("connection", &self.connection.stable_id())
            .field("taken", &self.watch.taken.load(Ordering::SeqCst))
            .field("rounds", &self.watch.rounds.load(Ordering::SeqCst))
            .finish_non_exhaustive()
    }
}

impl Traffic {
    /// The live connection to offer over.
    ///
    /// The connection is the manager's own: [`Connections::connect`] hands the same one to
    /// a caller that asks, so this exposes nothing a caller could not reach. The binding
    /// exchange has already run: it finished before the connection was adopted, so a stream a
    /// caller opens on it is its own.
    #[must_use]
    pub const fn connection(&self) -> &Connection {
        &self.connection
    }

    /// Whether `self` and `other` are the same live connection.
    ///
    /// A connection's own id is not what decides this: it is the address of the connection
    /// object, and a connection dropped by the manager can be replaced by a new one at the
    /// same address. The watch is made once per connection, shared by every handle on it and
    /// dropped with the last one, so sharing it is what "the same connection" means.
    #[must_use]
    pub(crate) fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.watch, &other.watch)
    }

    /// How the pair's connection is carried: straight between the machines, or through the
    /// beacon.
    #[must_use]
    pub(crate) fn route(&self) -> Route {
        self.watch.route
    }

    /// How many answers this connection has carried that the peer accepted: a message it took,
    /// an action it ran, ran with a result too large to carry, or answered as already
    /// executed, a catalogue it returned, a transfer that moved a byte, or a view that moved a
    /// frame.
    ///
    /// The keeper reads the same counter, beside the in-flight rounds, to tell a lost live pair
    /// from a dial that carried nothing. Hidden from the documented API: it exists for the
    /// workspace's own measurement of a connection.
    #[doc(hidden)]
    #[must_use]
    pub fn taken(&self) -> u64 {
        self.watch.taken.load(Ordering::SeqCst)
    }

    /// How many offers, action requests, listings, transfer attempts or views are in flight on
    /// this connection now.
    ///
    /// Hidden for the reason [`Self::taken`] is.
    #[doc(hidden)]
    #[must_use]
    pub fn rounds(&self) -> u32 {
        self.watch.rounds.load(Ordering::SeqCst)
    }

    /// Mark one offer, action request, listing, transfer attempt or view as started, until the
    /// guard is dropped.
    ///
    /// Until then the connection is not judged by its frames: a request in flight is this
    /// machine's own act, not evidence the pair is alive. A guard rather than a paired call,
    /// because a round abandoned mid-offer — a service dropped, a task cancelled — must not
    /// leave the connection looking like one that carries nothing for the rest of its life.
    pub(crate) fn round(&self) -> Round<'_> {
        self.watch.rounds.fetch_add(1, Ordering::SeqCst);
        Round { traffic: self }
    }

    /// Record that the peer accepted a message offer or an action request, that a listing of this
    /// machine's tools was answered, that a transfer moved a byte, or that a frame of a screen
    /// moved, over this connection.
    ///
    /// The layers agree on what counts: a message the peer took, or an action it ran, ran with
    /// a result too large to carry, or answered as already executed, or a catalogue it returned,
    /// or a transfer that moved at least one byte of the file, or a view that moved a frame. A
    /// message's repeat is not counted here because its take was; an action's repeat is, because
    /// its journal proves the receiver accepted the operation before; a transfer that was answered
    /// `Resume` and then moved nothing is not, because a resume is the receiver's answer and not
    /// its use. Every other answer — refused, not ready, slow down, memory full, not recorded,
    /// busy, unsupported, unreadable — means the peer took nothing, so a connection that drops
    /// after one is not counted as a link failure.
    pub(crate) fn took(&self) {
        self.watch.taken.fetch_add(1, Ordering::SeqCst);
    }

    /// Mark the round as finished, keeping where the frames stood when it ended.
    ///
    /// The measurement is taken from the connection's adoption, so it already contains
    /// the binding exchange's frames and nothing has to be added to it.
    fn end_round(&self) {
        *self
            .watch
            .quiet
            .lock()
            .expect("the offer round is not poisoned") =
            Some(self.watch.carried_from.delta(Frames::of(&self.connection)));
        self.watch.rounds.fetch_sub(1, Ordering::SeqCst);
    }
}

/// One offer, action request, listing, transfer attempt or view in flight, ended when it is
/// dropped however the round ends.
pub(crate) struct Round<'a> {
    traffic: &'a Traffic,
}

impl Drop for Round<'_> {
    fn drop(&mut self) {
        self.traffic.end_round();
    }
}

/// The pair's live connection, or `None` when the pair has none or the recorded one has
/// closed.
fn open<'a>(pairs: &'a BTreeMap<PeerId, Live>, peer: &PeerId) -> Option<&'a Live> {
    let live = pairs.get(peer)?;
    live.connection.close_reason().is_none().then_some(live)
}

/// How the pair's live connection is carried, from one read of the map.
fn live_route(pairs: &BTreeMap<PeerId, Live>, peer: &PeerId) -> Option<Route> {
    open(pairs, peer).map(|live| live.watch.route)
}

/// Where the beacon stage speaks: the machine's one registration, or a session the manager
/// opened for this dial because the machine keeps no presence.
///
/// One type for the two, so the stage above asks for a lookup and an introduction without caring
/// which it has. The difference that matters is stated where the leg is chosen: a presence's
/// request rides the registration and never dials a second session, so the beacon keeps one
/// registration per machine.
enum Leg<'a> {
    /// The presence's registration.
    Presence(&'a Presence),
    /// A session of the manager's own, opened for this dial.
    Session(Session),
}

impl Leg<'_> {
    /// Where `id` is, if the beacon has it registered.
    async fn lookup(&self, id: &PeerId) -> Result<Option<SocketAddr>, BeaconError> {
        match self {
            Self::Presence(presence) => presence.lookup(id).await,
            Self::Session(session) => session.lookup(id).await,
        }
    }

    /// Hand `payload` to `to`, signed by this machine's key.
    async fn introduce(&self, to: PeerId, payload: &[u8]) -> Result<(), BeaconError> {
        match self {
            Self::Presence(presence) => presence.introduce(to, payload).await,
            Self::Session(session) => session.introduce(to, payload).await,
        }
    }
}

/// What one read of the pair's record answers; see [`Connections::standing`].
// The record is carried whole so a caller that needs it does not read the file a second time.
// The answer lives for the length of one call, and 320 bytes on a stack that has just read a
// file is not a cost worth an allocation.
#[allow(clippy::large_enum_variant)]
pub(crate) enum RecordRead {
    /// A person paired the two and nothing has taken it away. The record itself, so a caller
    /// that needs it does not read the file a second time.
    Trusted(PeerRecord),
    /// The read failed in a way that may pass. Not a decision about the peer: the dial is
    /// deferred, and this is the fault in the record's own words.
    Deferred { detail: String },
    /// A record a person must look at, in the read's own words: it never becomes trust, and
    /// each layer answers it in its own vocabulary.
    Unreadable(RecordError),
    /// No record, or one this build must not trust.
    Refused(NotTrustedCause),
}

impl RecordRead {
    /// This read as a dial sees it: the record when it is trust, and otherwise the failure the
    /// dial answers with. One exhaustive match, so a new read is a compile error here rather than
    /// a dial that trusts what it did not read.
    fn dialled(self, peer: Fingerprint) -> Result<PeerRecord, ConnectFailure> {
        match self {
            Self::Trusted(record) => Ok(record),
            Self::Deferred { detail } => Err(ConnectFailure::Deferred { peer, detail }),
            Self::Unreadable(error) => Err(ConnectFailure::NotTrusted {
                peer,
                cause: unreadable(&error),
            }),
            Self::Refused(cause) => Err(ConnectFailure::NotTrusted { peer, cause }),
        }
    }
}

/// The refusal a record this machine could not read is, in the read's own words.
fn unreadable(error: &RecordError) -> NotTrustedCause {
    NotTrustedCause::Unreadable {
        detail: error.to_string(),
    }
}

/// Why a request's record read ended without a record that vouches for the pair.
pub(crate) enum Unvouched {
    /// A record this build cannot read, in the read's own words: each layer words it in its own
    /// vocabulary.
    Unreadable(RecordError),
    /// The pair does not vouch for the request, in the one vocabulary.
    Refused(Refusal),
}

/// Wait `for_at_most`, and never longer than one keeper round.
///
/// A keeper looks again at least once a round whatever the policy's next moment is: an
/// inbound connection, a withdrawal and a wake all arrive without a timer. The wait is the
/// crate's one timer, and dropping the keeper ends it.
async fn pause(connections: &Connections, for_at_most: Duration) {
    sleep(&*connections.runtime, for_at_most.min(TRUST_POLL)).await;
}

/// How long this machine takes to notice that a peer has gone silent, and whether that bound is
/// one it can measure.
///
/// Non-exhaustive: a new reading is a new answer, and a consumer compiled against an earlier
/// version must still build.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Vanish {
    /// The bound holds: this machine pings, and its own reader samples the peer's answers, so a
    /// connection that has shown no sign of life for `bound` is closed and re-dialled.
    Measured { bound: Duration },
    /// Nothing here measures the peer's silence, so nothing is judged vanished and a connection
    /// lives until the transport's own timeout ends it: `bound` is what that leaves. Either this
    /// machine has no keep-alive — nothing it sends would make a silent peer answer — or its own
    /// reader has not been heard from, and a machine that cannot measure silence must not
    /// conclude it.
    Unmeasured { bound: Duration },
}

impl Vanish {
    /// The bound itself, whichever of the two it is.
    #[must_use]
    pub const fn bound(self) -> Duration {
        match self {
            Self::Measured { bound } | Self::Unmeasured { bound } => bound,
        }
    }

    /// Whether this machine measures the peer's silence at all.
    #[must_use]
    pub const fn measured(self) -> bool {
        matches!(self, Self::Measured { .. })
    }
}

impl fmt::Display for Vanish {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Measured { bound } => write!(f, "a vanished peer is noticed within {bound:?}"),
            Self::Unmeasured { bound } => write!(
                f,
                "a vanished peer is noticed within {bound:?}, by the transport's own timeout: \
                 this machine does not measure the silence itself"
            ),
        }
    }
}

/// Why a caller's wait for the pair's live connection ended without one.
pub(crate) enum Unreached {
    /// The manager names why the pair is not up: a dial's own failure, or a stop's cause.
    Named(ConnectFailure),
    /// No connection became ready within the wait, and the manager names no reason: the dial
    /// kept landing on connections that did not stay live.
    Unprepared,
}

impl Unreached {
    /// The dial's own failure, in the one refusal vocabulary, or `None` when nothing was named
    /// and the wait simply ran out. Each layer answers the `None` in its own words.
    pub(crate) fn refusal(self) -> Option<Refusal> {
        match self {
            Self::Named(failure) => Some(crate::peer::refusal::from_connect(failure)),
            Self::Unprepared => None,
        }
    }
}

/// The connection manager of one machine.
///
/// The machine runner drives the accept loop and one keeper per paired peer, each a future it
/// decides when to drop; the machine's presence, when one is attached, runs its own.
pub struct Connections {
    me: PeerId,
    /// This machine's key, which a tunnel's own endpoint presents: the pair's handshake
    /// through the beacon is the same one a direct connection makes.
    identity: Identity,
    store: RecordStore,
    /// The clock this manager stamps a remembered address with: the machine's one moment, the
    /// same one every layer is opened with.
    moment: Arc<dyn Moment>,
    beacon: Option<Beacon>,
    /// The machine's one presence, when the machine runner attached one: the punch carries
    /// candidates both ways through it, and its registration is the session the beacon stage
    /// speaks on.
    presence: Option<Arc<Presence>>,
    /// Addresses the product declares this machine has; never read from anywhere else.
    declared: Arc<Mutex<Vec<SocketAddr>>>,
    runtime: Arc<dyn Runtime>,
    /// The transport a tunnel's endpoint is built from: a tunnelled connection carries the
    /// same idle timeout, keep-alive and flow control a direct one does.
    transport: Transport,
    /// How this machine's transport bounds a silent connection; see
    /// [`Self::vanish_bound`].
    idle_timeout: Duration,
    keep_alive: Option<Duration>,
    /// The slow re-check this machine waits before dialling again, spread by its own key; see
    /// [`recheck`].
    recheck: Duration,
    pairs: Arc<Mutex<BTreeMap<PeerId, Live>>>,
    /// How each pair's recovery stands, and whether a dial is in flight for it.
    retry: Mutex<BTreeMap<PeerId, Watched>>,
    /// The manager's own liveness reader; see [`Self::start_liveness`] and
    /// [`Self::reader_heard`].
    reader: Arc<Mutex<Reader>>,
    /// When the two maps were last walked for what [`RECOVERY_FORGET`] left behind; see
    /// [`Self::release`].
    swept: Mutex<Option<Instant>>,
    /// How many incoming connections are in a handshake now; see [`ACCEPT_IN_FLIGHT`].
    in_flight: AtomicUsize,
    /// The seam's rights, so the binding exchange can issue the default for the pair a claim
    /// names. A manager built without it keeps the claim and nothing else.
    rights: Mutex<Option<Arc<crate::peer::rights::Rights>>>,
}

impl fmt::Debug for Connections {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connections")
            .field("me", &self.me)
            .field("beacon", &self.beacon.is_some())
            .field("presence", &self.presence.is_some())
            .finish_non_exhaustive()
    }
}

impl Connections {
    /// Build the manager for `me`, trusting what `store`'s root records, over the
    /// transport the endpoint will be built from.
    ///
    /// The endpoint the caller passes to [`Self::connect`] and runs
    /// [`Self::serve`] over must be built from this same `transport`: the keeper
    /// judges connections by a window the endpoint's own transport was never checked
    /// against, and quinn exposes no way to read an endpoint's transport back, so this
    /// is a contract the caller keeps, not something the manager can check. Which
    /// handle of the root either side holds does not matter — every reach asks the
    /// record on disk; see the module docs.
    ///
    /// `moment` is the clock this manager stamps a remembered address with, and it must be the
    /// same [`Moment`] every layer is opened with.
    ///
    /// The endpoint's [`crate::tls::PeerPolicy`] should be this store, or one over the
    /// same root: the handshake asks the record file, so a withdrawal refuses the next
    /// handshake. That read takes the store's write guard for the length of one small
    /// file read, so a handshake can wait behind a record publish's `fsync`, and a
    /// refused accept costs the same one read. Both are the crate's ordinary blocking
    /// file work; see the module's *Accepting* note.
    ///
    /// # Errors
    ///
    /// The same checks `Transport::validate` makes, which `Machine::open` runs before it writes
    /// anything: [`TransportError::IdleTimeoutTooShort`] when `transport`'s idle timeout is not
    /// longer than [`KEEPER_SETTLE`] — the module's *A quiet pair* note says why — and
    /// [`TransportError::KeepAliveNotBelowIdle`] when its keep-alive is not shorter than
    /// its idle timeout, so it could never fire. Each check reads this machine's transport
    /// only; each variant says what that leaves out. A keep-alive slower than half of
    /// [`VANISH_BOUND`] is accepted and raises this machine's own liveness bound with it,
    /// which is what [`Self::vanish_bound`] then states.
    pub fn new(
        me: &Identity,
        store: RecordStore,
        moment: Arc<dyn Moment>,
        beacon: Option<Beacon>,
        runtime: Arc<dyn Runtime>,
        transport: &Transport,
    ) -> Result<Self, TransportError> {
        transport.validate()?;
        Ok(Self {
            me: me.fingerprint(),
            identity: me.clone(),
            store,
            moment,
            beacon,
            presence: None,
            declared: Arc::new(Mutex::new(Vec::new())),
            runtime,
            transport: *transport,
            idle_timeout: transport.idle_timeout(),
            keep_alive: transport.keep_alive(),
            recheck: recheck(&me.fingerprint()),
            pairs: Arc::new(Mutex::new(BTreeMap::new())),
            retry: Mutex::new(BTreeMap::new()),
            reader: Arc::new(Mutex::new(Reader {
                started: false,
                pass: None,
            })),
            swept: Mutex::new(None),
            in_flight: AtomicUsize::new(0),
            rights: Mutex::new(None),
        })
    }

    /// Hand this manager the machine's one presence, so the punch can carry candidates both
    /// ways: our payload is sent on the registration, and the peer's arrives through the one
    /// reader.
    ///
    /// A manager without a presence still sends its candidates and dials the beacon's address;
    /// it cannot receive the peer's, so its punch is one-sided. The presence and the beacon must
    /// be over the same endpoint and identity — one registration, one socket — because the
    /// address the beacon observes on the registration is the one the peer is told to dial.
    ///
    /// An [`Arc`] because a machine has one presence and more than one reader of it: the machine
    /// runner's ceremony and its manager share the same registration, and the manager's
    /// `busy_with` is what keeps a candidate list away from a ceremony that is still comparing.
    #[must_use]
    pub fn with_presence(mut self, presence: Arc<Presence>) -> Self {
        self.presence = Some(presence);
        self
    }

    /// Hand the manager the rights a claim's default is issued through.
    ///
    /// Both the machine runner and the workspace's rig attach one; a manager built directly by
    /// a low-level case keeps the claim and nothing else.
    pub(crate) fn attach_rights(&self, rights: Arc<crate::peer::rights::Rights>) {
        *self.rights.lock().expect("the rights slot is not poisoned") = Some(rights);
    }

    /// The last refusal this pair met, kept after a connection comes up.
    pub(crate) fn last_failure(&self, peer: &PeerId) -> Option<ConnectFailure> {
        self.retry()
            .get(peer)
            .and_then(|watched| watched.last.clone())
    }

    /// Declare addresses this machine has, beyond the socket's own: the product's knowledge of
    /// its own machine.
    ///
    /// Each call states the whole set: a later call replaces what an earlier one declared,
    /// repeats are dropped, an unspecified address is dropped, and the list is cut at
    /// `MAX_CANDIDATES`. Call it before the first dial, and again whenever the set
    /// changes. Nothing here reads the machine's interfaces: which addresses it has is the
    /// product's fact.
    pub fn declares(&self, addresses: impl IntoIterator<Item = SocketAddr>) {
        // The ceiling and the deduplication are [`Candidates`]'s, so a declared set is bounded by
        // the same rule as the set a punch dials.
        let declared = Candidates::new(
            addresses
                .into_iter()
                .filter(|address| !address.ip().is_unspecified()),
        );
        *self
            .declared
            .lock()
            .expect("the declared addresses are not poisoned") = declared.addresses().to_vec();
    }

    /// The addresses the product declared this machine has, as they were handed in.
    ///
    /// These travel in the coordination payload beside the endpoint's own local address, and
    /// they are what opens the filter's private-address gate: the socket's own address is not a
    /// declaration and opens nothing.
    fn declared(&self) -> Vec<SocketAddr> {
        self.declared
            .lock()
            .expect("the declared addresses are not poisoned")
            .clone()
    }

    /// How long this machine takes to notice that a peer has gone silent, and whether it can
    /// measure that at all.
    ///
    /// A stated bound in this machine's own terms rather than the two machines' negotiated
    /// idle timeout. With a keep-alive, this machine's own pings make a live peer answer, so a
    /// peer that has not answered for the liveness bound is gone — that is [`VANISH_BOUND`], or
    /// twice the keep-alive when that is longer, so a slower keep-alive never declares a live
    /// quiet peer gone between two pings — and the keeper closes it and dials again. That
    /// answer adds two keeper rounds: one for the liveness reader's own poll, which is shorter
    /// than a round, and one for the round that acts on the silence. It holds whatever the peer
    /// advertised.
    ///
    /// It is [`Vanish::Measured`] only while the manager's own reader can be heard from. A
    /// reader that never started, or whose last pass is more than two polls ago, has measured
    /// nothing, and nothing is then judged vanished: the connection lives until the transport's
    /// own timeout ends it rather than every healthy connection being closed and re-dialled once
    /// the bound passes. That is [`Vanish::Unmeasured`], the transport's idle timeout plus the
    /// one keeper round it takes to see the close. Without a keep-alive it is unmeasured too:
    /// nothing this machine sends would make a silent peer answer, and that one this machine
    /// cannot tighten alone, because over the wire the effective timeout is the smaller of the
    /// two machines'.
    ///
    /// Either way the loss is a redial and not a failure counted against the pair: a
    /// connection that ended because it timed out is a peer that went quiet.
    #[must_use]
    pub fn vanish_bound(&self) -> Vanish {
        match self.vanished_after() {
            Some(bound) if self.reader_heard(self.runtime.now()) => Vanish::Measured {
                bound: bound + 2 * TRUST_POLL,
            },
            _ => Vanish::Unmeasured {
                bound: self.idle_timeout + TRUST_POLL,
            },
        }
    }

    /// Whether the manager's own reader has been heard from: its last pass is at most two polls
    /// old. A reader that cannot be heard from has measured nothing.
    fn reader_heard(&self, now: Instant) -> bool {
        self.reader
            .lock()
            .expect("the reader state is not poisoned")
            .pass
            .is_some_and(|pass| {
                now.saturating_duration_since(pass) <= LIVENESS_POLL.saturating_mul(2)
            })
    }

    /// How long a connection may go without a sign of life from the peer before this machine
    /// treats it as gone, if a keep-alive makes that readable at all.
    ///
    /// [`VANISH_BOUND`], or twice the keep-alive when that is longer: a live quiet peer
    /// answers a ping within one keep-alive, and must not be declared gone between two.
    fn vanished_after(&self) -> Option<Duration> {
        self.keep_alive
            .map(|keep_alive| VANISH_BOUND.max(keep_alive.saturating_mul(2)))
    }

    /// Whether `connection` has shown no sign of life for longer than this machine's liveness
    /// bound; see [`Self::vanished_after`]. Always false without a keep-alive: nothing this
    /// machine sends would make a silent peer answer.
    fn vanished(&self, watch: &Watch, now: Instant) -> bool {
        self.vanished_after().is_some_and(|bound| {
            !watch
                .life
                .lock()
                .expect("the life count is not poisoned")
                .shows_life(now, bound, self.reader_heard(now))
        })
    }

    /// How this machine's recovery of `peer` stands, readable at any time.
    ///
    /// [`Recovery::Connected`] when the pair has a live connection, [`Recovery::Unwatched`]
    /// when nothing has happened for it, and otherwise what the retry policy is doing:
    /// dialling, waiting until a stated moment, or stopped with the reason. It is not durable
    /// and not an audit entry; see `crate::peer::recovery`.
    ///
    /// Reading it also folds in a dial whose caller went away before anybody judged it — a
    /// service that stopped, a cancelled keeper — so the answer is never a stale "dialling"
    /// that nothing would dial out of. What it cannot say is who makes the next dial of a wait:
    /// [`Self::watched`] is that answer, and it is a separate one because a pair a keeper
    /// watches and one nobody watches are waiting for the same moment.
    #[must_use]
    pub fn recovery(&self, peer: &PeerId) -> Recovery {
        self.recovery_and_route(peer).0
    }

    /// The pair's recovery and how its live connection is carried, from one read of the
    /// connection map.
    ///
    /// [`Self::recovery`] and [`Self::route`] are two reads of the same map, so a product that
    /// asks both can be shown a link and a route that disagree by the instant between them. This
    /// is the one answer a state read uses: [`Recovery::Connected`] here always comes with
    /// `Some(route)`, and any other state with `None`.
    #[must_use]
    pub fn recovery_and_route(&self, peer: &PeerId) -> (Recovery, Option<Route>) {
        let now = self.runtime.now();
        // Reading the state is asking about the pair: a product that shows it keeps the episode,
        // so the stamp comes before the walk that would otherwise release it.
        self.touch(peer, now);
        self.release(now);
        let route = {
            let pairs = self.pairs();
            live_route(&pairs, peer)
        };
        if route.is_some() {
            return (Recovery::Connected, route);
        }
        self.settle_stale(peer);
        (self.policy(peer), None)
    }

    /// Whether a keeper is running for `peer` now.
    ///
    /// A pair a keeper watches is dialled again by itself at the moment its
    /// [`Recovery::Waiting`] or [`Recovery::Exhausted`] names; a pair nobody watches is
    /// dialled only by a caller that asks — [`Self::ensure`], which is how a waiting message
    /// and a requested action do. A stopped pair reads [`Recovery::Stopped`] either way, and a
    /// keeper dropped mid-dial leaves the episode where it was: what it was doing is still
    /// true, only nothing will do it next.
    #[must_use]
    pub fn watched(&self, peer: &PeerId) -> bool {
        let now = self.runtime.now();
        self.touch(peer, now);
        self.release(now);
        self.retry()
            .get(peer)
            .is_some_and(|watched| watched.keepers > 0)
    }

    /// What the retry policy says about `peer`, with the live connection not in front of it.
    ///
    /// [`Self::recovery`] answers [`Recovery::Connected`] for a pair that has one; this is
    /// what the policy itself would say, which is what a caller about to dial needs. A dial in
    /// flight is the pair dialling, whoever took it: the state can move on from
    /// [`Recovery::Dialling`] while a dial runs — a dead connection judged under it — and
    /// answering the state instead would send the next caller round again for a dial that is
    /// already running.
    fn policy(&self, peer: &PeerId) -> Recovery {
        match self.retry().get(peer) {
            Some(watched) => watched.report(),
            None => Recovery::Unwatched,
        }
    }

    /// Take this round's answer to "has [`Self::ensure`] anything to do now?": a dial that is
    /// due, or a stop whose cause is due to be asked about again — at most once a round, so a
    /// queue's poll does not cost a record read a second.
    ///
    /// It is named for the taking rather than for the question because it stamps the round it
    /// answers: a second call inside the same round is told nothing is due while a stop's cause
    /// is still being re-asked.
    fn take_due(&self, peer: &PeerId, now: Instant) -> bool {
        let mut retry = self.retry();
        let Some(watched) = retry.get_mut(peer) else {
            return true;
        };
        watched.touched = now;
        let state = watched.report();
        state.due(now) || (matches!(state, Recovery::Stopped { .. }) && watched.stop_due(now))
    }

    /// A reason to start over arrived for `peer`: a fresh address for it, or a caller asking
    /// again. A fresh episode starts now.
    ///
    /// [`crate::peer::Actions`] calls this when its request finds nothing live — a "try now" the
    /// crate cannot observe for itself — and [`Self::connect_with`] calls it when a caller hands
    /// in a hint, which is an address this machine has just been shown. The shipped dial passes no
    /// hint, so the rig is the only caller of that path.
    ///
    /// A stopped pair is not woken; [`Self::ensure`] re-opens a stop whose cause has gone, and
    /// this call makes it ask at once rather than after the round it would otherwise have
    /// waited. A connected, dialling or unwatched pair is left alone. A standing reason, like a
    /// message waiting, is not news and is handed in without resetting the episode, so a peer
    /// that keeps dropping a connection cannot have the queue re-arm it.
    pub fn wake(&self, peer: &PeerId) {
        // A dial nobody finished is settled first: a reason to start over cannot be weighed
        // against a state that is only still "dialling" because its caller went away.
        self.settle_stale(peer);
        let now = self.runtime.now();
        let mut retry = self.retry();
        let watched = retry
            .entry(*peer)
            .or_insert_with(|| Watched::unwatched(now));
        // A person's act is news, so a stop's cause is asked about at once rather than after
        // the round a queue's poll would otherwise have waited for.
        watched.checked = None;
        watched.wake(now);
    }

    /// Something wants `peer` up now — a message waiting to be delivered, or a transfer
    /// waiting for the pair — and the next dial is made due at once, keeping the episode.
    ///
    /// This is the reason a queued message may cause a dial without becoming a dial per
    /// second: it moves one wait, it does not reset the count, so a peer that keeps accepting
    /// a connection and dropping it is still bounded by the episode. The crate's own queue and
    /// the crate's own transfer layer are its only callers; a coordination payload's re-arm is
    /// the same transition, reached through [`Self::rearm`], which bounds it to one per
    /// `PUNCH_REARM` — that guard lives there and not here, and the interval is its only bound,
    /// because this method moves a used-up episode's next check as it moves any other wait. A
    /// caller with a genuinely new reason to start over — a fresh address — calls [`Self::wake`],
    /// and one that only wants to dial calls [`Self::ensure`], which is paced the same way.
    pub(crate) fn hurry(&self, peer: &PeerId) {
        self.settle_stale(peer);
        let now = self.runtime.now();
        self.transition(*peer, |state| state.hurry(now));
    }

    /// The live connection to `peer`, if there is one.
    ///
    /// A connection that has closed — an idle timeout, a link loss, the peer
    /// closing it — is not reported. Its entry is replaced by the next adoption for that peer,
    /// and a manager that keeps being used releases it ten minutes after it was adopted, so a
    /// peer this machine never dials again does not keep a dead handle for the life of the
    /// process.
    #[must_use]
    pub fn live(&self, peer: &PeerId) -> Option<Connection> {
        self.current(peer).map(|(connection, _)| connection)
    }

    /// Who started the live connection to `peer`, if there is one.
    ///
    /// A closed connection is not one; see [`Self::live`] for what happens to its
    /// entry.
    #[must_use]
    pub fn started_by(&self, peer: &PeerId) -> Option<Started> {
        self.current(peer).map(|(_, started_by)| started_by)
    }

    /// How the pair's live connection is carried, if there is one.
    ///
    /// [`Route::Beacon`] says the connection goes through the beacon and depends on it;
    /// `None` says there is no live connection to name a route for.
    #[must_use]
    pub fn route(&self, peer: &PeerId) -> Option<Route> {
        let pairs = self.pairs();
        live_route(&pairs, peer)
    }

    /// The pair's live connection as the message, action, listing, transfer and screen layers use
    /// it, or `None` when the pair has no live connection.
    ///
    /// A closed connection is not one; see [`Self::live`]. The handle shares the
    /// manager's own measurement of the connection, so what the layers above report back —
    /// a round begun or ended, a request accepted — is what the keeper judges the
    /// connection by.
    #[must_use]
    pub fn traffic(&self, peer: &PeerId) -> Option<Traffic> {
        let pairs = self.pairs();
        let live = open(&pairs, peer)?;
        Some(Traffic {
            connection: live.connection.clone(),
            watch: live.watch.clone(),
        })
    }

    /// Whether `traffic` is the pair's live connection now.
    ///
    /// A receiver task belongs to one connection: when the manager replaces it — a
    /// reconnection, a tie-break, a withdrawal — the task's connection is no longer the
    /// pair's, and the task stops instead of reading a connection nobody keeps. The
    /// comparison is [`Traffic::same`]'s, so one rule decides what "the pair's connection"
    /// means for both the manager and the layer above it.
    #[must_use]
    pub(crate) fn is_live(&self, peer: &PeerId, traffic: &Traffic) -> bool {
        let pairs = self.pairs();
        open(&pairs, peer).is_some_and(|live| Arc::ptr_eq(&live.watch, &traffic.watch))
    }

    /// The last connection the manager adopted for `peer`, with the cell the keeper judges
    /// it by, whether or not it has closed.
    ///
    /// A closed connection is not the pair's connection — [`Self::live`] is — but it is
    /// still the one the keeper has to judge: a dial whose connection died before the
    /// keeper looked must not escape the settle window.
    fn judgeable(&self, peer: &PeerId) -> Option<(Connection, Arc<Watch>)> {
        let pairs = self.pairs();
        let live = pairs.get(peer)?;
        Some((live.connection.clone(), Arc::clone(&live.watch)))
    }

    /// The pair's live connection and its starter, or `None` when the recorded
    /// connection has closed. The rule is [`Self::live`]'s.
    fn current(&self, peer: &PeerId) -> Option<(Connection, Started)> {
        let pairs = self.pairs();
        let live = open(&pairs, peer)?;
        Some((live.connection.clone(), live.started_by))
    }

    /// Connect to `peer` with no fresh address to try first.
    ///
    /// Equivalent to [`Self::connect_with`] with no hint; the order and the adoption
    /// rule are stated there and in the module docs.
    pub async fn connect(
        &self,
        endpoint: &Endpoint,
        peer: &Fingerprint,
    ) -> Result<Connection, ConnectFailure> {
        self.connect_with(endpoint, peer, None).await
    }

    /// Connect to `peer`, trying `hint` first.
    ///
    /// `hint` is an address the peer sent in an introduction — its own, as the beacon observed
    /// it — and it is self-asserted: the handshake still proves the key. It is the carrier for "a
    /// fresh address for that peer", which is one of the reasons a fresh episode starts, so a
    /// hinted call hands it in through [`Self::wake`] before it dials. It is not proof that the
    /// address works — an introduction may be stale — so a pair that stopped because it had
    /// nowhere to dial is re-opened by the dial that reaches the peer, not by the hint. A call
    /// with no hint adds no reason of its own to the policy — only a hint starts a fresh
    /// episode — but it still reads the record, and a read that fails this instant is folded in as
    /// the deferral it is, which moves the next dial to the deferral's own moment. The answer is
    /// then the state's own reason, so a fault never stands in for what the last dial met; a state
    /// that names nothing — a dial already in flight, or a pair already connected — answers the
    /// fault itself, because the dial this call asked for is what could not proceed.
    ///
    /// A dial that reaches the peer is folded in as the pair's next dial, so a pair a keeper runs
    /// for does not keep a stale wait or a used-up episode across a connection that works. A dial
    /// that fails folds nothing — it is not a dial the policy made — with one exception: a pair
    /// that came up while this dial was trying is folded in as this dial, the wrong key included,
    /// because the policy must not keep a wait across a connection that works. A refusal or a
    /// deferral folds nothing even then: the connection arrived some other way, and a stop this
    /// dial respects has to stand. A caller that wants the policy's pacing calls [`Self::ensure`].
    ///
    /// A connection the handshake proves is the peer's is adopted under the tie-break and returned
    /// — which may be a different connection than the one this call made, if the peer's own dial
    /// won, and which a concurrent accept may replace a moment later. When this call's own dial
    /// loses the tie-break, the answer is the connection the pair kept: the caller asked to reach
    /// the peer, and the peer is reached. The same holds for a network failure — a beacon that
    /// could not be reached, no direct path, a beacon that would not carry the pair — and for the
    /// beacon's status that it already carries it: a punch runs both directions at once, so the
    /// peer's own dial may have connected the pair while this one was still trying, and a caller
    /// that asked to reach the peer is answered with the peer reached. That is true for every
    /// caller of [`Self::connect`], not only for a dial the tie-break dropped, and for every
    /// answer that names a network state: a beacon that could not be reached, a beacon with no room
    /// for another connection, no direct path, the beacon's own refusal of the tunnel, and its
    /// answer that it already carries the pair.
    /// [`ConnectFailure::WrongPeer`] is the exception: an address that proved a key
    /// which is not the peer's is a security fact, and the pair's own connection does not disprove
    /// it, so it is answered as itself even when the pair came up while this dial was still
    /// trying. [`ConnectFailure::BeaconVersion`] is answered as itself for the same reason: a
    /// beacon of another build has to be updated before the pair can be carried. A peer's version
    /// disagreement ([`ConnectFailure::Version`]) is not: it is a fact about the connection this
    /// dial reached, so the pair's own connection — the peer, at this build's version — is the
    /// answer when there is one.
    /// [`ConnectFailure::NotTrusted`] and [`ConnectFailure::Nowhere`] are
    /// answered as
    /// themselves whatever the pair holds, because a
    /// live connection does not change a decision this machine made or a configuration it lacks. A
    /// [`ConnectFailure::Deferred`] is answered with the state's own reason rather than with
    /// itself, since the fault is this machine's read and not a fact about the peer, and a
    /// [`ConnectFailure::NoDirectPath`] names every address it tried.
    ///
    /// The handle is a connection, not a promise: the pair's live one is [`Self::live`]. The
    /// address this call dialled is written to the record only when the handshake at it completed,
    /// because that is what makes it authenticated data; a hint that did not complete is never
    /// written. See `PeerRecord::addresses`.
    pub async fn connect_with(
        &self,
        endpoint: &Endpoint,
        peer: &Fingerprint,
        hint: Option<SocketAddr>,
    ) -> Result<Connection, ConnectFailure> {
        if hint.is_some() {
            // A hint is news: a fresh episode starts, because a caller has just shown this
            // machine an address. `wake` settles a dial nobody finished first and clears a
            // stop's re-ask stamp, so the reason to start over is not weighed against a state
            // that only still reads "dialling" or against a cause this call should ask about.
            self.wake(peer);
        }
        match Box::pin(self.try_peer(endpoint, peer, hint, None)).await {
            Ok(connection) => {
                // A dial the policy knows about: a pair a keeper runs for has this counted as
                // its next dial, so a stale wait or a used-up episode does not outlive the
                // connection. A pair no keeper runs for stays `Unwatched`: nothing will
                // re-dial it, and the state must not claim otherwise.
                self.adopted_here(*peer);
                Ok(connection)
            }
            Err(failure) => {
                // A punch runs both directions at once, and the peer's own dial may have reached
                // this machine while this one was still trying, or this dial's other addresses
                // may have. A connection that works is folded in as the dial the policy knows
                // about, whatever this dial met, so a keeper does not keep a stale wait or a
                // used-up episode across it.
                //
                // Only where the record said this machine trusts the peer: the failures a dial can
                // reach only after that read passed. A refusal or a deferral may be answered while
                // the pair holds a connection that arrived some other way, and folding it would
                // clear a stop this dial exists to respect. No case pins the difference, because a
                // stop closes what is live and refuses what arrives, so a stop and a live
                // connection cannot both be true today — this is what keeps that from being an
                // accident.
                let reached = match failure {
                    ConnectFailure::WrongPeer { .. }
                    | ConnectFailure::BeaconUnreachable { .. }
                    | ConnectFailure::BeaconFull { .. }
                    | ConnectFailure::NoDirectPath { .. }
                    | ConnectFailure::TunnelRefused { .. }
                    | ConnectFailure::Carried
                    | ConnectFailure::Nowhere { .. }
                    | ConnectFailure::Version { .. } => self.live(peer),
                    // `Ended` is the keeper's report about a connection that died, and no dial
                    // answers with it. None of these folds anything: a refusal already did, a
                    // deferral is not this dial's answer, and a tunnel that ended before adoption
                    // is its own fact.
                    ConnectFailure::NotTrusted { .. }
                    | ConnectFailure::Deferred { .. }
                    | ConnectFailure::Ended { .. }
                    | ConnectFailure::TunnelEnded { .. }
                    | ConnectFailure::BeaconVersion { .. } => None,
                };
                if reached.is_some() {
                    self.adopted_here(*peer);
                }
                match failure {
                    // A wrong key is a security fact about an address, and a beacon's build is a
                    // fact about the service: neither is disproved by the pair's own connection, so
                    // both are answered as themselves.
                    ConnectFailure::WrongPeer { .. } | ConnectFailure::BeaconVersion { .. } => {
                        Err(failure)
                    }
                    // A network answer names no path, and that is the answer to *this* dial, not
                    // to the pair: a caller that asked to reach the peer is answered with the
                    // peer reached — the beacon's refusal of the tunnel included, since the
                    // peer's own dial may have reached this machine while this one was asking. A
                    // version disagreement is the same: the fact was about the connection this
                    // dial reached, and the peer's own connection is the peer at this build's
                    // version.
                    ConnectFailure::BeaconUnreachable { .. }
                    | ConnectFailure::BeaconFull { .. }
                    | ConnectFailure::NoDirectPath { .. }
                    | ConnectFailure::TunnelRefused { .. }
                    | ConnectFailure::Carried
                    | ConnectFailure::Version { .. } => reached.ok_or(failure),
                    // A deferral is not this dial's answer: the answer is the state a product
                    // reads, which keeps whatever reason it had — the fault itself when the state
                    // names none. Every other answer is answered as itself.
                    ConnectFailure::Deferred { .. } => {
                        let (_, named) = self.state_and_reason(peer);
                        Err(named.unwrap_or(failure))
                    }
                    other => Err(other),
                }
            }
        }
    }

    /// Fold a pair that holds a connection into the policy as this dial: the pair is connected,
    /// and a stop is open again.
    ///
    /// The callers check both halves of the premise. This machine's read of the record said it
    /// trusts the peer — a refusal or a deferral is never folded, because a connection that
    /// arrived some other way must not clear a stop this dial exists to respect — and the pair
    /// holds a connection: either the one this dial kept, or one the peer's own dial brought up
    /// while this one was still trying. Both of a stop's causes are disproved by that.
    fn adopted_here(&self, peer: PeerId) {
        let now = self.runtime.now();
        self.transition(peer, |state| {
            state.trust_restored(now);
            state.located(now);
            state.adopted();
        });
    }

    /// One try at reaching `peer`, in the module's order, before it is folded into the
    /// failures.
    ///
    /// `standing` is this machine's trust in the peer, read by a caller that had to read the
    /// record anyway; `None` asks here. Either way the answer is one read of the file, and the
    /// addresses that read found are the ones the second step dials.
    ///
    /// The four steps and the punch's failure mapping are the module's *The order* and *A punch*
    /// notes. Two things are this function's own. Every address it actually dialled is kept, in
    /// the order it tried them and without repeats, so a [`ConnectFailure::NoDirectPath`] names the
    /// whole set rather than one address of it. And the
    /// punch counts as **one** dial of the recovery episode: nothing here calls
    /// [`Recovery::failed`] per candidate, and the accounting is [`Self::ensure`]'s and
    /// [`Self::judge`]'s, unchanged.
    async fn try_peer(
        &self,
        endpoint: &Endpoint,
        peer: &Fingerprint,
        hint: Option<SocketAddr>,
        standing: Option<RecordRead>,
    ) -> Result<Connection, ConnectFailure> {
        let standing = match standing {
            Some(standing) => standing,
            None => self.standing(peer),
        };
        let record = match standing.dialled(*peer) {
            Ok(record) => record,
            Err(failure) => return Err(failure),
        };
        // One read of the record answers everything the order below asks it: the addresses a
        // handshake proved recently, the ones it proved longer ago, and the ones another machine's
        // key or another build disproved.
        let remembered = Remembered::of(&record, self.beacon().is_some(), self.moment.now());
        let mut attempt = Dialled::default();
        let dialled = self
            .dial_known(endpoint, peer, hint, &remembered.fresh, &mut attempt)
            .await;
        let answer = match dialled {
            Some(connection) => Ok(connection),
            None => {
                if let Some(connection) = self.live(peer) {
                    // An accept may have connected the pair while this dial was trying its known
                    // addresses: the peer is reached, and the beacon has nothing to add.
                    Ok(connection)
                } else {
                    // Boxed because the punch is the dial's largest state — the beacon leg, the
                    // candidate list and the fallback in one 52 KiB future, which
                    // `clippy::large_futures` refuses inline and which would otherwise sit inside
                    // every future that awaits a dial.
                    match Box::pin(self.punch(endpoint, peer, &remembered, &mut attempt)).await {
                        Ok(connection) => Ok(connection),
                        // The fallback: the beacon carries the pair when no direct address does.
                        // It is reached only here, so a pair with a working direct path never
                        // uses it, and it answers with the direct failure when it cannot carry
                        // the pair either.
                        Err(failure) => self.tunnel_stage(peer, failure, &mut attempt).await,
                    }
                }
            }
        };
        // A wrong key met on the way out outranks whatever the dial answered: the pair being up, a
        // beacon that could not be reached and a set that reached nothing all say nothing about
        // an address that answered with another machine's key. This is the one place the
        // precedence is applied, so a new failure arm anywhere below cannot drop the fact.
        if let Some(failure) = wrong_key(peer, &attempt.tried) {
            self.forget_wrong_keys(peer, &attempt.tried);
            return Err(failure);
        }
        // A version refusal outranks a network answer, and only when the dial reached nothing: an
        // address that answered with another build is a fact, and a blocked network would send a
        // person to the wrong place. The row was written when that address was closed. A status is
        // not a failure, though: a beacon that already carries the pair means the peer was reached,
        // so it is the answer even beside a version refusal.
        if answer.is_err()
            && !matches!(&answer, Err(ConnectFailure::Carried))
            && let Some(theirs) = attempt.version
        {
            return Err(self.spend_version(peer, theirs));
        }
        answer
    }

    /// The first two steps of the module's order: the hint, then every address `record` proved
    /// recently, all of them dialled at once.
    ///
    /// `fresh` is the remembered set a handshake completed at within [`ADDRESS_FRESH`], newest
    /// first; the addresses an older moment names are left to the punch stage, where they are
    /// dialled beside the beacon's answer. `Some` is the pair's connection. `None` means nothing
    /// was reached — including a dial whose handshake completed and whose connection the tie-break
    /// dropped with the pair holding nothing, which `completed` records — and the beacon stage is
    /// next, with `tried` naming every address this dial has failed at. An address that answered
    /// with another build is not an answer here either: it is closed and forgotten, and the order
    /// goes on to the peer's other addresses.
    async fn dial_known(
        &self,
        endpoint: &Endpoint,
        peer: &Fingerprint,
        hint: Option<SocketAddr>,
        fresh: &[SocketAddr],
        attempt: &mut Dialled,
    ) -> Option<Connection> {
        // The hint, once: a claim about where the peer is, which the handshake either confirms or
        // disproves. A connection the tie-break dropped is no answer about the path — the caller
        // finds the pair's own connection, if there is one — so the next step still runs.
        if let Some(hint) = hint
            && let Some(connection) = self
                .dial_and_adopt(endpoint, peer, [hint], DEFAULT_CONNECT_BUDGET, attempt)
                .await
        {
            return Some(connection);
        }
        // The fresh set, all at once. They are equally authenticated, so their order says
        // nothing about which is likelier; four sequential ten-second dials would spend the whole
        // budget on that order. The hint was just tried, so it is not tried twice.
        let known: Vec<SocketAddr> = fresh
            .iter()
            .copied()
            .filter(|address| Some(*address) != hint)
            .collect();
        if known.is_empty() {
            return None;
        }
        self.dial_and_adopt(endpoint, peer, known, DEFAULT_CONNECT_BUDGET, attempt)
            .await
    }

    /// Dial a whole set at once, record every fault it met, and adopt whatever completed.
    ///
    /// `completed` is updated in place: a handshake that completed and then lost the tie-break is
    /// not a failed path, so a later refusal says so rather than naming a blocked network. The
    /// answer is the pair's connection, or `None` when the set left the pair with nothing — which
    /// is no answer about the path, so the caller's next stage still runs. An address that
    /// completed and spoke another version of the peer protocol is closed and forgotten, and the
    /// stage still runs: the peer's own build may answer at another address.
    async fn dial_and_adopt(
        &self,
        endpoint: &Endpoint,
        peer: &Fingerprint,
        addresses: impl IntoIterator<Item = SocketAddr>,
        budget: Duration,
        attempt: &mut Dialled,
    ) -> Option<Connection> {
        let dials = addresses
            .into_iter()
            .map(|address| (address, self.dial_to(endpoint, address, peer, budget)))
            .collect();
        let (reached, failures) = traverse::dial_all(dials).await;
        attempt.completed |= !reached.is_empty();
        for (address, error) in failures {
            note(&mut attempt.tried, address, error);
        }
        self.adopt_all(peer, reached, attempt).await
    }

    /// The third step: the beacon, the punch it asks for, and the failures it can answer with.
    ///
    /// `remembered` is what one read of the record says, split the way the stages use it: its
    /// stale half is dialled here, in the same set as the beacon's answer and the peer's
    /// candidates, and never before the beacon — an address that no longer works must not delay
    /// asking where the peer is now. A beacon that cannot be asked does not take the stale half
    /// with it: those addresses are then dialled alone, and the beacon's failure is the answer
    /// only when they did not work. A punch set with nothing in it is [`nothing_to_dial`], and the
    /// tunnel stage that follows is the dial's last.
    async fn punch(
        &self,
        endpoint: &Endpoint,
        peer: &Fingerprint,
        remembered: &Remembered,
        attempt: &mut Dialled,
    ) -> Result<Connection, ConnectFailure> {
        let leg = match self.beacon_leg(peer, &attempt.tried).await {
            Ok(leg) => leg,
            Err(failure) => {
                return self
                    .beside_a_dead_beacon(endpoint, peer, remembered, failure, attempt)
                    .await;
            }
        };
        // A ceremony with this peer is running here: the ceremony has the peer's attention, so
        // nothing is sent, nothing is waited for, and the peer's own candidates — a stored list
        // included — are not dialled. The rule is read first, so a dial that is stepping aside
        // does not take the coordination lock for a list it will not use.
        let may_send = self
            .presence
            .as_ref()
            .is_none_or(|presence| !presence.busy_with(peer));
        let declared = self.declared();
        let local = endpoint
            .local_addr()
            .ok()
            .filter(|address| !address.ip().is_unspecified());
        // The address the beacon last observed for this machine comes first: the list is signed by
        // this machine, while the beacon's lookup answer is the beacon's word, so the peer dials an
        // address this machine itself vouched for — and it still arrives when the peer's own
        // lookup failed.
        let observed = self
            .presence
            .as_ref()
            .and_then(|presence| presence.last_observed());
        let ours = Candidates::new(
            observed
                .into_iter()
                .chain(declared.iter().copied().chain(local)),
        );
        // Our candidates, and the generation to wait past. The generation is read *before* the
        // payload is sent, so one that arrives while this dial is sending is not missed; a list
        // already stored at entry is used as it is and nothing waits, unless it is older than
        // `COORDINATION_FRESH` — a stale list is worth nothing, and waiting one window for a
        // fresh one is the same punch later.
        let stored = if may_send {
            self.presence
                .as_ref()
                .and_then(|presence| presence.candidates(peer))
        } else {
            None
        };
        let generation = stored.as_ref().map_or(0, |(_, generation)| *generation);
        // An empty list encodes to nothing — the format refuses a count of zero — so a machine
        // that knows of no address of its own sends no payload at all rather than one the peer
        // would drop as unrecognised.
        let payload = ours.encode();
        let introduce = async {
            match (&payload, may_send) {
                (Some(payload), true) => leg.introduce(*peer, payload).await,
                _ => Ok(()),
            }
        };
        // Neither request may abort the other: an introduction the beacon refused does not turn
        // an address it did answer with into a failure, and a lookup that failed does not throw
        // away an introduction that was delivered. Each request carries its own
        // [`BEACON_REQUEST_TIMEOUT`], so no outer deadline can discard a lookup the beacon
        // answered; both answers are kept for the refusal.
        // Boxed for the same reason as the punch: two beacon requests joined make a 53 KiB
        // future, the largest single value this dial holds across an await.
        let (lookup, introduced) = Box::pin(traverse::join2(leg.lookup(peer), introduce)).await;
        // Where the beacon says the peer is. It is the beacon's word and not the peer's: the
        // candidates below are the peer's own, and this machine's own appearance is what it sends.
        let observed_lookup = match lookup {
            Ok(address) => address,
            Err(error) => {
                let failure = beacon_failure(*peer, &attempt.tried, &error);
                return self
                    .beside_a_dead_beacon(endpoint, peer, remembered, failure, attempt)
                    .await;
            }
        };
        let theirs = if may_send {
            match stored {
                Some((candidates, _)) => Some(candidates),
                None => match &self.presence {
                    Some(presence) => {
                        presence
                            .wait_for_candidates(peer, generation, PUNCH_WINDOW)
                            .await
                    }
                    None => None,
                },
            }
        } else {
            // A ceremony with this peer is running here, so the punch steps aside: the dial set
            // is the beacon's answer alone, and neither a stored list nor a wait is used.
            None
        };
        let set = punch_set(
            observed_lookup,
            theirs.as_ref(),
            &remembered.stale,
            &declared,
            local,
        );
        if set.is_empty() {
            return Err(nothing_to_dial(peer, &attempt.tried));
        }
        match self
            .dial_and_adopt(
                endpoint,
                peer,
                set.iter().copied(),
                PUNCH_DIAL_BUDGET,
                attempt,
            )
            .await
        {
            Some(connection) => Ok(connection),
            // Every dial failed, or the one that completed was dropped with the pair holding
            // nothing: the refusal names the whole set rather than the one address that was last.
            None => Err(no_path(
                peer,
                &attempt.tried,
                attempt.completed,
                Some(&introduced),
            )),
        }
    }

    /// Dial the addresses the record remembers but last proved longer ago than [`ADDRESS_FRESH`]
    /// when the beacon stage cannot run at all, and answer `failure` when they do not work
    /// either.
    ///
    /// Freshness decides the order an address is dialled in and never whether it is dialled, so a
    /// beacon that is down does not take the pair with it: the address that once worked is still
    /// tried, with the budget a remembered address is tried with, because there is no beacon
    /// answer to try beside it. A handshake that completed and left the pair holding nothing is
    /// the answer in its place: the network worked, and the beacon's failure says nothing about
    /// it.
    async fn beside_a_dead_beacon(
        &self,
        endpoint: &Endpoint,
        peer: &Fingerprint,
        remembered: &Remembered,
        failure: ConnectFailure,
        attempt: &mut Dialled,
    ) -> Result<Connection, ConnectFailure> {
        if remembered.stale.is_empty() {
            return Err(failure);
        }
        match self
            .dial_and_adopt(
                endpoint,
                peer,
                remembered.stale.iter().copied(),
                DEFAULT_CONNECT_BUDGET,
                attempt,
            )
            .await
        {
            Some(connection) => Ok(connection),
            None if attempt.completed => Err(no_path(peer, &attempt.tried, true, None)),
            None => Err(failure),
        }
    }

    /// The fallback: ask the beacon to carry the pair, when no direct address worked.
    ///
    /// `failure` is what the direct attempt answered, and it is the answer when there is
    /// no beacon to ask — the tunnel is not a second attempt at the same thing but the one
    /// remaining way to reach the peer. So [`ConnectFailure::NoDirectPath`] survives only
    /// where there is no usable beacon either: a beacon that refused answers
    /// [`ConnectFailure::TunnelRefused`], one that could not be asked answers
    /// [`ConnectFailure::BeaconUnreachable`], and one that already carries the pair answers
    /// [`ConnectFailure::Carried`].
    ///
    /// The stage answers the pair's live connection when one appeared while it was running: an
    /// accept can complete at any moment, and [`Self::adopt`] drops a tunnel that a direct
    /// connection has overtaken.
    ///
    /// The beacon is asked on a connection of its own rather than on the machine's
    /// registration: a tunnel lives as long as the pair's connection, and the presence's
    /// session is renewed and replaced on its own schedule.
    ///
    /// `tried` is the direct attempt's own record of where it failed, named in a beacon failure
    /// the way every other beacon failure names it.
    async fn tunnel_stage(
        &self,
        peer: &Fingerprint,
        failure: ConnectFailure,
        attempt: &mut Dialled,
    ) -> Result<Connection, ConnectFailure> {
        // The beacon is a different build: asking it to carry the pair cannot change that, so the
        // answer is itself and no session is opened. A *peer* of another build does not stop the
        // stage: the beacon may know an address where the peer's own build answers.
        if matches!(failure, ConnectFailure::BeaconVersion { .. }) {
            return Err(failure);
        }
        // An accept may have connected the pair while the punch was failing, and the tunnel is
        // never used while a direct path works.
        if let Some(connection) = self.live(peer) {
            return Ok(connection);
        }
        let Some(beacon) = self.beacon() else {
            return Err(failure);
        };
        let policy = Arc::new(self.store.clone()) as Arc<dyn PeerPolicy>;
        match tunnel::open(
            beacon,
            peer,
            &self.identity,
            &self.runtime,
            policy,
            &self.transport,
        )
        .await
        {
            Ok(tunnelled) => self.here_tunnelled(peer, tunnelled, attempt).await,
            // The addresses the direct attempt tried are named before the beacon's own words,
            // as every other beacon failure names them: a reader acts on where the peer was not.
            Err(tunnel::Unavailable::Beacon(detail)) => Err(ConnectFailure::BeaconUnreachable {
                peer: *peer,
                cause: cause(&attempt.tried, &detail),
            }),
            Err(tunnel::Unavailable::Full(detail)) => Err(ConnectFailure::BeaconFull {
                peer: *peer,
                cause: cause(&attempt.tried, &detail),
            }),
            Err(tunnel::Unavailable::BeaconVersion { beacon, spoken }) => {
                Err(ConnectFailure::BeaconVersion {
                    peer: *peer,
                    spoken,
                    theirs: beacon,
                })
            }
            Err(tunnel::Unavailable::Refused(reason)) => Err(ConnectFailure::TunnelRefused {
                peer: *peer,
                reason,
            }),
            Err(tunnel::Unavailable::Carried) => Err(ConnectFailure::Carried),
        }
    }

    /// Adopt every connection a set of dials completed, and answer the pair's one connection.
    ///
    /// Every completion's version is read first, all of them at once under one
    /// `binding::EXCHANGE_BUDGET`: the handshakes completed together, so a set of machines that
    /// answer a handshake and then say nothing costs one budget rather than one each, and one
    /// silent address cannot hide the address that works. An address whose peer did not finish is
    /// closed and counted as failed; the rest are still adopted.
    ///
    /// Every completion is then adopted, not only the first: the peer accepts a handshake the
    /// moment it completes, so a completed dial this side dropped would leave the two machines
    /// keeping different connections. The tie-break decides which of them the pair keeps, and it
    /// decides the same on both sides because everything it reads — each connection's route, who
    /// started what, and the exporter both ends compute — is a fact about the connections
    /// themselves. The answer is the pair's connection, or `None` when the set left the pair with
    /// nothing.
    ///
    /// An address that answers with the peer's key and another build is not a route to the peer:
    /// it is forgotten like an address that answered with another key, and whatever did speak this
    /// build's version is adopted beside it. The refusal itself is [`Self::spend_version`]'s, made
    /// by the dial when it reached the peer nowhere.
    async fn adopt_all(
        &self,
        peer: &Fingerprint,
        reached: Vec<(SocketAddr, Connection)>,
        attempt: &mut Dialled,
    ) -> Option<Connection> {
        let exchanges = reached
            .into_iter()
            .map(|(address, connection)| {
                Box::pin(async move {
                    let settled = self
                        .agreed(peer, &connection, Started::Here, binding::EXCHANGE_BUDGET)
                        .await;
                    (address, connection, settled)
                })
            })
            .collect();
        let mut versions = Vec::new();
        for (address, connection, greeting) in traverse::join_all(exchanges).await {
            match greeting {
                binding::Greeting::Fact(fact) => self.here(peer, connection, &fact),
                binding::Greeting::Version { theirs } => {
                    versions.push((address, connection, theirs));
                }
                binding::Greeting::Unfinished => {
                    note(&mut attempt.tried, address, AddressError::Unfinished);
                }
            }
        }
        if let Some(&(_, _, theirs)) = versions.first() {
            // The row is written before the closes it records.
            self.note_version(peer, theirs, attempt);
            let now = self.moment.now();
            for (address, connection, _) in versions {
                connection.close(0u32.into(), VERSION_CAUSE.as_bytes());
                let _ = self.store.forget_address(peer, address, now);
            }
        }
        // A dial the tie-break dropped is not the answer when the pair holds one: the caller asked
        // to reach the peer, and the peer is reached. The pair's connection wrote its own address
        // when it was adopted, so nothing is written again here.
        self.live(peer)
    }

    /// The session the beacon stage speaks on: the machine's one registration when there is a
    /// presence, and one session of the manager's own otherwise.
    ///
    /// The two failures of this step: nothing configured at all, which is configuration rather
    /// than a network state, and a beacon that would not open a session.
    async fn beacon_leg<'a>(
        &'a self,
        peer: &Fingerprint,
        tried: &[(SocketAddr, AddressError)],
    ) -> Result<Leg<'a>, ConnectFailure> {
        if let Some(presence) = &self.presence {
            return Ok(Leg::Presence(presence));
        }
        let Some(beacon) = self.beacon() else {
            return Err(if tried.is_empty() {
                ConnectFailure::Nowhere { peer: *peer }
            } else {
                ConnectFailure::BeaconUnreachable {
                    peer: *peer,
                    cause: cause(tried, "no beacon is configured"),
                }
            });
        };
        match beacon.connect().await {
            Ok(session) => Ok(Leg::Session(session)),
            Err(error) => Err(beacon_failure(*peer, tried, &error)),
        }
    }

    /// One address's dial, boxed for a set that is polled together.
    ///
    /// `budget` is the whole dial's bound, applied once: [`Self::try_address`] spends it on the
    /// handshake, and a punch's five seconds are shorter than a lone dial's ten.
    fn dial_to<'a>(
        &'a self,
        endpoint: &'a Endpoint,
        address: SocketAddr,
        peer: &'a Fingerprint,
        budget: Duration,
    ) -> traverse::Dial<'a, Connection, AddressError> {
        Box::pin(async move { self.try_address(endpoint, address, peer, budget).await })
    }

    /// Adopt this machine's own dial and answer the pair's connection.
    ///
    /// The version has already been read by [`Self::adopt_all`], which is what decides whether a
    /// connection reaches here: a peer of another version is never adopted. The kept connection's
    /// remote address is written to the record here, because a completed authenticated handshake is
    /// authenticated data: the peer answered at that address with the key this machine trusts.
    /// Only the dial that kept the connection writes, so a dial the tie-break dropped adds
    /// nothing — the pair's connection was written when it was adopted — and a hint that did not
    /// complete is never written at all.
    ///
    /// A dropped dial is not a dial failure — the address answered — and it is marked judged, so
    /// the keeper never counts it as a strike: losing the tie-break is the design doing its job,
    /// and a punch dials several addresses at once, so counting each one would spend a whole
    /// episode in one round.
    fn here(&self, peer: &Fingerprint, connection: Connection, fact: &[u8]) {
        if let Some((kept, kept_this, _)) =
            self.adopt(*peer, connection, Started::Here, Carriage::direct())
            && kept_this
        {
            self.note_address(peer, kept.remote_address());
            self.claim(peer, fact);
        }
    }

    /// Read the peer's version and apply the connection level's one rule to it.
    ///
    /// The one place [`binding::exchange`] is called, so every caller reads the same number under
    /// the same rule and no caller has to remember to pass the runtime or build its own fact. A peer
    /// that said nothing is closed here, because no version was read and nothing is assumed. A peer
    /// that speaks another version is handed back with its number: what to do about it is the
    /// site's.
    async fn agreed(
        &self,
        peer: &PeerId,
        connection: &Connection,
        started: Started,
        budget: Duration,
    ) -> binding::Greeting {
        match binding::exchange(
            connection,
            self.local_fact(peer),
            started,
            budget,
            &*self.runtime,
        )
        .await
        {
            binding::Greeting::Unfinished => {
                connection.close(0u32.into(), UNFINISHED_CAUSE.as_bytes());
                binding::Greeting::Unfinished
            }
            greeting => greeting,
        }
    }

    /// Adopt a connection carried by the beacon, from either side of the tunnel.
    ///
    /// Nothing is written to the record: the address a tunnelled connection reports is a
    /// placeholder the tunnel's one other end answers to, and remembering it would make
    /// the next dial try a place that does not exist. That is the whole of "the tunnel
    /// teaches no address": the next attempt starts from the direct path and from the
    /// addresses a direct handshake proved.
    ///
    /// The record is read again before adoption, as an accepted connection reads it: the
    /// handshake already refused a key this machine does not trust, and a withdrawal
    /// written since then must still take effect. A refusal closes the link with the
    /// connection, so the beacon frees the pair's slot at once, and is answered as the record's
    /// own refusal rather than as a network fact.
    ///
    /// The version is exchanged before adoption, as on a direct connection: a peer that speaks
    /// another version is never adopted, and the tunnel is torn down rather than left carrying a
    /// pair that cannot talk.
    ///
    /// The answer is the connection the pair holds: the tunnel, or the direct connection that
    /// reached the peer while the tunnel was being made. A tunnel that ended before it could be
    /// adopted is answered as [`ConnectFailure::TunnelEnded`] — the direct attempt's answer is not
    /// what happened.
    ///
    /// A version refusal here is recorded and marked on the dial, which spends the episode for it
    /// ([`Act::VersionRefused`] states the row's rule).
    async fn here_tunnelled(
        &self,
        peer: &Fingerprint,
        tunnelled: Tunnelled,
        attempt: &mut Dialled,
    ) -> Result<Connection, ConnectFailure> {
        let started_by = if self.me < *peer {
            Started::Here
        } else {
            Started::There
        };
        let Tunnelled {
            endpoint,
            connection,
            link,
        } = tunnelled;
        // The record is read again here, as an accepted connection reads it: the handshake
        // already refused a key this machine does not trust, and a withdrawal written since then
        // must still take effect. Its answer is the dial's answer — reporting a record that
        // withdrew the pair as a network failure would send a person to the wrong place. The
        // close text is diagnostic; what a person reads is the failure itself.
        if let Err(refused) = self.standing(peer).dialled(*peer) {
            connection.close(0u32.into(), refused.to_string().as_bytes());
            link.close(TUNNEL_CLOSED_CAUSE);
            return Err(refused);
        }
        // The version is read before adoption, as on a direct connection.
        let fact = match self
            .agreed(peer, &connection, started_by, binding::EXCHANGE_BUDGET)
            .await
        {
            binding::Greeting::Fact(fact) => fact,
            binding::Greeting::Version { theirs } => {
                // The dial spends the episode once, whichever stage met another build.
                self.note_version(peer, theirs, attempt);
                connection.close(0u32.into(), VERSION_CAUSE.as_bytes());
                link.close(TUNNEL_CLOSED_CAUSE);
                return Err(ConnectFailure::Version {
                    peer: *peer,
                    spoken: PROTOCOL_VERSION,
                    theirs,
                });
            }
            // Nothing was read, so nothing is assumed: a peer that does not answer the exchange
            // is not one this build talks to, and the tunnel is torn down with the fact.
            binding::Greeting::Unfinished => {
                link.close(TUNNEL_CLOSED_CAUSE);
                return Err(ConnectFailure::TunnelEnded {
                    peer: *peer,
                    cause: AddressError::Unfinished.to_string(),
                });
            }
        };
        let endpoint = Arc::new(endpoint);
        // Whichever end goes first closes the other: the beacon going away ends the pair's
        // connection at once rather than at the transport's idle timeout, and the pair's
        // connection ending closes the link, so the beacon frees the pair's slot instead of
        // holding it until the tunnel's keep-alive stops. The link records the first end it
        // learns, before it reports itself gone, so a keeper reads the beacon's reason when the
        // beacon gave one and none when this machine is what ended the link. A machine that goes
        // away closes every pair it holds and the endpoint the beacon session runs on, so the link
        // ends with it and the beacon's slot with that.
        let watched = Arc::clone(&link);
        let carried = connection.clone();
        let closing = Arc::clone(&endpoint);
        self.runtime.spawn(Box::pin(async move {
            either(watched.finished(), async {
                let _ = carried.closed().await;
            })
            .await;
            let cause = watched.end().unwrap_or(TUNNEL_CLOSED_CAUSE);
            // The link is marked ended before the connection is closed: closing the endpoint
            // wakes the tasks that drive the link, and the end they then see must be this
            // machine's, not the beacon's.
            watched.close(TUNNEL_CLOSED_CAUSE);
            closing.close(0u32.into(), cause.as_bytes());
        }));
        // The tunnel can end between completing its handshake and reaching here — the beacon
        // going away, or the pair's own connection dying — and then there is nothing to adopt and
        // nothing to name but that end.
        let ended = Arc::clone(&link);
        let died = connection.clone();
        match self.adopt(*peer, connection, started_by, Carriage::tunnel(link)) {
            Some((connection, kept_this, _)) => {
                if kept_this {
                    self.claim(peer, &fact);
                }
                Ok(connection)
            }
            // A direct connection reached the peer while the tunnel was being made, and the
            // tie-break dropped the tunnel for it: the caller asked to reach the peer, and the
            // peer is reached.
            None => self.live(peer).ok_or_else(|| ConnectFailure::TunnelEnded {
                peer: *peer,
                cause: ended
                    .end()
                    .map(str::to_owned)
                    .or_else(|| died.close_reason().map(|error| close_cause(&error)))
                    .unwrap_or_else(|| "the tunnel ended before it carried anything".to_owned()),
            }),
        }
    }

    /// Take one incoming connection.
    ///
    /// The handshake already proved the peer's key against the endpoint's policy;
    /// this checks the record again, reads the version, applies the tie-break, and records the
    /// address the kept connection came from. Every failure here ends its own connection: a
    /// refused stranger and a handshake that timed out are ordinary events on a
    /// public address, and the next incoming connection is taken regardless.
    ///
    /// The version is read after the record, under what the handshake's own budget has left, capped
    /// at [`binding::EXCHANGE_BUDGET`] and floored at [`EXCHANGE_FLOOR`]; [`EXCHANGE_FLOOR`] states
    /// what that bounds and what it does not.
    async fn accept(&self, incoming: Incoming) {
        let started = self.runtime.now();
        let Some(Ok(connection)) = timeout(&*self.runtime, DEFAULT_CONNECT_BUDGET, async move {
            incoming.await
        })
        .await
        else {
            return;
        };
        let Some(presented) = presented(&connection) else {
            connection.close(0u32.into(), b"the handshake proved no key");
            return;
        };
        let peer = presented.fingerprint();
        let standing = self.standing(&peer);
        match standing {
            RecordRead::Trusted(_) => {}
            // A read this machine could not complete is not a refusal: the connection is
            // closed with the fault's own reason, and the peer's next dial meets a record
            // that may be readable again.
            RecordRead::Deferred { .. } => {
                connection.close(0u32.into(), DEFERRED_CAUSE.as_bytes());
                return;
            }
            RecordRead::Unreadable(error) => {
                connection.close(0u32.into(), cause_text(&unreadable(&error)));
                return;
            }
            RecordRead::Refused(cause) => {
                connection.close(0u32.into(), cause_text(&cause));
                return;
            }
        }
        // The version is read before adoption, as on a dial, under what the handshake and the
        // record read left, floored at EXCHANGE_FLOOR.
        let left = DEFAULT_CONNECT_BUDGET
            .saturating_sub(self.runtime.now().saturating_duration_since(started))
            .clamp(EXCHANGE_FLOOR, binding::EXCHANGE_BUDGET);
        let fact = match self.agreed(&peer, &connection, Started::There, left).await {
            binding::Greeting::Fact(fact) => fact,
            binding::Greeting::Version { theirs } => {
                // The row is written before the close it records, as every audit entry precedes
                // the act.
                self.refuse_arrival(&peer, theirs);
                connection.close(0u32.into(), VERSION_CAUSE.as_bytes());
                return;
            }
            binding::Greeting::Unfinished => return,
        };
        // The tie-break runs before the address write: the write is a hint that
        // saves a beacon trip, and delaying the adoption by it would let the keeper
        // see the pair empty while the peer's own connection was still being taken.
        // Only a connection the tie-break keeps teaches an address here. When it keeps the one
        // the pair already held, that connection's remote address was written by the reach that
        // adopted it — a dial writes the address it completed at, and an accept the address it
        // arrived from — so nothing is lost by not writing it twice.
        if let Some((kept, kept_this, _)) =
            self.adopt(peer, connection, Started::There, Carriage::direct())
            && kept_this
        {
            self.note_address(&peer, kept.remote_address());
            self.claim(&peer, &fact);
            // An authenticated connection from the peer is a reason to stop waiting: the
            // pair is connected, so the episode stops dialling and watches instead. It is
            // also an address, so a pair that stopped because it had nowhere to dial is open
            // again — it consumes a dial number rather than starting a fresh episode.
            self.transition(peer, |state| {
                state.adopted();
                state.located(self.runtime.now());
            });
        }
    }

    /// Serve incoming connections on `endpoint` until it closes.
    ///
    /// This is the accept loop, and the machine runner drives it once: the crate has no runtime
    /// of its own to spawn on, so the runner keeps the future and decides when the loop stops —
    /// closing the endpoint is what ends it, because quinn's `accept` answers nothing else.
    ///
    /// The loop does not wait for a handshake. Each incoming connection is handed to a
    /// task of its own, so a burst of peers that open a connection and stall costs at most
    /// `ACCEPT_IN_FLIGHT` handshakes at once rather than one after another; at the cap the
    /// loop stops pulling from the endpoint and looks again after one round of [`TRUST_POLL`],
    /// so a full machine's next accept waits up to that round and never the length of a
    /// handshake.
    ///
    /// The loop itself only takes and hands over. The address write that accepting needs
    /// happens on the task that took the connection, so a caller can run this loop on the
    /// reactor it serves.
    pub async fn serve(self: Arc<Self>, endpoint: Endpoint) {
        loop {
            // The cap is checked before the next connection is taken, so a full machine does
            // not hold a handshake outside `accept`'s own budget.
            while self.in_flight.load(Ordering::SeqCst) >= ACCEPT_IN_FLIGHT {
                pause(&self, TRUST_POLL).await;
            }
            let Some(incoming) = endpoint.accept().await else {
                return;
            };
            self.in_flight.fetch_add(1, Ordering::SeqCst);
            let this = Arc::clone(&self);
            let place = InFlight(Arc::clone(&self));
            self.runtime.spawn(Box::pin(async move {
                // The place is given back however the task ends, including an abort.
                let _place = place;
                this.accept(incoming).await;
            }));
        }
    }

    /// Keep the pair with `peer` connected until nothing can dial it again by itself.
    ///
    /// The manager owns recovery: a peer's runner runs this once and does not dial. A pair that
    /// stays up is never re-dialled: the keeper watches the connection in rounds of
    /// [`TRUST_POLL`], asking the record each round whether this machine still trusts the peer,
    /// and dials again in [`Self::connect`]'s order once the connection is gone. A pair that is
    /// down is dialled in episodes — the gaps grow, the episode is capped, and once it is used up
    /// the pair is dialled once a `RECOVERY_RECHECK` — so a peer that keeps refusing is dialled at
    /// a decreasing rate rather than at handshake rate, and the state is readable through
    /// [`Self::recovery`] the whole time.
    ///
    /// It returns when it reaches a stop, and says which: [`StopCause::NotTrusted`] when this
    /// machine does not trust the peer or cannot read the record that would say it does, or
    /// [`StopCause::Nowhere`] when there is no beacon and no remembered address.
    /// Everything else — a beacon that is down, a peer that is not registered, a path that does
    /// not work, a peer of another version, whose episode is spent at once — is a state that can
    /// pass, and the keeper waits for it to. [`Self::recovery`]
    /// keeps reporting the same reason after the keeper has returned, and a stop is not
    /// permanent while its cause is: [`Self::ensure`] re-opens it and dials once, and running
    /// the keeper again restores self-recovery — nothing inside the crate does that by itself,
    /// and a product restarts a peer's runner when its state says the person has since acted.
    /// Dropping the
    /// future ends the watching too, and nothing then dials the pair by itself: a pair waiting
    /// out a gap keeps its state and its count and reads [`Self::watched`] false. A keeper
    /// dropped mid-dial is settled by the next reader — the dial's connection is judged as the
    /// keeper would have judged it, which leaves a wait or a used-up episode behind when the
    /// dial produced one, and [`Recovery::Unwatched`] when it produced nothing to judge.
    ///
    /// A connection that carried anything — a QUIC datagram or stream frame either
    /// way, beyond the manager's own binding exchange and the layers' own rounds — and
    /// then died is a link failure: the next dial is due at once, however many
    /// times it happens and however long it lived, because that is recovery and not a
    /// loop. A connection that only exchanged its binding and then died carried
    /// nothing, because the exchange is the manager's handshake and not the pair's use:
    /// it runs before adoption, so its frames are inside the baseline the keeper measures
    /// from, and a connection that dies before anything else is judged as carrying nothing.
    /// A connection that outlives [`KEEPER_SETTLE`] without carrying
    /// anything is not a strike — the pair held it for longer than the window — but it is not a
    /// connection the pair used either: it is paced on the other axis, by the growing stall gap,
    /// unless this machine closed it itself, which is counted whatever the window says.
    ///
    /// Only a dial whose connection ends before the pair carried anything, inside
    /// [`KEEPER_SETTLE`] and for a reason other than a timeout — or one this machine closed
    /// itself, as the peer runner does when its runner ends, whatever the window says — is a
    /// strike. A timeout is the peer going quiet — a NAT
    /// mapping expiring, a laptop closing — so it is never a strike, which is what keeps a peer
    /// built with a shorter idle timeout than this machine's from turning an ordinary quiet drop
    /// into a refusal. It is paced rather than re-dialled at once: it is one of a run of
    /// connections the pair did not use, and the wait after each grows from one second to the slow
    /// re-check, so such a peer is not dialled at handshake rate either. A run of strikes is
    /// bounded by `RECOVERY_DIALS` like any other failed dial, so a peer that takes
    /// a connection and drops it is not re-dialled in a loop; a strike is counted even when another
    /// dialer has connected by then, because a dial that produced a connection which died at once
    /// is exactly the signature the bound is for. A dial that fails outright while the pair is
    /// connected is the other way round and is not counted: a pair that is connected has nothing to
    /// recover from.
    ///
    /// So the keeper paces the pair on two axes. The episode's own curve — a growing gap, then
    /// `RECOVERY_RECHECK` — bounds a peer that keeps producing connections the pair
    /// never uses; the stall curve bounds a peer that keeps going quiet. A connection the pair used
    /// ends the episode and the run of stalls with it, so ordinary churn adds up to neither.
    pub async fn keep_connected(&self, endpoint: &Endpoint, peer: &Fingerprint) -> StopCause {
        // For as long as this future lives the pair has a keeper, and a state that says a
        // dial is coming is one somebody will make. Dropping the future — a caller's task
        // cancelled — ends that, and the pair must stop claiming a retry. A caller asking
        // again is a person's answer to whatever stopped the keeper, so the episode starts
        // fresh here — but only for the pair's first keeper: a second one is not a new start
        // and must not hand a peer that keeps dropping a connection a second episode.
        let _kept = Kept::new(self, *peer, self.runtime.now());
        loop {
            // The keeper is what a peer's runner runs for every pair, so the bound on the
            // bookkeeping is swept here and not left to a caller of
            // [`Self::recovery`] or [`Self::ensure`]. The sweep is gated to one per
            // [`RECOVERY_SWEEP`], and this pair has a keeper, so its own entry is never released.
            self.release(self.runtime.now());
            // Read before the trust check, so a coordination payload that arrives while this
            // round runs is not missed: the wait below returns for a generation past this one,
            // and the round then asks the record again rather than dialling on the payload's
            // word. A withdrawn peer therefore causes no dial.
            let generation = self.coordination_generation(peer);
            // A pair whose trust is gone is not one to keep: close what is live and stop,
            // naming the trust rather than a lost path. The record is read from disk, so a
            // withdrawal written through another handle — or by the other process on this
            // root — stops the keeper too.
            let standing = self.standing(peer);
            match standing {
                RecordRead::Trusted(_) => {}
                RecordRead::Deferred { .. } => {
                    // A local read that failed this instant is not the peer's fault and not a
                    // decision: the pair keeps its place and its live connection — nothing is
                    // trusted on a file nobody could read, and nothing is torn down for it
                    // either — and the next round asks again. The deferral itself is already
                    // folded in; `standing` is the one place that does it.
                    self.deferral_pause(None).await;
                    continue;
                }
                RecordRead::Unreadable(error) => {
                    return self.refused(peer, unreadable(&error));
                }
                RecordRead::Refused(cause) => {
                    return self.refused(peer, cause);
                }
            }
            if let Some((connection, watch)) = self.judgeable(peer)
                && (!watch.judged.load(Ordering::SeqCst) || connection.close_reason().is_none())
            {
                self.watch(peer, &connection, &watch).await;
                continue;
            }
            if !self.somewhere_to_dial(peer)
                && self
                    .retry()
                    .get(peer)
                    .and_then(Watched::version_instead_of_nowhere)
                    .is_none()
            {
                // Nothing to dial and nothing that could tell this machine where the peer
                // is: configuration, not a network state that can pass. A pair whose last fact
                // is a build disagreement is not this — see
                // [`Watched::version_instead_of_nowhere`].
                self.transition(*peer, |state| state.stop(StopCause::Nowhere));
                return StopCause::Nowhere;
            }
            let (state, _) = self.ensure(endpoint, peer).await;
            match state {
                // A dial is running — this call's, or one another caller took — and the round
                // that notices an inbound connection, a withdrawal or a wake is what comes
                // next. Every arm of this loop waits, so no state can make it a hot loop.
                Recovery::Dialling { .. } | Recovery::Connected | Recovery::Unwatched => {
                    self.pause_or_punch(peer, generation, TRUST_POLL).await;
                }
                Recovery::Waiting { until, .. } | Recovery::Exhausted { until, .. } => {
                    // One timer, and it is the sooner of the policy's moment, the round that
                    // notices an inbound connection, a withdrawal or a wake, and a coordination
                    // payload that asks for a punch.
                    self.pause_or_punch(
                        peer,
                        generation,
                        until.saturating_duration_since(self.runtime.now()),
                    )
                    .await;
                }
                // A stop is answered here rather than dialled through. The keeper's own two
                // stops return from the branch that wrote them, so a stop that reaches here was
                // written by something else — another keeper for the same pair, or a service
                // path — and it is that writer's decision, not a reason to dial.
                Recovery::Stopped { cause } => return cause,
            }
        }
    }

    /// Close what is live for `peer` and stop the pair for a refusal the record answered.
    ///
    /// The cause travels to the peer in [`cause_text`]'s words — which file, and which fault,
    /// is this machine's business — and the stop keeps it for the caller.
    fn refused(&self, peer: &PeerId, cause: NotTrustedCause) -> StopCause {
        if let Some(live) = self.live(peer) {
            live.close(0u32.into(), cause_text(&cause));
        }
        let stop = StopCause::NotTrusted(cause);
        self.transition(*peer, |state| state.stop(stop.clone()));
        stop
    }

    /// Make one dial to `peer`, if the retry policy says one is due.
    ///
    /// This is how a service with something to deliver — a message waiting, an action a
    /// person asked for — dials without waiting for a keeper, and how the keeper dials. It
    /// is paced by the same policy: a call that finds the pair connected, already dialling
    /// or waiting out a gap makes no dial and answers the state, so a queue that asks once a
    /// second does not dial once a second and does not open a beacon session per poll. The
    /// dial itself is [`Self::connect`]'s, with no fresh address.
    ///
    /// The answer is the policy's own state after the call, and the failure this call has to
    /// report — `None` when the pair is up and `None` when nothing was due and nothing had to be
    /// decided, except that a stopped pair always answers its cause, whether this call wrote the
    /// stop or found it. A caller with something to report, like an action a person asked for,
    /// says why it could not reach the peer; one that only needs the connection reads the state.
    /// [`Self::recovery`] is the same answer with a live connection and with "no keeper" in front
    /// of it; this one is what a caller about to dial needs, because the policy's moment is what
    /// paces the next call.
    ///
    /// A pair that is up is answered [`Recovery::Connected`], and the one failure reported beside
    /// it is [`ConnectFailure::WrongPeer`]: a network failure is the answer to a dial and the pair
    /// being up is the answer to the pair, but an address that proved a key which is not the
    /// peer's is a security fact the pair's own connection says nothing about. This reports it as
    /// [`Self::connect_with`] does, so the two entry points cannot disagree about the same event.
    ///
    /// A record that refuses trust is a decision, so it stops the pair with the cause this read
    /// found: nothing would dial it again by itself while the file says that, and a keeper would
    /// stop it on its next round anyway. The answer and the readable state therefore name the
    /// same reason. It is not permanent: the next call re-reads the record once the stop's cause
    /// has been re-asked, re-opens the stop when a person has restored trust or an address has
    /// arrived, and dials — which is what makes a restoration the next call's answer. A fault
    /// this machine met this instant is the other way round: the pair is not stopped, the state
    /// keeps whatever reason it had, and the answer is that reason — the deferral itself when
    /// no dial has run — and the file is read again.
    ///
    /// Because a stop's cause is re-asked at most once a round, the crate's own queue waits a
    /// round after a refusal before asking again, and a poll every second does not become a
    /// record read every second. A pair whose next dial is not due is answered from the policy
    /// without asking the record at all, so a queue that calls this once a round costs one read
    /// per gap rather than one per round. The price is that a service path does not re-ask the
    /// record while it waits: a withdrawal is answered when the next dial is due, where a keeper
    /// notices within a round.
    pub async fn ensure(
        &self,
        endpoint: &Endpoint,
        peer: &Fingerprint,
    ) -> (Recovery, Option<ConnectFailure>) {
        let now = self.runtime.now();
        // A manager that is used keeps itself bounded, and asking is what keeps a pair: the stamp
        // comes first, so the walk below releases the pairs nothing has asked about and never the
        // one this call is asking about.
        self.touch(peer, now);
        self.release(now);
        if self.live(peer).is_some() {
            return (Recovery::Connected, None);
        }
        // A dial whose connection died before anybody judged it is settled first, so the
        // policy never answers "dialling" for a dial that is over.
        self.settle_stale(peer);
        // Nothing is due and nothing has to be decided: answer from the policy without asking
        // the record, which is what makes a queue's poll cost one read per gap rather than one
        // per round. A stop is the exception, because its cause can go with nothing dialling,
        // and it is re-asked at most once a round.
        if !self.take_due(peer, now) {
            return self.answer(peer, None);
        }
        // One read of the record answers both questions: whether this machine trusts the peer,
        // and — from the copy that read refreshed — whether there is now somewhere to dial. An
        // address another handle or the other process wrote is a real address, not a cached
        // one. The same answer is handed to the dial, so one dial costs one read.
        let standing = self.standing(peer);
        let reachable = self.somewhere_to_dial(peer);
        match &standing {
            RecordRead::Trusted(_) => {
                // A stop whose cause has gone is not a stop: a person restored trust, or an
                // address arrived for a pair that had nowhere to dial. The keeper returned
                // when it stopped, so this is the path that starts it over.
                self.transition(*peer, |state| {
                    state.trust_restored(now);
                    if reachable {
                        state.located(now);
                    }
                });
            }
            RecordRead::Deferred { .. } => {
                // `standing` already folded the deferral into the state, so nothing is written
                // here; the answer is the state's own reason, read with it so the two agree.
                return self.state_and_reason(peer);
            }
            RecordRead::Unreadable(error) => {
                // A refusal is a decision and not a network state that passes: nothing will dial
                // this pair by itself while the record says it, so the state is stopped with the
                // cause this read found — a keeper would stop it on its next round anyway — and
                // the answer and the readable state cannot name two reasons. The next call
                // re-opens it once a person has changed the record. Nothing is live here, so
                // `refused` has nothing to close.
                self.refused(peer, unreadable(error));
                return self.answer(peer, None);
            }
            RecordRead::Refused(cause) => {
                self.refused(peer, cause.clone());
                return self.answer(peer, None);
            }
        }
        // Beginning the dial and marking it in flight are one step under the one lock, and a
        // dial already in flight is never replaced, so two callers cannot both dial.
        let started = {
            let now = self.runtime.now();
            let mut retry = self.retry();
            let watched = retry
                .entry(*peer)
                .or_insert_with(|| Watched::unwatched(now));
            watched.touched = now;
            if watched.dialing.is_some() {
                None
            } else {
                watched.state.begin(now, self.recheck).map(|dial| {
                    let token = watched.token;
                    watched.token = watched.token.wrapping_add(1);
                    watched.dialing = Some(token);
                    watched.dial = dial;
                    token
                })
            }
        };
        let Some(token) = started else {
            return self.answer(peer, None);
        };
        // Dropped however the future ends, so a dial nobody finished is given back and the
        // next reader settles it. A dial that runs to its end gives the claim back with its
        // outcome, in [`Self::fold`].
        let dialing = Dialling {
            connections: self,
            peer: *peer,
            token,
        };
        let outcome = Box::pin(self.try_peer(endpoint, peer, None, Some(standing))).await;
        // A dial that lost the tie-break to a connection the pair already holds carried nothing
        // and is not a failure: the pair is connected.
        let Err(failure) = outcome else {
            self.fold(&dialing, |watched| watched.state.adopted());
            return self.answer(peer, None);
        };
        // Read before the recovery map is taken: the connection map is not held while the
        // recovery map is, so a reader of the state cannot wait behind a dial. `adopt` is the
        // one place that holds both, and it takes the connection map first; nothing takes them
        // in the other order, which is what keeps the pair of them from deadlocking. A
        // connection that arrives in the instant between this read and the fold is not lost —
        // its own adoption is what the pair holds — only this dial's count is spent.
        let connected = self.live(peer).is_some();
        let now = self.runtime.now();
        self.fold(&dialing, |watched| {
            if connected {
                // The pair came up while this dial was being judged: nothing is counted
                // against it.
                watched.state.adopted();
            } else if matches!(failure, ConnectFailure::Nowhere { .. }) {
                // Nowhere to dial is configuration, not a network state: it is the one stop a
                // service path makes, and an address or a beacon re-opens it. A stop already
                // on file is not replaced by it — a keeper that read the record knows more
                // than this dial does, and the answer follows the state.
                if let Some(version) = watched.version_instead_of_nowhere() {
                    // The pair is down for a build disagreement — an address or a connection that
                    // answered with another build — and that is not configuration: the dial is
                    // counted like any other that produced nothing, so the pair waits a pace
                    // instead of reading as due now, and the version fact stays.
                    watched.failed(now, version, self.recheck);
                } else if !matches!(watched.state, Recovery::Stopped { .. }) {
                    watched.state.stop(StopCause::Nowhere);
                }
            } else if matches!(failure, ConnectFailure::Carried) {
                // The beacon already carries this pair: a status, not a failed dial. The dial is
                // given back and nothing is recorded as the pair's last failure — see
                // [`Recovery::already_carried`].
                watched.already_carried(now);
            } else if !matches!(failure, ConnectFailure::Version { .. }) {
                // A version refusal already spent the episode where the number was read; there is
                // nothing left for this fold to count.
                watched.failed(now, failure.clone(), self.recheck);
            }
        });
        // Nowhere is a stop only when it is configuration. A pair down for a build disagreement is
        // not this stop, and the state is what the caller reads.
        if matches!(failure, ConnectFailure::Nowhere { .. }) {
            return self.state_and_reason(peer);
        }
        self.answer(peer, Some(failure))
    }

    /// Wait for the pair's live connection, waking the keeper to dial once, bounded by `deadline`.
    ///
    /// This is the one wait an action's or a listing's request makes for a pair; a message offer
    /// has its own, because it is enqueued and drained by the queue rather than asked once. It
    /// wakes the keeper once so a pair that is down is dialled, then waits out the policy's own
    /// pace — a wait its own moment rather than a poll, so a pair that is down costs the policy's
    /// pace and not a request a second — and answers the connection once it is live: the binding
    /// exchange runs before adoption, so a handle here has already finished it.
    ///
    /// A dial that returns with a reason other than a deferral is answered at once rather than
    /// waited out: waiting for a dial nothing will make is not a better answer than the reason
    /// the manager already has. The budget is the caller's total; a connection that never
    /// becomes ready within it is [`Unreached::Unprepared`], and nothing is held.
    ///
    /// The deferral guard is the one branch no case stages: it needs a record to fail between a
    /// layer's own read and the manager's, inside one poll — which the rig cannot arrange, and no
    /// operator procedure reproduces either. It is here for the second writer on the root that
    /// can do it; the reason a wait that ends without a dial then reports is the state's own,
    /// read by [`Connections::state_and_reason`].
    pub(crate) async fn reach(
        &self,
        endpoint: &Endpoint,
        peer: &PeerId,
        deadline: Instant,
    ) -> Result<Traffic, Unreached> {
        let runtime = self.runtime.as_ref();
        let left = deadline.saturating_duration_since(runtime.now());
        let mut asked = false;
        let traffic = timeout(runtime, left, async {
            loop {
                let Some(traffic) = self.traffic(peer) else {
                    if !asked {
                        self.wake(peer);
                        asked = true;
                    }
                    let (state, failed) = self.ensure(endpoint, peer).await;
                    if let Some(failure) = failed
                        && !matches!(failure, ConnectFailure::Deferred { .. })
                    {
                        return Err(Unreached::Named(failure));
                    }
                    match state {
                        Recovery::Waiting { until, .. } | Recovery::Exhausted { until, .. } => {
                            sleep(runtime, until.saturating_duration_since(runtime.now())).await;
                        }
                        _ => sleep(runtime, REQUEST_POLL).await,
                    }
                    continue;
                };
                if !self.is_live(peer, &traffic) {
                    sleep(runtime, REQUEST_POLL).await;
                    continue;
                }
                return Ok(traffic);
            }
        })
        .await;
        let Some(result) = traffic else {
            let (_, named) = self.state_and_reason(peer);
            return Err(match named {
                Some(failure) => Unreached::Named(failure),
                None => Unreached::Unprepared,
            });
        };
        result
    }

    /// Give a dial's claim back and fold its outcome into the policy, under one lock.
    ///
    /// One step, because a reader that found the state still [`Recovery::Dialling`] with the
    /// claim gone would settle this call's dial as an abandoned one and lose the episode it
    /// counted. The claim is this dial's own, so a dial that began after it cannot have its
    /// own claim cleared here.
    fn fold(&self, dialing: &Dialling<'_>, change: impl FnOnce(&mut Watched)) {
        let now = self.runtime.now();
        let mut retry = self.retry();
        let watched = retry
            .entry(dialing.peer)
            .or_insert_with(|| Watched::unwatched(now));
        if watched.dialing == Some(dialing.token) {
            watched.dialing = None;
        }
        watched.touched = now;
        change(watched);
    }

    /// The answer one call to the manager gives: the policy's state, and the failure this call
    /// has to report — `None` when it has none, or when a connection arrived while the record was
    /// being read or the dial was running, except a wrong key, which outlives the connection that
    /// arrived beside it.
    ///
    /// A stop always names its cause, whether this call wrote it or found it: a caller that
    /// asked for one delivery is owed the reason, and the conversion from a cause to a failure
    /// lives in the policy rather than in the layers above it.
    ///
    /// Nothing else is derived here. A call that only read the policy — a queue polling while
    /// the pair waits out a gap — has met nothing and is answered nothing, rather than the
    /// failure that earned the gap; a call that met something passes it, and a stop on file
    /// still wins over it.
    ///
    /// [`Self::ensure`] has two arms that do not come through here: its deferral arm answers
    /// [`Self::state_and_reason`], because the deferral is already in the state and the answer is
    /// the state's own reason rather than a failure passed in; and a pair that already has a live
    /// connection is answered [`Recovery::Connected`] with no failure before the record is read.
    fn answer(
        &self,
        peer: &PeerId,
        met: Option<ConnectFailure>,
    ) -> (Recovery, Option<ConnectFailure>) {
        if self.live(peer).is_some() {
            // The pair is up, so a network failure is not reported: it is the answer to a dial,
            // and the pair being up is the answer to the pair. A wrong key is not a network
            // failure — it is a security fact about an address, which the pair being up says
            // nothing about — so it is reported beside the connected state.
            let security =
                met.filter(|failure| matches!(failure, ConnectFailure::WrongPeer { .. }));
            return (Recovery::Connected, security);
        }
        let state = self.policy(peer);
        // A stop is the standing answer whatever this call met on the way: a transient record
        // fault does not replace the cause the pair stopped for, and a cause whose detail has
        // moved on is still the stop the caller has to see.
        let failure = match &state {
            Recovery::Stopped { cause } => Some(cause.clone().failure(*peer)),
            _ => met,
        };
        (state, failure)
    }

    /// The pair's state, and the reason that state names for being down — `None` when it names
    /// none: a dial in flight, or a pair already connected.
    ///
    /// The state a product reads is the truth, so a caller holding a deferrable fault answers this
    /// reason rather than the fault: a pair whose last dial met a network failure keeps that
    /// reason, and a deferral never stands in for it. A caller with nothing in hand — an ask whose
    /// budget is spent — reads the same reason. The state comes back with it so a caller that
    /// shows both reads it once and the two cannot disagree.
    pub(crate) fn state_and_reason(&self, peer: &PeerId) -> (Recovery, Option<ConnectFailure>) {
        let state = self.recovery(peer);
        let answer = state.down(*peer);
        (state, answer)
    }

    /// Wait out a deferrable fault: one keeper round, which is the gap the policy named for the
    /// next dial, and never past `deadline` when the caller has one, so a fault costs the person's
    /// one budget no more than the rounds it took.
    ///
    /// The one way this crate waits for a record it could not read.
    pub(crate) async fn deferral_pause(&self, deadline: Option<Instant>) {
        let round = deadline.map_or(TRUST_POLL, |deadline| {
            deadline.saturating_duration_since(self.runtime.now())
        });
        pause(self, round).await;
    }

    /// Watch one connection for a round: judge the peer's life and — for a connection the
    /// pair has not yet judged — the settle window.
    ///
    /// Trust is not judged here: the keeper asks the record at the top of every round, and
    /// this watches one connection between those reads.
    ///
    /// The round is [`TRUST_POLL`], cut short by the end of [`KEEPER_SETTLE`] so a fresh
    /// connection is judged by the moment the window closes rather than up to a round after
    /// it. A connection that has already been judged is watched for its close only: its
    /// loss is a link failure and not a strike.
    ///
    /// A connection that closed before this round still reaches here, because the manager
    /// keeps the entry of the last connection it adopted: a dial whose connection died
    /// before the keeper looked is judged like any other, which is what bounds a peer that
    /// accepts and drops.
    async fn watch(&self, peer: &PeerId, connection: &Connection, watch: &Watch) {
        let now = self.runtime.now();
        let judged = watch.judged.load(Ordering::SeqCst);
        let settle = if judged {
            Duration::ZERO
        } else {
            Self::settle_left(watch, now)
        };
        // A peer that has not answered for the whole bound is gone, and this machine's own
        // pings are what would have made it answer; see [`Self::vanish_bound`].
        if self.vanished(watch, now) {
            connection.close(0u32.into(), VANISHED_CAUSE.as_bytes());
            if !watch.judged.swap(true, Ordering::SeqCst) {
                let now = self.runtime.now();
                // The silence is the same fact as a timeout, and it is judged the same way: a
                // connection the pair used is ordinary churn and the next dial is due at once,
                // while one it never used is paced on the stall axis, so a pair that keeps going
                // quiet is not re-dialled at once for ever.
                if carried(connection, watch) {
                    self.adjust(*peer, now, |watched| watched.used(now));
                } else {
                    let failure = end_failure(*peer, connection, watch, VANISHED_CAUSE.to_owned());
                    self.adjust(*peer, now, |watched| {
                        watched.stall(now, failure, self.recheck);
                    });
                }
            }
            return;
        }
        if let Some(error) = connection.close_reason() {
            self.judge(peer, connection, watch, &error, settle);
            return;
        }
        let round = if settle.is_zero() {
            TRUST_POLL
        } else {
            settle.min(TRUST_POLL)
        };
        let Some(error) = timeout(&*self.runtime, round, connection.closed()).await else {
            // Still open, and nothing to judge yet: a connection that outlives the settle window
            // is left unjudged rather than settled, so the loss that ends it is judged by what it
            // carried — a pair that held a connection it never used is paced on the stall axis
            // when it goes, not re-dialled at once.
            return;
        };
        self.judge(peer, connection, watch, &error, settle);
    }

    /// Fold one connection's death into the pair's recovery.
    ///
    /// A connection the pair got use of is ordinary churn: the next dial is due at once. A
    /// connection that ended before carrying anything, inside the settle window and for a reason
    /// other than a timeout, is a strike — one dial of the episode like any other, so a peer that
    /// accepts and drops is bounded — and so is one this machine closed itself, whatever the
    /// window says: our own act is never the peer's silence. A connection that ended before
    /// carrying anything either by a timeout or after the settle window is a stall: the peer's
    /// silence rather than a dial that produced nothing, paced by the growing stall gap and never
    /// counted against the episode.
    fn judge(
        &self,
        peer: &PeerId,
        connection: &Connection,
        watch: &Watch,
        error: &ConnectionError,
        settle: Duration,
    ) {
        // Whoever judges first writes the outcome. A second caller — the keeper's round and
        // a reader settling the same dial — must not overwrite it: settling twice would
        // reset the episode the first judgement counted.
        if watch.judged.swap(true, Ordering::SeqCst) {
            return;
        }
        let now = self.runtime.now();
        let failure = || end_failure(*peer, connection, watch, close_cause(error));
        if carried(connection, watch) {
            // A tunnelled connection the beacon ended is worth naming even though the pair used
            // it: the next dial is due at once either way, and a product shows why the pair
            // dropped — the byte limit reached, or the beacon gone.
            let named = match watch.route {
                Route::Beacon => watch.end(),
                Route::Direct => None,
            };
            self.adjust(*peer, now, |watched| match named {
                Some(cause) => {
                    watched.dropped(now, ConnectFailure::TunnelEnded { peer: *peer, cause });
                }
                None => watched.used(now),
            });
        } else if matches!(error, ConnectionError::LocallyClosed)
            || (!settle.is_zero() && !matches!(error, ConnectionError::TimedOut))
        {
            // Counted even when the pair holds another connection by now: a dial that produced
            // a connection which died at once is the accept-and-drop signature, and a second
            // dialer that happened to win the race does not make it a pair that works. A dial
            // that fails outright is the other way round — see [`Self::ensure`] — because a
            // pair that is connected has nothing to recover from.
            //
            // A connection this machine closed is here for the same reason: closing one is a
            // reconnection, and [`Self::disconnect`] promises that a connection closed before it
            // carried anything is one dial of the pair's recovery. The peer runner's own act is
            // never read as the peer's silence, so it is counted whatever the window says —
            // unlike the close this manager makes for silence, which never reaches this arm.
            self.adjust(*peer, now, |watched| {
                watched.failed(now, failure(), self.recheck);
            });
        } else {
            self.adjust(*peer, now, |watched| {
                watched.stall(now, failure(), self.recheck);
            });
        }
    }

    /// How much of [`KEEPER_SETTLE`] is left for a connection adopted at `watch.adopted`.
    fn settle_left(watch: &Watch, now: Instant) -> Duration {
        KEEPER_SETTLE.saturating_sub(now.saturating_duration_since(watch.adopted))
    }

    /// Judge `connection` if it has closed and nobody has judged it yet.
    ///
    /// A connection that died before the keeper looked must not escape the settle window: the
    /// window is measured from its adoption to the moment somebody looks, so a connection that
    /// died inside it and is judged later is settled rather than counted. A keeper looks at
    /// least every [`TRUST_POLL`], which is shorter than the window, so a connection it dialled
    /// is judged inside it; a caller with no keeper has no episode to count, and a connection
    /// it dialled is not a dial the policy made. A connection this machine dropped itself —
    /// losing a tie-break, a withdrawal — is not judged here: that is not a dial that failed.
    fn judge_dead(&self, peer: &PeerId, connection: &Connection, watch: &Watch) {
        if watch.judged.load(Ordering::SeqCst) {
            return;
        }
        let Some(error) = connection.close_reason() else {
            return;
        };
        let now = self.runtime.now();
        let settle = Self::settle_left(watch, now);
        self.judge(peer, connection, watch, &error, settle);
    }

    /// Fold a dial whose caller went away before anybody judged it into the policy.
    ///
    /// The keeper judges a connection when it watches it, but a caller that dials without a
    /// keeper — a service, an action, a keeper whose own task was cancelled — has nobody to do
    /// that, and a dial nobody finished must not leave the pair reading "dialling" for ever. So
    /// the next reader settles it: the dead connection is judged as the keeper would have judged
    /// it, which may leave a wait or a used-up episode behind because that is what the dial
    /// produced, and a state the judgement did not move is given back as the policy's next wait
    /// when a keeper will act on it and as [`Recovery::Unwatched`] when none will, because a
    /// pair nothing watches must not promise a retry.
    fn settle_stale(&self, peer: &PeerId) {
        // The recovery map is read and released before the connection map is taken: `adopt`
        // holds the connection map while it takes the recovery one, and taking them in the
        // other order here would deadlock the pair.
        let keeper = {
            let retry = self.retry();
            match retry.get(peer) {
                Some(watched)
                    if watched.dialing.is_none()
                        && matches!(watched.state, Recovery::Dialling { .. }) =>
                {
                    watched.keepers > 0
                }
                _ => return,
            }
        };
        // One look at the connection map: a live connection means the dial is not over, and a
        // closed one is what the dial left behind.
        let dead = {
            let pairs = self.pairs();
            match pairs.get(peer) {
                None => None,
                Some(live) => match live.connection.close_reason() {
                    None => return,
                    Some(_) => Some((live.connection.clone(), Arc::clone(&live.watch))),
                },
            }
        };
        if let Some((connection, watch)) = dead {
            self.judge_dead(peer, &connection, &watch);
        }
        // Whether or not there was a connection to judge — it may have been judged already —
        // the state must stop claiming a dial. A state the judgement already moved is left
        // alone: a connection that died after its dial is a strike the policy counted, not an
        // abandoned dial.
        let now = self.runtime.now();
        let mut retry = self.retry();
        if let Some(watched) = retry.get_mut(peer)
            && watched.dialing.is_none()
            && matches!(watched.state, Recovery::Dialling { .. })
        {
            watched.touched = now;
            if keeper {
                watched.state.settled(now);
            } else {
                watched.state = Recovery::Unwatched;
            }
        }
    }

    /// Fold one change into `peer`'s recovery bookkeeping, recording an entry for a pair that has
    /// none and counting the pair as asked about.
    ///
    /// Every transition a judged connection causes goes through [`Watched`], so a change cannot
    /// move the episode and leave the run of stalls behind, and the stamp is what keeps a manager
    /// that is used from growing with every peer it ever dialled.
    fn adjust(&self, peer: PeerId, now: Instant, change: impl FnOnce(&mut Watched)) {
        let mut retry = self.retry();
        let watched = retry.entry(peer).or_insert_with(|| Watched::unwatched(now));
        watched.touched = now;
        change(watched);
    }

    /// Drop the bookkeeping a pair that nothing has asked about for [`RECOVERY_FORGET`] leaves
    /// behind.
    ///
    /// Two maps grow with every peer this manager ever dialled: the connection it last adopted and
    /// the state of its recovery. Neither is needed once the pair is over and nobody is asking —
    /// the record is durable, the policy is not, and a peer that comes back is a peer that was
    /// gone, whose next episode is a fresh one. What is kept is what is still live or still being
    /// acted on: an open connection, a pair with a keeper running or a dial in flight.
    ///
    /// The recovery entry goes once the pair has not been asked about for [`RECOVERY_FORGET`], a
    /// stop included: a decision a product may still be showing is one it is asking about, and one
    /// nobody has asked about for ten minutes is re-derived by the next [`Self::ensure`] — a stop
    /// from the record, and anything else from the first dial of a fresh episode. A call that asks
    /// about a pair stamps it before this walks, so the pair being asked about is never the one
    /// released.
    ///
    /// A closed connection is aged from the moment it was adopted, which is the only moment
    /// recorded for it: one the pair held for longer than the window is dropped when it dies,
    /// without its loss being judged. That skips a strike or a stall and so leaves the pair more
    /// eager, never less, and it is what keeps the map bounded without a clock of its own for every
    /// dead connection. [`Self::recovery`] and [`Self::watched`] answer [`Recovery::Unwatched`] for
    /// a pair with no bookkeeping, which is what a released pair is. The maps are therefore bounded
    /// by the pairs asked about in the last ten minutes, and not by every peer the process has ever
    /// dialled.
    ///
    /// The walk is one per [`RECOVERY_SWEEP`] however often this is called, because showing every
    /// pair's state asks about each of them. It runs from every call that asks about a pair —
    /// [`Self::recovery`], [`Self::watched`], [`Self::ensure`] and the keeper's own round — so a
    /// machine that runs only the seam's peer runners still has a bound.
    ///
    /// The connection map is taken first and released before the recovery map is taken, which is
    /// [`Self::adopt`]'s order: nothing holds the recovery map while it takes the connection one,
    /// so the other order would deadlock the pair.
    fn release(&self, now: Instant) {
        {
            let mut swept = self.swept.lock().expect("the sweep moment is not poisoned");
            if let Some(at) = *swept
                && now.saturating_duration_since(at) < RECOVERY_SWEEP
            {
                return;
            }
            *swept = Some(now);
        }
        {
            let mut pairs = self.pairs();
            pairs.retain(|_, live| {
                live.connection.close_reason().is_none()
                    || now.saturating_duration_since(live.watch.adopted) <= RECOVERY_FORGET
            });
        }
        let mut retry = self.retry();
        retry.retain(|_, watched| {
            watched.keepers > 0
                || watched.dialing.is_some()
                || now.saturating_duration_since(watched.touched) <= RECOVERY_FORGET
        });
    }

    /// Count `peer` as asked about, so a pair with a live runner keeps its episode.
    fn touch(&self, peer: &PeerId, now: Instant) {
        if let Some(watched) = self.retry().get_mut(peer) {
            watched.touched = now;
        }
    }

    /// Fold one change into `peer`'s recovery state alone; [`Self::adjust`] is the one that can
    /// move both pacing axes.
    fn transition(&self, peer: PeerId, change: impl FnOnce(&mut Recovery)) {
        self.adjust(peer, self.runtime.now(), |watched| {
            change(&mut watched.state);
        });
    }

    /// The addresses the record remembers for `peer`, newest first, and empty when it remembers
    /// none.
    ///
    /// A dial tries all of them at once, so the order is the order they are reported in rather
    /// than a schedule; see [`crate::peer::RecordStore::record_address`] for what may be written
    /// and how the list is kept. An address that proved another machine's key, or that answered
    /// with another build, is not in it: the record drops those where it reads its two lists, so a
    /// pair whose only addresses were disproved is a pair with nowhere to dial.
    fn remembered(&self, peer: &PeerId) -> Vec<SocketAddr> {
        self.store
            .get(peer)
            .map(|record| record.addresses().to_vec())
            .unwrap_or_default()
    }

    /// Whether this machine has anywhere to dial `peer`: a configured beacon — which can look the
    /// peer up, carry a punch to it, and carry the pair's connection when no direct address works —
    /// or an address the record remembers. One predicate, because the keeper's check before a dial
    /// and [`Self::ensure`]'s answer for a stopped pair must not disagree about the one stop a
    /// service path writes.
    fn somewhere_to_dial(&self, peer: &PeerId) -> bool {
        self.beacon().is_some() || !self.remembered(peer).is_empty()
    }

    /// The beacon this machine can reach, if it has one: the manager's own handle, or the one
    /// its presence speaks to.
    ///
    /// A manager given a presence was given a beacon with it — the presence is one machine's
    /// registration on one — so a manager built without a beacon of its own still has one to ask,
    /// and [`Self::somewhere_to_dial`] must not call that machine's pair unreachable.
    fn beacon(&self) -> Option<&Beacon> {
        self.beacon
            .as_ref()
            .or_else(|| self.presence.as_ref().map(|presence| presence.beacon()))
    }

    /// The generation of the last coordination payload from `peer`, and zero when none arrived.
    ///
    /// The keeper reads this before its trust check and hands it to the wait: a payload that
    /// arrives during the round carries a later generation, so the wait returns at once instead
    /// of sleeping through it.
    fn coordination_generation(&self, peer: &PeerId) -> u64 {
        self.presence
            .as_ref()
            .and_then(|presence| presence.candidates(peer))
            .map_or(0, |(_, generation)| generation)
    }

    /// A coordination payload from `peer` asks for a punch: make the pair's next dial due,
    /// keeping the episode. At most once per `PUNCH_REARM`; never starts a dial of its own.
    ///
    /// Both waits are moved, the one mid-episode and the one of an episode that is used up. Two
    /// machines behind NAT that have both spent their episodes are exactly the pair a punch is
    /// for, and refusing the used-up one would leave them falling back to two independent
    /// once-a-minute dials that never coincide. The episode's count is not reset, so the payload
    /// cannot buy a fresh run of dials; `PUNCH_REARM` is the only bound, and it is what stops a
    /// peer making this machine dial whenever it likes.
    ///
    /// A connected or stopped pair and one with no episode behind it are left alone: the first
    /// needs nothing, the second is a decision a payload does not overrule, and the third has
    /// nothing for a dial to belong to. A live episode whose dial is in flight is left alone too,
    /// because it is already doing what the payload asks. A pair that reads as dialling and is
    /// still moved is one whose state is a wait with a claim held: a used-up episode's re-check,
    /// which stays used up while its dial runs, and a wait a keeper's restart or a judgement of
    /// another connection left behind — the payload moves any wait, and
    /// [`Watched::report`] is what turns a wait with a claim into `Dialling`. Whether a keeper
    /// is running is not part of the question: the wait belongs to the pair, and a pair hurried
    /// while nobody watches is one the next `ensure` or keeper dials at once.
    ///
    /// Every honoured payload stamps, whether or not it moves a wait: the interval is what bounds
    /// how often a payload can move a wait. A payload inside it is answered before the record is
    /// read, so it costs neither a read nor a move; that check is first, and nothing else is
    /// bounded by the interval. A payload reaches this method only when the presence handed this
    /// machine a candidate list from that peer, so it comes from a paired machine; one whose trust
    /// has been withdrawn since is refused after the trust read below, and still costs that one
    /// read. The keeper's own read at the top of its round is
    /// the second line, so a peer this machine does not trust cannot turn a payload into a dial
    /// even if this check were missed. A payload also ends the keeper's wait, whose next round
    /// reads the record before it dials — its ordinary business, and the price of never dialling on
    /// a payload's word. The dial pacing is what the interval is for.
    fn rearm(&self, peer: &PeerId) {
        let now = self.runtime.now();
        if self
            .retry()
            .get(peer)
            .and_then(|watched| watched.rearmed)
            .is_some_and(|rearmed| now.saturating_duration_since(rearmed) < PUNCH_REARM)
        {
            return;
        }
        // A payload from a machine this one does not trust is not honoured at all: it can cause
        // no dial and no re-arm, so the record is read before the state is touched. The keeper
        // reads it again on its next round; this is the read that makes the rule true for the
        // instant the payload arrives.
        if !matches!(self.standing(peer), RecordRead::Trusted(_)) {
            return;
        }
        // A dial nobody finished is settled first: the state a payload re-arms must not be one
        // that only still reads "dialling" because its caller went away.
        self.settle_stale(peer);
        let mut retry = self.retry();
        let watched = retry
            .entry(*peer)
            .or_insert_with(|| Watched::unwatched(now));
        watched.touched = now;
        watched.rearmed = Some(now);
        if matches!(
            watched.state,
            Recovery::Waiting { .. } | Recovery::Exhausted { .. }
        ) {
            watched.state.hurry(now);
        }
    }

    /// Wait one round, or until a coordination payload from `peer` arrives, whichever is first.
    ///
    /// A payload is a request to punch, so the round ends early and [`Self::rearm`] makes the
    /// pair's next dial due; the loop then asks the record and the policy again, which is what
    /// makes a withdrawn peer cause no dial. The wait is the same timer either way: a payload
    /// that never comes costs the round, and a dropped keeper ends both halves.
    async fn pause_or_punch(&self, peer: &PeerId, generation: u64, for_at_most: Duration) {
        let Some(presence) = &self.presence else {
            pause(self, for_at_most).await;
            return;
        };
        let fresh = presence.wait_for_candidates(peer, generation, for_at_most);
        if let traverse::Either::Second(Some(_)) =
            traverse::race2(pause(self, for_at_most), fresh).await
        {
            self.rearm(peer);
        }
    }

    /// The record that vouches for `peer`, waiting out a fault of the moment until `reading`.
    ///
    /// The one record read a request makes before it asks, shared by an action and a listing so
    /// the two cannot answer the same fault differently: a record this build cannot read comes
    /// back typed, so each layer words it in its own vocabulary; a record that does not vouch for
    /// the pair is the pair's refusal; and a fault that outlasts the read's own window is the
    /// pair's state, or the deferral when nothing better is known.
    pub(crate) async fn vouched(
        &self,
        peer: &PeerId,
        reading: Instant,
    ) -> Result<PeerRecord, Unvouched> {
        loop {
            match self.standing(peer) {
                RecordRead::Trusted(record) => return Ok(record),
                RecordRead::Unreadable(error) => return Err(Unvouched::Unreadable(error)),
                RecordRead::Refused(cause) => {
                    return Err(Unvouched::Refused(crate::peer::refusal::from_not_trusted(
                        cause,
                    )));
                }
                RecordRead::Deferred { detail } => {
                    let failure = ConnectFailure::Deferred {
                        peer: *peer,
                        detail,
                    };
                    if self.runtime.now() >= reading {
                        // The state is the truth, and the answer is derived from it, so a pair
                        // whose last dial met something else keeps that reason.
                        let (_, named) = self.state_and_reason(peer);
                        return Err(Unvouched::Refused(crate::peer::refusal::from_connect(
                            named.unwrap_or(failure),
                        )));
                    }
                    self.deferral_pause(Some(reading)).await;
                }
            }
        }
    }

    /// What one read of `peer`'s record means for this machine's trust, from the record on disk.
    ///
    /// The one place the crate decides what a record read means: a dial, an accepted connection,
    /// a keeper's round, the action layer and the tools layer all ask here, so they cannot
    /// disagree about it. It costs one small read. A fault that may pass is folded into the pair's
    /// state once, here, so the answer and the readable state cannot disagree.
    ///
    /// A record this build must not trust — insecure, malformed, or too large — is answered with
    /// the read's own refusal: the manager fails closed, the cause points a person at the record
    /// rather than at a pairing that was never made, and the pair's recovery stops.
    ///
    /// A fault that may pass is the other answer. A read the operating system refused this
    /// instant still trusts nothing — nothing is trusted on a file nobody could read — but it is
    /// this machine's fault and not the peer's, so it is deferred rather than counted, and a live
    /// connection stays up.
    pub(crate) fn standing(&self, peer: &PeerId) -> RecordRead {
        let limits = self.store.limits();
        let record = match self.store.reread(peer) {
            Ok(record) => record,
            Err(error) if error.deferrable() => {
                let detail = error.to_string();
                let now = self.runtime.now();
                let failure = ConnectFailure::Deferred {
                    peer: *peer,
                    detail: detail.clone(),
                };
                self.transition(*peer, |state| state.deferred(now, failure));
                return RecordRead::Deferred { detail };
            }
            Err(error) => return RecordRead::Unreadable(error),
        };
        let Some(record) = record else {
            return RecordRead::Refused(NotTrustedCause::NoRecord);
        };
        // One predicate decides whether the record is trust and, when it is not, which of the
        // three reasons it is: a fourth reason becomes a compile error here rather than falling
        // into "no record".
        match record.untrusted(&limits) {
            None => RecordRead::Trusted(record),
            Some(Untrusted::Withdrawn(_)) => RecordRead::Refused(NotTrustedCause::Withdrawn),
            Some(Untrusted::Closed(_)) => RecordRead::Refused(NotTrustedCause::Closed),
            Some(Untrusted::NotPaired(_)) => RecordRead::Refused(NotTrustedCause::NoRecord),
        }
    }

    /// Remember the address a completed handshake proved.
    ///
    /// The rule for what may be written is [`crate::peer::PeerRecord::addresses`]'s: the
    /// source address of an accepted connection, or the address a dial completed at. Both are
    /// authenticated data — the peer answered there with the key this machine trusts — and
    /// neither a hint nor a candidate nor the beacon's observation is, which is why nothing else
    /// calls this.
    ///
    /// Best effort on purpose: the address is a hint that saves a beacon trip, not identity — the
    /// key is checked on every handshake — so a record that cannot be written is a hint lost, not
    /// a connection refused. The write, and the task it runs on, are the module's "Accepting"
    /// note; a dial's write runs on the caller's task, which is already off the accept loop.
    /// [`Self::forget_wrong_keys`] and [`Self::adopt_all`] are the other direction: an address the
    /// record remembers and which answers with another machine's key or another build is dropped.
    fn note_address(&self, peer: &PeerId, address: SocketAddr) {
        let _ = self.store.record_address(peer, address, self.moment.now());
    }

    /// Stop remembering every address this dial tried that answered with a key which is not the
    /// peer's.
    ///
    /// [`ConnectFailure::WrongPeer`] states the rule and what a failed write costs, and
    /// [`RecordStore::forget_address`] what dropping one does to the pair; this is where the
    /// addresses that earned it are dropped, each with the moment this dial met the wrong key. The
    /// error is discarded here: the address is a hint that saves a beacon trip, so a write that
    /// cannot land is not the caller's news.
    fn forget_wrong_keys(&self, peer: &PeerId, tried: &[(SocketAddr, AddressError)]) {
        let now = self.moment.now();
        for (address, error) in tried {
            if matches!(error, AddressError::WrongPeer { .. }) {
                let _ = self.store.forget_address(peer, *address, now);
            }
        }
    }

    /// Start the manager's liveness reader, once per manager, and only when this machine has a
    /// keep-alive: without one nothing this machine sends would make a silent peer answer, so
    /// the reading is never asked for.
    ///
    /// Started on the first adoption rather than in [`Self::new`], so a manager that never gets a
    /// connection never runs a reader with nothing to sample. The reader holds the connection
    /// map weakly, so it ends when the manager is dropped — the moment nothing can ask it again.
    /// Every pass is stamped in [`Self::reader_heard`]'s record, including a pass with no
    /// connections, because a running reader is what makes the bound a reading rather than a
    /// promise.
    fn start_liveness(&self) {
        if self.keep_alive.is_none() {
            return;
        }
        {
            let mut reader = self
                .reader
                .lock()
                .expect("the reader state is not poisoned");
            if reader.started {
                return;
            }
            reader.started = true;
        }
        let pairs = Arc::downgrade(&self.pairs);
        let reader = Arc::clone(&self.reader);
        let runtime = Arc::clone(&self.runtime);
        let polled = Arc::clone(&runtime);
        runtime.spawn(Box::pin(async move {
            loop {
                sleep(&*polled, LIVENESS_POLL).await;
                let Some(pairs) = pairs.upgrade() else {
                    return;
                };
                let now = polled.now();
                // The map is held only to take a copy: sampling happens outside it, so a
                // second of reading never stands between a caller and `live` or `traffic`.
                let sampling: Vec<(Connection, Arc<Watch>)> = {
                    let pairs = pairs.lock().expect("the connection map is not poisoned");
                    pairs
                        .values()
                        .map(|live| (live.connection.clone(), Arc::clone(&live.watch)))
                        .collect()
                };
                for (connection, watch) in sampling {
                    watch
                        .life
                        .lock()
                        .expect("the life count is not poisoned")
                        .sample(&connection, now);
                }
                reader
                    .lock()
                    .expect("the reader state is not poisoned")
                    .pass = Some(now);
            }
        }));
    }

    /// This machine's own decision about the pair, as the exchange carries it: a fact when the
    /// record names a binding, and nothing otherwise.
    ///
    /// The fact is read from the store this manager holds, which the reach that dialled or
    /// accepted the connection has just re-read from disk: a binding written before the
    /// connection is what travels, and a machine whose record names no binding sends nothing.
    fn local_fact(&self, peer: &PeerId) -> Option<Fact> {
        self.store
            .get(peer)
            .and_then(|record| record.binding().map(|binding| binding.fact().clone()))
    }

    /// Keep the peer's fact as its claim, and issue the default for a pair a person already made.
    ///
    /// The other side's fact arrives once per connection, so this is the one attempt: a claim
    /// that cannot be written is one the next connection brings again. It is the only thing that
    /// names the pair on a machine with no binding, so the default for that pair is issued here
    /// too, once the claim is on file.
    fn claim(&self, peer: &PeerId, fact: &[u8]) {
        let _ = self.store.record_claim(peer, fact);
        // A pair a person already made works as soon as the other side's fact arrives: the
        // default is issued for the pair the claim names, so the product has no second call to
        // forget.
        let rights = self
            .rights
            .lock()
            .expect("the rights slot is not poisoned")
            .clone();
        if let Some(rights) = rights
            && let Ok(Some(record)) = self.store.reread(peer)
            && record.is_paired()
            && !record.is_withdrawn()
            && let Some(claim) = record.claim()
        {
            let _ = rights.on_acquaintance(
                &crate::peer::access::Pair::of_claim(&claim),
                self.moment.now(),
            );
        }
    }

    /// Keep the first number another build spoke in this dial and write its row
    /// ([`Self::record_version`]).
    fn note_version(&self, peer: &PeerId, theirs: u8, attempt: &mut Dialled) {
        if attempt.version.is_none() {
            attempt.version = Some(theirs);
            self.record_version(peer, theirs);
        }
    }

    /// Refuse a connection that arrived from a machine answering with another build: write the row
    /// and keep the fact for a pair that holds nothing.
    ///
    /// Nothing is counted and no episode moves, because an arrival is not a dial of this pair
    /// ([`Act::VersionRefused`] states the row's rule). The fact is kept for a pair that holds no
    /// connection — the live one is the peer at this build's version — so a pair left with no
    /// address reads what it met rather than the configuration stop.
    fn refuse_arrival(&self, peer: &PeerId, theirs: u8) {
        self.record_version(peer, theirs);
        if self.live(peer).is_some() {
            return;
        }
        let failure = ConnectFailure::Version {
            peer: *peer,
            spoken: PROTOCOL_VERSION,
            theirs,
        };
        let now = self.runtime.now();
        self.adjust(*peer, now, |watched| watched.noted(now, failure));
    }

    /// Write the one `Act::VersionRefused` row this disagreement is recorded with; that act states
    /// when a row is written.
    ///
    /// A manager the rig built without rights writes no row: the record of an act is the rights
    /// layer's, and this refusal changes nothing, so the answer does not depend on the record of
    /// it.
    fn record_version(&self, peer: &PeerId, theirs: u8) {
        let at = self.moment.now();
        let rights = self
            .rights
            .lock()
            .expect("the rights slot is not poisoned")
            .clone();
        if let Some(rights) = rights {
            let _ = rights.audit().append(&Entry {
                at,
                act: Act::VersionRefused {
                    peer: *peer,
                    spoken: PROTOCOL_VERSION,
                    theirs,
                },
            });
        }
    }

    /// Spend the pair's episode on a version refusal, unless it holds a connection: a dial that
    /// reached the peer nowhere is an attempt, and its answer is the refusal. Answers the refusal
    /// either way.
    ///
    /// The pacing is the module's *What is retried and what is not*: the episode is spent at once,
    /// and it is not a stop. A service-path `connect_with` dial reaches this through
    /// [`Self::try_peer`], where the pair has an episode — a pair no keeper has run for has none to
    /// spend — and the row was written before the connection that answered with another build was
    /// closed. It is the one `connect_with` failure that counts, and the one [`Self::ensure`] does
    /// not fold a second time.
    fn spend_version(&self, peer: &PeerId, theirs: u8) -> ConnectFailure {
        let failure = ConnectFailure::Version {
            peer: *peer,
            spoken: PROTOCOL_VERSION,
            theirs,
        };
        if self.live(peer).is_none() {
            let now = self.runtime.now();
            self.adjust(*peer, now, |watched| {
                watched.spent(now, failure.clone(), self.recheck);
            });
        }
        failure
    }

    /// Close the pair's live connection so the keeper dials again.
    ///
    /// The peer's runner calls this when it ends — a decision, the machine going away, or the
    /// product dropping the runner's future — so the far side sees the connection go and dials
    /// again instead of talking into a service that is gone. A binding changed while a
    /// connection is up takes effect at the next one — the plan's reconnection, not a new
    /// acquaintance. Answers whether there was a live connection to close.
    ///
    /// The connection stays in the manager's map as the last one it adopted, closed, so
    /// the keeper judges its loss like any other: a connection closed this way before it
    /// carried anything is one dial of the pair's recovery, and one that had carried
    /// something ends the run of dials.
    pub fn disconnect(&self, peer: &PeerId) -> bool {
        let pairs = self.pairs();
        // A connection that has already closed is not one there is to close, which is what
        // the answer promises.
        let Some(live) = open(&pairs, peer) else {
            return false;
        };
        live.connection
            .close(0u32.into(), RECONNECT_CAUSE.as_bytes());
        true
    }

    /// Close every connection this manager holds, and every tunnel that carries one.
    ///
    /// The endpoint close alone would reach them all in time, but a product can drop the machine
    /// while a peer's runner still holds its connection and its tunnel. Closing them here ends
    /// both at once, with the machine's own reason, and closes each tunnel's beacon session, so
    /// the beacon frees the pair's place instead of waiting for the transport.
    pub(crate) fn close_all(&self) {
        for live in self.pairs().values() {
            if let Some(link) = &live.watch.link {
                link.close(TUNNEL_CLOSED_CAUSE);
            }
            live.connection
                .close(0u32.into(), MACHINE_GONE_CAUSE.as_bytes());
        }
    }

    /// The product's news that this machine's network changed — a new address, a new external
    /// mapping, or both.
    ///
    /// It re-registers this machine at the beacon, so the address peers are told is the new one,
    /// and it closes what is live so the keeper dials again. A stop is left stopped — a withdrawn
    /// trust and having nowhere to dial are decisions this machine's address moving does not
    /// touch. A pair that is waiting or used up is restarted whether or not a keeper is running:
    /// the wait it had is one this machine's own news has just made pointless, and the caller
    /// that dials it — [`Self::ensure`] — finds it due at once. A pair that is dialling is left
    /// alone, because the episode it belongs to is being judged. A pair with no episode at all,
    /// [`Recovery::Unwatched`], is left as it is, because it already answers that its next dial
    /// is due now. Nothing here reads an interface: the product's news is the only way the crate
    /// learns that its own addresses moved, exactly as [`Self::declares`] is the only way it
    /// learns what they are. A connection closed this way is not a failed dial — it is marked
    /// judged before it is closed, as a connection the tie-break drops is, so our own act cannot
    /// become a strike.
    ///
    /// The appearance the beacon last observed for this machine goes with the session it was
    /// observed on: the old external address is the one the change may have invalidated, so it is
    /// dropped rather than offered to a peer as this machine's own. The next registration's answer
    /// is what the signed candidate list carries, and until it arrives that list is the addresses
    /// the product declared and the local one.
    ///
    /// It dials nothing itself. A pair a keeper runs for is dialled by that keeper, and a pair
    /// nobody watches waits for a caller, as it does after any other reason to start over.
    ///
    /// Re-registering needs a presence: a manager built without [`Self::with_presence`] wakes and
    /// restarts its pairs exactly as this says, and registers nothing, because there is no
    /// registration of its own to renew: the machine runner's presence is what registers, and
    /// the runner renews it when the product reports that this machine's network changed.
    pub fn network_changed(&self) {
        if let Some(presence) = &self.presence {
            presence.renew();
        }
        // The connection map first and released before the recovery map is taken: that is
        // [`Self::adopt`]'s order, and the other one deadlocks the pair.
        {
            let pairs = self.pairs();
            for live in pairs.values() {
                live.watch.judged.store(true, Ordering::SeqCst);
                live.connection
                    .close(0u32.into(), NETWORK_CHANGED_CAUSE.as_bytes());
            }
        }
        let now = self.runtime.now();
        let mut retry = self.retry();
        for watched in retry.values_mut() {
            watched.wake(now);
        }
    }

    /// Try one address and prove the handshake is the peer this machine asked for.
    ///
    /// One *dial* is [`Self::try_peer`], which may try several addresses; this is the one
    /// address inside it, and its error is [`AddressError`] for that reason.
    async fn try_address(
        &self,
        endpoint: &Endpoint,
        address: SocketAddr,
        peer: &Fingerprint,
        budget: Duration,
    ) -> Result<Connection, AddressError> {
        let connecting = endpoint
            .connect(address, SERVER_NAME)
            .map_err(|error| AddressError::Open(error.to_string()))?;
        let connection = match timeout(&*self.runtime, budget, connecting).await {
            Some(Ok(connection)) => connection,
            Some(Err(error)) => return Err(AddressError::Handshake(error.to_string())),
            None => return Err(AddressError::TimedOut),
        };
        proved(&connection, peer)?;
        Ok(connection)
    }

    /// Keep one connection for the pair, by the rule the module states.
    ///
    /// The answer is the connection the pair kept and whether it is the one this call
    /// passed in; `None` when neither can be kept — the tie-break cannot be computed, or the
    /// connection it kept has already closed. The reason is not carried: both are the same
    /// answer to the caller, and the connection it did not keep is closed with it.
    ///
    /// The route decides before who started what; the rule itself, and why both machines reach
    /// the same answer, are *One connection per pair*'s.
    ///
    /// One thing outranks the rule: a connection that has shown no sign of life for this
    /// machine's liveness bound — [`VANISH_BOUND`], or twice the keep-alive when that is
    /// slower, exactly as the keeper's round applies it — is not a candidate beside a fresh
    /// one. A connection whose peer has vanished looks alive until the transport declares it
    /// dead, and the rule — which reads only who started what — would otherwise keep it and
    /// close a connection that works. The test reads the datagrams the peer has already
    /// sent, sampled by the manager's own reader, as the module's note on liveness requires.
    /// It needs a keep-alive to mean anything — without one nothing this machine sends makes
    /// a silent peer answer — and is applied only when this machine has one, exactly as the
    /// keeper's round applies it.
    fn adopt(
        &self,
        peer: PeerId,
        connection: Connection,
        started_by: Started,
        carriage: Carriage,
    ) -> Option<(Connection, bool, Arc<Watch>)> {
        self.start_liveness();
        let now = self.runtime.now();
        let preferred = if self.me < peer {
            Started::Here
        } else {
            Started::There
        };
        let mut pairs = self.pairs();
        let Some(existing) = pairs.remove(&peer) else {
            let live = Live::new(connection, started_by, now, carriage);
            let answer = (live.connection.clone(), true, live.watch.clone());
            pairs.insert(peer, live);
            self.reached(&peer);
            return Some(answer);
        };
        // A connection that died before the keeper looked is judged here, before its entry
        // is replaced: a dial whose connection died must not escape the settle window just
        // because another dial finished first. A connection this call is about to drop
        // because the rule prefers the new one is not judged — losing the tie-break is not
        // a failure of the pair.
        self.judge_dead(&peer, &existing.connection, &existing.watch);
        let gone =
            existing.connection.close_reason().is_some() || self.vanished(&existing.watch, now);
        let keep_new = if gone {
            true
        } else if carriage.route != existing.watch.route {
            // A direct connection always replaces a tunnelled one, never the other way round.
            carriage.route == Route::Direct
        } else if started_by != existing.started_by {
            started_by == preferred
        } else if let Some(keep_new) = keep_new_of_same_starter(&connection, &existing.connection) {
            keep_new
        } else {
            existing
                .connection
                .close(0u32.into(), TIE_BREAK_CAUSE.as_bytes());
            connection.close(0u32.into(), TIE_BREAK_CAUSE.as_bytes());
            return None;
        };
        // A connection that died between completing its handshake and reaching here cannot take
        // the pair over from a live one: it is the answer only when the pair has nothing else.
        let keep_new = keep_new
            && (connection.close_reason().is_none()
                || existing.connection.close_reason().is_some());
        let (kept, dropped) = if keep_new {
            (Live::new(connection, started_by, now, carriage), existing)
        } else {
            (existing, Live::new(connection, started_by, now, carriage))
        };
        // A connection that has already closed keeps the reason it ended with: closing it
        // through the handle would rewrite that reason as a local close, and the keeper may not
        // have judged it yet.
        if dropped.connection.close_reason().is_none() {
            // Losing the tie-break is not a failed dial, and a keeper watching the connection this
            // call drops must not count it as one: a punch dials several addresses at once and
            // every one but the pair's is superseded here, so marking it judged is what keeps
            // eight candidates from spending eight dials of the episode.
            dropped.watch.judged.store(true, Ordering::SeqCst);
            dropped
                .connection
                .close(0u32.into(), SUPERSEDED_CAUSE.as_bytes());
        }
        if kept.connection.close_reason().is_some() {
            return None;
        }
        let answer = (kept.connection.clone(), keep_new, kept.watch.clone());
        pairs.insert(peer, kept);
        self.reached(&peer);
        Some(answer)
    }

    /// The pair's own connection was adopted at this build's version, which disproves a version
    /// refusal on file; see [`Watched::reached`].
    fn reached(&self, peer: &PeerId) {
        if let Some(watched) = self.retry().get_mut(peer) {
            watched.reached();
        }
    }

    fn pairs(&self) -> MutexGuard<'_, BTreeMap<PeerId, Live>> {
        self.pairs
            .lock()
            .expect("the connection map is not poisoned")
    }

    fn retry(&self) -> MutexGuard<'_, BTreeMap<PeerId, Watched>> {
        self.retry.lock().expect("the recovery map is not poisoned")
    }
}

/// One pair's recovery state, and what the manager knows about the dials around it.
///
/// `dialing` is what tells a state of [`Recovery::Dialling`] that means "a dial is running"
/// from one that means "a dial nobody finished": only the second is settled by the next
/// reader. It is a token rather than a flag because a dial gives its claim back with its
/// outcome in [`Connections::fold`] and its guard is dropped afterwards: a dial that begins
/// in that instant — nothing forbids it once the claim is gone — must not have its own claim
/// cleared by the older dial's end. It lives beside the state under the one lock so the two
/// cannot disagree.
struct Watched {
    state: Recovery,
    /// The dial in flight for this pair, if there is one, by its token.
    dialing: Option<u64>,
    /// Which dial of the episode is in flight; only meaningful while `dialing` is `Some`.
    dial: u32,
    /// The token the next dial takes; never reused.
    token: u64,
    /// How many keepers are running for the pair. A wait nobody watches is not a retry, and a
    /// caller may run the keeper more than once, so this counts rather than flags.
    keepers: usize,
    /// When a stop's cause was last asked about; see [`Connections::stop_due`].
    checked: Option<Instant>,
    /// When a coordination payload last made the next dial due; see [`Connections::rearm`].
    rearmed: Option<Instant>,
    /// How many connections in a row ended without the pair using them; see
    /// [`Recovery::stalled`]. It paces a peer that goes quiet, on its own axis: the episode's
    /// count is not moved by such a loss, so the two cannot stand in for each other.
    stalls: u32,
    /// The last refusal this pair met — by a dial, or by a tunnel the beacon ended — kept even
    /// while the pair is connected, because a state a person is shown must say what the last
    /// refusal was. An arrival's is kept only while the pair holds no connection of its own,
    /// because a live one is the peer at this build's version
    /// ([`Connections::refuse_arrival`] says why). `PeerState::last` is this copy; a [`Recovery`]'s
    /// own `last` is narrower, being what the last dial of the episode met.
    last: Option<ConnectFailure>,
    /// When anything last asked about this pair. A pair nobody has asked about for
    /// [`RECOVERY_FORGET`] is released; see [`Connections::release`].
    touched: Instant,
}

impl Watched {
    /// A pair nothing has happened to yet.
    fn unwatched(now: Instant) -> Self {
        Self {
            state: Recovery::Unwatched,
            dialing: None,
            dial: 0,
            token: 0,
            keepers: 0,
            checked: None,
            rearmed: None,
            stalls: 0,
            last: None,
            touched: now,
        }
    }

    /// The pair got use of its connection: the episode is over and the run of stalls with it.
    fn used(&mut self, now: Instant) {
        self.touched = now;
        self.state.settled(now);
        self.stalls = 0;
    }

    /// The pair used its connection and then lost it for a reason worth naming — the beacon
    /// ending a tunnel it carried. The pacing is [`Self::used`]'s; the reason is kept for the
    /// state a product shows.
    fn dropped(&mut self, now: Instant, failure: ConnectFailure) {
        self.used(now);
        self.last = Some(failure);
    }

    /// A dial that produced no usable connection: the episode's own curve paces it, and the run of
    /// stalls is over.
    ///
    /// A dial that reached nothing and a *strike* — a connection the pair never used that ended
    /// inside the settle window for a reason other than a timeout, or one this machine closed
    /// itself — are the same fact for the policy: one dial of the episode, whatever the dial met.
    /// The distinction matters to what is reported, not to the pace.
    fn failed(&mut self, now: Instant, failure: ConnectFailure, recheck: Duration) {
        self.judged(now, &failure);
        self.state.failed(now, failure, recheck);
    }

    /// A dial reached no connection of this build: the episode is spent at once and the run of
    /// stalls is over, like any judged failure; see [`Recovery::spent`].
    fn spent(&mut self, now: Instant, failure: ConnectFailure, recheck: Duration) {
        self.judged(now, &failure);
        self.state.spent(now, failure, recheck);
    }

    /// A version refusal met by a connection that arrived: the fact a product is shown, with
    /// nothing counted and no episode moved — an arrival is not a dial of this pair, so a copy of
    /// the peer on another build that keeps dialling in must not keep the pair from dialling — but
    /// the pair still knows what it met, so one left with no address reads the fact rather than the
    /// configuration stop.
    ///
    /// It is recorded as this pair's last refusal and not in the policy's own `last`, which holds
    /// what the last dial of the episode met.
    fn noted(&mut self, now: Instant, failure: ConnectFailure) {
        self.touched = now;
        self.last = Some(failure);
    }

    /// The pair was reached at this build's version, which is what a version refusal on file says
    /// cannot happen: the fact was about the connection that answered, so the pair's own connection
    /// disproves it. Any other last failure stays — it is what a person is shown while the pair is
    /// connected. This copy is the one a product reads; the episode's own copy clears itself in
    /// [`Recovery::reached`], and the two are separate facts.
    fn reached(&mut self) {
        if matches!(self.last, Some(ConnectFailure::Version { .. })) {
            self.last = None;
            self.state.reached();
        }
    }

    /// The version refusal that keeps a pair with nowhere to dial from being the configuration
    /// stop, if there is one on file; the recovery module's version paragraph says why.
    fn version_instead_of_nowhere(&self) -> Option<ConnectFailure> {
        match &self.last {
            Some(failure @ ConnectFailure::Version { .. }) => Some(failure.clone()),
            _ => None,
        }
    }

    /// What every judged failure records whatever it does to the episode: the pair was asked
    /// about, the run of stalls is over, and the failure is what a product is shown while the pair
    /// happens to be connected.
    fn judged(&mut self, now: Instant, failure: &ConnectFailure) {
        self.touched = now;
        self.stalls = 0;
        self.last = Some(failure.clone());
    }

    /// A dial that met a status rather than a failure: the beacon already carries this pair. The
    /// dial is given back and the pair's last failure is left as it was, because nothing failed;
    /// see [`Recovery::already_carried`].
    fn already_carried(&mut self, now: Instant) {
        self.touched = now;
        self.state.already_carried(now);
    }

    /// A connection the pair did not get to use, ended by a timeout or after the settle window.
    ///
    /// It is not a dial of the episode, so it is not counted as one; the number of stalls in a row
    /// sets the wait, through the same growing gap an episode's dials use, capped at the slow
    /// re-check. See [`Recovery::stalled`] for why a peer that went quiet is paced here.
    fn stall(&mut self, now: Instant, failure: ConnectFailure, recheck: Duration) {
        self.touched = now;
        self.stalls = self.stalls.saturating_add(1);
        self.last = Some(failure.clone());
        self.state.stalled(now, self.stalls, failure, recheck);
    }

    /// The episode starts over: a keeper the caller ran again for a pair nothing was watching.
    fn restart(&mut self, now: Instant) {
        self.touched = now;
        self.stalls = 0;
        self.state.restarted(now);
        self.checked = None;
    }

    /// A reason to start over: a fresh address for the peer, a person asking again, or this
    /// machine's own network moving.
    ///
    /// The policy decides what a reason reaches. A stop is a decision and is left exactly as it
    /// is — withdrawing trust and having nowhere to dial are not undone by this machine moving,
    /// and only a person's act clears one. A pair with no episode behind it is left as it is too,
    /// because it already answers that its next dial is due now; a pair that is waiting, watched or
    /// not, starts a fresh episode. A dial in flight keeps the state it has, because the episode it
    /// belongs to is being judged and a used-up episode's re-check reads as [`Recovery::Exhausted`]
    /// here: resetting it would refund that episode while its outcome is still coming. What the
    /// pair keeps either way is the stamp and the cleared run of stalls — it counts as asked about
    /// and its next wait is the first of a run — which can only make the next dial sooner.
    fn wake(&mut self, now: Instant) {
        self.touched = now;
        self.stalls = 0;
        if self.dialing.is_none() {
            self.state.wake(now);
        }
    }

    /// What the policy says about the pair, with a dial in flight reported as dialling.
    ///
    /// A stop is a decision and outranks a dial in flight: a service path's dial can end in
    /// one, and the stop is the answer from then on.
    fn report(&self) -> Recovery {
        // A claim means a dial is in flight, and a pair that answers a wait while one is belongs to
        // the dial. `begin` moves a waiting pair to `Dialling`, but a wait can be left behind with
        // the claim still held: `Watched::restart`, `used`, `failed` and `stall` all write a wait
        // without looking at the claim — so a keeper starting for a pair nothing watched, a
        // connection the pair used that then died, a connection it never used that is judged, or a
        // dial that reached nothing can leave a wait behind while another dial for the pair is
        // already running. A used-up episode's re-check keeps `Exhausted` for the whole of its dial
        // either way.
        if self.dialing.is_some() {
            // A dial in flight is what the pair is doing, and the projection mirrors the reason the
            // stored state holds.
            if let Recovery::Waiting { last, .. } | Recovery::Exhausted { last, .. } = &self.state {
                return Recovery::Dialling {
                    dial: self.dial,
                    last: last.clone(),
                };
            }
        }
        self.state.clone()
    }

    /// Whether a stopped pair's cause is due to be asked about again: at most once a round, so
    /// a queue calling [`Connections::ensure`] every second does not cost a record read a
    /// second.
    fn stop_due(&mut self, now: Instant) -> bool {
        if let Some(checked) = self.checked
            && now.saturating_duration_since(checked) < TRUST_POLL
        {
            return false;
        }
        self.checked = Some(now);
        true
    }
}

/// One dial in flight, given back however its future ends.
///
/// A dial lives across awaits — a handshake, a beacon lookup — and the caller's task can be
/// dropped at any of them: a service that stops, a keeper's task cancelled, a caller's own
/// budget spent. Clearing the claim is what lets the next reader give the pair its next dial
/// instead of leaving it marked as dialling for ever. The token is this dial's own, so a dial
/// that begins after this one has been given its wait cannot have its claim cleared by the
/// older dial's end.
struct Dialling<'a> {
    connections: &'a Connections,
    peer: PeerId,
    token: u64,
}

impl Drop for Dialling<'_> {
    fn drop(&mut self) {
        let mut retry = self.connections.retry();
        if let Some(watched) = retry.get_mut(&self.peer)
            && watched.dialing == Some(self.token)
        {
            watched.dialing = None;
        }
    }
}

/// One keeper's hold on a pair: a state that says a dial is coming is one somebody will make
/// for as long as this exists, and no longer.
///
/// Dropping the keeper — a caller's task cancelled — must stop the pair claiming a retry, so
/// the count is given back however the future ends. It is a count because a caller may run the
/// keeper for one pair more than once; the pair is watched while any of them lives.
struct Kept<'a> {
    connections: &'a Connections,
    peer: PeerId,
}

impl Kept<'_> {
    /// Take a keeper's place for `peer`, starting a fresh episode if this is the pair's first
    /// keeper.
    ///
    /// A caller that runs the keeper again is a person's answer to whatever stopped the last
    /// one, so what stopped it is re-derived from the record and the configuration on the
    /// first round rather than remembered. A second keeper for a pair already watched is not
    /// that answer: it must not reset an episode a peer that keeps dropping a connection is
    /// spending.
    fn new(connections: &Connections, peer: PeerId, now: Instant) -> Kept<'_> {
        let mut retry = connections.retry();
        let watched = retry.entry(peer).or_insert_with(|| Watched::unwatched(now));
        if watched.keepers == 0 {
            watched.restart(now);
        }
        watched.keepers = watched.keepers.saturating_add(1);
        Kept { connections, peer }
    }
}

impl Drop for Kept<'_> {
    fn drop(&mut self) {
        if let Some(watched) = self.connections.retry().get_mut(&self.peer) {
            watched.keepers = watched.keepers.saturating_sub(1);
        }
    }
}

/// One incoming connection's place in [`ACCEPT_IN_FLIGHT`], given back however its task ends.
///
/// A plain decrement at the end of the task would leak a place when the task is aborted —
/// a runtime shutting down — and enough leaks would stop the accept loop for good.
struct InFlight(Arc<Connections>);

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The public key a completed handshake proved, if it proved one.
///
/// The key's own bytes, not a digest: the transport's own-identity check compares keys, and
/// every name is derived from these bytes rather than trusted beside them.
pub(crate) fn presented(connection: &Connection) -> Option<PublicKey> {
    let identity = connection.peer_identity()?;
    let certificates = identity.downcast::<Vec<CertificateDer<'static>>>().ok()?;
    PublicKey::from_spki(certificates.first()?.as_ref())
}

/// Check that a completed handshake proved the key this machine asked for, closing the connection
/// when it did not.
///
/// It is one check for both carriers — a direct address and the far end of a tunnel — so a
/// connection to the wrong machine is refused with the same words and the same close wherever it
/// came from.
pub(crate) fn proved(connection: &Connection, peer: &Fingerprint) -> Result<(), AddressError> {
    let Some(presented) = presented(connection) else {
        return Err(AddressError::NoIdentity);
    };
    let presented = presented.fingerprint();
    if presented != *peer {
        connection.close(0u32.into(), NOT_THE_PEER.as_bytes());
        return Err(AddressError::WrongPeer {
            expected: *peer,
            presented,
        });
    }
    Ok(())
}

/// What a connection that proved another machine's key is closed with.
const NOT_THE_PEER: &str = "not the peer this machine asked for";

/// Whether a connection carried anything the pair used: one QUIC datagram or stream
/// frame either way, beyond what the connection had when it was adopted, less the
/// stream frames of the last offer, action, listing, transfer or view round.
///
/// Keep-alives, handshake frames and acknowledgements are not traffic, so they do
/// not turn a peer that drops a fresh connection into a link failure. Neither is the
/// manager's own binding exchange: it runs before the connection is adopted, so its
/// frames are inside the counters sampled at adoption, and a connection that only
/// exchanged its binding and then died carried nothing.
///
/// The message, action, listing, transfer and screen layers are measured the same way and for the
/// same reason: a request in flight is this machine's own act, and one that finished is measured
/// back to where the frames stood when the round ended, so neither counts as the pair's use.
/// A request the peer *accepted* is different — the peer acted on it, which is the pair being
/// alive — so it counts however the frames are read. An answer that took nothing does not
/// count: see [`Traffic::took`]. A listing's answer is that rule: a catalogue counts, and
/// not-ready, a slow-down, a refusal or an unreadable request does not. A transfer is the same
/// measurement one step later: it counts once a byte has moved, and a refusal, an unreadable frame
/// or a failure before the first byte does not. A view is a transfer's measurement for as long as
/// it runs: the machine that serves it counts a frame once its header is written, and the machine
/// that watches counts one its sink has taken, so a picture dropped before a byte of it was written
/// counts for neither. A round's watermark is what the connection's frame counters added since it
/// was adopted by the time the round ended, both directions, so a stream the peer opened while the
/// round ran is discounted with this machine's own.
fn carried(connection: &Connection, watch: &Watch) -> bool {
    if watch.taken.load(Ordering::SeqCst) > 0 {
        return true;
    }
    if watch.rounds.load(Ordering::SeqCst) > 0 {
        return false;
    }
    let quiet = *watch.quiet.lock().expect("the offer round is not poisoned");
    Frames::of(connection).beyond(watch.carried_from, quiet.unwrap_or_default())
}

/// What a connection is closed with when the record does not vouch for the pair.
///
/// One text per cause, and the same text wherever the manager closes: an accepted
/// connection and a live one the keeper stops both say why they are closed. The texts
/// are generic because they travel to the peer — which file, and which fault, is this
/// machine's business and is in the [`NotTrustedCause`] the caller is given. A deferral is
/// not a cause: it is closed with [`DEFERRED_CAUSE`], which says what this machine met.
fn cause_text(cause: &NotTrustedCause) -> &'static [u8] {
    match cause {
        NotTrustedCause::Withdrawn => NOT_TRUSTED_CAUSE.as_bytes(),
        NotTrustedCause::Closed => b"the pair is closed on this machine until a person clears it",
        NotTrustedCause::NoRecord => b"not a paired peer",
        NotTrustedCause::Unreadable { .. } => b"the pair's record cannot be read on this machine",
    }
}

/// What ended a connection, in words a person reads.
///
/// The class is not a decision: the keeper's own rule is [`Connections::judge`]'s, and it reads
/// what the connection carried, how long it was held and who closed it — a connection this machine
/// closed before it carried anything is counted, and so is one the peer ended inside
/// [`KEEPER_SETTLE`] by something other than a timeout; a timeout, and a connection that outlived
/// the window, are paced on the stall axis instead. What is left for this text is the detail that
/// says what happened to the connection.
fn close_cause(error: &ConnectionError) -> String {
    match error {
        ConnectionError::ApplicationClosed(_) | ConnectionError::ConnectionClosed(_) => {
            "the peer closed it".to_owned()
        }
        ConnectionError::TimedOut => "it timed out".to_owned(),
        ConnectionError::Reset => "the peer reset it".to_owned(),
        ConnectionError::TransportError(error) => format!("the link failed: {error}"),
        ConnectionError::LocallyClosed => "this machine closed it".to_owned(),
        ConnectionError::VersionMismatch => {
            "the peer speaks a QUIC packet version this machine does not".to_owned()
        }
        ConnectionError::CidsExhausted => "no connection id could be allocated".to_owned(),
    }
}

/// The answer a connection's loss names, by how it was carried.
///
/// A direct connection names the address it was at. A tunnelled one names no address — the one
/// it reports is a placeholder no dial will ever try — and carries the cause the tunnel's own
/// watcher recorded, when it was the beacon that ended it.
fn end_failure(
    fingerprint: Fingerprint,
    connection: &Connection,
    watch: &Watch,
    cause: String,
) -> ConnectFailure {
    match watch.route {
        Route::Direct => ConnectFailure::Ended {
            peer: fingerprint,
            address: connection.remote_address(),
            cause,
        },
        Route::Beacon => ConnectFailure::TunnelEnded {
            peer: fingerprint,
            cause: watch.end().unwrap_or(cause),
        },
    }
}

/// Whether `new` should replace `old` when both were started by the same machine.
///
/// Both endpoints derive the same exporter bytes for one connection, so the
/// connection with the smaller value is a choice both sides compute identically —
/// unlike "the newer one", which each side may have adopted first. `None` is the
/// value that cannot be computed, which [`Connections::adopt`] turns into keeping
/// neither.
fn keep_new_of_same_starter(new: &Connection, old: &Connection) -> Option<bool> {
    let value = |connection: &Connection| {
        let mut out = [0u8; 32];
        connection
            .export_keying_material(&mut out, TIE_BREAK_LABEL, b"")
            .ok()
            .map(|()| out)
    };
    Some(value(new)? < value(old)?)
}

/// What a failed same-starter tie-break closes both connections with.
const TIE_BREAK_CAUSE: &str = "the pair's tie-break could not be computed";

/// What the tie-break closes a connection it does not keep with.
const SUPERSEDED_CAUSE: &str = "superseded by the pair's tie-break";

/// What [`Connections::disconnect`] closes the pair's connection with: the connection
/// level changed, and the next connection carries it.
const RECONNECT_CAUSE: &str = "the pair is reconnecting";

/// What a machine that goes away closes every connection it holds with.
pub(crate) const MACHINE_GONE_CAUSE: &str = "the machine stopped";

/// What a connection is closed with when a person withdrew this machine's trust in the
/// pair.
const NOT_TRUSTED_CAUSE: &str = "this machine's trust in the pair is withdrawn";

/// What a connection that answered with another version of the peer protocol is closed with.
const VERSION_CAUSE: &str = "the connection speaks another version of this protocol";

/// What a connection whose peer did not finish the version exchange is closed with.
const UNFINISHED_CAUSE: &str = "the peer did not answer the version exchange";

/// What a connection is closed with when this machine could not read the peer's record just
/// now.
///
/// Not a refusal: the peer that sees it counts a dial of its own, which is the fault's cost and
/// passes with the fault.
const DEFERRED_CAUSE: &str = "this machine could not read the peer's record just now";

/// What the keeper closes a connection with when the peer has stopped answering for this
/// machine's liveness bound — see [`Connections::vanish_bound`]: the pair will dial again,
/// and the far side learns why.
const VANISHED_CAUSE: &str = "the peer stopped answering";

/// What [`Connections::network_changed`] closes every live connection with: this machine's own
/// address moved, so the pair's connection is on a path that no longer exists.
///
/// It is our own act and not the peer's, which is why the connections it closes are marked judged
/// before they are closed: the far side reads it as a redial it did not earn a strike for.
const NETWORK_CHANGED_CAUSE: &str = "this machine's network changed";

/// What a tunnelled connection is closed with when the pair's own connection ended: the tunnel
/// goes with it, and the beacon's slot is freed with the link.
const TUNNEL_CLOSED_CAUSE: &str = "the pair's connection ended";

/// The cause of a failed beacon leg, naming the addresses tried before it.
///
/// The failures are classes; this is the detail a reader acts on, so a
/// remembered address that did not answer is named rather than folded away.
fn cause(tried: &[(SocketAddr, AddressError)], detail: &str) -> String {
    if tried.is_empty() {
        return detail.to_owned();
    }
    let mut text = String::new();
    for (address, error) in tried {
        // A handshake that completed answered, whatever came after it: the one fault that is not
        // the address staying silent is phrased as what it is.
        let _ = match error {
            AddressError::Unfinished => {
                write!(
                    text,
                    "the address {address} completed a handshake and {error}; "
                )
            }
            _ => write!(text, "the address {address} did not answer ({error}); "),
        };
    }
    text.push_str(detail);
    text
}

/// The dial's answer for a beacon error.
///
/// A beacon that speaks another version of its protocol is that fact and not an unreachable
/// service: the network is not what failed, and a person updates the beacon rather than the
/// network. A beacon that answered that it has no room is a capacity fact of its own for the same
/// reason — it answered — and every other answer is [`ConnectFailure::BeaconUnreachable`] with the
/// addresses tried before it.
fn beacon_failure(
    peer: Fingerprint,
    tried: &[(SocketAddr, AddressError)],
    error: &BeaconError,
) -> ConnectFailure {
    match error {
        BeaconError::VersionMismatch { beacon, spoken } => ConnectFailure::BeaconVersion {
            peer,
            spoken: *spoken,
            theirs: *beacon,
        },
        BeaconError::Full => ConnectFailure::BeaconFull {
            peer,
            cause: cause(tried, &error.to_string()),
        },
        _ => ConnectFailure::BeaconUnreachable {
            peer,
            cause: cause(tried, &unreachable(error.to_string(), error)),
        },
    }
}

/// `detail` for a beacon leg that failed, with the blocked-UDP clause added only where the network
/// can explain the failure.
///
/// Only [`BeaconError::Unavailable`] leaves the network as an explanation: the bound passed with
/// no handshake, or the session or the stream ended without an answer. Every other answer — a
/// version mismatch, a malformed frame, a refusal — came from the beacon, and a transport error
/// may be an alert it sent, so neither leaves the network as the cause. A refusal must not name a
/// cause the crate just disproved.
fn unreachable(detail: String, error: &BeaconError) -> String {
    match error {
        BeaconError::Unavailable => format!("{detail}; this network may block UDP"),
        _ => detail,
    }
}

/// One dial's own working state, handed down its stages.
///
/// Every address the dial actually failed at is kept, in the order it tried them and without
/// repeats, so a [`ConnectFailure::NoDirectPath`] names the whole set rather than one address of
/// it, and `completed` records that some handshake did complete, so a refusal can say the network
/// was not what failed.
#[derive(Default)]
struct Dialled {
    /// Every address this dial failed at, in the order it tried them.
    tried: Vec<(SocketAddr, AddressError)>,
    /// Whether a handshake completed at any of them.
    completed: bool,
    /// The number the first connection of another build spoke, which is the refusal the dial
    /// answers with when it reaches nothing at all.
    version: Option<u8>,
}

/// One read of the record, split the way a dial's stages use it.
///
/// The fresh half is dialled before the beacon is asked, and the stale half beside the beacon's
/// answer — and alone when the beacon cannot be asked at all. Both are disjoint from the record's
/// disproved list, which the record itself keeps out of them where it is read. Every list keeps
/// the record's own order, newest first.
struct Remembered {
    /// The addresses a handshake proved within [`ADDRESS_FRESH`].
    fresh: Vec<SocketAddr>,
    /// The ones it proved longer ago; dialled beside the beacon's answer, or alone without one.
    stale: Vec<SocketAddr>,
}

impl Remembered {
    /// What `record` says, split by the stage each address is dialled in.
    ///
    /// A machine with no beacon has no punch stage to put the stale set in, and an address the
    /// record proved before is then the only thing there is to dial: the whole remembered list is
    /// dialled in the fresh stage, in the record's own order.
    fn of(record: &PeerRecord, beacon: bool, now: Timestamp) -> Self {
        let (fresh, stale) = if beacon {
            aged(record, now)
        } else {
            (record.addresses().to_vec(), Vec::new())
        };
        Self { fresh, stale }
    }
}

/// The remembered addresses of `record`, split into the ones a handshake proved within
/// [`ADDRESS_FRESH`] and the ones it proved longer ago; each half keeps the record's own order,
/// newest first.
///
/// A dial reports the fresh half and then the stale one — see [`punch_set`] — so the order a
/// refusal names is the order that dial tried, and not the record's: a stale address newer than a
/// fresh one is reported after it. What this split is for is which stage each address is dialled
/// in, and that is what [`ADDRESS_FRESH`] decides.
fn aged(record: &PeerRecord, now: Timestamp) -> (Vec<SocketAddr>, Vec<SocketAddr>) {
    record.addresses().iter().copied().partition(|address| {
        let at = record.moment_of(*address);
        now.unix_seconds().saturating_sub(at.unix_seconds()) < ADDRESS_FRESH.as_secs()
    })
}

/// The refusal a punch answers when it has nothing to dial: the beacon has no address for the
/// peer and this machine remembers none either.
///
/// It is the last direct answer, and the tunnel stage follows it: a pair with a usable beacon is
/// not out of ways to reach the peer until the beacon has refused too. The cause names what the
/// beacon said; `candidates` is the set the direct attempt already tried, so a product can name it
/// — what was empty is the punch set, not the refusal's list.
fn nothing_to_dial(peer: &Fingerprint, tried: &[(SocketAddr, AddressError)]) -> ConnectFailure {
    ConnectFailure::NoDirectPath {
        peer: *peer,
        candidates: tried.iter().map(|(address, _)| *address).collect(),
        cause: cause(tried, "the beacon has no address for the peer"),
    }
}

/// The set a punch dials: the beacon's observed address first and unfiltered, then the peer's
/// candidates, filtered by [`traverse::acceptable`] and deduplicated, then the addresses the
/// record remembers but last proved longer ago than [`ADDRESS_FRESH`]; the whole set is cut at
/// `MAX_CANDIDATES`. `declared` and `local` are this machine's own addresses and
/// are read only to decide which private candidate is admissible.
///
/// The stale remembered addresses are dialled beside the beacon's answer and never before it: a
/// preference for a recently proved address is not an expiry, and an address that is merely old is
/// still somewhere the peer answered once. They come after the peer's own candidates because the
/// set is capped: an address of this machine's that stopped working must not take a slot from one
/// the peer has just named.
fn punch_set(
    observed: Option<SocketAddr>,
    theirs: Option<&Candidates>,
    stale: &[SocketAddr],
    declared: &[SocketAddr],
    local: Option<SocketAddr>,
) -> Vec<SocketAddr> {
    let accepted = theirs
        .into_iter()
        .flat_map(Candidates::addresses)
        .copied()
        .filter(|candidate| traverse::acceptable(*candidate, declared, local));
    // The ceiling and the deduplication are [`Candidates`]'s, so the most a punch may dial is
    // stated once.
    Candidates::new(
        observed
            .into_iter()
            .chain(accepted)
            .chain(stale.iter().copied()),
    )
    .addresses()
    .to_vec()
}

/// The refusal a punch answers when every address of its set failed.
///
/// The set is every address this dial tried, this stage's included, in the order it tried them: a
/// reader acts on where the peer was not.
fn no_path(
    peer: &Fingerprint,
    tried: &[(SocketAddr, AddressError)],
    completed: bool,
    introduced: Option<&Result<(), BeaconError>>,
) -> ConnectFailure {
    ConnectFailure::NoDirectPath {
        peer: *peer,
        // The addresses are the refusal's own field, so the cause does not repeat them:
        // one sentence, one list.
        candidates: tried.iter().map(|(address, _)| *address).collect(),
        cause: punch_cause(tried, completed, introduced),
    }
}

/// The wrong key one of this dial's addresses proved, if one did.
///
/// It outranks every other answer, the pair's own live connection included: the pair being up
/// says nothing about an address this machine was told is the peer's and which answered with
/// another machine's key. [`Connections::try_peer`] applies it once, where every arm of the dial
/// meets it.
fn wrong_key(peer: &Fingerprint, tried: &[(SocketAddr, AddressError)]) -> Option<ConnectFailure> {
    tried.iter().find_map(|(address, error)| match error {
        AddressError::WrongPeer { presented, .. } => Some(ConnectFailure::WrongPeer {
            peer: *peer,
            presented: *presented,
            address: *address,
        }),
        _ => None,
    })
}

/// The sentence a punch that dialled its whole set and reached nothing ends its cause with.
///
/// The beacon answered — a lookup that failed returns before any candidate is dialled — so the
/// reason is never "the beacon is unreachable", and the fact that it has no registration for the
/// peer is a fact about the lookup and not the reason a candidate did not answer. An
/// introduction that was not delivered is named after the sentence rather than as its cause: a
/// candidate list that never arrived is one dial without the peer's addresses, not a path that
/// was tried and refused.
///
/// The blocked-UDP clause belongs only where nothing answered at all: an address whose handshake
/// completed and whose connection the pair kept none of — `completed`, whether the tie-break
/// dropped it or the far side's accept closed it — or one that answered with a failed handshake or
/// no key has not been silent, and naming a blocked network there would name a cause the dial has
/// just ruled out. The advice to try another network belongs with it, for the same reason: it is
/// advice about a network that failed, and a completed handshake is the network working. An
/// exchange that read no version is named ahead of both, because it is the one completion with a
/// fact of its own to report.
fn punch_cause(
    tried: &[(SocketAddr, AddressError)],
    completed: bool,
    introduced: Option<&Result<(), BeaconError>>,
) -> String {
    // A handshake that completed and left no version read is the sharpest fact of the three: the
    // network worked and the peer said nothing this build can talk to, so neither the tie-break nor
    // a blocked network is named for it.
    let mut text = if let Some((_, error)) = tried
        .iter()
        .find(|(_, error)| matches!(error, AddressError::Unfinished))
    {
        format!("an address completed a handshake and {error}")
    } else if completed {
        // A handshake completed and the pair kept nothing: the tie-break dropped it, or the far
        // side's accept closed it. Either way the network worked, and there is no network to
        // advise a person away from.
        "an address completed a handshake and the pair kept no connection".to_owned()
    } else if !tried.is_empty()
        && tried
            .iter()
            .all(|(_, error)| matches!(error, AddressError::TimedOut))
    {
        "this network may block UDP towards the peer; another network may work".to_owned()
    } else {
        // An address answered, with a handshake that failed or no key: the network is not what is
        // shown to have failed, so no advice aimed at one is given.
        "the addresses did not complete a handshake with the peer".to_owned()
    };
    // `None` is a punch that sent no list at all — the beacon leg failed before one could go
    // out — and naming an undelivered list there would claim an attempt that was never made.
    if let Some(Err(error)) = introduced {
        let _ = write!(text, "; the candidate list was not delivered ({error})");
    }
    text
}

/// Keep one address this dial tried, with the first fault it answered with.
///
/// One address can be dialled twice inside one dial — the beacon's observed address may be one
/// the record already remembers — and a refusal names it once: a second fault from the same
/// address says nothing the first does not, and a list of repeats is a list a reader has to
/// deduplicate to act on. The one exception is a wrong key, which replaces an earlier fault
/// rather than being folded away: it is the fault that outranks the rest.
fn note(tried: &mut Vec<(SocketAddr, AddressError)>, address: SocketAddr, error: AddressError) {
    let Some((_, known)) = tried.iter_mut().find(|(known, _)| *known == address) else {
        tried.push((address, error));
        return;
    };
    // A wrong key outranks an earlier fault from the same address: it is the one fault that
    // becomes an answer of its own, and a timeout recorded first must not hide it.
    if matches!(error, AddressError::WrongPeer { .. })
        && !matches!(known, AddressError::WrongPeer { .. })
    {
        *known = error;
    }
}

/// Why one address did not become the pair's connection. Never reported outward as-is:
/// [`Connections::connect`] folds it into one of the failures a dial can decide — a
/// dial is never `NotTrusted`, which is decided before an address is chosen — and
/// [`AddressError::WrongPeer`] is the one that becomes an answer of its own. The word *dial*
/// is the pair's, one whole try; this is one of the addresses inside it.
#[derive(Clone, Debug)]
pub(crate) enum AddressError {
    Open(String),
    Handshake(String),
    /// No handshake within the dial's budget.
    TimedOut,
    /// A handshake completed and the peer did not answer the version exchange.
    Unfinished,
    NoIdentity,
    WrongPeer {
        expected: Fingerprint,
        presented: Fingerprint,
    },
}

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Open(error) => write!(f, "the connection could not be opened: {error}"),
            Self::Handshake(error) => write!(f, "handshake: {error}"),
            Self::TimedOut => f.write_str("no handshake within the dial's budget"),
            Self::Unfinished => f.write_str(UNFINISHED_CAUSE),
            Self::NoIdentity => f.write_str("the handshake proved no key"),
            Self::WrongPeer {
                expected,
                presented,
            } => write!(
                f,
                "the address presented {presented}, not the peer asked for ({expected})"
            ),
        }
    }
}
