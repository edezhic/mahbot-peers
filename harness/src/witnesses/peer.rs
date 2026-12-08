//! Peer-layer cases: the durable record and the acquaintance ceremony.
//!
//! Every case runs over the simulated link and the injected clock. Nothing here
//! opens a socket or starts a process; a claim that needs a real network is in the
//! capability inventory as unproducible, with what would produce it.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mahbot_peers::identity::PeerId;
use mahbot_peers::internals::beacon::Introduction;
use mahbot_peers::internals::peer::pair::{self, Ceremony, Opening, Outcome, PairError};
use mahbot_peers::internals::peer::{
    COMPARISON_SYMBOLS, Capability, Comparison, ConnectFailure, Connections, Limits,
    MAX_HELD_PEERS, MAX_LABEL_BYTES, MAX_REMEMBERED_ADDRESSES, NotTrustedCause, Pair, Person,
    Presence, RecordError, RecordMalformed, RecordStore, Recovery, Timestamp,
};

use crate::beacon::TestBeacon;
use crate::clock::{MockClock, block_on};
use crate::machine::Machine;
use crate::messages::{FixedMoment, layer_moment};
use crate::pair::Mediator;
use crate::sim::{Sim, within};

use super::rights::{label, person};
use super::support::{BUDGET, binding, io_error, keep_findable, signed_introduction};

/// A moment a case uses; the library never reads one.
pub(super) const NOW: Timestamp = Timestamp::from_unix_seconds(1_000_000);

/// Every service's own throttle names at least [`MIN_THROTTLE_WAIT`]: the delay is a whole-second
/// remainder of the window, so a window one second from turning still names a second rather than
/// "ask now".
pub(crate) fn a_services_own_throttle_names_at_least_a_second() -> Result<(), String> {
    use mahbot_peers::internals::peer::{LISTING_WINDOW, MAX_LISTINGS_PER_WINDOW};
    use mahbot_peers::peer::MIN_THROTTLE_WAIT;

    if MIN_THROTTLE_WAIT < Duration::from_secs(1) {
        return Err(format!(
            "the throttle floor is {MIN_THROTTLE_WAIT:?}, below the one second the layer promises"
        ));
    }
    let sim = Sim::new().map_err(io_error)?;
    let machine = sim.machine().map_err(io_error)?;
    let peer = machine.fingerprint();
    let windows = mahbot_peers::internals::peer::window::Windows::new();
    for _ in 0..MAX_LISTINGS_PER_WINDOW {
        if windows
            .admit(&peer, NOW, LISTING_WINDOW, MAX_LISTINGS_PER_WINDOW)
            .is_some()
        {
            return Err("the window throttled before its limit".to_owned());
        }
    }
    let almost = NOW.plus(LISTING_WINDOW - MIN_THROTTLE_WAIT);
    let delay = windows
        .admit(&peer, almost, LISTING_WINDOW, MAX_LISTINGS_PER_WINDOW)
        .ok_or("the window did not throttle past its limit")?;
    if delay != MIN_THROTTLE_WAIT {
        return Err(format!(
            "a window one second from turning named {delay:?}, not {MIN_THROTTLE_WAIT:?}"
        ));
    }
    Ok(())
}

/// How much of the case's own time one step of a slow person's wait moves: small enough that the
/// session's own keep-alive runs between the steps.
const STEP: Duration = Duration::from_secs(5);

/// How much of the case's own time one pairing may take: enough for both people to compare
/// through a registration's whole lifetime and a half, and consumed only by a case that is stuck.
const PAIRING_BUDGET: Duration = Duration::from_secs(300);

/// The strings one side showed its person, how the person answered, and how long they took.
#[derive(Clone, Default)]
pub(super) struct Shown {
    seen: Arc<Mutex<Vec<String>>>,
    accept: bool,
    /// How much of the case's own time this person spends before answering.
    slow: Option<(MockClock, Duration)>,
}

impl Shown {
    pub(super) fn accepting() -> Self {
        Self {
            seen: Arc::new(Mutex::new(Vec::new())),
            accept: true,
            slow: None,
        }
    }

    pub(super) fn rejecting() -> Self {
        Self {
            accept: false,
            ..Self::accepting()
        }
    }

    /// A person who takes `by` of the case's own time before answering.
    ///
    /// The registration is refreshed at a third of its lifetime, so a comparison that takes
    /// longer than that is compared under a refresh; one that takes longer than the lifetime
    /// itself is compared after the registration would have expired if nothing refreshed it.
    pub(super) fn taking(clock: &MockClock, by: Duration) -> Self {
        Self {
            slow: Some((clock.clone(), by)),
            ..Self::accepting()
        }
    }

    pub(super) fn seen(&self) -> Vec<String> {
        self.seen
            .lock()
            .expect("the shown list is not poisoned")
            .clone()
    }
}

impl Person for Shown {
    async fn ask(&mut self, comparison: Comparison) -> bool {
        self.seen
            .lock()
            .expect("the shown list is not poisoned")
            .push(comparison.to_string());
        if let Some((clock, by)) = &self.slow {
            // To a target rather than by a total, because both people compare at once and share
            // one clock.
            let until = clock.elapsed() + *by;
            while let Some(step) = until
                .checked_sub(clock.elapsed())
                .filter(|left| !left.is_zero())
            {
                clock.advance(step.min(STEP)).await;
                tokio::task::yield_now().await;
            }
        }
        self.accept
    }
}

/// The two sides of one comparison: the machines, how each enters, the people and
/// the stores they write.
pub(super) struct Pairing<'a> {
    pub left: &'a Machine,
    pub right: &'a Machine,
    /// Each machine's one presence: the ceremony runs over it and never registers a session of
    /// its own.
    pub left_presence: &'a Presence,
    pub right_presence: &'a Presence,
    pub left_opens: Opening,
    pub right_opens: Opening,
    pub left_person: Shown,
    pub right_person: Shown,
    pub left_store: &'a RecordStore,
    pub right_store: &'a RecordStore,
}

/// Run one ceremony on each side over one beacon, and hand back both outcomes.
pub(super) async fn pair_together(
    sim: &Sim,
    pairing: Pairing<'_>,
) -> Result<(Result<Outcome, String>, Result<Outcome, String>), String> {
    let Pairing {
        left,
        right,
        left_presence,
        right_presence,
        left_opens,
        right_opens,
        left_person,
        right_person,
        left_store,
        right_store,
    } = pairing;
    let (left_outcome, right_outcome) = within(sim, PAIRING_BUDGET, async {
        let moment = FixedMoment(NOW);
        tokio::join!(
            pair::run(
                left_presence,
                &left.identity,
                left_opens,
                left_store,
                &moment,
                left_person,
            ),
            pair::run(
                right_presence,
                &right.identity,
                right_opens,
                right_store,
                &moment,
                right_person,
            ),
        )
    })
    .await?;
    Ok((
        left_outcome.map_err(|error| error.to_string()),
        right_outcome.map_err(|error| error.to_string()),
    ))
}

pub(super) fn paired(outcome: &Result<Outcome, String>) -> bool {
    matches!(outcome, Ok(Outcome::Paired { .. }))
}

/// What the beacon holds for each machine, at each address.
fn held(beacon: &TestBeacon, expected: &[(PeerId, SocketAddr)]) -> Result<(), String> {
    let snapshot = beacon
        .registry()
        .lock()
        .expect("the beacon registry is not poisoned")
        .snapshot();
    for (peer, address) in expected {
        match snapshot.iter().find(|(id, _)| id == peer) {
            Some((_, found)) if found == address => {}
            Some((_, found)) => {
                return Err(format!(
                    "the beacon holds {} at {found}, not at {address}",
                    peer
                ));
            }
            None => {
                return Err(format!("the beacon holds no registration for {}", peer));
            }
        }
    }
    Ok(())
}

/// Run one ceremony between two fresh machines over one beacon, with the initiator's person
/// taking `left_by` of the case's own time to compare and the responder's person `right_by`, and
/// hand the machines and their presences back once the pair is written and the beacon still holds
/// both.
///
/// `what` names the case in a failure. The presences are the caller's to keep: dropping them
/// unregisters the machines.
pub(super) async fn pair_with_delay(
    sim: &Sim,
    beacon: &TestBeacon,
    left_by: Duration,
    right_by: Duration,
    what: &str,
) -> Result<(Machine, Machine, Presence, Presence), String> {
    let left = sim.machine().map_err(io_error)?;
    let right = sim.machine().map_err(io_error)?;
    let left_store = left.records();
    let right_store = right.records();
    let left_presence = keep_findable(sim, beacon, &left).await?;
    let right_presence = keep_findable(sim, beacon, &right).await?;
    let expected = [
        (left.fingerprint(), left.addr()),
        (right.fingerprint(), right.addr()),
    ];
    held(beacon, &expected)?;
    let (left_outcome, right_outcome) = pair_together(
        sim,
        Pairing {
            left: &left,
            right: &right,
            left_presence: &left_presence,
            right_presence: &right_presence,
            left_opens: Opening::Initiate(right.fingerprint()),
            right_opens: Opening::Respond,
            left_person: Shown::taking(sim.clock(), left_by),
            right_person: Shown::taking(sim.clock(), right_by),
            left_store: &left_store,
            right_store: &right_store,
        },
    )
    .await?;
    if !paired(&left_outcome) || !paired(&right_outcome) {
        return Err(format!(
            "{what} did not pair: {left_outcome:?} / {right_outcome:?}"
        ));
    }
    sim.clock().advance(Duration::from_secs(2)).await;
    held(beacon, &expected)?;
    Ok((left, right, left_presence, right_presence))
}

// ---------------------------------------------------------------------------
// The durable record
// ---------------------------------------------------------------------------

/// A record survives a second open with everything it carries, and the peer's key it stores is the
/// name it is filed under.
///
/// The key is kept whole beside the name rather than recomputed from it, and checked against that
/// name on every read, so a file whose key field was replaced with another machine's valid key is
/// refused instead of trusted.
pub(crate) fn peer_record_round_trips() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let address = std::net::SocketAddr::from(([10, 0, 0, 7], 4444));
        let store = machine.records();
        store
            .record_pairing(peer.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        store
            .record_address(&peer.fingerprint(), address, NOW)
            .map_err(|error| error.to_string())?;
        // A second store over the same root is what a later start reads.
        let store = machine.reopen_records()?;
        let record = store
            .get(&peer.fingerprint())
            .ok_or("the record did not survive the store")?;
        if record.fingerprint() != peer.fingerprint() {
            return Err("the fingerprint is not derived from the stored key".to_owned());
        }
        if record.paired_at() != Some(NOW) {
            return Err(format!("the pairing moment reads {:?}", record.paired_at()));
        }
        if record.last_address() != Some(address) {
            return Err(format!("the address reads {:?}", record.last_address()));
        }
        if record.failures() != 0 || record.attempt().is_some() {
            return Err("a fresh pairing carries failures or an attempt".to_owned());
        }
        // The name is the digest of the key the file stores: the record carries the
        // peer's 1334-byte public key and recomputes the digest from it, rather than
        // keeping a second value beside it.
        let bytes = machine
            .storage()
            .read_record(&peer.fingerprint())
            .map_err(io_error)?;
        let stored = record
            .public_key()
            .ok_or("a paired record carries no public key")?;
        if stored.fingerprint() != record.fingerprint() {
            return Err("the record's name is not the digest of the key it stores".to_owned());
        }
        if !bytes
            .windows(stored.as_bytes().len())
            .any(|window| window == stored.as_bytes())
        {
            return Err("the record does not store the peer's public key".to_owned());
        }
        // The address codec the record and the ceremony share reads both families.
        let v6 = std::net::SocketAddr::from((
            std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            5555,
        ));
        store
            .record_address(&peer.fingerprint(), v6, NOW)
            .map_err(|error| error.to_string())?;
        let store = machine.reopen_records()?;
        if store
            .get(&peer.fingerprint())
            .and_then(|record| record.last_address())
            != Some(v6)
        {
            return Err("an IPv6 address did not survive the record".to_owned());
        }
        // A link-local address without its scope cannot be dialed, so the scope and
        // the flow info are part of the address, not decoration.
        let link_local = std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
            std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
            5555,
            7,
            9,
        ));
        store
            .record_address(&peer.fingerprint(), link_local, NOW)
            .map_err(|error| error.to_string())?;
        let store = machine.reopen_records()?;
        if store
            .get(&peer.fingerprint())
            .and_then(|record| record.last_address())
            != Some(link_local)
        {
            return Err("a link-local address lost its scope or flow info".to_owned());
        }
        // Another machine's valid key in this record's key field: its digest is not the name the
        // file is filed under, so the record is refused rather than trusted.
        let bytes = machine
            .storage()
            .read_record(&peer.fingerprint())
            .map_err(io_error)?;
        let key = peer.identity.public_key().as_bytes();
        let at = bytes
            .windows(key.len())
            .position(|window| window == key)
            .ok_or("the record file does not carry the peer's key")?;
        let stranger = sim.machine().map_err(io_error)?;
        let replacement = stranger.identity.public_key().as_bytes();
        let mut doctored = bytes;
        doctored[at..at + replacement.len()].copy_from_slice(replacement);
        machine
            .storage()
            .write_record(&peer.fingerprint(), &doctored)
            .map_err(io_error)?;
        match machine.storage().records_typed() {
            Err(RecordError::Malformed {
                reason: RecordMalformed::Field { tag: 0x0e, detail },
                ..
            }) if detail.contains("digest") => {}
            Err(error) => {
                return Err(format!(
                    "a record holding another machine's key was refused as `{error}`"
                ));
            }
            Ok(_) => return Err("a record holding another machine's key was read".to_owned()),
        }
        Ok(())
    })
}

#[cfg(unix)]
pub(crate) fn peer_record_refuses_other_readers() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let store = machine.records();
        store
            .record_pairing(peer.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        machine
            .storage()
            .set_record_mode(&peer.fingerprint(), 0o644)
            .map_err(io_error)?;
        match machine.reopen_records() {
            Err(error) if error.contains("not private") => {}
            Err(error) => return Err(format!("the insecure record reads `{error}`")),
            Ok(_) => return Err("a record readable by others was accepted".to_owned()),
        }
        // The repair a person runs reaches a record the store refuses: naming the file
        // does not open the store, so the mode can be put back.
        machine
            .storage()
            .set_record_mode(&peer.fingerprint(), 0o600)
            .map_err(io_error)?;
        match machine.reopen_records() {
            Ok(store) if store.is_paired(&peer.fingerprint()) => Ok(()),
            Ok(_) => Err("a repaired record lost its pairing".to_owned()),
            Err(error) => Err(format!("a repaired record reads `{error}`")),
        }
    })
}

#[cfg(unix)]
pub(crate) fn peer_record_refuses_other_writers() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let store = machine.records();
        store
            .record_pairing(peer.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        // A directory another account can write lets it delete a record, which is a
        // silent un-pairing: the store refuses it as it refuses an insecure file.
        machine
            .storage()
            .set_records_dir_mode(0o777)
            .map_err(io_error)?;
        match machine.reopen_records() {
            Err(error) if error.contains("not private") => {}
            Err(error) => return Err(format!("the insecure directory reads `{error}`")),
            Ok(_) => return Err("a record directory writable by others was accepted".to_owned()),
        }
        // The repair reaches the directory the store refuses, as it reaches a record.
        machine
            .storage()
            .set_records_dir_mode(0o700)
            .map_err(io_error)?;
        match machine.reopen_records() {
            Ok(store) if store.is_paired(&peer.fingerprint()) => Ok(()),
            Ok(_) => Err("a repaired directory lost its pairing".to_owned()),
            Err(error) => Err(format!("a repaired directory reads `{error}`")),
        }
    })
}

pub(crate) fn peer_record_reload_sees_another_process() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        // Two stores over one root, as the self-update window has for a few seconds.
        let first = machine.records();
        let second = machine.reopen_records()?;
        first
            .record_pairing(peer.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        if second.is_paired(&peer.fingerprint()) {
            return Err("a store saw a pairing written after it loaded".to_owned());
        }
        // The read side is the caller's: reload, then trust.
        second.reload().map_err(|error| error.to_string())?;
        if !second.is_paired(&peer.fingerprint()) {
            return Err("a reload did not see the other process's pairing".to_owned());
        }
        // A write from the second process re-reads the file first: the pairing the
        // first wrote is still there, and the address the second wrote is seen by
        // the first after its own reload.
        let address = std::net::SocketAddr::from(([10, 0, 0, 9], 9));
        second
            .record_address(&peer.fingerprint(), address, NOW)
            .map_err(|error| error.to_string())?;
        first.reload().map_err(|error| error.to_string())?;
        let record = first
            .get(&peer.fingerprint())
            .ok_or("the pairing was dropped by the other writer")?;
        if !record.is_paired() || record.paired_at() != Some(NOW) {
            return Err(format!(
                "the pairing reads {record:?} after the other write"
            ));
        }
        if record.last_address() != Some(address) {
            return Err("the first process did not see the address the second wrote".to_owned());
        }
        // A record another process removed is not answered from this store's map either. A write
        // that must not create it re-reads the file, finds nothing and answers nothing, and the
        // store's copy goes with it rather than answering a record the files do not have.
        machine
            .storage()
            .remove_record(&peer.fingerprint())
            .map_err(io_error)?;
        second
            .end_attempt(&peer.fingerprint())
            .map_err(|error| error.to_string())?;
        if second.get(&peer.fingerprint()).is_some() {
            return Err("a store answered a record another process removed".to_owned());
        }
        if second
            .reread(&peer.fingerprint())
            .map_err(|error| error.to_string())?
            .is_some()
        {
            return Err("a store read a record another process removed".to_owned());
        }
        // A write that refuses leaves the same answer: the store's copy is what the file holds,
        // not the record it read before. The first store pairs the peer again and closes the pair;
        // the second, whose map holds nothing for the peer, tries to pair it once more.
        first
            .record_pairing(peer.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        for _ in 0..first.limits().max_failures() {
            first
                .record_failure(&peer.fingerprint())
                .map_err(|error| error.to_string())?;
        }
        match second.record_pairing(peer.identity.public_key(), NOW) {
            Err(RecordError::Closed { .. }) => {}
            other => return Err(format!("a re-pairing of a closed pair answered {other:?}")),
        }
        if !second
            .get(&peer.fingerprint())
            .is_some_and(|record| record.is_closed(&second.limits()))
        {
            return Err(
                "a refused write left the store without the record the file holds".to_owned(),
            );
        }
        Ok(())
    })
}

/// A write of a fact only a pair holds is refused on a record with no pairing moment, and the
/// refusal names the fact it would have written: the file is left as it was.
pub(crate) fn a_pair_only_fact_on_a_stranger_is_refused_naming_it() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let stranger = sim.machine().map_err(io_error)?;
        let store = machine.records();
        // What the runner leaves for a stranger: a failure count, and no pairing moment.
        store
            .record_failure(&stranger.fingerprint())
            .map_err(|error| error.to_string())?;
        let refused =
            mahbot_peers::internals::peer::withdraw_trust(&store, &stranger.fingerprint(), NOW);
        let error = match refused {
            Err(error) => error,
            Ok(()) => {
                return Err("a withdrawal landed on a record with no pairing moment".to_owned());
            }
        };
        match &error {
            RecordError::Unpaired { peer, fact } => {
                if *peer != stranger.fingerprint() {
                    return Err(format!("the refusal names {peer}, not the peer it refused"));
                }
                if *fact != "withdrawal" {
                    return Err(format!(
                        "the refusal names the fact {fact}, not the withdrawal"
                    ));
                }
            }
            other => {
                return Err(format!(
                    "a withdrawal on a stranger's record answered {other:?}"
                ));
            }
        }
        let text = error.to_string();
        if !text.contains("withdrawal") || !text.contains("was not written") {
            return Err(format!("the refusal reads `{text}`"));
        }
        let record = store
            .reread(&stranger.fingerprint())
            .map_err(|error| error.to_string())?
            .ok_or("the refused write left no record")?;
        if record.is_withdrawn() || record.failures() == 0 {
            return Err(format!("the refused write left the record {record:?}"));
        }
        Ok(())
    })
}

/// One record field: `[tag][len u16 big-endian][body]`, as the record module frames it.
fn record_field(bytes: &mut Vec<u8>, tag: u8, body: &[u8]) {
    bytes.push(tag);
    bytes.extend_from_slice(
        &u16::try_from(body.len())
            .expect("a case's record field fits a two-byte length")
            .to_be_bytes(),
    );
    bytes.extend_from_slice(body);
}

/// A store opened over `machine`'s root must refuse its record as malformed, naming the record's
/// file, with `tag`'s field the reason a person acts on.
pub(crate) fn record_refused_at(
    machine: &Machine,
    peer: &PeerId,
    tag: u8,
    what: &str,
) -> Result<(), String> {
    let path = mahbot_peers::peer::paths::record(machine.root.path(), peer);
    match machine.root.records_typed() {
        Err(RecordError::Malformed {
            path: refused,
            reason,
        }) => {
            if refused != path {
                return Err(format!(
                    "{what} was refused naming {}, not {}",
                    refused.display(),
                    path.display()
                ));
            }
            match reason {
                RecordMalformed::Field { tag: found, .. } if found == tag => Ok(()),
                other => Err(format!(
                    "{what} was refused as {other:?}, not as its field {tag:#04x}"
                )),
            }
        }
        Err(error) => Err(format!("{what} was refused as `{error}`, not as malformed")),
        Ok(_) => Err(format!("{what} was read as a record")),
    }
}

/// The address codec the record uses: family, octets, big-endian port, and for IPv6 the flow
/// info and scope id.
fn address_bytes(address: SocketAddr) -> Vec<u8> {
    match address {
        SocketAddr::V4(v4) => {
            let mut bytes = vec![4];
            bytes.extend_from_slice(&v4.ip().octets());
            bytes.extend_from_slice(&v4.port().to_be_bytes());
            bytes
        }
        SocketAddr::V6(v6) => {
            let mut bytes = vec![6];
            bytes.extend_from_slice(&v6.ip().octets());
            bytes.extend_from_slice(&v6.port().to_be_bytes());
            bytes.extend_from_slice(&v6.flowinfo().to_be_bytes());
            bytes.extend_from_slice(&v6.scope_id().to_be_bytes());
            bytes
        }
    }
}

/// A `peers/` directory that is not there is a fault of the moment, not a decision about the
/// peer: the dial defers rather than refusing, the pair is not stopped, and once the directory
/// is back the same dial reaches the peer and the record still says the pair is paired.
pub(crate) fn a_missing_records_directory_is_a_fault_not_a_decision() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let left_store = left.records();
        let right_store = right.records();
        for (store, peer, key, address) in [
            (
                &left_store,
                right.fingerprint(),
                right.identity.public_key(),
                right.addr(),
            ),
            (
                &right_store,
                left.fingerprint(),
                left.identity.public_key(),
                left.addr(),
            ),
        ] {
            store
                .record_pairing(key, NOW)
                .map_err(|error| error.to_string())?;
            store
                .record_address(&peer, address, NOW)
                .map_err(|error| error.to_string())?;
        }
        let _managed_right =
            super::connection::Managed::start(&sim, &beacon, &right, &right_store)?;
        let managed_left = super::connection::Managed::start(&sim, &beacon, &left, &left_store)?;
        // The records directory goes away with nothing in its place: the path is not a
        // directory at this instant, which is a mount that went away, not an absent record.
        let hidden = left.storage().remove_records_dir().map_err(io_error)?;
        match within(
            &sim,
            BUDGET,
            managed_left
                .connections
                .connect(&managed_left.endpoint, &right.fingerprint()),
        )
        .await?
        {
            Err(ConnectFailure::Deferred { peer, .. }) if peer == right.fingerprint() => {}
            other => {
                return Err(format!(
                    "a missing records directory was answered {other:?}, not as deferred"
                ));
            }
        }
        match managed_left.connections.recovery(&right.fingerprint()) {
            Recovery::Waiting {
                last: Some(ConnectFailure::Deferred { .. }),
                ..
            } => {}
            other => {
                return Err(format!(
                    "the pair reads {other:?}, not a wait after a deferral"
                ));
            }
        }
        // Put the directory back: the same dial reaches the peer, and the record still holds
        // the pair rather than having been read as an unpaired machine.
        hidden.restore().map_err(io_error)?;
        let connection = within(
            &sim,
            BUDGET,
            managed_left
                .connections
                .connect(&managed_left.endpoint, &right.fingerprint()),
        )
        .await?
        .map_err(|error| error.to_string())?;
        if connection.remote_address() != right.addr() {
            return Err(format!(
                "the restored dial reached {} instead of {}",
                connection.remote_address(),
                right.addr()
            ));
        }
        let record = left_store
            .get(&right.fingerprint())
            .ok_or("the record is gone after the directory came back")?;
        if !record.is_paired() {
            return Err("the record stopped saying the pair is paired".to_owned());
        }
        Ok(())
    })
}

/// The records' lock another handle holds is a fault of the moment, not a decision: a proof write
/// answers `Busy` and is deferrable, and once the lock is released the write lands and the record
/// is intact. A disproof that meets the same lock is held rather than waited for: the address stops
/// being dialled at once, and the write that follows this case lands it.
///
/// The proof write is the one that answers on its first attempt: a person's act tries the lock for
/// a bounded time first, which is `library.peer.record.person_write_locked_writes_nothing`'s case.
pub(crate) fn a_held_record_lock_is_a_fault_not_a_decision() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let first = machine.records();
        let second = machine.reopen_records()?;
        first
            .record_pairing(peer.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        let address = SocketAddr::from(([10, 0, 0, 31], 4331));
        // An address the record remembers, which this handle then has to disprove while the lock
        // is held by somebody else.
        let wrong = SocketAddr::from(([10, 0, 0, 32], 4332));
        first
            .record_address(&peer.fingerprint(), wrong, NOW)
            .map_err(|error| error.to_string())?;
        let held = machine.storage().lock_record().map_err(io_error)?;
        match second.record_address(&peer.fingerprint(), address, NOW) {
            Err(error @ RecordError::Busy { peer: busy }) => {
                if busy != peer.fingerprint() {
                    return Err("a busy refusal named another peer".to_owned());
                }
                if !error.deferrable() {
                    return Err("a held record lock was not deferrable".to_owned());
                }
            }
            other => return Err(format!("a held record lock answers {other:?}")),
        }
        // The disproof is not waited for and not lost: the write answers the same fault, and the
        // address is out of the list a dial reads from this instant, because a re-read of the
        // record carries the disproof the file does not hold yet.
        // One second after the handshake that recorded it: a disproof of the same whole second as
        // the proof is neither newer nor older, and the case that pins what a tie does is
        // `a_proof_beats_an_older_disproof`.
        match second.forget_address(&peer.fingerprint(), wrong, NOW.plus(Duration::from_secs(1))) {
            Err(error @ RecordError::Busy { .. }) => {
                if !error.deferrable() {
                    return Err("a disproof a held lock delayed was not deferrable".to_owned());
                }
            }
            other => return Err(format!("a held record lock answers {other:?}")),
        }
        let read = second
            .reread(&peer.fingerprint())
            .map_err(|error| error.to_string())?
            .ok_or("the record is gone while the lock is held")?;
        if read.addresses().contains(&wrong) {
            return Err(format!(
                "{wrong} is still in the list a dial reads while its disproof is unpublished"
            ));
        }
        if !read.disproved().contains(&wrong) {
            return Err(format!("{wrong} is not held as disproved by the read"));
        }
        drop(held);
        second
            .record_address(&peer.fingerprint(), address, NOW)
            .map_err(|error| error.to_string())?;
        let record = second
            .reread(&peer.fingerprint())
            .map_err(|error| error.to_string())?
            .ok_or("the record is gone after the lock was released")?;
        if !record.is_paired() || record.last_address() != Some(address) {
            return Err("the write after the lock did not land intact".to_owned());
        }
        // The file itself carries the disproof now: a store that reads nothing but the files sees
        // it, so the fact outlives the process that met it.
        let reopened = machine.reopen_records()?;
        let record = reopened
            .get(&peer.fingerprint())
            .ok_or("the record is gone after it was reopened")?;
        if !record.disproved().contains(&wrong) || record.addresses().contains(&wrong) {
            return Err(format!(
                "the next write of the record did not carry the disproof of {wrong} to the file"
            ));
        }
        Ok(())
    })
}

/// A proof beats an older disproof whatever order the two arrive in.
///
/// The dangerous order is the one a held lock makes: a dial meets another machine's key at an
/// address and the disproof cannot be written, a handshake then proves the address is the peer's,
/// and the write that finally lands the held disproof must not publish it. A false disproof is
/// worse than a lost one — it removes a working address for good — so a strictly newer proof wins
/// whatever order the two arrive in. Two facts of one whole second are neither newer than the
/// other: the record keeps the one written last, and both directions of that tie are driven here.
/// The other order, a disproof older than a proof already on file, is the same rule read the other
/// way; it is checked against the cache the store answers from as well as the file, because a write
/// that carries another held fact must not publish it either. A disproof newer than the proof is
/// the newer news and does remove the address.
pub(crate) fn a_proof_beats_an_older_disproof() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let store = machine.records();
        let worked = SocketAddr::from(([10, 0, 0, 51], 4_511));
        store
            .record_pairing(peer.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        store
            .record_address(&peer.fingerprint(), worked, NOW)
            .map_err(|error| error.to_string())?;
        let disproved_at = NOW.plus(Duration::from_secs(10));
        let proved_at = NOW.plus(Duration::from_secs(20));
        // A disproof of the address that answered with the peer's key a moment ago, made while
        // another writer holds the records' lock: it is held, not written.
        let held = machine.storage().lock_record().map_err(io_error)?;
        match store.forget_address(&peer.fingerprint(), worked, disproved_at) {
            Err(error @ RecordError::Busy { .. }) => {
                if !error.deferrable() {
                    return Err("a disproof a held lock delayed was not deferrable".to_owned());
                }
            }
            other => return Err(format!("a held record lock answers {other:?}")),
        }
        // A handshake at the address proves it is the peer's again while the disproof is still
        // held. It cannot be written either, and it must outrank the disproof from this instant.
        match store.record_address(&peer.fingerprint(), worked, proved_at) {
            Err(RecordError::Busy { .. }) => {}
            other => return Err(format!("a held record lock answers {other:?}")),
        }
        drop(held);
        store
            .record_address(&peer.fingerprint(), worked, proved_at)
            .map_err(|error| error.to_string())?;
        let record = store
            .reread(&peer.fingerprint())
            .map_err(|error| error.to_string())?
            .ok_or("the record is gone after the lock was released")?;
        if record.disproved().contains(&worked) {
            return Err(format!(
                "{worked} answered with the peer's key at {proved_at} and was still published as \
                 disproved by a disproof of {disproved_at}"
            ));
        }
        if !record.addresses().contains(&worked) {
            return Err(format!("{worked} left the list a dial reads"));
        }
        // The other order: the proof is on file and a disproof older than it arrives. It is not
        // applied at all — not to the cache this store answers from, and not to the file.
        store
            .forget_address(&peer.fingerprint(), worked, disproved_at)
            .map_err(|error| error.to_string())?;
        let cached = store
            .get(&peer.fingerprint())
            .ok_or("the record left the cache after the older disproof")?;
        if cached.disproved().contains(&worked) || !cached.addresses().contains(&worked) {
            return Err(format!(
                "a disproof of {disproved_at} was applied to the cache over a proof of {proved_at}"
            ));
        }
        let record = store
            .reread(&peer.fingerprint())
            .map_err(|error| error.to_string())?
            .ok_or("the record is gone after the older disproof")?;
        if record.disproved().contains(&worked) || !record.addresses().contains(&worked) {
            return Err(format!(
                "a disproof of {disproved_at} removed an address a handshake proved at {proved_at}"
            ));
        }
        // The same refused disproof with another fact of this peer held for publication: the write
        // takes the lock, so it carries the held fact and must still neither apply nor publish the
        // disproof the proof on file outranks.
        let carried = SocketAddr::from(([10, 0, 0, 56], 4_516));
        let carried_at = proved_at.plus(Duration::from_secs(5));
        store
            .record_address(&peer.fingerprint(), carried, NOW)
            .map_err(|error| error.to_string())?;
        let held = machine.storage().lock_record().map_err(io_error)?;
        match store.record_address(&peer.fingerprint(), carried, carried_at) {
            Err(RecordError::Busy { .. }) => {}
            other => return Err(format!("a held record lock answers {other:?}")),
        }
        drop(held);
        store
            .forget_address(&peer.fingerprint(), worked, disproved_at)
            .map_err(|error| error.to_string())?;
        let cached = store
            .get(&peer.fingerprint())
            .ok_or("the record left the cache after the write that carried a held fact")?;
        if cached.disproved().contains(&worked) || !cached.addresses().contains(&worked) {
            return Err(format!(
                "a write carrying a held fact applied a disproof of {disproved_at} to the cache \
                 over a proof of {proved_at}"
            ));
        }
        let record = store
            .reread(&peer.fingerprint())
            .map_err(|error| error.to_string())?
            .ok_or("the record is gone after the write that carried a held fact")?;
        if record.disproved().contains(&worked) || !record.addresses().contains(&worked) {
            return Err(format!(
                "a write carrying a held fact published a disproof of {disproved_at} over a proof \
                 of {proved_at}"
            ));
        }
        if !record.addresses().contains(&carried) || record.learned_at(carried) != Some(carried_at)
        {
            return Err(format!(
                "the write carrying a held fact did not publish the proof of {carried}"
            ));
        }
        // A disproof newer than the proof is the newer news, and the address goes.
        let newer = proved_at.plus(Duration::from_secs(10));
        store
            .forget_address(&peer.fingerprint(), worked, newer)
            .map_err(|error| error.to_string())?;
        let record = store
            .reread(&peer.fingerprint())
            .map_err(|error| error.to_string())?
            .ok_or("the record is gone after the newer disproof")?;
        if !record.disproved().contains(&worked) || record.addresses().contains(&worked) {
            return Err(format!(
                "a disproof of {newer} did not remove an address proved at {proved_at}"
            ));
        }
        // A disproof carries no moment of its own, so a proof brings the address back whichever of
        // the two was learned first: this one is older than the disproof that just removed it.
        store
            .record_address(&peer.fingerprint(), worked, disproved_at)
            .map_err(|error| error.to_string())?;
        let record = store
            .reread(&peer.fingerprint())
            .map_err(|error| error.to_string())?
            .ok_or("the record is gone after the older proof")?;
        if record.disproved().contains(&worked) || !record.addresses().contains(&worked) {
            return Err(format!(
                "a proof of {disproved_at}, older than the disproof of {newer}, did not bring \
                 {worked} back"
            ));
        }
        // A proof written after a strictly newer disproof brings the address back.
        store
            .record_address(
                &peer.fingerprint(),
                worked,
                newer.plus(Duration::from_secs(10)),
            )
            .map_err(|error| error.to_string())?;
        let record = store
            .reread(&peer.fingerprint())
            .map_err(|error| error.to_string())?
            .ok_or("the record is gone after the newer proof")?;
        if record.disproved().contains(&worked) || !record.addresses().contains(&worked) {
            return Err(format!(
                "a proof written after the disproof of {newer} did not bring {worked} back"
            ));
        }
        // A proof whose own write cannot land is held like a disproof: an older disproof cannot be
        // published over it, and the next write of the record lands the proof.
        let held_proof = SocketAddr::from(([10, 0, 0, 53], 4_513));
        store
            .record_address(&peer.fingerprint(), held_proof, NOW)
            .map_err(|error| error.to_string())?;
        let held = machine.storage().lock_record().map_err(io_error)?;
        let proof_at = NOW.plus(Duration::from_secs(20));
        let disproof_at = NOW.plus(Duration::from_secs(10));
        match store.record_address(&peer.fingerprint(), held_proof, proof_at) {
            Err(RecordError::Busy { .. }) => {}
            other => return Err(format!("a held record lock answers {other:?}")),
        }
        match store.forget_address(&peer.fingerprint(), held_proof, disproof_at) {
            Err(RecordError::Busy { .. }) => {}
            other => return Err(format!("a held record lock answers {other:?}")),
        }
        drop(held);
        // Any write lands what is held: the proof, and not the disproof that was made before it.
        store
            .record_failure(&peer.fingerprint())
            .map_err(|error| error.to_string())?;
        let record = store
            .reread(&peer.fingerprint())
            .map_err(|error| error.to_string())?
            .ok_or("the record is gone after the held proof")?;
        if record.disproved().contains(&held_proof) {
            return Err(format!(
                "{held_proof} answered with the peer's key at {proof_at} and an older disproof of \
                 {disproof_at} was published over it"
            ));
        }
        if !record.addresses().contains(&held_proof) {
            return Err(format!(
                "the proof of {held_proof} a failed write held was not published"
            ));
        }
        if record.learned_at(held_proof) != Some(proof_at) {
            return Err(format!(
                "the proof of {held_proof} landed with the moment {:?}, not {proof_at}",
                record.learned_at(held_proof)
            ));
        }
        // Durability: see `Machine::reopen_records`.
        let reopened = machine.reopen_records()?;
        let record = reopened
            .get(&peer.fingerprint())
            .ok_or("the record of the held proof is not in the file")?;
        if !record.addresses().contains(&held_proof)
            || record.learned_at(held_proof) != Some(proof_at)
        {
            return Err(format!(
                "a store opened afresh does not read the held proof of {held_proof} from the file"
            ));
        }
        // The mirror: a held proof is not newer news than a disproof that lands after it when that
        // disproof is the newer fact. The write's own decision is the last word in its own write, and
        // the held proof is what is lost.
        let landed = SocketAddr::from(([10, 0, 0, 54], 4_514));
        store
            .record_address(&peer.fingerprint(), landed, NOW)
            .map_err(|error| error.to_string())?;
        let held = machine.storage().lock_record().map_err(io_error)?;
        match store.record_address(
            &peer.fingerprint(),
            landed,
            NOW.plus(Duration::from_secs(10)),
        ) {
            Err(RecordError::Busy { .. }) => {}
            other => return Err(format!("a held record lock answers {other:?}")),
        }
        drop(held);
        store
            .forget_address(
                &peer.fingerprint(),
                landed,
                NOW.plus(Duration::from_secs(20)),
            )
            .map_err(|error| error.to_string())?;
        let record = store
            .reread(&peer.fingerprint())
            .map_err(|error| error.to_string())?
            .ok_or("the record is gone after the landed disproof")?;
        if !record.disproved().contains(&landed) || record.addresses().contains(&landed) {
            return Err(format!(
                "a disproof that is the newer news did not win over the held proof of {landed}"
            ));
        }
        // Two facts of one whole second are neither newer than the other, so the record keeps the
        // one written last: a disproof written after a proof of the same moment removes the
        // address, and a proof written after a disproof of the same moment brings it back.
        let tied = SocketAddr::from(([10, 0, 0, 52], 4_512));
        store
            .record_address(&peer.fingerprint(), tied, NOW)
            .map_err(|error| error.to_string())?;
        store
            .forget_address(&peer.fingerprint(), tied, NOW)
            .map_err(|error| error.to_string())?;
        let record = store
            .reread(&peer.fingerprint())
            .map_err(|error| error.to_string())?
            .ok_or("the record is gone after the tied disproof")?;
        if !record.disproved().contains(&tied) || record.addresses().contains(&tied) {
            return Err(format!(
                "a disproof of {tied} written after a proof of the same moment was not applied"
            ));
        }
        store
            .record_address(&peer.fingerprint(), tied, NOW)
            .map_err(|error| error.to_string())?;
        let record = store
            .reread(&peer.fingerprint())
            .map_err(|error| error.to_string())?
            .ok_or("the record is gone after the tied proof")?;
        if record.disproved().contains(&tied) || !record.addresses().contains(&tied) {
            return Err(format!(
                "a proof of {tied} written after a disproof of the same moment did not bring it back"
            ));
        }
        // A held proof outranks a disproof that arrives later with an older moment. The disproof's
        // own write lands — the lock is free — so it is the merge that must refuse it, not the hold.
        let guarded = SocketAddr::from(([10, 0, 0, 55], 4_515));
        let guarded_at = NOW.plus(Duration::from_secs(30));
        let older = NOW.plus(Duration::from_secs(25));
        let held = machine.storage().lock_record().map_err(io_error)?;
        match store.record_address(&peer.fingerprint(), guarded, guarded_at) {
            Err(RecordError::Busy { .. }) => {}
            other => return Err(format!("a held record lock answers {other:?}")),
        }
        drop(held);
        store
            .forget_address(&peer.fingerprint(), guarded, older)
            .map_err(|error| error.to_string())?;
        let record = store
            .reread(&peer.fingerprint())
            .map_err(|error| error.to_string())?
            .ok_or("the record is gone after a disproof older than a held proof")?;
        if record.disproved().contains(&guarded) || !record.addresses().contains(&guarded) {
            return Err(format!(
                "{guarded} proved at {guarded_at} was removed by a disproof of {older} the store \
                 was holding the proof against"
            ));
        }
        if record.learned_at(guarded) != Some(guarded_at) {
            return Err(format!(
                "the held proof of {guarded} landed with the moment {:?}, not {guarded_at}",
                record.learned_at(guarded)
            ));
        }
        Ok(())
    })
}

/// The address facts held in memory waiting for a write are bounded, not by the peers a machine
/// knows: a fact about one peer beyond [`MAX_HELD_PEERS`] is dropped rather than held, and no more
/// than [`MAX_REMEMBERED_ADDRESSES`] facts about one peer are kept, so a machine that keeps meeting
/// wrong keys cannot grow that memory without limit.
///
/// The cost of a dropped fact is stated in [`MAX_HELD_PEERS`]: a lost disproof is one dial that
/// meets the wrong key again — the address stays one a dial reads — while a lost proof leaves
/// the record's older moment in place, so a disproof newer than that moment can still remove an
/// address the machine had since proved. The case fills the bound with one fact each while another
/// writer holds the lock, then asks for one more of each kind: everything within the bound is
/// carried by the next write of that peer's record and read back from the file by a store opened
/// afresh, the fact beyond it is not, and the dropped proof's address is then removed by a disproof
/// the record would have refused if the proof had been held. It also fills one peer's list beyond
/// [`MAX_REMEMBERED_ADDRESSES`] while the lock is held, and the fact held first is the one that
/// goes.
pub(crate) fn a_fact_beyond_the_held_bound_is_dropped() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let store = machine.records();
        let mut peers = Vec::new();
        for _ in 0..=MAX_HELD_PEERS {
            peers.push(sim.machine().map_err(io_error)?);
        }
        let address = |index: usize| SocketAddr::from(([10, 0, 1, 1], 4_600 + index as u16));
        let learned = |index: usize| SocketAddr::from(([10, 0, 2, 1], 4_700 + index as u16));
        // The fact that ends up beyond the bound in this round is a disproof of an address the
        // record remembers, so the case can show that dropping it leaves the address one a dial
        // reads.
        store
            .record_address(
                &peers[MAX_HELD_PEERS].fingerprint(),
                address(MAX_HELD_PEERS),
                NOW,
            )
            .map_err(|error| error.to_string())?;
        // Every disproof meets the lock another writer holds, so each one is held rather than
        // written — up to the bound.
        let held = machine.storage().lock_record().map_err(io_error)?;
        for (index, peer) in peers.iter().enumerate() {
            // A proof for one peer and a disproof for the rest: the bound holds either kind of
            // fact.
            let written = if index == 0 {
                store.record_address(&peer.fingerprint(), address(index), NOW)
            } else {
                store.forget_address(&peer.fingerprint(), address(index), NOW)
            };
            match written {
                Err(RecordError::Busy { .. }) => {}
                other => return Err(format!("a held record lock answers {other:?}")),
            }
        }
        drop(held);
        // The next write of each record lands what is held for it: every peer within the bound,
        // and none beyond it.
        for (index, peer) in peers.iter().enumerate() {
            // A handshake at another address: it lands whatever the record holds without proving
            // the address that met the wrong key.
            store
                .record_address(&peer.fingerprint(), learned(index), NOW)
                .map_err(|error| error.to_string())?;
        }
        // Durability: see `Machine::reopen_records` — every fact within the bound is in the file,
        // the one beyond it is not.
        let reopened = machine.reopen_records()?;
        for (index, peer) in peers.iter().enumerate() {
            let record = reopened
                .get(&peer.fingerprint())
                .ok_or("the record written for a peer is not in the file")?;
            if index == 0 {
                // The proof: in the list a dial reads, with the moment it was learned at.
                if !record.addresses().contains(&address(index))
                    || record.learned_at(address(index)) != Some(NOW)
                {
                    return Err(format!(
                        "a store opened afresh does not read the held proof of {} from the file",
                        address(index)
                    ));
                }
            } else if index < MAX_HELD_PEERS {
                if !record.disproved().contains(&address(index)) {
                    return Err(format!(
                        "a store opened afresh does not read the held disproof of {} from the file",
                        address(index)
                    ));
                }
            } else if !record.addresses().contains(&address(index))
                || record.disproved().contains(&address(index))
            {
                return Err(format!(
                    "a store opened afresh does not read {} as proved: the disproof of it dropped \
                     at the bound of {MAX_HELD_PEERS} peers was applied",
                    address(index)
                ));
            }
        }
        // The per-peer bound: more facts about one peer than that peer may hold, and the one held
        // first is the one that goes.
        let crowded = sim.machine().map_err(io_error)?;
        let crowd = |index: usize| SocketAddr::from(([10, 0, 5, 1], 5_000 + index as u16));
        store
            .record_pairing(crowded.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        let held = machine.storage().lock_record().map_err(io_error)?;
        for index in 0..=MAX_REMEMBERED_ADDRESSES {
            match store.record_address(&crowded.fingerprint(), crowd(index), NOW) {
                Err(RecordError::Busy { .. }) => {}
                other => return Err(format!("a held record lock answers {other:?}")),
            }
        }
        drop(held);
        // A write that carries what is held without proving anything itself.
        store
            .record_failure(&crowded.fingerprint())
            .map_err(|error| error.to_string())?;
        // Durability again: the four kept facts are in the file, and the one that went is not.
        let fresh = machine.reopen_records()?;
        let record = fresh
            .get(&crowded.fingerprint())
            .ok_or("the record of the peer with more facts than it may hold is not in the file")?;
        if record.addresses().contains(&crowd(0)) {
            return Err(format!(
                "a store opened afresh reads {}: the fact held first was kept beyond the \
                 {MAX_REMEMBERED_ADDRESSES} facts a peer may hold",
                crowd(0)
            ));
        }
        for index in 1..=MAX_REMEMBERED_ADDRESSES {
            if !record.addresses().contains(&crowd(index)) {
                return Err(format!(
                    "a store opened afresh does not read {}: the fact held within the per-peer \
                     bound was lost",
                    crowd(index)
                ));
            }
        }
        // The proof half, which is the one whose loss can remove a working address. A record holds
        // `worked` proved at `NOW`; a later proof of it is attempted while the bound is full, so it
        // is dropped and the record keeps the older moment.
        let proof_peer = sim.machine().map_err(io_error)?;
        let worked = SocketAddr::from(([10, 0, 3, 1], 4_800));
        store
            .record_pairing(proof_peer.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        store
            .record_address(&proof_peer.fingerprint(), worked, NOW)
            .map_err(|error| error.to_string())?;
        let proved_later = NOW.plus(Duration::from_secs(10));
        let disproof_between = NOW.plus(Duration::from_secs(5));
        let another = |index: usize| SocketAddr::from(([10, 0, 4, 1], 4_900 + index as u16));
        let held = machine.storage().lock_record().map_err(io_error)?;
        for (index, peer) in peers.iter().take(MAX_HELD_PEERS).enumerate() {
            match store.record_address(&peer.fingerprint(), another(index), NOW) {
                Err(RecordError::Busy { .. }) => {}
                other => return Err(format!("a held record lock answers {other:?}")),
            }
        }
        match store.record_address(&proof_peer.fingerprint(), worked, proved_later) {
            Err(RecordError::Busy { .. }) => {}
            other => return Err(format!("a held record lock answers {other:?}")),
        }
        drop(held);
        let record = store
            .reread(&proof_peer.fingerprint())
            .map_err(|error| error.to_string())?
            .ok_or("the record of the peer whose proof was dropped is gone")?;
        if record.learned_at(worked) != Some(NOW) {
            return Err(format!(
                "a proof of {worked} beyond the bound of {MAX_HELD_PEERS} peers was held: its \
                 moment reads {:?}",
                record.learned_at(worked)
            ));
        }
        // The cost: a disproof newer than the moment the record kept removes an address this
        // machine had since proved. Had the proof been held, the merge would have refused it.
        store
            .forget_address(&proof_peer.fingerprint(), worked, disproof_between)
            .map_err(|error| error.to_string())?;
        let record = store
            .reread(&proof_peer.fingerprint())
            .map_err(|error| error.to_string())?
            .ok_or("the record of the peer whose proof was dropped is gone")?;
        if !record.disproved().contains(&worked) || record.addresses().contains(&worked) {
            return Err(format!(
                "a disproof of {worked} at {disproof_between} did not remove the address, so the \
                 proof dropped at {proved_later} cost nothing"
            ));
        }
        Ok(())
    })
}

/// An address a record lists in both the address list and the disproved list — what a hand edit
/// leaves — is not this build's record at all: the file is refused, so no dial ever reads it.
pub(crate) fn a_disproved_address_a_record_holds_twice_is_not_dialled() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let address = SocketAddr::from(([10, 0, 0, 41], 4_411));
        let store = machine.records();
        store
            .record_pairing(peer.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        store
            .record_address(&peer.fingerprint(), address, NOW)
            .map_err(|error| error.to_string())?;
        store
            .forget_address(
                &peer.fingerprint(),
                address,
                NOW.plus(Duration::from_secs(1)),
            )
            .map_err(|error| error.to_string())?;
        // The earlier half: a disproved address is not in the list a dial reads, and the record
        // still holds it as disproved.
        let record = store
            .get(&peer.fingerprint())
            .ok_or("the record vanished after a disproof")?;
        if record.addresses().contains(&address) {
            return Err(format!("{address} is still in the list a dial reads"));
        }
        if !record.disproved().contains(&address) {
            return Err("the disproved address was lost".to_owned());
        }
        // A hand edit that names the address again in the address list, with the moment the list
        // now needs beside it, while the disproved list still holds it.
        let storage = machine.storage();
        let mut bytes = storage.read_record(&peer.fingerprint()).map_err(io_error)?;
        let mut listed = vec![1];
        listed.extend_from_slice(&address_bytes(address));
        record_field(&mut bytes, 0x0b, &listed);
        let mut moments = vec![1];
        moments.extend_from_slice(&address_bytes(address));
        moments.extend_from_slice(&NOW.unix_seconds().to_be_bytes());
        record_field(&mut bytes, 0x0c, &moments);
        storage
            .write_record(&peer.fingerprint(), &bytes)
            .map_err(io_error)?;

        record_refused_at(
            &machine,
            &peer.fingerprint(),
            0x0d,
            "an address in the address list and the disproved list",
        )?;
        Ok(())
    })
}

/// A disproved address is remembered, survives a reopen, is removed by a completed handshake
/// at it, and does not by itself keep a record's file.
pub(crate) fn a_record_keeps_which_address_answered_with_another_key() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let address = SocketAddr::from(([10, 0, 0, 21], 4221));
        let store = machine.records();
        store
            .record_pairing(peer.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        store
            .record_address(&peer.fingerprint(), address, NOW)
            .map_err(|error| error.to_string())?;
        store
            .forget_address(
                &peer.fingerprint(),
                address,
                NOW.plus(Duration::from_secs(1)),
            )
            .map_err(|error| error.to_string())?;
        let record = store
            .get(&peer.fingerprint())
            .ok_or("the record vanished")?;
        if record.addresses().contains(&address) {
            return Err("a disproved address is still dialled".to_owned());
        }
        if !record.disproved().contains(&address) {
            return Err("a disproved address was not remembered".to_owned());
        }
        // The fact is the file's, so a restart keeps it.
        let store = machine.reopen_records()?;
        let record = store
            .get(&peer.fingerprint())
            .ok_or("the record did not survive")?;
        if !record.disproved().contains(&address) {
            return Err("the disproved address did not survive a reopen".to_owned());
        }
        // A completed handshake at the address makes it somebody's again.
        store
            .record_address(&peer.fingerprint(), address, NOW)
            .map_err(|error| error.to_string())?;
        let record = store
            .get(&peer.fingerprint())
            .ok_or("the record vanished")?;
        if record.disproved().contains(&address) {
            return Err("a handshake at a disproved address kept it disproved".to_owned());
        }
        if record.last_address() != Some(address) {
            return Err("a handshake at a disproved address was not remembered".to_owned());
        }
        // A record holding only disproved addresses is still nothing to keep.
        let stranger = sim.machine().map_err(io_error)?;
        store
            .begin_attempt(&stranger.fingerprint(), NOW)
            .map_err(|error| error.to_string())?;
        store
            .forget_address(&stranger.fingerprint(), address, NOW)
            .map_err(|error| error.to_string())?;
        store
            .prune_expired(NOW.plus(Duration::from_mins(15)))
            .map_err(|error| error.to_string())?;
        if machine
            .storage()
            .record_exists(&stranger.fingerprint())
            .map_err(io_error)?
        {
            return Err("a record holding only disproved addresses kept its file".to_owned());
        }
        // Nothing at all is named by that peer: the records' lock is one file for the directory,
        // so a ceremony with a stranger leaves no lock file of its own behind either.
        if machine
            .storage()
            .names_record_file(&stranger.fingerprint())
            .map_err(io_error)?
        {
            return Err(
                "a record holding only disproved addresses kept a file beside it".to_owned(),
            );
        }
        Ok(())
    })
}

/// A remembered address carries the moment it last answered, a record that lists an address with
/// no moment or names a moment for an address it does not list is refused naming its file, and a
/// proof strictly older than the address's own moment changes nothing at all.
pub(crate) fn a_remembered_address_carries_its_moment() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let address = SocketAddr::from(([10, 0, 0, 11], 4111));
        let learned = NOW.plus(Duration::from_secs(30));
        let store = machine.records();
        store
            .record_pairing(peer.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        store
            .record_address(&peer.fingerprint(), address, learned)
            .map_err(|error| error.to_string())?;
        let store = machine.reopen_records()?;
        let record = store
            .get(&peer.fingerprint())
            .ok_or("the record did not survive the store")?;
        if record.learned_at(address) != Some(learned) {
            return Err(format!(
                "the moment reads {:?}, not the one the handshake proved",
                record.learned_at(address)
            ));
        }
        if record
            .learned_at(SocketAddr::from(([10, 0, 0, 12], 4112)))
            .is_some()
        {
            return Err("an address the record does not hold has a moment".to_owned());
        }
        // A record this build did not write: the name, one address in the list, and no moment
        // beside it. This build writes a moment for every address it lists, so the record is
        // refused rather than read with an unknown age.
        let older = SocketAddr::from(([10, 0, 0, 13], 4113));
        let mut bytes = b"mahbot-peer-record".to_vec();
        bytes.push(1);
        record_field(&mut bytes, 0x01, peer.fingerprint().as_bytes());
        record_field(&mut bytes, 0x03, &[0]);
        let mut list = vec![1];
        list.extend_from_slice(&address_bytes(older));
        record_field(&mut bytes, 0x0b, &list);
        machine
            .storage()
            .write_record(&peer.fingerprint(), &bytes)
            .map_err(io_error)?;
        record_refused_at(
            &machine,
            &peer.fingerprint(),
            0x0c,
            "an address with no moment",
        )?;
        // And a moment whose address the composed list does not hold: an age belongs to an
        // address the record lists, so this too is a shape this build never writes.
        let stranger = SocketAddr::from(([10, 0, 0, 14], 4114));
        let mut moments = vec![2];
        moments.extend_from_slice(&address_bytes(older));
        moments.extend_from_slice(&learned.unix_seconds().to_be_bytes());
        moments.extend_from_slice(&address_bytes(stranger));
        moments.extend_from_slice(&learned.unix_seconds().to_be_bytes());
        record_field(&mut bytes, 0x0c, &moments);
        machine
            .storage()
            .write_record(&peer.fingerprint(), &bytes)
            .map_err(io_error)?;
        record_refused_at(
            &machine,
            &peer.fingerprint(),
            0x0c,
            "a moment for an address the record does not list",
        )?;
        // The half that follows is about a record this build wrote, and the crafted files above
        // are refused rather than read: the record is rebuilt from the pairing.
        machine
            .storage()
            .remove_record(&peer.fingerprint())
            .map_err(io_error)?;
        let store = machine.reopen_records()?;
        store
            .record_pairing(peer.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        store
            .record_address(&peer.fingerprint(), address, learned)
            .map_err(|error| error.to_string())?;
        // A proof strictly older than the address's own recorded moment changes nothing at all, not
        // even the head of the list: the record keeps the newer moment and the order it had.
        let newer = SocketAddr::from(([10, 0, 0, 15], 4115));
        store
            .record_address(
                &peer.fingerprint(),
                newer,
                learned.plus(Duration::from_secs(10)),
            )
            .map_err(|error| error.to_string())?;
        store
            .record_address(&peer.fingerprint(), address, NOW)
            .map_err(|error| error.to_string())?;
        let record = store
            .get(&peer.fingerprint())
            .ok_or("the record vanished after an older proof")?;
        if record.last_address() != Some(newer) {
            return Err(format!(
                "a proof older than the address's own moment moved the head of the list to {:?}",
                record.last_address()
            ));
        }
        if record.learned_at(address) != Some(learned) {
            return Err(format!(
                "a proof older than the address's own moment moved its moment to {:?}",
                record.learned_at(address)
            ));
        }
        Ok(())
    })
}

pub(crate) fn peer_record_refuses_garbage() -> Result<(), String> {
    block_on(async {
        let root = super::support::temp_root()?;
        let store =
            RecordStore::open(root.path(), Limits::default()).map_err(|error| error.to_string())?;
        let machine = Sim::new().map_err(io_error)?.machine().map_err(io_error)?;
        let peer = machine.fingerprint();
        let path = mahbot_peers::peer::paths::record(root.path(), &peer);
        drop(store);

        let address = SocketAddr::from(([10, 0, 0, 1], 4_111));
        let other = SocketAddr::from(([10, 0, 0, 2], 4_112));
        type Case = (&'static str, Vec<u8>, fn(&RecordMalformed) -> bool);
        let cases: Vec<Case> = vec![
            ("an empty file", Vec::new(), |reason| {
                matches!(reason, RecordMalformed::Empty)
            }),
            ("a foreign magic", b"not a record".to_vec(), |reason| {
                matches!(reason, RecordMalformed::Magic)
            }),
            (
                "version zero",
                {
                    let mut bytes = b"mahbot-peer-record".to_vec();
                    bytes.push(0);
                    bytes
                },
                |reason| matches!(reason, RecordMalformed::Version { .. }),
            ),
            (
                "a body with no name",
                {
                    let mut bytes = b"mahbot-peer-record".to_vec();
                    bytes.push(1);
                    bytes
                },
                |reason| matches!(reason, RecordMalformed::NoName),
            ),
            (
                "a field this build does not write",
                {
                    let mut bytes = b"mahbot-peer-record".to_vec();
                    bytes.push(1);
                    record_field(&mut bytes, 0x01, peer.as_bytes());
                    record_field(&mut bytes, 0x7f, &[0xde, 0xad, 0xbe]);
                    bytes
                },
                |reason| matches!(reason, RecordMalformed::Field { tag: 0x7f, .. }),
            ),
            (
                "a name that is not the file's",
                {
                    let mut bytes = b"mahbot-peer-record".to_vec();
                    bytes.push(1);
                    record_field(&mut bytes, 0x01, &[0x22; 32]);
                    bytes
                },
                |reason| matches!(reason, RecordMalformed::NameMismatch { .. }),
            ),
            (
                "a pairing with no public key",
                {
                    let mut bytes = b"mahbot-peer-record".to_vec();
                    bytes.push(1);
                    record_field(&mut bytes, 0x01, peer.as_bytes());
                    record_field(&mut bytes, 0x02, &NOW.unix_seconds().to_be_bytes());
                    bytes
                },
                |reason| matches!(reason, RecordMalformed::NoPublicKey),
            ),
            (
                "a field only a pair holds, with no pairing moment",
                {
                    let mut bytes = b"mahbot-peer-record".to_vec();
                    bytes.push(1);
                    record_field(&mut bytes, 0x01, peer.as_bytes());
                    record_field(&mut bytes, 0x03, &[0]);
                    record_field(&mut bytes, 0x0e, machine.identity.public_key().as_bytes());
                    bytes
                },
                |reason| matches!(reason, RecordMalformed::Field { tag: 0x02, .. }),
            ),
            (
                "a withdrawal with no last-withdrawal moment",
                {
                    let mut bytes = b"mahbot-peer-record".to_vec();
                    bytes.push(1);
                    record_field(&mut bytes, 0x01, peer.as_bytes());
                    record_field(&mut bytes, 0x02, &NOW.unix_seconds().to_be_bytes());
                    record_field(&mut bytes, 0x03, &[0]);
                    record_field(&mut bytes, 0x0e, machine.identity.public_key().as_bytes());
                    record_field(&mut bytes, 0x05, &NOW.unix_seconds().to_be_bytes());
                    bytes
                },
                |reason| matches!(reason, RecordMalformed::Field { tag: 0x05, .. }),
            ),
            (
                "a withdrawal beside a default",
                {
                    let mut bytes = b"mahbot-peer-record".to_vec();
                    bytes.push(1);
                    record_field(&mut bytes, 0x01, peer.as_bytes());
                    record_field(&mut bytes, 0x02, &NOW.unix_seconds().to_be_bytes());
                    record_field(&mut bytes, 0x03, &[0]);
                    record_field(&mut bytes, 0x0e, machine.identity.public_key().as_bytes());
                    record_field(&mut bytes, 0x05, &NOW.unix_seconds().to_be_bytes());
                    record_field(&mut bytes, 0x0a, &NOW.unix_seconds().to_be_bytes());
                    record_field(&mut bytes, 0x08, &[0; 10]);
                    bytes
                },
                |reason| matches!(reason, RecordMalformed::Field { tag: 0x05, .. }),
            ),
            (
                "a withdrawal beside a right",
                {
                    let mut bytes = b"mahbot-peer-record".to_vec();
                    bytes.push(1);
                    record_field(&mut bytes, 0x01, peer.as_bytes());
                    record_field(&mut bytes, 0x02, &NOW.unix_seconds().to_be_bytes());
                    record_field(&mut bytes, 0x03, &[0]);
                    record_field(&mut bytes, 0x0e, machine.identity.public_key().as_bytes());
                    record_field(&mut bytes, 0x05, &NOW.unix_seconds().to_be_bytes());
                    record_field(&mut bytes, 0x0a, &NOW.unix_seconds().to_be_bytes());
                    // One `write` right for `admin`: capability, label, no term, the default as
                    // its issuer, and no withdrawal or ending of the right's own.
                    let mut right = vec![1];
                    right.extend_from_slice(&5u16.to_be_bytes());
                    right.extend_from_slice(b"admin");
                    right.extend_from_slice(&[0, 1, 0, 0]);
                    record_field(&mut bytes, 0x09, &right);
                    bytes
                },
                |reason| matches!(reason, RecordMalformed::Field { tag: 0x05, .. }),
            ),
            (
                "a last-withdrawal moment earlier than the withdrawal",
                {
                    let mut bytes = b"mahbot-peer-record".to_vec();
                    bytes.push(1);
                    record_field(&mut bytes, 0x01, peer.as_bytes());
                    record_field(&mut bytes, 0x02, &NOW.unix_seconds().to_be_bytes());
                    record_field(&mut bytes, 0x03, &[0]);
                    record_field(&mut bytes, 0x0e, machine.identity.public_key().as_bytes());
                    record_field(&mut bytes, 0x05, &NOW.unix_seconds().to_be_bytes());
                    let earlier = NOW.unix_seconds() - 1;
                    record_field(&mut bytes, 0x0a, &earlier.to_be_bytes());
                    bytes
                },
                |reason| matches!(reason, RecordMalformed::Field { tag: 0x05, .. }),
            ),
            (
                "a record with no failure count",
                {
                    let mut bytes = b"mahbot-peer-record".to_vec();
                    bytes.push(1);
                    record_field(&mut bytes, 0x01, peer.as_bytes());
                    bytes
                },
                |reason| matches!(reason, RecordMalformed::Field { tag: 0x03, .. }),
            ),
            (
                "a field this build writes once, twice",
                {
                    let mut bytes = b"mahbot-peer-record".to_vec();
                    bytes.push(1);
                    record_field(&mut bytes, 0x01, peer.as_bytes());
                    record_field(&mut bytes, 0x03, &[0]);
                    record_field(&mut bytes, 0x03, &[1]);
                    bytes
                },
                |reason| matches!(reason, RecordMalformed::Duplicate { tag: 0x03 }),
            ),
            (
                "a repeated address",
                {
                    let mut bytes = b"mahbot-peer-record".to_vec();
                    bytes.push(1);
                    record_field(&mut bytes, 0x01, peer.as_bytes());
                    record_field(&mut bytes, 0x03, &[0]);
                    let mut list = vec![2];
                    list.extend_from_slice(&address_bytes(address));
                    list.extend_from_slice(&address_bytes(address));
                    record_field(&mut bytes, 0x0b, &list);
                    bytes
                },
                |reason| matches!(reason, RecordMalformed::Field { tag: 0x0b, .. }),
            ),
            (
                "an address with no moment",
                {
                    let mut bytes = b"mahbot-peer-record".to_vec();
                    bytes.push(1);
                    record_field(&mut bytes, 0x01, peer.as_bytes());
                    record_field(&mut bytes, 0x03, &[0]);
                    let mut list = vec![1];
                    list.extend_from_slice(&address_bytes(address));
                    record_field(&mut bytes, 0x0b, &list);
                    bytes
                },
                |reason| matches!(reason, RecordMalformed::Field { tag: 0x0c, .. }),
            ),
            (
                "a moment for an address the record does not list",
                {
                    let mut bytes = b"mahbot-peer-record".to_vec();
                    bytes.push(1);
                    record_field(&mut bytes, 0x01, peer.as_bytes());
                    record_field(&mut bytes, 0x03, &[0]);
                    let mut list = vec![1];
                    list.extend_from_slice(&address_bytes(address));
                    record_field(&mut bytes, 0x0b, &list);
                    let mut moments = vec![2];
                    moments.extend_from_slice(&address_bytes(address));
                    moments.extend_from_slice(&NOW.unix_seconds().to_be_bytes());
                    moments.extend_from_slice(&address_bytes(other));
                    moments.extend_from_slice(&NOW.unix_seconds().to_be_bytes());
                    record_field(&mut bytes, 0x0c, &moments);
                    bytes
                },
                |reason| matches!(reason, RecordMalformed::Field { tag: 0x0c, .. }),
            ),
            (
                "a disproved address still in the address list",
                {
                    let mut bytes = b"mahbot-peer-record".to_vec();
                    bytes.push(1);
                    record_field(&mut bytes, 0x01, peer.as_bytes());
                    record_field(&mut bytes, 0x03, &[0]);
                    let mut list = vec![1];
                    list.extend_from_slice(&address_bytes(address));
                    record_field(&mut bytes, 0x0b, &list);
                    let mut moments = vec![1];
                    moments.extend_from_slice(&address_bytes(address));
                    moments.extend_from_slice(&NOW.unix_seconds().to_be_bytes());
                    record_field(&mut bytes, 0x0c, &moments);
                    record_field(&mut bytes, 0x0d, &list);
                    bytes
                },
                |reason| matches!(reason, RecordMalformed::Field { tag: 0x0d, .. }),
            ),
        ];
        for (what, bytes, expected) in cases {
            crate::root::write_private(&path, &bytes).map_err(io_error)?;
            let Err(error) = RecordStore::open(root.path(), Limits::default()) else {
                return Err(format!("{what} was read as a record"));
            };
            match &error {
                RecordError::Malformed { reason, .. } if expected(reason) => {}
                _ => return Err(format!("{what} was refused as `{error}`")),
            }
            // A person acting on the refusal needs the file, not only the reason.
            if !error.to_string().contains(&path.display().to_string()) {
                return Err(format!(
                    "{what} was refused without naming the file: {error}"
                ));
            }
        }
        // The name's spelling is part of the format: one peer, one file. The
        // lowercase file from the last case goes, so only the name is judged.
        std::fs::remove_file(&path).map_err(io_error)?;
        let upper = path.with_file_name(format!("{}.record", "AB".repeat(32)));
        crate::root::write_private(&upper, b"not a record").map_err(io_error)?;
        match RecordStore::open(root.path(), Limits::default()) {
            Err(RecordError::Malformed {
                reason: RecordMalformed::Name { .. },
                ..
            }) => {}
            Err(error) => return Err(format!("an uppercase name was refused as `{error}`")),
            Ok(_) => return Err("an uppercase name was read as a record".to_owned()),
        }
        Ok(())
    })
}

/// A record of another version is refused, naming the file and both versions, and so is a record
/// carrying a field this build does not write: neither is read, neither is rewritten, and a store
/// opened over the root refuses rather than answering a record for the peer.
///
/// There is no additivity and no forward compatibility in a record, so a file a later build wrote
/// is a file this build refuses rather than one it reads as its own prefix and writes back.
pub(crate) fn a_record_of_another_version_is_refused() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let store = machine.records();
        store
            .record_pairing(peer.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        let storage = machine.storage();
        let written = storage.read_record(&peer.fingerprint()).map_err(io_error)?;
        let path = mahbot_peers::peer::paths::record(machine.root.path(), &peer.fingerprint());
        // A version this build does not write, and separately a field it does not write: both are
        // a file another build wrote, and both are refused.
        let mut newer = written.clone();
        newer[b"mahbot-peer-record".len()] = 2;
        let mut stranger = written.clone();
        stranger.extend_from_slice(&[0x7f, 0x00, 0x03, 0xde, 0xad, 0xbe]);
        // And a claim this build cannot read: the fact stored inside the record carries the peer
        // protocol's version, and a record holding another build's is refused naming the path
        // rather than read as one with no claim.
        let mut nested = written.clone();
        let mut fact = b"mahbot-peer-binding".to_vec();
        fact.push(2);
        nested.push(0x07);
        nested.extend_from_slice(
            &u16::try_from(fact.len())
                .expect("a fact fits in u16")
                .to_be_bytes(),
        );
        nested.extend_from_slice(&fact);
        // And a claim holding a fact this build does not write: the account field twice, which a
        // fact that arrives may carry (the peer's bytes are the peer's) but a stored one may not.
        let mut repeated = written.clone();
        let mut fact = b"mahbot-peer-binding".to_vec();
        fact.push(1);
        let label_field = |tag: u8, label: &[u8]| {
            let mut body = u16::try_from(label.len())
                .expect("a label fits in u16")
                .to_be_bytes()
                .to_vec();
            body.extend_from_slice(label);
            let mut field = vec![tag];
            field.extend_from_slice(
                &u16::try_from(body.len())
                    .expect("a fact field fits in u16")
                    .to_be_bytes(),
            );
            field.extend_from_slice(&body);
            field
        };
        for _ in 0..2 {
            fact.extend_from_slice(&label_field(0x01, b"an-account"));
        }
        fact.extend_from_slice(&label_field(0x02, b"an-instance"));
        fact.extend_from_slice(&label_field(0x03, b"an-assistant"));
        fact.extend_from_slice(&[0x04, 0x00, 0x08]);
        fact.extend_from_slice(&NOW.unix_seconds().to_be_bytes());
        repeated.push(0x07);
        repeated.extend_from_slice(
            &u16::try_from(fact.len())
                .expect("a fact fits in u16")
                .to_be_bytes(),
        );
        repeated.extend_from_slice(&fact);
        for (what, planted, named) in [
            (
                "a record of another version",
                &newer,
                "the version byte is 2; this build writes 1",
            ),
            (
                "a record carrying a field this build does not write",
                &stranger,
                "field 0x7f is not a field this build reads",
            ),
            (
                "a record carrying a claim of another version",
                &nested,
                "field 0x07 the fact's version byte is 2; this build writes 1",
            ),
            (
                "a record carrying a claim this build does not write",
                &repeated,
                "field 0x07 is not a fact this build writes",
            ),
        ] {
            storage
                .write_record(&peer.fingerprint(), planted)
                .map_err(io_error)?;
            match machine.root.records_typed() {
                Err(RecordError::Malformed {
                    path: refused,
                    reason,
                }) => {
                    let said = reason.to_string();
                    if !said.contains(named) {
                        return Err(format!("{what} was refused as `{said}`, not `{named}`"));
                    }
                    if refused != path {
                        return Err(format!(
                            "{what} was refused naming {}, not {}",
                            refused.display(),
                            path.display()
                        ));
                    }
                }
                Err(error) => return Err(format!("{what} was refused as `{error}`")),
                Ok(_) => return Err(format!("{what} was read as a record")),
            }
            if storage.read_record(&peer.fingerprint()).map_err(io_error)? != *planted {
                return Err(format!("the refusal of {what} rewrote the file"));
            }
        }
        Ok(())
    })
}

pub(crate) fn peer_record_never_unpairs() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let store = machine.records();
        store
            .record_pairing(peer.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        store
            .record_address(
                &peer.fingerprint(),
                std::net::SocketAddr::from(([10, 0, 0, 2], 2)),
                NOW,
            )
            .map_err(|error| error.to_string())?;
        store
            .record_failure(&peer.fingerprint())
            .map_err(|error| error.to_string())?;
        let record = store
            .get(&peer.fingerprint())
            .ok_or("the record a failure was counted in is gone")?;
        if !record.is_paired() || record.paired_at() != Some(NOW) {
            return Err("a later write dropped the pairing or re-dated it".to_owned());
        }
        if record.failures() != 1 {
            return Err(format!("the failure count reads {}", record.failures()));
        }
        if !store.is_paired(&peer.fingerprint()) {
            return Err("the store stopped trusting a paired peer".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn peer_record_survives_restart() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let mut machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let fingerprint = machine.fingerprint();
        let store = machine.records();
        store
            .record_pairing(peer.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        store
            .record_address(&peer.fingerprint(), peer.addr(), NOW)
            .map_err(|error| error.to_string())?;
        // An unfinished attempt is recorded with its expiry, so the restart has one
        // more fact to keep.
        let attempt = store
            .begin_attempt(&peer.fingerprint(), NOW)
            .map_err(|error| error.to_string())?;
        drop(store);
        machine.restart().await?;
        if machine.fingerprint() != fingerprint {
            return Err("a restart changed the machine's identity".to_owned());
        }
        let store = machine.records();
        let record = store
            .get(&peer.fingerprint())
            .ok_or("the record did not survive the restart")?;
        if !record.is_paired() || record.last_address() != Some(peer.addr()) {
            return Err(format!("after the restart the record reads {record:?}"));
        }
        let kept = record
            .attempt()
            .ok_or("the restart dropped the unfinished attempt")?;
        if kept.expires_at != attempt.expires_at || kept.lifetime != attempt.lifetime {
            return Err(format!(
                "the attempt reads {kept:?} after the restart, not {attempt:?}"
            ));
        }
        // The kept attempt still guards the peer, and its expiry still ends it.
        match store.begin_attempt(&peer.fingerprint(), NOW.plus(Duration::from_secs(1))) {
            Err(RecordError::AttemptInProgress { .. }) => {}
            other => return Err(format!("the restart lost the attempt's guard: {other:?}")),
        }
        let later = attempt.expires_at.plus(Duration::from_secs(1));
        store
            .prune_expired(later)
            .map_err(|error| error.to_string())?;
        if store
            .get(&peer.fingerprint())
            .and_then(|record| record.attempt())
            .is_some()
        {
            return Err("the attempt outlived the expiry the restart kept".to_owned());
        }
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// The ceremony
// ---------------------------------------------------------------------------

pub(crate) fn pairing_computes_one_string() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let left_store = left.records();
        let right_store = right.records();
        let left_shown = Shown::accepting();
        let right_shown = Shown::accepting();
        let left_presence = keep_findable(&sim, &beacon, &left).await?;
        let right_presence = keep_findable(&sim, &beacon, &right).await?;
        let (left_outcome, right_outcome) = pair_together(
            &sim,
            Pairing {
                left: &left,
                right: &right,
                left_presence: &left_presence,
                right_presence: &right_presence,
                left_opens: Opening::Initiate(right.fingerprint()),
                right_opens: Opening::Respond,
                left_person: left_shown.clone(),
                right_person: right_shown.clone(),
                left_store: &left_store,
                right_store: &right_store,
            },
        )
        .await?;
        if !paired(&left_outcome) || !paired(&right_outcome) {
            return Err(format!(
                "the pair did not complete: {left_outcome:?} / {right_outcome:?}"
            ));
        }
        let left_seen = left_shown.seen();
        let right_seen = right_shown.seen();
        if left_seen.len() != 1 || right_seen.len() != 1 {
            return Err(format!(
                "the people were shown {left_seen:?} and {right_seen:?}, not one comparison each"
            ));
        }
        if left_seen != right_seen {
            return Err(format!(
                "the two machines computed different strings: {left_seen:?} and {right_seen:?}"
            ));
        }
        let string = &left_seen[0];
        if string.len() != COMPARISON_SYMBOLS
            || !string
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || (b'2'..=b'7').contains(&byte))
        {
            return Err(format!("`{string}` is not six RFC 4648 base32 symbols"));
        }
        if !left_store.is_paired(&right.fingerprint())
            || !right_store.is_paired(&left.fingerprint())
        {
            return Err("both people confirmed but a side did not record the pair".to_owned());
        }
        // The outcome carries the peer's beacon-observed address, but the record
        // does not store it: only an authenticated connection does.
        if left_store
            .get(&right.fingerprint())
            .and_then(|record| record.last_address())
            .is_some()
        {
            return Err("the pairing wrote an address no connection authenticated".to_owned());
        }
        match &left_outcome {
            Ok(Outcome::Paired { address, .. }) if *address == Some(right.addr()) => {}
            other => {
                return Err(format!(
                    "the initiator's outcome carries {other:?}, not the peer's address"
                ));
            }
        }
        Ok(())
    })
}

pub(crate) fn pairing_records_only_after_both_confirm() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let left_store = left.records();
        let right_store = right.records();
        let left_presence = keep_findable(&sim, &beacon, &left).await?;
        let right_presence = keep_findable(&sim, &beacon, &right).await?;
        let (left_outcome, right_outcome) = pair_together(
            &sim,
            Pairing {
                left: &left,
                right: &right,
                left_presence: &left_presence,
                right_presence: &right_presence,
                left_opens: Opening::Initiate(right.fingerprint()),
                right_opens: Opening::Respond,
                left_person: Shown::rejecting(),
                right_person: Shown::accepting(),
                left_store: &left_store,
                right_store: &right_store,
            },
        )
        .await?;
        if !matches!(left_outcome, Ok(Outcome::Rejected { .. })) {
            return Err(format!("the rejecting side ended {left_outcome:?}"));
        }
        if !matches!(right_outcome, Ok(Outcome::PeerRejected { .. })) {
            return Err(format!("the confirming side ended {right_outcome:?}"));
        }
        if left_store.is_paired(&right.fingerprint()) || right_store.is_paired(&left.fingerprint())
        {
            return Err("a one-sided rejection still recorded the pair".to_owned());
        }
        let left_record = left_store
            .get(&right.fingerprint())
            .ok_or("the rejecting side kept no record")?;
        if left_record.failures() != 1 {
            return Err(format!(
                "the rejecting side counted {} failures, not one",
                left_record.failures()
            ));
        }
        let right_record = right_store.get(&left.fingerprint());
        if right_record.as_ref().map_or(0, |record| record.failures()) != 0 {
            return Err(format!(
                "the confirming side counted failures: {right_record:?}"
            ));
        }
        Ok(())
    })
}

pub(crate) fn pairing_is_repeatable_until_both_hold() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let left_store = left.records();
        let right_store = right.records();
        let left_presence = keep_findable(&sim, &beacon, &left).await?;
        let right_presence = keep_findable(&sim, &beacon, &right).await?;
        let (first_left, first_right) = pair_together(
            &sim,
            Pairing {
                left: &left,
                right: &right,
                left_presence: &left_presence,
                right_presence: &right_presence,
                left_opens: Opening::Initiate(right.fingerprint()),
                right_opens: Opening::Respond,
                left_person: Shown::accepting(),
                right_person: Shown::accepting(),
                left_store: &left_store,
                right_store: &right_store,
            },
        )
        .await?;
        if !paired(&first_left) || !paired(&first_right) {
            return Err("the first ceremony did not pair both sides".to_owned());
        }
        // One side loses its record, as a restored backup or a deleted file does.
        right
            .storage()
            .remove_record(&left.fingerprint())
            .map_err(io_error)?;
        right_store.reload().map_err(|error| error.to_string())?;
        if right_store.is_paired(&left.fingerprint()) {
            return Err("the removed record was still trusted".to_owned());
        }
        // The side that holds it keeps it and compares again; the other runs it.
        let left_shown = Shown::accepting();
        let right_shown = Shown::accepting();
        let (second_left, second_right) = pair_together(
            &sim,
            Pairing {
                left: &left,
                right: &right,
                left_presence: &left_presence,
                right_presence: &right_presence,
                left_opens: Opening::Initiate(right.fingerprint()),
                right_opens: Opening::Respond,
                left_person: left_shown.clone(),
                right_person: right_shown.clone(),
                left_store: &left_store,
                right_store: &right_store,
            },
        )
        .await?;
        if !paired(&second_left) || !paired(&second_right) {
            return Err(format!(
                "the one-sided pair did not repair: {second_left:?} / {second_right:?}"
            ));
        }
        if left_shown.seen().len() != 1 || right_shown.seen().len() != 1 {
            return Err("the repair did not compare again on both sides".to_owned());
        }
        // Both hold it now: the ceremony answers "paired" and shows nothing.
        let left_shown = Shown::accepting();
        let right_shown = Shown::accepting();
        let (third_left, third_right) = pair_together(
            &sim,
            Pairing {
                left: &left,
                right: &right,
                left_presence: &left_presence,
                right_presence: &right_presence,
                left_opens: Opening::Initiate(right.fingerprint()),
                right_opens: Opening::Respond,
                left_person: left_shown.clone(),
                right_person: right_shown.clone(),
                left_store: &left_store,
                right_store: &right_store,
            },
        )
        .await?;
        if !matches!(third_left, Ok(Outcome::AlreadyPaired { .. }))
            || !matches!(third_right, Ok(Outcome::AlreadyPaired { .. }))
        {
            return Err(format!(
                "a paired pair ran the ceremony again: {third_left:?} / {third_right:?}"
            ));
        }
        if !left_shown.seen().is_empty() || !right_shown.seen().is_empty() {
            return Err("a paired pair showed a comparison".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn pairing_refuses_own_identity() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let store = machine.records();
        let presence = keep_findable(&sim, &beacon, &machine).await?;
        let moment = FixedMoment(NOW);
        let outcome = within(
            &sim,
            BUDGET,
            pair::run(
                &presence,
                &machine.identity,
                Opening::Initiate(machine.fingerprint()),
                &store,
                &moment,
                Shown::accepting(),
            ),
        )
        .await?
        .map_err(|error| error.to_string());
        if !matches!(outcome, Err(ref error) if error.contains("own identity")) {
            return Err(format!(
                "a peer with this machine's own key ended {outcome:?}"
            ));
        }
        if store.get(&machine.fingerprint()).is_some() {
            return Err("the refused ceremony wrote a record".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn pairing_closes_after_three_rejections() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let left_store = left.records();
        let right_store = right.records();
        let left_presence = keep_findable(&sim, &beacon, &left).await?;
        let right_presence = keep_findable(&sim, &beacon, &right).await?;
        for attempt in 1..=3 {
            let (left_outcome, _) = pair_together(
                &sim,
                Pairing {
                    left: &left,
                    right: &right,
                    left_presence: &left_presence,
                    right_presence: &right_presence,
                    left_opens: Opening::Initiate(right.fingerprint()),
                    right_opens: Opening::Respond,
                    left_person: Shown::rejecting(),
                    right_person: Shown::accepting(),
                    left_store: &left_store,
                    right_store: &right_store,
                },
            )
            .await?;
            if !matches!(left_outcome, Ok(Outcome::Rejected { .. })) {
                return Err(format!("attempt {attempt} ended {left_outcome:?}"));
            }
        }
        if !left_store.is_closed(&right.fingerprint()) {
            return Err("three rejections did not close the pair".to_owned());
        }
        // A restart does not clear it: a fresh open of the same root reads the
        // files, not the map this case wrote through.
        drop(left_store);
        let left_store = left.reopen_records()?;
        if !left_store.is_closed(&right.fingerprint()) {
            return Err("a fresh open of the root cleared the closed pair".to_owned());
        }
        let moment = FixedMoment(NOW);
        let refused = within(
            &sim,
            BUDGET,
            pair::run(
                &left_presence,
                &left.identity,
                Opening::Initiate(right.fingerprint()),
                &left_store,
                &moment,
                Shown::accepting(),
            ),
        )
        .await?
        .map_err(|error| error.to_string());
        if !matches!(refused, Err(ref error) if error.contains("closed")) {
            return Err(format!("a closed pair started a ceremony: {refused:?}"));
        }
        // A connection attempt names the closure rather than the absence of a
        // record: "not trusted" is decided locally, and the cause is the closure.
        let endpoint = left.endpoint().map_err(|error| error.to_string())?;
        let manager = Connections::new(
            &left.identity,
            left_store.clone(),
            crate::messages::manager_moment(&sim),
            None,
            sim.clock().runtime(),
            &left.transport,
        )
        .map_err(|error| error.to_string())?;
        let refused = within(
            &sim,
            BUDGET,
            manager.connect(&endpoint, &right.fingerprint()),
        )
        .await?;
        match refused {
            Err(ConnectFailure::NotTrusted {
                cause: NotTrustedCause::Closed,
                ..
            }) => {}
            other => return Err(format!("a closed pair connected as {other:?}")),
        }
        // A person clears it on this machine, through the audited act.
        mahbot_peers::internals::peer::rights::new(
            left_store.clone(),
            left.audit()?,
            crate::messages::layer_moment(left.clock.clone()),
        )
        .clear_attempt_lock(&right.fingerprint(), person("egor")?)
        .map_err(|error| error.to_string())?;
        if left_store.is_closed(&right.fingerprint()) {
            return Err("a person's clear did not reopen the pair".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn pairing_attempt_expires() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let store = machine.records();
        let limits = store.limits();
        let first = store
            .begin_attempt(&peer.fingerprint(), NOW)
            .map_err(|error| error.to_string())?;
        if first.expires_at <= NOW || first.lifetime != limits.attempt_lifetime() {
            return Err(format!("the attempt reads {first:?}"));
        }
        match store.begin_attempt(&peer.fingerprint(), NOW.plus(Duration::from_secs(1))) {
            Err(RecordError::AttemptInProgress { .. }) => {}
            other => return Err(format!("a live attempt was not refused: {other:?}")),
        }
        // Past its lifetime it stops being one, without a person doing anything.
        let later = NOW
            .plus(limits.attempt_lifetime())
            .plus(Duration::from_secs(1));
        if store.begin_attempt(&peer.fingerprint(), later).is_err() {
            return Err("an expired attempt still blocked a new one".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn pairing_payload_never_carries_the_string() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let mut sent = Vec::new();
        let (mut left_ceremony, first) = Ceremony::initiate(
            left.identity.public_key(),
            right.fingerprint(),
            Some(left.addr()),
            false,
        )
        .map_err(|error| error.to_string())?;
        sent.push(first.clone());
        let opening = signed_introduction(&left, &right, first)?;
        let (mut right_ceremony, step) = Ceremony::respond(
            right.identity.public_key(),
            &opening,
            Some(right.addr()),
            false,
        )
        .map_err(|error| error.to_string())?;
        // Flight 2: the responder's commitment and fresh value.
        let second = step.send.ok_or("the responder sent nothing")?;
        sent.push(second.clone());
        let to_left = signed_introduction(&right, &left, second)?;
        let left_step = left_ceremony
            .receive(&to_left)
            .map_err(|error| error.to_string())?;
        // Flight 3: the initiator's fresh value.
        let third = left_step.send.ok_or("the initiator sent no fresh value")?;
        sent.push(third.clone());
        let to_right = signed_introduction(&left, &right, third)?;
        let right_step = right_ceremony
            .receive(&to_right)
            .map_err(|error| error.to_string())?;
        let left_comparison = left_step.show.ok_or("the initiator showed no comparison")?;
        let right_comparison = right_step
            .show
            .ok_or("the responder showed no comparison")?;
        if left_comparison != right_comparison {
            return Err("the two sides showed different comparisons".to_owned());
        }
        // Flight 4 and 5: both confirmations.
        let fourth = left_ceremony
            .confirm(true)
            .map_err(|error| error.to_string())?
            .send
            .ok_or("the initiator sent no confirmation")?;
        sent.push(fourth.clone());
        right_ceremony
            .receive(&signed_introduction(&left, &right, fourth)?)
            .map_err(|error| error.to_string())?;
        let fifth = right_ceremony
            .confirm(true)
            .map_err(|error| error.to_string())?
            .send
            .ok_or("the responder sent no confirmation")?;
        sent.push(fifth.clone());
        left_ceremony
            .receive(&signed_introduction(&right, &left, fifth)?)
            .map_err(|error| error.to_string())?;
        if !left_ceremony.finished() || !right_ceremony.finished() {
            return Err("a side did not finish after both confirmations".to_owned());
        }
        let comparison = mahbot_peers::internals::peer::comparison_bytes(&left_comparison);
        for bytes in &sent {
            // Each flight was parsed by the side that received it — the ceremony calls above
            // fail if one does not parse — so what is left is the bytes.
            if bytes
                .windows(comparison.len())
                .any(|window| window == comparison)
            {
                return Err("a ceremony payload carries the comparison".to_owned());
            }
        }
        Ok(())
    })
}

/// A flight byte outside the two values this build writes is refused rather than read as true, so
/// only a flight written the way this build writes one is recognised at all.
pub(crate) fn a_flight_byte_this_build_does_not_write_is_refused() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        // The opening's flags byte is the third byte of the flight: the version, the kind, then
        // the flags, where this build writes 0 or 1.
        let (_, opening) = Ceremony::initiate(
            left.identity.public_key(),
            right.fingerprint(),
            Some(left.addr()),
            false,
        )
        .map_err(|error| error.to_string())?;
        let mut tampered = opening;
        tampered[2] = 2;
        match Ceremony::respond(
            right.identity.public_key(),
            &signed_introduction(&left, &right, tampered)?,
            Some(right.addr()),
            false,
        ) {
            Err(PairError::Malformed(said))
                if said.contains("the flags are not one this build writes") => {}
            Err(error) => {
                return Err(format!("an opening with flags 2 was refused as `{error}`"));
            }
            Ok(_) => return Err("an opening with flags 2 was answered".to_owned()),
        }
        // A whole ceremony up to the comparison, then the initiator's confirmation with its
        // accepted byte set to 2. That byte is the last of the flight before the 32-byte binding
        // that ends it.
        let (mut left_ceremony, first) = Ceremony::initiate(
            left.identity.public_key(),
            right.fingerprint(),
            Some(left.addr()),
            false,
        )
        .map_err(|error| error.to_string())?;
        let (mut right_ceremony, step) = Ceremony::respond(
            right.identity.public_key(),
            &signed_introduction(&left, &right, first)?,
            Some(right.addr()),
            false,
        )
        .map_err(|error| error.to_string())?;
        let second = step.send.ok_or("the responder sent nothing")?;
        let left_step = left_ceremony
            .receive(&signed_introduction(&right, &left, second)?)
            .map_err(|error| error.to_string())?;
        let third = left_step.send.ok_or("the initiator sent no fresh value")?;
        right_ceremony
            .receive(&signed_introduction(&left, &right, third)?)
            .map_err(|error| error.to_string())?;
        let mut confirmation = left_ceremony
            .confirm(true)
            .map_err(|error| error.to_string())?
            .send
            .ok_or("the initiator sent no confirmation")?;
        let accepted = confirmation.len() - 33;
        confirmation[accepted] = 2;
        match right_ceremony.receive(&signed_introduction(&left, &right, confirmation)?) {
            Err(PairError::Malformed(said))
                if said.contains("the confirmation is not one this build writes") => {}
            Err(error) => {
                return Err(format!(
                    "a confirmation with bit 2 was refused as `{error}`"
                ));
            }
            Ok(_) => return Err("a confirmation with bit 2 was accepted".to_owned()),
        }
        if right_ceremony.finished() {
            return Err("a confirmation with bit 2 finished the ceremony".to_owned());
        }
        Ok(())
    })
}

/// The six symbols name the pair: the same machine comparing with two peers that hold different
/// keys shows two different strings, and the two sides of one ceremony always agree.
///
/// The transcript hashes both machines' public keys and both fresh values, and a name is its
/// key's digest, so what a person compares is bound to the keys they are about to trust. A key
/// change and a name change cannot be told apart from outside — the name *is* the key's digest —
/// so the observable property is the one asserted here: two people who compare against different
/// machines see different symbols, whatever else agrees.
pub(crate) fn pairing_comparison_covers_the_keys() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let left = sim.machine().map_err(io_error)?;
        let first_peer = sim.machine().map_err(io_error)?;
        let second_peer = sim.machine().map_err(io_error)?;
        if first_peer.identity.public_key().as_bytes()
            == second_peer.identity.public_key().as_bytes()
        {
            return Err("the two peers hold the same key".to_owned());
        }
        let left_presence = keep_findable(&sim, &beacon, &left).await?;
        let left_store = left.records();
        let mut comparisons = Vec::new();
        for (peer, peer_presence) in [
            (
                &first_peer,
                keep_findable(&sim, &beacon, &first_peer).await?,
            ),
            (
                &second_peer,
                keep_findable(&sim, &beacon, &second_peer).await?,
            ),
        ] {
            let left_shown = Shown::accepting();
            let peer_shown = Shown::accepting();
            let (left_outcome, peer_outcome) = pair_together(
                &sim,
                Pairing {
                    left: &left,
                    right: peer,
                    left_presence: &left_presence,
                    right_presence: &peer_presence,
                    left_opens: Opening::Initiate(peer.fingerprint()),
                    right_opens: Opening::Respond,
                    left_person: left_shown.clone(),
                    right_person: peer_shown.clone(),
                    left_store: &left_store,
                    right_store: &peer.records(),
                },
            )
            .await?;
            if !paired(&left_outcome) || !paired(&peer_outcome) {
                return Err(format!(
                    "a ceremony did not pair: {left_outcome:?} / {peer_outcome:?}"
                ));
            }
            let here = left_shown.seen();
            let there = peer_shown.seen();
            if here.len() != 1 || here != there {
                return Err(format!(
                    "the two sides of one ceremony showed {here:?} and {there:?}"
                ));
            }
            comparisons.push(here[0].clone());
        }
        if comparisons[0] == comparisons[1] {
            return Err(format!(
                "two peers holding different keys produced the same comparison: {}",
                comparisons[0]
            ));
        }
        Ok(())
    })
}

/// The "already paired" flight both sides holding the pair produces.
fn paired_flight(left: &Machine, right: &Machine) -> Result<Vec<u8>, String> {
    let (_, first) = Ceremony::initiate(
        left.identity.public_key(),
        right.fingerprint(),
        Some(left.addr()),
        true,
    )
    .map_err(|error| error.to_string())?;
    let opening = signed_introduction(left, right, first)?;
    let (_, step) = Ceremony::respond(
        right.identity.public_key(),
        &opening,
        Some(right.addr()),
        true,
    )
    .map_err(|error| error.to_string())?;
    step.send
        .ok_or("the responder sent no paired flight".to_owned())
}

pub(crate) fn pairing_rejects_a_replayed_flight() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        // Attempt one: both confirm, and its two confirmation payloads are kept.
        let (mut first_left, mut first_right) = drive_to_confirmation(&left, &right, false, false)?;
        let first_left_confirm = first_left
            .confirm(true)
            .map_err(|error| error.to_string())?
            .send
            .ok_or("the initiator sent no confirmation")?;
        let first_right_confirm = first_right
            .confirm(true)
            .map_err(|error| error.to_string())?
            .send
            .ok_or("the responder sent no confirmation")?;
        first_right
            .receive(&signed_introduction(
                &left,
                &right,
                first_left_confirm.clone(),
            )?)
            .map_err(|error| error.to_string())?;
        first_left
            .receive(&signed_introduction(
                &right,
                &left,
                first_right_confirm.clone(),
            )?)
            .map_err(|error| error.to_string())?;
        // Attempt two has fresh values: the old flights cannot match its transcript.
        let (mut second_left, mut second_right) =
            drive_to_confirmation(&left, &right, false, false)?;
        match second_left.receive(&signed_introduction(
            &right,
            &left,
            first_right_confirm.clone(),
        )?) {
            Err(mahbot_peers::internals::peer::PairError::BindingMismatch) => {}
            other => {
                return Err(format!(
                    "a replayed confirmation was accepted by the initiator: {other:?}"
                ));
            }
        }
        match second_right.receive(&signed_introduction(
            &left,
            &right,
            first_left_confirm.clone(),
        )?) {
            Err(mahbot_peers::internals::peer::PairError::BindingMismatch) => {}
            other => {
                return Err(format!(
                    "a replayed confirmation was accepted by the responder: {other:?}"
                ));
            }
        }
        // A replayed "already paired" flight is bound to the old commitment too.
        let old_paired = signed_introduction(&right, &left, paired_flight(&left, &right)?)?;
        let (mut third_left, _) = Ceremony::initiate(
            left.identity.public_key(),
            right.fingerprint(),
            Some(left.addr()),
            true,
        )
        .map_err(|error| error.to_string())?;
        match third_left.receive(&old_paired) {
            Err(mahbot_peers::internals::peer::PairError::BindingMismatch) => {}
            other => {
                return Err(format!(
                    "a replayed already-paired flight was accepted: {other:?}"
                ));
            }
        }
        // A machine that holds no record does not accept "already paired" at all: the
        // claim contradicts its own state, and it is refused before any binding is
        // considered.
        let (mut fresh_left, _) = Ceremony::initiate(
            left.identity.public_key(),
            right.fingerprint(),
            Some(left.addr()),
            false,
        )
        .map_err(|error| error.to_string())?;
        match fresh_left.receive(&old_paired) {
            Err(mahbot_peers::internals::peer::PairError::NotPaired) => {}
            other => {
                return Err(format!(
                    "a machine holding no record accepted an already-paired claim: {other:?}"
                ));
            }
        }
        Ok(())
    })
}

/// Drive both sides of one ceremony by hand to the comparison, and hand the two ceremonies back.
fn drive_to_confirmation(
    left: &Machine,
    right: &Machine,
    left_already: bool,
    right_already: bool,
) -> Result<(Ceremony, Ceremony), String> {
    let (mut left_ceremony, first) = Ceremony::initiate(
        left.identity.public_key(),
        right.fingerprint(),
        Some(left.addr()),
        left_already,
    )
    .map_err(|error| error.to_string())?;
    let opening = signed_introduction(left, right, first)?;
    let (mut right_ceremony, step) = Ceremony::respond(
        right.identity.public_key(),
        &opening,
        Some(right.addr()),
        right_already,
    )
    .map_err(|error| error.to_string())?;
    let answer = step.send.ok_or("the responder sent nothing")?;
    let to_left = signed_introduction(right, left, answer)?;
    let left_step = left_ceremony
        .receive(&to_left)
        .map_err(|error| error.to_string())?;
    let reveal = left_step.send.ok_or("the initiator sent no fresh value")?;
    let to_right = signed_introduction(left, right, reveal)?;
    let right_step = right_ceremony
        .receive(&to_right)
        .map_err(|error| error.to_string())?;
    if left_step.show.is_none() || right_step.show.is_none() {
        return Err("a side showed no comparison".to_owned());
    }
    Ok((left_ceremony, right_ceremony))
}

pub(crate) fn pairing_mediator_yields_different_strings() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let left_store = left.records();
        let right_store = right.records();
        let mediator = Mediator::new(&sim, &beacon).await?;
        // A mediator that shared a machine's key would not make the two transcripts
        // differ: it is a party with its own identity and its own registration.
        if mediator.fingerprint() == left.fingerprint()
            || mediator.fingerprint() == right.fingerprint()
        {
            return Err("the mediator shares a machine's identity".to_owned());
        }
        let left_presence = keep_findable(&sim, &beacon, &left).await?;
        if left_presence
            .lookup(&mediator.fingerprint())
            .await
            .map_err(|error| error.to_string())?
            .is_none()
        {
            return Err("the mediator is not registered at the beacon".to_owned());
        }
        let right_presence = keep_findable(&sim, &beacon, &right).await?;
        let left_shown = Shown::rejecting();
        let right_shown = Shown::rejecting();
        let (left_outcome, right_outcome, interposed) =
            within(&sim, Duration::from_secs(90), async {
                let moment = FixedMoment(NOW);
                tokio::join!(
                    pair::run(
                        &left_presence,
                        &left.identity,
                        Opening::Initiate(mediator.fingerprint()),
                        &left_store,
                        &moment,
                        left_shown.clone(),
                    ),
                    pair::run(
                        &right_presence,
                        &right.identity,
                        Opening::Respond,
                        &right_store,
                        &moment,
                        right_shown.clone(),
                    ),
                    mediator.interpose(left.fingerprint(), right.fingerprint()),
                )
            })
            .await?;
        let interposed = interposed?;
        let left_string = interposed
            .left
            .ok_or("the mediator showed the left machine no comparison")?;
        let right_string = interposed
            .right
            .ok_or("the mediator showed the right machine no comparison")?;
        if left_string == right_string {
            return Err(format!(
                "a mediator produced the same string on both sides: {left_string}"
            ));
        }
        if !matches!(left_outcome, Ok(Outcome::Rejected { .. }))
            || !matches!(right_outcome, Ok(Outcome::Rejected { .. }))
        {
            return Err(format!(
                "a person who saw different strings still confirmed: \
                 {left_outcome:?} / {right_outcome:?}"
            ));
        }
        // The two people saw exactly the strings the mediator's two transcripts
        // produced, and those differ.
        let left_human = left_shown.seen();
        let right_human = right_shown.seen();
        if left_human != [left_string.to_string()] || right_human != [right_string.to_string()] {
            return Err(format!(
                "the people saw {left_human:?} and {right_human:?}, \
                 not the mediator's {left_string} and {right_string}"
            ));
        }
        if !matches!(interposed.left_outcome, Outcome::PeerRejected { .. })
            || !matches!(interposed.right_outcome, Outcome::PeerRejected { .. })
        {
            return Err(format!(
                "the mediator did not see both rejections: {:?} / {:?}",
                interposed.left_outcome, interposed.right_outcome
            ));
        }
        if left_store.is_paired(&right.fingerprint()) || right_store.is_paired(&left.fingerprint())
        {
            return Err("a mediated pair was recorded".to_owned());
        }
        if left_store.is_paired(&mediator.fingerprint())
            || right_store.is_paired(&mediator.fingerprint())
        {
            return Err("a machine recorded a pair with the mediator".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn pairing_simultaneous_start_keeps_one() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let left_store = left.records();
        let right_store = right.records();
        let left_shown = Shown::accepting();
        let right_shown = Shown::accepting();
        let left_presence = keep_findable(&sim, &beacon, &left).await?;
        let right_presence = keep_findable(&sim, &beacon, &right).await?;
        let (left_outcome, right_outcome) = pair_together(
            &sim,
            Pairing {
                left: &left,
                right: &right,
                left_presence: &left_presence,
                right_presence: &right_presence,
                left_opens: Opening::Initiate(right.fingerprint()),
                right_opens: Opening::Initiate(left.fingerprint()),
                left_person: left_shown.clone(),
                right_person: right_shown.clone(),
                left_store: &left_store,
                right_store: &right_store,
            },
        )
        .await?;
        if !paired(&left_outcome) || !paired(&right_outcome) {
            return Err(format!(
                "both starting at once left the pair unpaired: {left_outcome:?} / {right_outcome:?}"
            ));
        }
        let left_seen = left_shown.seen();
        let right_seen = right_shown.seen();
        if left_seen.len() != 1 || right_seen.len() != 1 {
            return Err(format!(
                "the people saw {left_seen:?} and {right_seen:?}, not one comparison each"
            ));
        }
        if left_seen != right_seen {
            return Err("the surviving attempt computed different strings".to_owned());
        }
        if !left_store.is_paired(&right.fingerprint())
            || !right_store.is_paired(&left.fingerprint())
        {
            return Err("both people confirmed but a side did not record the pair".to_owned());
        }
        // The smaller fingerprint's attempt is the one that survived: it played
        // the initiator, the larger one yielded and answered.
        let (left_role, right_role) = match (&left_outcome, &right_outcome) {
            (Ok(Outcome::Paired { role: left, .. }), Ok(Outcome::Paired { role: right, .. })) => {
                (*left, *right)
            }
            _ => return Err("a side did not report the role it played".to_owned()),
        };
        let (smaller, larger) = if left.fingerprint() < right.fingerprint() {
            (left_role, right_role)
        } else {
            (right_role, left_role)
        };
        if smaller != mahbot_peers::internals::peer::Role::Initiator
            || larger != mahbot_peers::internals::peer::Role::Responder
        {
            return Err(format!(
                "the smaller fingerprint did not win: smaller {smaller:?}, larger {larger:?}"
            ));
        }
        if left_store
            .get(&right.fingerprint())
            .map(|record| record.failures())
            != Some(0)
            || right_store
                .get(&left.fingerprint())
                .map(|record| record.failures())
                != Some(0)
        {
            return Err("the dropped attempt counted against somebody".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn pairing_ignores_a_foreign_opening() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let first = sim.machine().map_err(io_error)?;
        let second = sim.machine().map_err(io_error)?;
        // The larger machine is the one a simultaneous start makes yield, so a
        // foreign opening flight aimed at it is what could hijack the ceremony.
        let (left, right) = if first.fingerprint() > second.fingerprint() {
            (first, second)
        } else {
            (second, first)
        };
        let third = sim.machine().map_err(io_error)?;
        let left_store = left.records();
        let right_store = right.records();
        let left_shown = Shown::accepting();
        let right_shown = Shown::accepting();
        let left_presence = keep_findable(&sim, &beacon, &left).await?;
        let right_presence = keep_findable(&sim, &beacon, &right).await?;
        let third_presence = keep_findable(&sim, &beacon, &third).await?;
        // A third machine's own opening flight, addressed to the larger machine —
        // the one a simultaneous start makes yield — and delivered before either
        // real ceremony starts reading. Neither side responds, so the presence holds
        // it for a sender no ceremony waits on, and the simultaneous start must not
        // see it, book it as an attempt, or lose its own comparison to it.
        let (_, commit) =
            Ceremony::initiate(third.identity.public_key(), left.fingerprint(), None, false)
                .map_err(|error| error.to_string())?;
        within(
            &sim,
            BUDGET,
            third_presence.introduce(left.fingerprint(), &commit),
        )
        .await?
        .map_err(|error| error.to_string())?;
        let (left_outcome, right_outcome) = within(&sim, Duration::from_secs(90), async {
            let moment = FixedMoment(NOW);
            tokio::join!(
                pair::run(
                    &left_presence,
                    &left.identity,
                    Opening::Initiate(right.fingerprint()),
                    &left_store,
                    &moment,
                    left_shown.clone(),
                ),
                pair::run(
                    &right_presence,
                    &right.identity,
                    Opening::Initiate(left.fingerprint()),
                    &right_store,
                    &moment,
                    right_shown.clone(),
                ),
            )
        })
        .await?;
        let left_outcome = left_outcome.map_err(|error| error.to_string());
        let right_outcome = right_outcome.map_err(|error| error.to_string());
        if !paired(&left_outcome) || !paired(&right_outcome) {
            return Err(format!(
                "a third machine's opening flight ended the pair: \
                 {left_outcome:?} / {right_outcome:?}"
            ));
        }
        if left_shown.seen().len() != 1 || right_shown.seen().len() != 1 {
            return Err("a foreign opening flight cost the pair a comparison".to_owned());
        }
        if left_store.get(&third.fingerprint()).is_some() {
            return Err("a foreign opening flight was booked against its sender".to_owned());
        }
        if !left_store.is_paired(&right.fingerprint())
            || !right_store.is_paired(&left.fingerprint())
        {
            return Err("the pair was not recorded after the intrusion".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn pairing_respond_ignores_a_foreign_payload() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let third = sim.machine().map_err(io_error)?;
        let left_store = left.records();
        let right_store = right.records();
        let left_shown = Shown::accepting();
        let right_shown = Shown::accepting();
        let left_presence = keep_findable(&sim, &beacon, &left).await?;
        let right_presence = keep_findable(&sim, &beacon, &right).await?;
        let third_presence = keep_findable(&sim, &beacon, &third).await?;
        // A malformed payload, then a well-formed flight that does not open a ceremony: neither
        // may end a machine's wait for a real initiator. The presence is what keeps them out of
        // the ceremony — it holds only openings — so this case fails if it ever holds anything
        // else.
        third_presence
            .introduce(left.fingerprint(), b"not a ceremony message")
            .await
            .map_err(|error| error.to_string())?;
        let already_paired = paired_flight(&third, &left)?;
        third_presence
            .introduce(left.fingerprint(), &already_paired)
            .await
            .map_err(|error| error.to_string())?;
        let (left_outcome, right_outcome) = within(&sim, Duration::from_secs(90), async {
            let moment = FixedMoment(NOW);
            tokio::join!(
                pair::run(
                    &left_presence,
                    &left.identity,
                    Opening::Respond,
                    &left_store,
                    &moment,
                    left_shown.clone(),
                ),
                pair::run(
                    &right_presence,
                    &right.identity,
                    Opening::Initiate(left.fingerprint()),
                    &right_store,
                    &moment,
                    right_shown.clone(),
                ),
            )
        })
        .await?;
        let left_outcome = left_outcome.map_err(|error| error.to_string());
        let right_outcome = right_outcome.map_err(|error| error.to_string());
        if !paired(&left_outcome) || !paired(&right_outcome) {
            return Err(format!(
                "a stranger's payload ended the responder's wait: {left_outcome:?} / {right_outcome:?}"
            ));
        }
        if left_shown.seen().len() != 1 || right_shown.seen().len() != 1 {
            return Err("the stranger's payload cost the pair a comparison".to_owned());
        }
        if left_store.get(&third.fingerprint()).is_some() {
            return Err("the stranger's payload was booked against it".to_owned());
        }
        Ok(())
    })
}

/// A pairing attempt over the beacon that meets another build answers the version fact.
///
/// The flight is a ceremony message apart from its number: the presence hands it to the ceremony,
/// which refuses it as [`mahbot_peers::peer::PairError::Version`] naming both numbers, so the
/// person is shown a build disagreement instead of waiting out a timeout. Nothing is booked against
/// the sender and no comparison is shown. The version byte is outside the signature, so anyone who
/// can see the attempt — the beacon included — can send one: it must not count toward the failed
/// comparisons that close a pair, and a genuine ceremony after it must still pair.
pub(crate) fn pairing_answers_a_flight_of_another_build() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let left = sim.machine().map_err(io_error)?;
        let third = sim.machine().map_err(io_error)?;
        let spoken = mahbot_peers::internals::peer::PROTOCOL_VERSION;
        let theirs = spoken + 1;
        let left_store = left.records();
        let third_store = third.records();
        let shown = Shown::accepting();
        let left_presence = keep_findable(&sim, &beacon, &left).await?;
        let third_presence = keep_findable(&sim, &beacon, &third).await?;
        // Two failed comparisons are already on file, so one more would close the pair.
        for _ in 0..2 {
            left_store
                .record_failure(&third.fingerprint())
                .map_err(|error| error.to_string())?;
        }
        let (_, mut opening) = Ceremony::initiate(
            third.identity.public_key(),
            left.fingerprint(),
            Some(third.addr()),
            false,
        )
        .map_err(|error| error.to_string())?;
        opening[0] = theirs;
        third_presence
            .introduce(left.fingerprint(), &opening)
            .await
            .map_err(|error| error.to_string())?;
        let moment = FixedMoment(NOW);
        let outcome = within(
            &sim,
            Duration::from_secs(90),
            pair::run(
                &left_presence,
                &left.identity,
                Opening::Respond,
                &left_store,
                &moment,
                shown.clone(),
            ),
        )
        .await?;
        match outcome {
            Err(mahbot_peers::internals::peer::PairError::Version {
                spoken: ours,
                theirs: answered,
            }) if ours == spoken && answered == theirs => {}
            other => {
                return Err(format!(
                    "a flight of another build was answered `{other:?}`, not as its version"
                ));
            }
        }
        if !shown.seen().is_empty() {
            return Err("a flight of another build showed a comparison".to_owned());
        }
        let record = left_store.get(&third.fingerprint()).ok_or_else(|| {
            "the attempt a flight of another build started has no record".to_owned()
        })?;
        if record.failures() != 2 {
            return Err(format!(
                "a flight of another build counted as a failed comparison: {} on file, not 2",
                record.failures()
            ));
        }
        if record.is_paired() {
            return Err("a flight of another build paired its sender".to_owned());
        }
        if left_store.is_closed(&third.fingerprint()) {
            return Err("a flight of another build closed the pair".to_owned());
        }
        // The attempt the stranger's flight started is left to its own expiry, so the case ends it:
        // what it is about is the count, and a genuine ceremony must still pair.
        left_store
            .end_attempt(&third.fingerprint())
            .map_err(|error| error.to_string())?;
        let (left_outcome, third_outcome) = within(&sim, Duration::from_secs(90), async {
            tokio::join!(
                pair::run(
                    &left_presence,
                    &left.identity,
                    Opening::Respond,
                    &left_store,
                    &moment,
                    shown.clone(),
                ),
                pair::run(
                    &third_presence,
                    &third.identity,
                    Opening::Initiate(left.fingerprint()),
                    &third_store,
                    &moment,
                    Shown::accepting(),
                ),
            )
        })
        .await?;
        let left_outcome = left_outcome.map_err(|error| error.to_string());
        let third_outcome = third_outcome.map_err(|error| error.to_string());
        if !paired(&left_outcome) || !paired(&third_outcome) {
            return Err(format!(
                "a genuine ceremony after a flight of another build did not pair: \
                 {left_outcome:?} / {third_outcome:?}"
            ));
        }
        Ok(())
    })
}

pub(crate) fn pairing_respond_waits_for_its_peer() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let left_store = left.records();
        let right_store = right.records();
        let left_shown = Shown::accepting();
        let right_shown = Shown::accepting();
        let left_presence = keep_findable(&sim, &beacon, &left).await?;
        let right_presence = keep_findable(&sim, &beacon, &right).await?;
        let (left_outcome, right_outcome) = within(&sim, Duration::from_secs(120), async {
            let moment = FixedMoment(NOW);
            let responder = pair::run(
                &left_presence,
                &left.identity,
                Opening::Respond,
                &left_store,
                &moment,
                left_shown.clone(),
            );
            let initiator = async {
                // Longer than the beacon's request bound (15 s) and inside the
                // session's idle timeout: a machine waiting to be paired is the
                // caller's wait, not a failed request.
                sim.clock().advance(Duration::from_secs(30)).await;
                tokio::task::yield_now().await;
                pair::run(
                    &right_presence,
                    &right.identity,
                    Opening::Initiate(left.fingerprint()),
                    &right_store,
                    &moment,
                    right_shown.clone(),
                )
                .await
            };
            tokio::join!(responder, initiator)
        })
        .await?;
        let left_outcome = left_outcome.map_err(|error| error.to_string());
        let right_outcome = right_outcome.map_err(|error| error.to_string());
        if !paired(&left_outcome) || !paired(&right_outcome) {
            return Err(format!(
                "a responder that waited half a minute gave up: {left_outcome:?} / {right_outcome:?}"
            ));
        }
        if left_shown.seen() != right_shown.seen() {
            return Err("the delayed ceremony computed different strings".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn pairing_failure_leaves_no_attempt() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let dead = TestBeacon::start(&sim).map_err(io_error)?;
        let live = TestBeacon::start(&sim).map_err(io_error)?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let left_store = left.records();
        let right_store = right.records();
        // A machine registered with a beacon that then stops answering.
        let dead_presence = keep_findable(&sim, &dead, &left).await?;
        dead.close();
        let moment = FixedMoment(NOW);
        let failed = within(
            &sim,
            Duration::from_secs(60),
            pair::run(
                &dead_presence,
                &left.identity,
                Opening::Initiate(right.fingerprint()),
                &left_store,
                &moment,
                Shown::accepting(),
            ),
        )
        .await?
        .map_err(|error| error.to_string());
        if !matches!(failed, Err(ref error) if error.contains("beacon")) {
            return Err(format!("a dead beacon ended {failed:?}"));
        }
        // No unfinished attempt survives, so nothing blocks the retry the person
        // makes as soon as the beacon is back. A record with no attempt and no
        // pairing is not an attempt.
        if left_store
            .get(&right.fingerprint())
            .is_some_and(|record| record.attempt().is_some())
        {
            return Err("a failure before the first flight left an attempt behind".to_owned());
        }
        // The live beacon is a different endpoint, so each machine registers with it anew.
        drop(dead_presence);
        let left_presence = keep_findable(&sim, &live, &left).await?;
        let right_presence = keep_findable(&sim, &live, &right).await?;
        let (left_outcome, right_outcome) = pair_together(
            &sim,
            Pairing {
                left: &left,
                right: &right,
                left_presence: &left_presence,
                right_presence: &right_presence,
                left_opens: Opening::Initiate(right.fingerprint()),
                right_opens: Opening::Respond,
                left_person: Shown::accepting(),
                right_person: Shown::accepting(),
                left_store: &left_store,
                right_store: &right_store,
            },
        )
        .await?;
        if !paired(&left_outcome) || !paired(&right_outcome) {
            return Err(format!(
                "the retry after a beacon failure was blocked: {left_outcome:?} / {right_outcome:?}"
            ));
        }
        Ok(())
    })
}

/// A ceremony the beacon's departure interrupts is refunded: no failed comparison is booked
/// against the peer and no unfinished attempt is left behind, so the retry a person makes is not
/// refused for an attempt's lifetime.
pub(crate) fn a_pairing_interrupted_by_the_beacon_is_refunded() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let left_store = left.records();
        let right_store = right.records();
        let left_presence = keep_findable(&sim, &beacon, &left).await?;
        let right_presence = keep_findable(&sim, &beacon, &right).await?;
        let left_shown = Shown::taking(&sim.clock().clone(), Duration::from_secs(5));
        let ceremony = pair_together(
            &sim,
            Pairing {
                left: &left,
                right: &right,
                left_presence: &left_presence,
                right_presence: &right_presence,
                left_opens: Opening::Initiate(right.fingerprint()),
                right_opens: Opening::Respond,
                left_person: left_shown.clone(),
                right_person: Shown::accepting(),
                left_store: &left_store,
                right_store: &right_store,
            },
        );
        tokio::pin!(ceremony);
        // Wait until the left person has the comparison in hand: the ceremony is held by a human
        // then, and the beacon is stopped underneath it.
        within(&sim, Duration::from_secs(60), async {
            loop {
                if !left_shown.seen().is_empty() {
                    return Ok::<(), String>(());
                }
                tokio::select! {
                    outcome = &mut ceremony => {
                        return Err(format!(
                            "the ceremony ended before the beacon went away: {outcome:?}"
                        ));
                    }
                    () = tokio::task::yield_now() => {}
                }
            }
        })
        .await??;
        beacon.close();
        let (left_outcome, right_outcome) = ceremony.await?;
        if paired(&left_outcome) || paired(&right_outcome) {
            return Err(format!(
                "a ceremony the beacon's departure interrupted paired: {left_outcome:?} / \
                 {right_outcome:?}"
            ));
        }
        // The side that tried to send after the comparison meets the closed connection, so it
        // names the beacon. The side waiting for that confirmation saw only that no flight
        // arrived, and a flight timeout is the honest answer it can give.
        if !matches!(&left_outcome, Err(error) if error.contains("beacon"))
            && !matches!(&right_outcome, Err(error) if error.contains("beacon"))
        {
            return Err(format!(
                "neither side named the beacon that went away: {left_outcome:?} / \
                 {right_outcome:?}"
            ));
        }
        // Nothing is booked against the peer: no failed comparison and no unfinished attempt, so
        // the retry is not refused for an attempt's lifetime.
        for (who, store, other) in [
            ("left", &left_store, right.fingerprint()),
            ("right", &right_store, left.fingerprint()),
        ] {
            if store
                .get(&other)
                .is_some_and(|record| record.failures() > 0 || record.attempt().is_some())
            {
                return Err(format!(
                    "the {who} side kept a failure or an unfinished attempt after the beacon \
                     interrupted the ceremony"
                ));
            }
        }
        Ok(())
    })
}

/// A peer that is reachable and silent is a flight timeout, not a beacon outage.
pub(crate) fn pairing_flight_timeout_is_not_a_beacon_outage() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let left_store = left.records();
        let left_presence = keep_findable(&sim, &beacon, &left).await?;
        // The peer is registered and reachable, and never runs a ceremony.
        let _right_presence = keep_findable(&sim, &beacon, &right).await?;
        let moment = FixedMoment(NOW);
        let failed = within(
            &sim,
            Duration::from_secs(120),
            pair::run(
                &left_presence,
                &left.identity,
                Opening::Initiate(right.fingerprint()),
                &left_store,
                &moment,
                Shown::accepting(),
            ),
        )
        .await?
        .map_err(|error| error.to_string());
        match &failed {
            Err(error) if error.contains("no ceremony flight") && !error.contains("beacon") => {}
            other => return Err(format!("a silent peer ended {other:?}")),
        }
        // The attempt ended without a comparison: it counts against nobody and does
        // not block a retry.
        if left_store
            .get(&right.fingerprint())
            .is_some_and(|record| record.attempt().is_some())
        {
            return Err("a flight timeout left an unfinished attempt".to_owned());
        }
        Ok(())
    })
}

/// Answer a waiting ceremony by hand up to the comparison, and hand the ceremony
/// back.
///
/// The responder takes the opening flight, answers it, takes the initiator's fresh
/// value, and checks it was shown a comparison. A case that drives one side by hand
/// uses this, with the opening side running as a product's does.
async fn answer_to_confirmation(
    presence: &Presence,
    machine: &Machine,
) -> Result<Ceremony, String> {
    let openings = presence.openings();
    let opening = openings.next().await;
    let (mut ceremony, step) = Ceremony::respond(
        machine.identity.public_key(),
        &opening,
        Some(machine.addr()),
        false,
    )
    .map_err(|error| error.to_string())?;
    let peer = opening.from();
    // From here the ceremony is this peer's: its reveal arrives on this handle and no other
    // peer's flight does.
    drop(openings);
    let flights = presence.flights(peer);
    let answer = step.send.ok_or("the responder sent no answer")?;
    presence
        .introduce(peer, &answer)
        .await
        .map_err(|error| error.to_string())?;
    let reveal = flights.next().await;
    let step = ceremony
        .receive(&reveal)
        .map_err(|error| error.to_string())?;
    if step.show.is_none() {
        return Err("the responder was shown no comparison".to_owned());
    }
    Ok(ceremony)
}

/// A comparison nobody answered is the attempt expiring, not a beacon outage.
pub(crate) fn pairing_attempt_expiry_is_its_own_failure() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        // A stated short lifetime, recorded with the attempt: the wait this case
        // proves does not have to be the default fifteen minutes of virtual time.
        let left_store =
            left.records_with(Limits::default().with_attempt_lifetime(Duration::from_secs(2)))?;
        let left_presence = keep_findable(&sim, &beacon, &left).await?;
        let right_presence = keep_findable(&sim, &beacon, &right).await?;
        // The responder is driven by hand to the comparison and never confirms: the
        // initiator's wait for that confirmation is the attempt's lifetime.
        let responder = async {
            answer_to_confirmation(&right_presence, &right).await?;
            Ok::<(), String>(())
        };
        let shown = Shown::accepting();
        // The attempt's deadline is the caller's moment, so this case supplies the
        // virtual clock's reading: a constant moment would keep "what is left" at the
        // full lifetime for ever, which is the caller's bug, not the ceremony's.
        let clock = sim.clock().clone();
        let moment = layer_moment(clock);
        let (failed, responder) = within(&sim, Duration::from_secs(120), async {
            tokio::join!(
                pair::run(
                    &left_presence,
                    &left.identity,
                    Opening::Initiate(right.fingerprint()),
                    &left_store,
                    &*moment,
                    shown.clone(),
                ),
                responder,
            )
        })
        .await?;
        responder?;
        let failed = failed.map_err(|error| error.to_string());
        let expected = format!(
            "the attempt with {} expired before the ceremony reached an outcome",
            right.fingerprint()
        );
        match &failed {
            Err(error) if *error == expected => {}
            other => {
                return Err(format!(
                    "an unanswered comparison ended {other:?}, not `{expected}`"
                ));
            }
        }
        if left_store
            .get(&right.fingerprint())
            .is_some_and(|record| record.attempt().is_some())
        {
            return Err("an expired attempt stayed recorded".to_owned());
        }
        Ok(())
    })
}

/// A right that says it ended and names no term is not a row this build can read: the
/// decision's moment is the term's end, so the shape is refused where it is decoded
/// rather than left to be answered from a row that has no moment to name.
pub(crate) fn an_ending_without_a_term_is_not_a_record() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        // `[capability][label][term][issuer][withdrawn][ended]`, with the term absent and
        // the ending present: a shape this build never writes.
        let mut body = vec![1u8];
        body.extend_from_slice(&5u16.to_be_bytes());
        body.extend_from_slice(b"admin");
        body.push(0);
        body.push(1);
        body.push(0);
        body.push(1);
        body.extend_from_slice(&NOW.unix_seconds().to_be_bytes());
        let mut record = b"mahbot-peer-record".to_vec();
        record.push(1);
        record.extend_from_slice(&[0x01, 0x00, 0x20]);
        record.extend_from_slice(peer.fingerprint().as_bytes());
        record.push(0x09);
        record.extend_from_slice(
            &u16::try_from(body.len())
                .map_err(|_| "the right is too long to frame".to_owned())?
                .to_be_bytes(),
        );
        record.extend_from_slice(&body);
        let storage = machine.storage();
        storage
            .write_record(&peer.fingerprint(), &record)
            .map_err(io_error)?;
        match storage.records_typed() {
            Err(RecordError::Malformed {
                reason: RecordMalformed::Field { tag: 0x09, detail },
                ..
            }) => {
                if !detail.contains("no term") {
                    return Err(format!("the refusal reads `{detail}`, not a missing term"));
                }
                Ok(())
            }
            Err(error) => Err(format!(
                "the ending without a term was refused as `{error}`"
            )),
            Ok(_) => Err("a right that ended without a term was read as a record".to_owned()),
        }
    })
}

/// A write that would cross the record's size cap is refused before it lands.
pub(crate) fn peer_record_refuses_an_oversized_write() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let store = machine.records();
        store
            .record_pairing(peer.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        // Pad the record with `DEFAULT` markers for distinct assistants, as a machine that has
        // bound this peer to many assistants has them: the address field this build adds would
        // cross the cap.
        let mut bytes = machine
            .storage()
            .read_record(&peer.fingerprint())
            .map_err(io_error)?;
        let cap = usize::try_from(mahbot_peers::internals::peer::MAX_RECORD_BYTES)
            .expect("the cap fits usize");
        pad_with_defaults(&mut bytes, cap - 6)?;
        machine
            .storage()
            .write_record(&peer.fingerprint(), &bytes)
            .map_err(io_error)?;
        let store = machine.reopen_records()?;
        let before = machine
            .storage()
            .read_record(&peer.fingerprint())
            .map_err(io_error)?;
        match store.record_address(
            &peer.fingerprint(),
            std::net::SocketAddr::from(([10, 0, 0, 1], 1)),
            NOW,
        ) {
            Err(RecordError::TooLarge { .. }) => {}
            other => return Err(format!("an oversized write reads {other:?}")),
        }
        if machine
            .storage()
            .read_record(&peer.fingerprint())
            .map_err(io_error)?
            != before
        {
            return Err("a refused write changed the file".to_owned());
        }
        // The file is still a record this build opens.
        if machine.reopen_records()?.get(&peer.fingerprint()).is_none() {
            return Err("the refused write left the record unreadable".to_owned());
        }
        Ok(())
    })
}

/// Pad `bytes` with `DEFAULT` markers for distinct assistants until it reaches `room` bytes.
///
/// A marker is the pair's assistant and the moment the default acted, and a record refuses a
/// repeated assistant, so every marker names a different one. Each label is as wide as the room
/// left allows, so the padding lands exactly on `room` — which is what makes the next write the
/// one that crosses the cap.
fn pad_with_defaults(bytes: &mut Vec<u8>, room: usize) -> Result<(), String> {
    let mut index = 0u32;
    while bytes.len() < room {
        // `[tag][len u16]`, the label's own `[len u16]`, and the marker's moment.
        let width = (room - bytes.len()).saturating_sub(13).min(MAX_LABEL_BYTES);
        if width == 0 {
            return Err("the record cannot be padded to the cap with markers".to_owned());
        }
        // A label is never empty, and one marker is never the same assistant as another: the
        // digits name the marker, and the padding after them only fills the width. The last
        // marker's room can be narrower than the digits need, so it carries a filler no other
        // marker uses.
        let name = {
            let digits = index.to_string();
            if digits.len() < width {
                let mut name = digits;
                name.push_str(&"a".repeat(width - name.len()));
                name
            } else if digits.len() == width {
                digits
            } else {
                "z".repeat(width)
            }
        };
        if name.len() != width {
            return Err("the padding's label did not fit its width".to_owned());
        }
        let mut body = Vec::with_capacity(width + 10);
        body.extend_from_slice(
            &u16::try_from(width)
                .map_err(|_| "a label is at most 128 bytes".to_owned())?
                .to_be_bytes(),
        );
        body.extend_from_slice(name.as_bytes());
        body.extend_from_slice(&NOW.unix_seconds().to_be_bytes());
        record_field(bytes, 0x08, &body);
        index += 1;
    }
    Ok(())
}

/// How many pairs one peer record accumulates before the cap has to hold: the number of
/// assistants a machine rebinds the same peer to, each with all five capabilities at the
/// longest label a person can supply.
const ACCUMULATED_PAIRS: usize = 9;

/// The `index`-th assistant's label, as long as a label may be.
///
/// Nine distinct names of [`MAX_LABEL_BYTES`], because the label is what a pair's rows carry:
/// a shorter name would leave room the cap does not have to hold.
fn longest_assistant(index: usize) -> String {
    let head = format!("assistant-{index}-");
    let mut name = head.clone();
    name.push_str(&"x".repeat(MAX_LABEL_BYTES - head.len()));
    name
}

/// Nine accumulated pairs, at the longest label, are what the record's cap must hold.
///
/// One peer record keeps every pair the machine has bound it under, and the largest a pair can
/// be is all five capabilities granted by a person whose name is the longest a label may be.
/// Nine such pairs fit: every write succeeds, the file stays inside `MAX_RECORD_BYTES`, the
/// record reopens holding nine pairs' rights and nine default markers, and one more right for
/// the ninth pair — in the largest form a right takes, a person's grant with a term — still
/// fits.
pub(crate) fn the_record_holds_many_pairs_at_their_largest() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        machine
            .records()
            .record_pairing(peer.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        let rights = machine.rights()?;
        let operator = person(&"p".repeat(MAX_LABEL_BYTES))?;
        for index in 0..ACCUMULATED_PAIRS {
            let assistant = label(&longest_assistant(index))?;
            rights
                .bind(
                    &peer.fingerprint(),
                    binding("an-account", "an-instance", &assistant)?,
                )
                .map_err(|error| error.to_string())?;
            for capability in Capability::ALL {
                rights
                    .grant(
                        &Pair::new(peer.fingerprint(), &assistant),
                        capability,
                        operator.clone(),
                        None,
                    )
                    .map_err(|error| {
                        format!("pair {index}'s `{capability}` was refused: {error}")
                    })?;
            }
        }
        let storage = machine.storage();
        let cap = usize::try_from(mahbot_peers::internals::peer::MAX_RECORD_BYTES)
            .expect("the cap fits usize");
        let bytes = storage.read_record(&peer.fingerprint()).map_err(io_error)?;
        if bytes.len() > cap {
            return Err(format!(
                "{ACCUMULATED_PAIRS} pairs at the longest label made a {}-byte record, more \
                 than the {cap}-byte cap",
                bytes.len()
            ));
        }
        // The record reopens, and holds every pair's rights and every pair's default marker.
        drop(rights);
        let reopened = machine.reopen_records()?;
        let record = reopened
            .get(&peer.fingerprint())
            .ok_or("the record of nine pairs did not reopen")?;
        let want = ACCUMULATED_PAIRS * Capability::ALL.len();
        if record.rights().len() != want {
            return Err(format!(
                "the reopened record holds {} rights, not the {want} nine pairs were given",
                record.rights().len()
            ));
        }
        let mut markers = 0;
        for index in 0..ACCUMULATED_PAIRS {
            let assistant = label(&longest_assistant(index))?;
            let pair = Pair::new(peer.fingerprint(), &assistant);
            if record.default_spent(&pair).is_some() {
                markers += 1;
            }
            if record.rights_of(&pair).count() != Capability::ALL.len() {
                return Err(format!(
                    "pair {index} holds {} rights, not the five it was granted",
                    record.rights_of(&pair).count()
                ));
            }
        }
        if markers != ACCUMULATED_PAIRS {
            return Err(format!("{markers} of the nine pairs kept a default marker"));
        }
        // One more right for the ninth pair: a person's grant with a term, which is the
        // largest a single right's body can be, still fits inside the cap.
        let ninth = label(&longest_assistant(ACCUMULATED_PAIRS - 1))?;
        let moment = crate::messages::layer_moment(machine.clock.clone());
        moment.shift(Duration::from_secs(1));
        mahbot_peers::internals::peer::rights::new(reopened, machine.audit()?, moment)
            .grant(
                &Pair::new(peer.fingerprint(), &ninth),
                Capability::WRITE,
                operator,
                Some(Duration::from_secs(86_400)),
            )
            .map_err(|error| format!("one more right for the ninth pair was refused: {error}"))?;
        let grown = storage.read_record(&peer.fingerprint()).map_err(io_error)?;
        if grown.len() > cap {
            return Err(format!(
                "one more right for the ninth pair made a {}-byte record, more than the \
                 {cap}-byte cap",
                grown.len()
            ));
        }
        if grown.len() <= bytes.len() {
            return Err(format!(
                "one more right for the ninth pair wrote nothing: the record is still {} bytes",
                grown.len()
            ));
        }
        Ok(())
    })
}

/// A `peers/` that is a symbolic link is refused, as a linked key file is.
#[cfg(unix)]
pub(crate) fn peer_record_refuses_a_symlinked_directory() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let store = machine.records();
        store
            .record_pairing(peer.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        machine
            .storage()
            .replace_records_dir_with_a_link()
            .map_err(io_error)?;
        match machine.reopen_records() {
            Err(error) if error.contains("symbolic link") => Ok(()),
            Err(error) => Err(format!("the symlinked directory reads `{error}`")),
            Ok(_) => Err("a symlinked record directory was accepted".to_owned()),
        }
    })
}

/// An attempt that ends on a record that says nothing removes the record.
pub(crate) fn peer_record_drops_an_empty_attempt() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let stranger = sim.machine().map_err(io_error)?;
        let store = machine.records();
        let exists = || {
            machine
                .storage()
                .record_exists(&stranger.fingerprint())
                .map_err(io_error)
        };
        store
            .begin_attempt(&stranger.fingerprint(), NOW)
            .map_err(|error| error.to_string())?;
        if !exists()? {
            return Err("an attempt on an unknown peer wrote no record".to_owned());
        }
        store
            .end_attempt(&stranger.fingerprint())
            .map_err(|error| error.to_string())?;
        if store.get(&stranger.fingerprint()).is_some() || exists()? {
            return Err("an attempt that ended left an empty record behind".to_owned());
        }
        // A person's clear on a peer this machine remembers nothing about is refused
        // and creates nothing either.
        let rights = mahbot_peers::internals::peer::rights::new(
            store.clone(),
            machine.audit()?,
            crate::messages::layer_moment(machine.clock.clone()),
        );
        match rights.clear_attempt_lock(&stranger.fingerprint(), person("egor")?) {
            Err(mahbot_peers::internals::peer::RightsError::Refused(
                mahbot_peers::internals::peer::Refusal::NotPaired,
            )) => {}
            other => return Err(format!("a clear on an unknown peer reads {other:?}")),
        }
        if store.get(&stranger.fingerprint()).is_some() || exists()? {
            return Err("a clear fabricated a record".to_owned());
        }
        // A rejected peer whose only facts were the failures and the attempt is
        // removed by the clear, not published as an empty record.
        store
            .record_failure(&stranger.fingerprint())
            .map_err(|error| error.to_string())?;
        store
            .begin_attempt(&stranger.fingerprint(), NOW)
            .map_err(|error| error.to_string())?;
        rights
            .clear_attempt_lock(&stranger.fingerprint(), person("egor")?)
            .map_err(|error| error.to_string())?;
        if store.get(&stranger.fingerprint()).is_some() || exists()? {
            return Err("a clear published an empty record".to_owned());
        }
        // A record with something worth keeping is not removed.
        store
            .record_pairing(stranger.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        store
            .begin_attempt(&stranger.fingerprint(), NOW)
            .map_err(|error| error.to_string())?;
        store
            .end_attempt(&stranger.fingerprint())
            .map_err(|error| error.to_string())?;
        if !store.is_paired(&stranger.fingerprint()) || !exists()? {
            return Err("ending an attempt removed a pairing".to_owned());
        }
        Ok(())
    })
}

/// A link that delivers the loser's opening flight after the winner revealed does
/// not cost the pair its one comparison.
pub(crate) fn pairing_tolerates_a_reordered_opening() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let first = sim.machine().map_err(io_error)?;
        let second = sim.machine().map_err(io_error)?;
        let (left, right) = if first.fingerprint() < second.fingerprint() {
            (first, second)
        } else {
            (second, first)
        };
        let (mut left_ceremony, left_commit) = Ceremony::initiate(
            left.identity.public_key(),
            right.fingerprint(),
            Some(left.addr()),
            false,
        )
        .map_err(|error| error.to_string())?;
        let (_, right_commit) = Ceremony::initiate(
            right.identity.public_key(),
            left.fingerprint(),
            Some(right.addr()),
            false,
        )
        .map_err(|error| error.to_string())?;
        // The larger machine yields to the smaller one's opening flight.
        let opening = signed_introduction(&left, &right, left_commit)?;
        let (mut right_ceremony, step) = Ceremony::respond(
            right.identity.public_key(),
            &opening,
            Some(right.addr()),
            false,
        )
        .map_err(|error| error.to_string())?;
        let answer = step.send.ok_or("the responder sent nothing")?;
        let to_left = signed_introduction(&right, &left, answer)?;
        let left_step = left_ceremony
            .receive(&to_left)
            .map_err(|error| error.to_string())?;
        let comparison = left_step.show.ok_or("the winner showed no comparison")?;
        // The loser's own opening flight arrives late, after the winner revealed.
        let stale = signed_introduction(&right, &left, right_commit)?;
        let step = left_ceremony
            .receive(&stale)
            .map_err(|error| error.to_string())?;
        if step.send.is_some() || step.show.is_some() || step.outcome.is_some() {
            return Err("a reordered opening flight changed the ceremony".to_owned());
        }
        // A flight signed by a third machine is not this ceremony's, whatever it carries.
        let third = sim.machine().map_err(io_error)?;
        let (_, foreign) =
            Ceremony::initiate(third.identity.public_key(), left.fingerprint(), None, false)
                .map_err(|error| error.to_string())?;
        let foreign = signed_introduction(&third, &left, foreign)?;
        match left_ceremony.receive(&foreign) {
            Err(mahbot_peers::internals::peer::PairError::WrongSender { expected, got })
                if expected == right.fingerprint() && got == third.fingerprint() => {}
            other => {
                return Err(format!(
                    "a flight from another machine was answered {other:?}"
                ));
            }
        }
        // An introduction addressed to another machine is the wrong addressee, not a malformed
        // flight: the responder checks the addressee before it reads the body.
        let (_, commitment) =
            Ceremony::initiate(left.identity.public_key(), right.fingerprint(), None, false)
                .map_err(|error| error.to_string())?;
        let misaddressed = signed_introduction(&left, &third, commitment)?;
        match Ceremony::respond(right.identity.public_key(), &misaddressed, None, false) {
            Err(mahbot_peers::internals::peer::PairError::WrongAddressee { expected, got })
                if expected == right.fingerprint() && got == third.fingerprint() => {}
            other => {
                return Err(format!(
                    "an introduction addressed to another machine was answered {other:?}"
                ));
            }
        }
        // A flight that carries this ceremony's peer's key but is not signed by it is refused
        // too: the ceremony takes the peer's key from the flight it has verified.
        let mut signature = *to_left.signature();
        signature[0] ^= 0xff;
        let forged = Introduction::new(
            right.identity.public_key().clone(),
            left.fingerprint(),
            &signature,
            to_left.payload().to_vec(),
        )
        .map_err(|error| error.to_string())?;
        match left_ceremony.receive(&forged) {
            Err(mahbot_peers::internals::peer::PairError::Malformed(_)) => {}
            other => {
                return Err(format!(
                    "a flight its key did not sign was answered {other:?}"
                ));
            }
        }
        // The responder's side of the same rule: an opening its key did not sign is refused
        // before its body is read.
        if !matches!(
            Ceremony::respond(left.identity.public_key(), &forged, None, false),
            Err(mahbot_peers::internals::peer::PairError::Malformed(_))
        ) {
            return Err("an opening its key did not sign was answered".to_owned());
        }
        // A flight the peer signed under another version of the protocol is that fact and not a
        // malformed message: the version travels in the payload, and the two machines must run
        // the same one.
        let spoken = mahbot_peers::internals::peer::PROTOCOL_VERSION;
        let mut other = to_left.payload().to_vec();
        other[0] = spoken + 1;
        let newer = signed_introduction(&right, &left, other)?;
        match left_ceremony.receive(&newer) {
            Err(mahbot_peers::internals::peer::PairError::Version {
                spoken: ours,
                theirs,
            }) if ours == spoken && theirs == spoken + 1 => {}
            other => {
                return Err(format!(
                    "a flight under another version was answered {other:?}, not as its version"
                ));
            }
        }
        // The ceremony still completes, with that one comparison.
        let reveal = left_step.send.ok_or("the winner sent no fresh value")?;
        let to_right = signed_introduction(&left, &right, reveal)?;
        let right_step = right_ceremony
            .receive(&to_right)
            .map_err(|error| error.to_string())?;
        if right_step.show != Some(comparison) {
            return Err("the two sides showed different comparisons".to_owned());
        }
        let left_confirm = left_ceremony
            .confirm(true)
            .map_err(|error| error.to_string())?
            .send
            .ok_or("the winner sent no confirmation")?;
        right_ceremony
            .receive(&signed_introduction(&left, &right, left_confirm)?)
            .map_err(|error| error.to_string())?;
        let right_confirm = right_ceremony
            .confirm(true)
            .map_err(|error| error.to_string())?
            .send
            .ok_or("the responder sent no confirmation")?;
        let step = left_ceremony
            .receive(&signed_introduction(&right, &left, right_confirm)?)
            .map_err(|error| error.to_string())?;
        if !matches!(step.outcome, Some(Outcome::Paired { .. })) {
            return Err(format!("the reordered ceremony ended {:?}", step.outcome));
        }
        Ok(())
    })
}

/// A person who never answers the comparison expires the attempt instead of
/// parking the ceremony for ever.
pub(crate) fn pairing_abandoned_comparison_expires() -> Result<(), String> {
    struct NeverAnswers;

    impl mahbot_peers::internals::peer::Person for NeverAnswers {
        fn ask(
            &mut self,
            _: mahbot_peers::internals::peer::Comparison,
        ) -> impl std::future::Future<Output = bool> + Send {
            std::future::pending()
        }
    }

    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let left_store =
            left.records_with(Limits::default().with_attempt_lifetime(Duration::from_secs(2)))?;
        let left_presence = keep_findable(&sim, &beacon, &left).await?;
        let right_presence = keep_findable(&sim, &beacon, &right).await?;
        // The responder is driven by hand to the comparison; the initiator's person
        // is never answered.
        let responder = async {
            answer_to_confirmation(&right_presence, &right).await?;
            Ok::<(), String>(())
        };
        let clock = sim.clock().clone();
        let moment = layer_moment(clock);
        let (failed, responder) = within(&sim, Duration::from_secs(120), async {
            tokio::join!(
                pair::run(
                    &left_presence,
                    &left.identity,
                    Opening::Initiate(right.fingerprint()),
                    &left_store,
                    &*moment,
                    NeverAnswers,
                ),
                responder,
            )
        })
        .await?;
        responder?;
        let failed = failed.map_err(|error| error.to_string());
        match &failed {
            Err(error) if error.contains("expired") && !error.contains("beacon") => {}
            other => return Err(format!("an abandoned comparison ended {other:?}")),
        }
        if left_store
            .get(&right.fingerprint())
            .is_some_and(|record| record.attempt().is_some())
        {
            return Err("an abandoned attempt stayed recorded".to_owned());
        }
        Ok(())
    })
}

/// The storage root is a caller's fact and is never created here: a mistyped or
/// deleted root fails loudly instead of answering an empty set, and neither the root
/// nor a parent of it is created.
pub(crate) fn peer_record_requires_its_root() -> Result<(), String> {
    let root = super::support::temp_root()?;
    let missing = root.path().join("no-such-dir").join("not-a-root");
    match RecordStore::open(&missing, Limits::default()) {
        Err(RecordError::RootMissing { path }) if path == missing => {}
        Err(error) => return Err(format!("a missing root was refused as `{error}`")),
        Ok(_) => return Err("a missing root answered an empty store".to_owned()),
    }
    if missing.exists() {
        return Err("opening the store created the root".to_owned());
    }
    if missing.parent().is_some_and(std::path::Path::exists) {
        return Err("opening the store created the root's parent".to_owned());
    }
    Ok(())
}

/// A `peers/` directory this crate creates is private before it is read.
#[cfg(unix)]
pub(crate) fn peer_record_creates_a_private_directory() -> Result<(), String> {
    let sim = Sim::new().map_err(io_error)?;
    let machine = sim.machine().map_err(io_error)?;
    drop(machine.records());
    let mode = machine.storage().records_dir_mode().map_err(io_error)?;
    if mode != 0o700 {
        return Err(format!("the created directory has mode {mode:o}"));
    }
    Ok(())
}

/// Opening the store writes nothing: a records directory its owner can read and
/// search but not write still opens and reads what it holds.
#[cfg(unix)]
pub(crate) fn peer_record_opens_a_read_only_directory() -> Result<(), String> {
    let sim = Sim::new().map_err(io_error)?;
    let machine = sim.machine().map_err(io_error)?;
    let peer = sim.machine().map_err(io_error)?;
    let store = machine.records();
    store
        .record_pairing(peer.identity.public_key(), NOW)
        .map_err(|error| error.to_string())?;
    drop(store);
    let storage = machine.storage();
    storage.set_records_dir_mode(0o500).map_err(io_error)?;
    let reopened = machine.reopen_records();
    storage.set_records_dir_mode(0o700).map_err(io_error)?;
    let reopened = reopened?;
    if !reopened.is_paired(&peer.fingerprint()) {
        return Err("a read-only records directory lost its pairing".to_owned());
    }
    Ok(())
}

/// Dropping expired attempts — and only expired ones: an attempt another process is
/// running keeps its guard, and a record that held nothing else is removed.
pub(crate) fn peer_record_drops_expired_attempts() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let expired = sim.machine().map_err(io_error)?;
        let live = sim.machine().map_err(io_error)?;
        let paired = sim.machine().map_err(io_error)?;
        // A ceremony a crash left behind: an attempt with a one-second lifetime and
        // nothing else.
        let short = machine
            .records_with(Limits::default().with_attempt_lifetime(Duration::from_secs(1)))?;
        short
            .begin_attempt(&expired.fingerprint(), NOW)
            .map_err(|error| error.to_string())?;
        let store = machine
            .records_with(Limits::default().with_attempt_lifetime(Duration::from_mins(15)))?;
        // An attempt another process is running: it must survive the prune.
        store
            .begin_attempt(&live.fingerprint(), NOW)
            .map_err(|error| error.to_string())?;
        // A paired peer with a failure and no attempt: both facts stay.
        store
            .record_pairing(paired.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        store
            .record_failure(&paired.fingerprint())
            .map_err(|error| error.to_string())?;
        let expired_exists = || {
            machine
                .storage()
                .record_exists(&expired.fingerprint())
                .map_err(io_error)
        };
        if !expired_exists()? {
            return Err("the attempt wrote no record".to_owned());
        }

        store
            .prune_expired(NOW.plus(Duration::from_secs(2)))
            .map_err(|error| error.to_string())?;
        if store.get(&expired.fingerprint()).is_some() || expired_exists()? {
            return Err("an expired attempt-only record survived the prune".to_owned());
        }
        if store
            .get(&live.fingerprint())
            .is_none_or(|record| record.attempt().is_none())
        {
            return Err("the prune dropped an attempt that had not expired".to_owned());
        }
        let kept = store
            .get(&paired.fingerprint())
            .ok_or("the prune dropped a paired record")?;
        if kept.failures() != 1 || !store.is_paired(&paired.fingerprint()) {
            return Err("the prune lost the pairing or the failure count".to_owned());
        }

        // Opening the store does not prune: the live attempt is still there.
        let reopened = machine.reopen_records()?;
        if reopened
            .get(&live.fingerprint())
            .is_none_or(|record| record.attempt().is_none())
        {
            return Err("opening the store dropped a live attempt".to_owned());
        }

        // An attempt another process restarted after this store loaded the expired
        // one is kept: the prune re-reads the file and checks the expiry again.
        let restarted = sim.machine().map_err(io_error)?;
        short
            .begin_attempt(&restarted.fingerprint(), NOW)
            .map_err(|error| error.to_string())?;
        let other = machine.reopen_records()?;
        let later = NOW.plus(Duration::from_secs(5));
        other
            .restart_attempt(&restarted.fingerprint(), later)
            .map_err(|error| error.to_string())?;
        // `short`'s map still holds the expired attempt, so its snapshot names the
        // peer; the re-read finds the fresh one.
        short
            .prune_expired(later)
            .map_err(|error| error.to_string())?;
        let fresh = machine
            .reopen_records()?
            .get(&restarted.fingerprint())
            .and_then(|record| record.attempt())
            .ok_or("the prune dropped an attempt another process had restarted")?;
        if fresh.expires_at <= later {
            return Err("the prune kept the wrong attempt".to_owned());
        }

        // One record that cannot be read does not stop the sweep: the rest are still
        // pruned, and the refusal names the file a person has to act on. The sweep
        // walks the records in peer-id order, so the unreadable one must sort first
        // or a sweep that stopped at it would look like a pass.
        let first = sim.machine().map_err(io_error)?;
        let second = sim.machine().map_err(io_error)?;
        let (unreadable, doomed) = if first.fingerprint() < second.fingerprint() {
            (first, second)
        } else {
            (second, first)
        };
        short
            .begin_attempt(&unreadable.fingerprint(), NOW)
            .map_err(|error| error.to_string())?;
        short
            .begin_attempt(&doomed.fingerprint(), NOW)
            .map_err(|error| error.to_string())?;
        let storage = machine.storage();
        storage
            .write_record(&unreadable.fingerprint(), b"not a record")
            .map_err(io_error)?;
        let bad_name = storage
            .record_name(&unreadable.fingerprint())
            .map_err(io_error)?;
        let Err(error) = short.prune_expired(NOW.plus(Duration::from_secs(2))) else {
            return Err("the prune read a garbage record as a record".to_owned());
        };
        if !error.to_string().contains(&bad_name) {
            return Err(format!("the refusal does not name the file: {error}"));
        }
        if storage
            .record_exists(&doomed.fingerprint())
            .map_err(io_error)?
        {
            return Err("the sweep stopped at the unreadable record".to_owned());
        }
        Ok(())
    })
}
