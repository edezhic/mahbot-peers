//! Peer-layer cases: the durable record and the acquaintance ceremony.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mahbot_peers::identity::PeerId;
use mahbot_peers::internals::beacon::handles_for;
use mahbot_peers::internals::peer::pair::{
    self, Ceremony, Opening, Outcome, PAIR_CLOCK_SKEW, PAIR_OPENING_WAIT, PAIR_OPENING_WINDOW,
    PairError,
};
use mahbot_peers::internals::peer::presence::{coordination_generation, route as route_push};
use mahbot_peers::internals::peer::{
    COMPARISON_SYMBOLS, Capability, Confirmation, ConnectFailure, Issuer, Label, Limits,
    LimitsError, MAX_LABEL_BYTES, MAX_PUSH_SENDERS, MAX_STRANGER_HELD, NotTrustedCause,
    PROTOCOL_VERSION, Pair, Person, PersonName, Presence, RecordError, RecordMalformed,
    RecordStore, Recovery, Retry, RightsError, SENDER_PUSH_BURST, STRANGER_PUSH_BURST, StopCause,
    Timestamp, coordination_payload, held_candidates,
};
use mahbot_peers::peer::Refusal;

use crate::beacon::TestBeacon;
use crate::clock::{MockClock, block_on};
use crate::link::Link;
use crate::machine::Machine;
use crate::messages::FixedMoment;
use crate::pairing;
use crate::runner::Supplies;
use crate::sim::{Sim, poll_until, within, within_by};

use super::connection::Managed;
use super::rights::person;
use super::support::{
    BUDGET, StrErr, field, io_error, keep_findable, moment_now, pair_both, record_pair,
    recorded_pair, send_via_beacon, signed_introduction, snapshot, world,
};

pub(super) use crate::messages::NOW;

fn write_grants(_: &PeerId) -> Option<Capability> {
    Some(Capability::WRITE)
}

/// Small enough that the session's own keep-alive runs between the steps.
const STEP: Duration = Duration::from_secs(5);

/// Enough for both people to compare through a registration's whole lifetime and a half.
const PAIRING_BUDGET: Duration = Duration::from_secs(300);

#[derive(Clone, Default)]
pub(super) struct Shown {
    seen: Arc<Mutex<Vec<Confirmation>>>,
    accept: bool,
    slow: Option<(MockClock, Duration)>,
    cut: Option<(Link, SocketAddr, SocketAddr)>,
}

impl Shown {
    pub(super) fn accepting() -> Self {
        Self {
            seen: Arc::new(Mutex::new(Vec::new())),
            accept: true,
            slow: None,
            cut: None,
        }
    }

    pub(super) fn rejecting() -> Self {
        Self {
            accept: false,
            ..Self::accepting()
        }
    }

    /// Rejects the comparison after blocking datagrams from `from` to `to`, so the rejection's
    /// confirmation flight never gets its beacon answer and the send fails.
    pub(super) fn rejecting_cut(from: SocketAddr, to: SocketAddr, link: &Link) -> Self {
        Self {
            accept: false,
            cut: Some((link.clone(), from, to)),
            ..Self::accepting()
        }
    }

    pub(super) fn taking(clock: &MockClock, by: Duration) -> Self {
        Self {
            slow: Some((clock.clone(), by)),
            ..Self::accepting()
        }
    }

    pub(super) fn seen(&self) -> Vec<String> {
        self.confirmations()
            .into_iter()
            .map(|confirmation| confirmation.comparison().to_string())
            .collect()
    }

    pub(super) fn confirmations(&self) -> Vec<Confirmation> {
        self.seen
            .lock()
            .expect("the shown list is not poisoned")
            .clone()
    }
}

impl Person for Shown {
    async fn ask(&mut self, confirmation: Confirmation) -> bool {
        self.seen
            .lock()
            .expect("the shown list is not poisoned")
            .push(confirmation);
        if let Some((clock, by)) = &self.slow {
            let until = clock.elapsed() + *by;
            while let Some(step) = until
                .checked_sub(clock.elapsed())
                .filter(|left| !left.is_zero())
            {
                clock.advance(step.min(STEP)).await;
                tokio::task::yield_now().await;
            }
        }
        if let Some((link, from, to)) = &self.cut {
            link.blocks(*from, *to);
        }
        self.accept
    }
}

/// A person who never answers the comparison; `asked` records that the ceremony reached them.
struct Waiting(Arc<AtomicBool>);

impl Waiting {
    fn new() -> (Self, Arc<AtomicBool>) {
        let asked = Arc::new(AtomicBool::new(false));
        (Self(Arc::clone(&asked)), asked)
    }
}

impl Person for Waiting {
    async fn ask(&mut self, _: Confirmation) -> bool {
        self.0.store(true, Ordering::SeqCst);
        std::future::pending().await
    }
}

pub(super) struct Pairing<'a> {
    pub left: &'a Machine,
    pub right: &'a Machine,
    pub left_presence: &'a Presence,
    pub right_presence: &'a Presence,
    pub left_opens: Opening,
    pub right_opens: Opening,
    pub left_person: Shown,
    pub right_person: Shown,
}

impl<'a> Pairing<'a> {
    /// The standard ceremony: left initiates, right responds, both persons accept.
    pub(super) fn new(
        left: &'a Machine,
        right: &'a Machine,
        left_presence: &'a Presence,
        right_presence: &'a Presence,
    ) -> Self {
        Self {
            left,
            right,
            left_presence,
            right_presence,
            left_opens: Opening::Initiate(right.fingerprint()),
            right_opens: Opening::Respond,
            left_person: Shown::accepting(),
            right_person: Shown::accepting(),
        }
    }
}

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
    } = pairing;
    let left_store = left.records();
    let right_store = right.records();
    let (left_outcome, right_outcome) = within(sim, PAIRING_BUDGET, async {
        let moment = FixedMoment(NOW);
        tokio::join!(
            pair::run(
                left_presence,
                &left.identity,
                left_opens,
                &left_store,
                &moment,
                left_person,
                write_grants,
            ),
            pair::run(
                right_presence,
                &right.identity,
                right_opens,
                &right_store,
                &moment,
                right_person,
                write_grants,
            ),
        )
    })
    .await?;
    Ok((left_outcome.str_err(), right_outcome.str_err()))
}

pub(super) async fn run_both(
    sim: &Sim,
    left: &Machine,
    right: &Machine,
    left_presence: &Presence,
    right_presence: &Presence,
) -> Result<(Result<Outcome, String>, Result<Outcome, String>), String> {
    pair_together(
        sim,
        Pairing::new(left, right, left_presence, right_presence),
    )
    .await
}

pub(super) async fn run_one(
    sim: &Sim,
    budget: Duration,
    presence: &Presence,
    machine: &Machine,
    opening: Opening,
) -> Result<Result<Outcome, PairError>, String> {
    let moment = FixedMoment(NOW);
    let store = machine.records();
    within(
        sim,
        budget,
        pair::run(
            presence,
            &machine.identity,
            opening,
            &store,
            &moment,
            Shown::accepting(),
            write_grants,
        ),
    )
    .await
}

pub(super) fn initiate_opening(
    from: &Machine,
    to: &Machine,
    address: Option<SocketAddr>,
    at: Timestamp,
) -> Result<Vec<u8>, String> {
    Ceremony::initiate(
        from.identity.public_key(),
        to.fingerprint(),
        address,
        false,
        at,
    )
    .str_err()
    .map(|(_, opening)| opening)
}

pub(super) fn paired(outcome: &Result<Outcome, String>) -> bool {
    matches!(outcome, Ok(Outcome::Paired { .. }))
}

fn held(beacon: &TestBeacon, expected: &[(PeerId, SocketAddr)], now: u64) -> Result<(), String> {
    let registrations = snapshot(beacon);
    for (peer, address) in expected {
        let handles = handles_for(peer, now);
        match registrations.iter().find(|(id, _)| handles.contains(id)) {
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

pub(super) async fn pair_with_delay(
    sim: &Sim,
    beacon: &TestBeacon,
    left_by: Duration,
    right_by: Duration,
    what: &str,
) -> Result<(Machine, Machine, Presence, Presence), String> {
    let left = sim.machine().map_err(io_error)?;
    let right = sim.machine().map_err(io_error)?;
    let left_presence = keep_findable(sim, beacon, &left).await?;
    let right_presence = keep_findable(sim, beacon, &right).await?;
    let expected = [
        (left.fingerprint(), left.addr()),
        (right.fingerprint(), right.addr()),
    ];
    held(beacon, &expected, moment_now(sim))?;
    let (left_outcome, right_outcome) = pair_together(
        sim,
        Pairing {
            left_person: Shown::taking(sim.clock(), left_by),
            right_person: Shown::taking(sim.clock(), right_by),
            ..Pairing::new(&left, &right, &left_presence, &right_presence)
        },
    )
    .await?;
    if !paired(&left_outcome) || !paired(&right_outcome) {
        return Err(format!(
            "{what} did not pair: {left_outcome:?} / {right_outcome:?}"
        ));
    }
    sim.clock().advance(Duration::from_secs(2)).await;
    held(beacon, &expected, moment_now(sim))?;
    Ok((left, right, left_presence, right_presence))
}

/// The key is kept whole beside the name and checked against it on every read, not recomputed
/// from it.
pub(crate) fn peer_record_round_trips() -> Result<(), String> {
    block_on(async {
        let (sim, machine, peer, store) = recorded_pair()?;
        let address = std::net::SocketAddr::from(([10, 0, 0, 7], 4444));
        store
            .record_address(&peer.fingerprint(), address, NOW)
            .str_err()?;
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
        // The name is the digest of the key the file stores, recomputed rather than kept beside it.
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
        let v6 = std::net::SocketAddr::from((
            std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            5555,
        ));
        store
            .record_address(&peer.fingerprint(), v6, NOW)
            .str_err()?;
        let store = machine.reopen_records()?;
        if store
            .get(&peer.fingerprint())
            .and_then(|record| record.last_address())
            != Some(v6)
        {
            return Err("an IPv6 address did not survive the record".to_owned());
        }
        // A link-local address without its scope cannot be dialled, so the scope and the flow
        // info are part of the address.
        let link_local = std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
            std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
            5555,
            7,
            9,
        ));
        store
            .record_address(&peer.fingerprint(), link_local, NOW)
            .str_err()?;
        let store = machine.reopen_records()?;
        if store
            .get(&peer.fingerprint())
            .and_then(|record| record.last_address())
            != Some(link_local)
        {
            return Err("a link-local address lost its scope or flow info".to_owned());
        }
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
        let store = machine.storage().records_typed().str_err()?;
        match store.reread(&peer.fingerprint()) {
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
        let (_sim, machine, peer, _store) = recorded_pair()?;
        machine
            .storage()
            .set_record_mode(&peer.fingerprint(), 0o644)
            .map_err(io_error)?;
        let store = machine.reopen_records()?;
        match store.reread(&peer.fingerprint()) {
            Err(error) if error.to_string().contains("not private") => {}
            Err(error) => return Err(format!("the insecure record reads `{error}`")),
            Ok(_) => return Err("a record readable by others was accepted".to_owned()),
        }
        if store.get(&peer.fingerprint()).is_some() {
            return Err("an insecure record was loaded into the store".to_owned());
        }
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
        let (_sim, machine, peer, _store) = recorded_pair()?;
        machine
            .storage()
            .set_records_dir_mode(0o777)
            .map_err(io_error)?;
        match machine.reopen_records() {
            Err(error) if error.contains("not private") => {}
            Err(error) => return Err(format!("the insecure directory reads `{error}`")),
            Ok(_) => return Err("a record directory writable by others was accepted".to_owned()),
        }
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

/// One record field: `[tag][len u16 big-endian][body]`, as the record module frames it.
fn record_field(bytes: &mut Vec<u8>, tag: u8, body: &[u8]) {
    bytes.extend_from_slice(&field(tag, body));
}

/// A record holding exactly the given fields, in order, with placeholder one.
fn record_of(fields: &[(u8, &[u8])]) -> Vec<u8> {
    let mut bytes = b"mahbot-peer-record".to_vec();
    bytes.push(1);
    for &(tag, body) in fields {
        record_field(&mut bytes, tag, body);
    }
    bytes
}

/// The address codec: family, octets, big-endian port, and for IPv6 the flow info and scope id.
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

pub(crate) fn a_missing_records_directory_is_a_fault_not_a_decision() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let left_store = left.records();
        let right_store = right.records();
        pair_both(&left, &right)?;
        let _managed_right =
            super::connection::Managed::start(&sim, &beacon, &right, &right_store)?;
        let managed_left = super::connection::Managed::start(&sim, &beacon, &left, &left_store)?;
        let hidden = left.storage().remove_records_dir().map_err(io_error)?;
        match within(
            &sim,
            BUDGET,
            crate::connect::dial(
                sim.clock(),
                &managed_left.connections,
                &managed_left.endpoint,
                &right.fingerprint(),
            ),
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
        hidden.restore().map_err(io_error)?;
        let connection = managed_left
            .dial(&sim, &right.fingerprint(), BUDGET)
            .await?;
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

pub(crate) fn a_held_record_lock_is_retryable_and_a_person_helps() -> Result<(), String> {
    block_on(async {
        let (_sim, machine, peer, first) = recorded_pair()?;
        let second = machine.reopen_records()?;
        let address = SocketAddr::from(([10, 0, 0, 31], 4331));
        let wrong = SocketAddr::from(([10, 0, 0, 32], 4332));
        first
            .record_address(&peer.fingerprint(), wrong, NOW)
            .str_err()?;
        let held = machine.storage().lock_record().map_err(io_error)?;
        match second.record_address(&peer.fingerprint(), address, NOW) {
            Err(error @ RecordError::Busy { peer: busy }) => {
                if busy != peer.fingerprint() {
                    return Err("a busy refusal named another peer".to_owned());
                }
                if error.retry() != Retry::Now {
                    return Err("a held record lock was not retryable now".to_owned());
                }
                if !error.person_can_help() {
                    return Err("a held record lock was not person-helpable".to_owned());
                }
                match Refusal::from(error) {
                    Refusal::Layer {
                        retry: Retry::Now, ..
                    } => {}
                    other => {
                        return Err(format!("a held record lock converted to {other:?}"));
                    }
                }
            }
            other => return Err(format!("a held record lock answers {other:?}")),
        }
        match second.forget_address(&peer.fingerprint(), wrong, NOW.plus(Duration::from_secs(1))) {
            Err(error @ RecordError::Busy { .. }) => {
                if error.retry() != Retry::Now {
                    return Err("a disproof a held lock delayed was not retryable now".to_owned());
                }
            }
            other => return Err(format!("a held record lock answers {other:?}")),
        }
        let read = second
            .reread(&peer.fingerprint())
            .str_err()?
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
            .str_err()?;
        let record = second
            .reread(&peer.fingerprint())
            .str_err()?
            .ok_or("the record is gone after the lock was released")?;
        if !record.is_paired() || record.last_address() != Some(address) {
            return Err("the write after the lock did not land intact".to_owned());
        }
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

pub(crate) fn a_proof_beats_an_older_disproof() -> Result<(), String> {
    block_on(async {
        let (_sim, machine, peer, store) = recorded_pair()?;
        let worked = SocketAddr::from(([10, 0, 0, 51], 4_511));
        store
            .record_address(&peer.fingerprint(), worked, NOW)
            .str_err()?;
        let disproved_at = NOW.plus(Duration::from_secs(10));
        let proved_at = NOW.plus(Duration::from_secs(20));
        let held = machine.storage().lock_record().map_err(io_error)?;
        match store.forget_address(&peer.fingerprint(), worked, disproved_at) {
            Err(error @ RecordError::Busy { .. }) => {
                if error.retry() != Retry::Now {
                    return Err("a disproof a held lock delayed was not retryable now".to_owned());
                }
            }
            other => return Err(format!("a held record lock answers {other:?}")),
        }
        match store.record_address(&peer.fingerprint(), worked, proved_at) {
            Err(RecordError::Busy { .. }) => {}
            other => return Err(format!("a held record lock answers {other:?}")),
        }
        drop(held);
        store
            .record_address(&peer.fingerprint(), worked, proved_at)
            .str_err()?;
        let record = store
            .reread(&peer.fingerprint())
            .str_err()?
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
        store
            .forget_address(&peer.fingerprint(), worked, disproved_at)
            .str_err()?;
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
            .str_err()?
            .ok_or("the record is gone after the older disproof")?;
        if record.disproved().contains(&worked) || !record.addresses().contains(&worked) {
            return Err(format!(
                "a disproof of {disproved_at} removed an address a handshake proved at {proved_at}"
            ));
        }
        let carried = SocketAddr::from(([10, 0, 0, 56], 4_516));
        let carried_at = proved_at.plus(Duration::from_secs(5));
        store
            .record_address(&peer.fingerprint(), carried, NOW)
            .str_err()?;
        let held = machine.storage().lock_record().map_err(io_error)?;
        match store.record_address(&peer.fingerprint(), carried, carried_at) {
            Err(RecordError::Busy { .. }) => {}
            other => return Err(format!("a held record lock answers {other:?}")),
        }
        drop(held);
        store
            .forget_address(&peer.fingerprint(), worked, disproved_at)
            .str_err()?;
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
            .str_err()?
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
        let newer = proved_at.plus(Duration::from_secs(10));
        store
            .forget_address(&peer.fingerprint(), worked, newer)
            .str_err()?;
        let record = store
            .reread(&peer.fingerprint())
            .str_err()?
            .ok_or("the record is gone after the newer disproof")?;
        if !record.disproved().contains(&worked) || record.addresses().contains(&worked) {
            return Err(format!(
                "a disproof of {newer} did not remove an address proved at {proved_at}"
            ));
        }
        store
            .record_address(&peer.fingerprint(), worked, disproved_at)
            .str_err()?;
        let record = store
            .reread(&peer.fingerprint())
            .str_err()?
            .ok_or("the record is gone after the older proof")?;
        if record.disproved().contains(&worked) || !record.addresses().contains(&worked) {
            return Err(format!(
                "a proof of {disproved_at}, older than the disproof of {newer}, did not bring \
                 {worked} back"
            ));
        }
        store
            .record_address(
                &peer.fingerprint(),
                worked,
                newer.plus(Duration::from_secs(10)),
            )
            .str_err()?;
        let record = store
            .reread(&peer.fingerprint())
            .str_err()?
            .ok_or("the record is gone after the newer proof")?;
        if record.disproved().contains(&worked) || !record.addresses().contains(&worked) {
            return Err(format!(
                "a proof written after the disproof of {newer} did not bring {worked} back"
            ));
        }
        let held_proof = SocketAddr::from(([10, 0, 0, 53], 4_513));
        store
            .record_address(&peer.fingerprint(), held_proof, NOW)
            .str_err()?;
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
        store.record_failure(&peer.fingerprint()).str_err()?;
        let record = store
            .reread(&peer.fingerprint())
            .str_err()?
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
        let landed = SocketAddr::from(([10, 0, 0, 54], 4_514));
        store
            .record_address(&peer.fingerprint(), landed, NOW)
            .str_err()?;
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
            .str_err()?;
        let record = store
            .reread(&peer.fingerprint())
            .str_err()?
            .ok_or("the record is gone after the landed disproof")?;
        if !record.disproved().contains(&landed) || record.addresses().contains(&landed) {
            return Err(format!(
                "a disproof that is the newer news did not win over the held proof of {landed}"
            ));
        }
        let tied = SocketAddr::from(([10, 0, 0, 52], 4_512));
        store
            .record_address(&peer.fingerprint(), tied, NOW)
            .str_err()?;
        store
            .forget_address(&peer.fingerprint(), tied, NOW)
            .str_err()?;
        let record = store
            .reread(&peer.fingerprint())
            .str_err()?
            .ok_or("the record is gone after the tied disproof")?;
        if !record.disproved().contains(&tied) || record.addresses().contains(&tied) {
            return Err(format!(
                "a disproof of {tied} written after a proof of the same moment was not applied"
            ));
        }
        store
            .record_address(&peer.fingerprint(), tied, NOW)
            .str_err()?;
        let record = store
            .reread(&peer.fingerprint())
            .str_err()?
            .ok_or("the record is gone after the tied proof")?;
        if record.disproved().contains(&tied) || !record.addresses().contains(&tied) {
            return Err(format!(
                "a proof of {tied} written after a disproof of the same moment did not bring it back"
            ));
        }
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
            .str_err()?;
        let record = store
            .reread(&peer.fingerprint())
            .str_err()?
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
        let earlier = SocketAddr::from(([10, 0, 0, 57], 4_517));
        let later = SocketAddr::from(([10, 0, 0, 58], 4_518));
        let tied_at = NOW.plus(Duration::from_secs(40));
        let held = machine.storage().lock_record().map_err(io_error)?;
        match store.record_address(&peer.fingerprint(), earlier, tied_at) {
            Err(RecordError::Busy { .. }) => {}
            other => return Err(format!("a held record lock answers {other:?}")),
        }
        match store.record_address(&peer.fingerprint(), later, tied_at) {
            Err(RecordError::Busy { .. }) => {}
            other => return Err(format!("a held record lock answers {other:?}")),
        }
        let record = store
            .reread(&peer.fingerprint())
            .str_err()?
            .ok_or("the record is gone while two tied facts are held")?;
        if record.last_address() != Some(later) {
            return Err(format!(
                "two proofs at {tied_at} left {:?} at the head instead of the later arrival \
                 {later}",
                record.last_address()
            ));
        }
        drop(held);
        store.record_failure(&peer.fingerprint()).str_err()?;
        let record = store
            .reread(&peer.fingerprint())
            .str_err()?
            .ok_or("the record is gone after the tied facts were published")?;
        if record.last_address() != Some(later) {
            return Err(format!(
                "the published tied facts left {:?} at the head instead of {later}",
                record.last_address()
            ));
        }
        let reopened = machine.reopen_records()?;
        let record = reopened
            .get(&peer.fingerprint())
            .ok_or("the record of the tied facts is not in the file")?;
        if record.last_address() != Some(later) {
            return Err(format!(
                "the file left {:?} at the head of the tied facts instead of {later}",
                record.last_address()
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_record_keeps_which_address_answered_with_another_key() -> Result<(), String> {
    block_on(async {
        let (sim, machine, peer, store) = recorded_pair()?;
        let address = SocketAddr::from(([10, 0, 0, 21], 4221));
        store
            .record_address(&peer.fingerprint(), address, NOW)
            .str_err()?;
        store
            .forget_address(
                &peer.fingerprint(),
                address,
                NOW.plus(Duration::from_secs(1)),
            )
            .str_err()?;
        let record = store
            .get(&peer.fingerprint())
            .ok_or("the record vanished")?;
        if record.addresses().contains(&address) {
            return Err("a disproved address is still dialled".to_owned());
        }
        if !record.disproved().contains(&address) {
            return Err("a disproved address was not remembered".to_owned());
        }
        let store = machine.reopen_records()?;
        let record = store
            .get(&peer.fingerprint())
            .ok_or("the record did not survive")?;
        if !record.disproved().contains(&address) {
            return Err("the disproved address did not survive a reopen".to_owned());
        }
        store
            .record_address(&peer.fingerprint(), address, NOW)
            .str_err()?;
        let record = store
            .get(&peer.fingerprint())
            .ok_or("the record vanished")?;
        if record.disproved().contains(&address) {
            return Err("a handshake at a disproved address kept it disproved".to_owned());
        }
        if record.last_address() != Some(address) {
            return Err("a handshake at a disproved address was not remembered".to_owned());
        }
        let stranger = sim.machine().map_err(io_error)?;
        store
            .begin_attempt(&stranger.fingerprint(), NOW)
            .str_err()?;
        store
            .forget_address(&stranger.fingerprint(), address, NOW)
            .str_err()?;
        store
            .prune_expired(NOW.plus(Duration::from_mins(15)))
            .str_err()?;
        if machine
            .storage()
            .record_exists(&stranger.fingerprint())
            .map_err(io_error)?
        {
            return Err("a record holding only disproved addresses kept its file".to_owned());
        }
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

pub(crate) fn a_remembered_address_carries_its_moment() -> Result<(), String> {
    block_on(async {
        let (_sim, machine, peer, store) = recorded_pair()?;
        let address = SocketAddr::from(([10, 0, 0, 11], 4111));
        let learned = NOW.plus(Duration::from_secs(30));
        store
            .record_address(&peer.fingerprint(), address, learned)
            .str_err()?;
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
        let newer = SocketAddr::from(([10, 0, 0, 15], 4115));
        store
            .record_address(
                &peer.fingerprint(),
                newer,
                learned.plus(Duration::from_secs(10)),
            )
            .str_err()?;
        store
            .record_address(&peer.fingerprint(), address, NOW)
            .str_err()?;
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
        let store = RecordStore::open(root.path(), Limits::default()).str_err()?;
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
                "a truncated header",
                b"mahbot-peer-record".to_vec(),
                |reason| matches!(reason, RecordMalformed::Magic),
            ),
            ("a body with no name", { record_of(&[]) }, |reason| {
                matches!(reason, RecordMalformed::NoName)
            }),
            (
                "a field this build does not write",
                { record_of(&[(0x01, peer.as_bytes()), (0x7f, &[0xde, 0xad, 0xbe])]) },
                |reason| matches!(reason, RecordMalformed::Field { tag: 0x7f, .. }),
            ),
            (
                "a name that is not the file's",
                { record_of(&[(0x01, &[0x22; 32])]) },
                |reason| matches!(reason, RecordMalformed::NameMismatch { .. }),
            ),
            (
                "a pairing with no public key",
                {
                    record_of(&[
                        (0x01, peer.as_bytes()),
                        (0x02, &NOW.unix_seconds().to_be_bytes()),
                    ])
                },
                |reason| matches!(reason, RecordMalformed::NoPublicKey),
            ),
            (
                "a field only a pair holds, with no pairing moment",
                {
                    record_of(&[
                        (0x01, peer.as_bytes()),
                        (0x03, &[0]),
                        (0x0e, machine.identity.public_key().as_bytes()),
                    ])
                },
                |reason| matches!(reason, RecordMalformed::Field { tag: 0x02, .. }),
            ),
            (
                "a withdrawal with no last-withdrawal moment",
                {
                    record_of(&[
                        (0x01, peer.as_bytes()),
                        (0x02, &NOW.unix_seconds().to_be_bytes()),
                        (0x03, &[0]),
                        (0x0e, machine.identity.public_key().as_bytes()),
                        (0x05, &NOW.unix_seconds().to_be_bytes()),
                    ])
                },
                |reason| matches!(reason, RecordMalformed::Field { tag: 0x05, .. }),
            ),
            (
                "a withdrawal beside a default",
                {
                    record_of(&[
                        (0x01, peer.as_bytes()),
                        (0x02, &NOW.unix_seconds().to_be_bytes()),
                        (0x03, &[0]),
                        (0x0e, machine.identity.public_key().as_bytes()),
                        (0x05, &NOW.unix_seconds().to_be_bytes()),
                        (0x0a, &NOW.unix_seconds().to_be_bytes()),
                        (0x08, &[0; 10]),
                    ])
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
                { record_of(&[(0x01, peer.as_bytes())]) },
                |reason| matches!(reason, RecordMalformed::Field { tag: 0x03, .. }),
            ),
            (
                "a field this build writes once, twice",
                { record_of(&[(0x01, peer.as_bytes()), (0x03, &[0]), (0x03, &[1])]) },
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
            let store = RecordStore::open(root.path(), Limits::default())
                .map_err(|error| format!("{what} stopped the store from opening: {error}"))?;
            if store.get(&peer).is_some() {
                return Err(format!("{what} was loaded into the store"));
            }
            let Err(error) = store.reread(&peer) else {
                return Err(format!("{what} was read as a record"));
            };
            match &error {
                RecordError::Malformed { reason, .. } if expected(reason) => {}
                _ => return Err(format!("{what} was refused as `{error}`")),
            }
            let said = error.to_string();
            if !said.contains(&path.display().to_string()) {
                return Err(format!(
                    "{what} was refused without naming the file: {said}"
                ));
            }
            let repair = "the repair is deleting this file";
            if !said.contains(repair) {
                return Err(format!("{what} was refused without `{repair}`: {said}"));
            }
        }
        std::fs::remove_file(&path).map_err(io_error)?;
        let upper = path.with_file_name(format!("{}.record", "AB".repeat(32)));
        crate::root::write_private(&upper, b"not a record").map_err(io_error)?;
        let store = RecordStore::open(root.path(), Limits::default()).map_err(|error| {
            format!("an uppercase name stopped the store from opening: {error}")
        })?;
        let malformed = mahbot_peers::internals::peer::record_malformed(&store).str_err()?;
        match malformed.as_slice() {
            [
                RecordError::Malformed {
                    path: refused,
                    reason: RecordMalformed::Name { .. },
                },
            ] if refused == &upper => {
                if !malformed[0]
                    .to_string()
                    .contains("the repair is deleting this file")
                {
                    return Err(format!(
                        "an uppercase name was refused without its repair: {}",
                        malformed[0]
                    ));
                }
            }
            other => return Err(format!("an uppercase name was reported as `{other:?}`")),
        }
        Ok(())
    })
}

pub(crate) fn a_record_writes_version_one_and_damage_is_refused() -> Result<(), String> {
    block_on(async {
        let (_sim, machine, peer, _store) = recorded_pair()?;
        let storage = machine.storage();
        let written = storage.read_record(&peer.fingerprint()).map_err(io_error)?;
        let magic = b"mahbot-peer-record".len();
        if written.get(magic) != Some(&1) {
            return Err(format!(
                "the record wrote placeholder {:?}, not 1",
                written.get(magic)
            ));
        }
        let path = mahbot_peers::peer::paths::record(machine.root.path(), &peer.fingerprint());
        let mut newer = written.clone();
        newer[magic] = 3;
        let mut stranger = written.clone();
        stranger.extend_from_slice(&[0x7f, 0x00, 0x03, 0xde, 0xad, 0xbe]);
        let mut nested = written.clone();
        let mut fact = b"mahbot-peer-binding".to_vec();
        fact.push(1);
        fact.extend_from_slice(&[0x7f, 0x00, 0x00]);
        record_field(&mut nested, 0x07, &fact);
        let mut repeated = written.clone();
        let mut fact = b"mahbot-peer-binding".to_vec();
        fact.push(1);
        let label_field = |bytes: &mut Vec<u8>, tag: u8, label: &[u8]| {
            let mut body = u16::try_from(label.len())
                .expect("a label fits in u16")
                .to_be_bytes()
                .to_vec();
            body.extend_from_slice(label);
            record_field(bytes, tag, &body);
        };
        for _ in 0..2 {
            label_field(&mut fact, 0x01, b"an-account");
        }
        label_field(&mut fact, 0x02, b"an-instance");
        label_field(&mut fact, 0x03, b"an-assistant");
        fact.extend_from_slice(&[0x04, 0x00, 0x08]);
        fact.extend_from_slice(&NOW.unix_seconds().to_be_bytes());
        record_field(&mut repeated, 0x07, &fact);
        let mut placeholder_claim = written.clone();
        let mut fact = b"mahbot-peer-binding".to_vec();
        fact.push(2);
        label_field(&mut fact, 0x01, b"an-account");
        label_field(&mut fact, 0x02, b"an-instance");
        label_field(&mut fact, 0x03, b"an-assistant");
        fact.extend_from_slice(&[0x04, 0x00, 0x08]);
        fact.extend_from_slice(&NOW.unix_seconds().to_be_bytes());
        record_field(&mut placeholder_claim, 0x07, &fact);
        for (what, planted, named) in [
            (
                "a record carrying a field this build does not write",
                &stranger,
                "field 0x7f is not a field this build reads".to_owned(),
            ),
            (
                "a record carrying a fact with a field this build does not write",
                &nested,
                "fact field 0x7f is not a field this build reads".to_owned(),
            ),
            (
                "a record carrying a claim this build does not write",
                &repeated,
                "field 0x07 is not a fact this build writes".to_owned(),
            ),
        ] {
            storage
                .write_record(&peer.fingerprint(), planted)
                .map_err(io_error)?;
            let store = machine.root.records_typed().str_err()?;
            if store.get(&peer.fingerprint()).is_some() {
                return Err(format!("{what} was loaded into the store"));
            }
            match store.reread(&peer.fingerprint()) {
                Err(error @ RecordError::Malformed { .. }) => {
                    let said = error.to_string();
                    if !said.contains(named.as_str()) {
                        return Err(format!("{what} was refused as `{said}`, not `{named}`"));
                    }
                    if !said.contains("the repair is deleting this file") {
                        return Err(format!("{what} was refused without its repair: {said}"));
                    }
                    let RecordError::Malformed { path: refused, .. } = &error else {
                        unreachable!("the pattern above matched Malformed");
                    };
                    if refused != &path {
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
        for (what, planted) in [
            ("a record with placeholder 3", &newer),
            (
                "a record whose claim wrote placeholder 2",
                &placeholder_claim,
            ),
        ] {
            storage
                .write_record(&peer.fingerprint(), planted)
                .map_err(io_error)?;
            let store = machine.reopen_records()?;
            let record = store
                .reread(&peer.fingerprint())
                .str_err()?
                .ok_or_else(|| format!("{what} did not load"))?;
            if !record.is_paired() {
                return Err(format!("{what} loaded as unpaired"));
            }
        }
        Ok(())
    })
}

pub(crate) fn peer_record_never_unpairs() -> Result<(), String> {
    block_on(async {
        let (_sim, _machine, peer, store) = recorded_pair()?;
        store
            .record_address(
                &peer.fingerprint(),
                std::net::SocketAddr::from(([10, 0, 0, 2], 2)),
                NOW,
            )
            .str_err()?;
        store.record_failure(&peer.fingerprint()).str_err()?;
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
        let (_sim, mut machine, peer, store) = recorded_pair()?;
        let fingerprint = machine.fingerprint();
        store
            .record_address(&peer.fingerprint(), peer.addr(), NOW)
            .str_err()?;
        let attempt = store.begin_attempt(&peer.fingerprint(), NOW).str_err()?;
        drop(store);
        let leftover = "peers/.peer.a1B2c3";
        let held = machine.root.lock_record().str_err()?;
        machine.root.write(leftover, b"partial record").str_err()?;
        machine.restart().await?;
        if machine.root.read(leftover).is_err() {
            return Err(
                "a record temporary was swept while a live writer held the record lock".to_owned(),
            );
        }
        drop(held);
        drop(machine.root.records()?);
        if machine.root.read(leftover).is_ok() {
            return Err("the leftover record temporary survived the open".to_owned());
        }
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
        if kept.expires_at != attempt.expires_at() || kept.lifetime != attempt.lifetime() {
            return Err(format!(
                "the attempt reads {kept:?} after the restart, not {attempt:?}"
            ));
        }
        match store.begin_attempt(&peer.fingerprint(), NOW.plus(Duration::from_secs(1))) {
            Err(RecordError::AttemptInProgress { .. }) => {}
            other => return Err(format!("the restart lost the attempt's guard: {other:?}")),
        }
        let later = attempt.expires_at().plus(Duration::from_secs(1));
        store.prune_expired(later).str_err()?;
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

pub(crate) fn pairing_computes_one_string() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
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
                left_person: left_shown.clone(),
                right_person: right_shown.clone(),
                ..Pairing::new(&left, &right, &left_presence, &right_presence)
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
        for (side, store, peer) in [
            ("left", &left_store, &right),
            ("right", &right_store, &left),
        ] {
            let record = store
                .reread(&peer.fingerprint())
                .str_err()?
                .ok_or_else(|| format!("the {side} side recorded no pair"))?;
            if record.last_address() != Some(peer.addr())
                || record.learned_at(peer.addr()) != Some(NOW)
            {
                return Err(format!(
                    "the {side} side kept {:?} at {:?} instead of the pairing's address hint {} \
                     at {NOW:?}",
                    record.last_address(),
                    record.learned_at(peer.addr()),
                    peer.addr()
                ));
            }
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
        let (sim, beacon) = world()?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let left_store = left.records();
        let right_store = right.records();
        let left_presence = keep_findable(&sim, &beacon, &left).await?;
        let right_presence = keep_findable(&sim, &beacon, &right).await?;
        let (left_outcome, right_outcome) = pair_together(
            &sim,
            Pairing {
                left_person: Shown::rejecting(),
                right_person: Shown::accepting(),
                ..Pairing::new(&left, &right, &left_presence, &right_presence)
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
        if left_store.get(&right.fingerprint()).is_some()
            || left
                .storage()
                .record_exists(&right.fingerprint())
                .map_err(io_error)?
        {
            return Err("a rejected stranger ceremony left a record file".to_owned());
        }
        if right_store.get(&left.fingerprint()).is_some() {
            return Err(
                "the confirming side wrote a record before a ceremony completed".to_owned(),
            );
        }
        Ok(())
    })
}

pub(crate) fn pairing_is_repeatable_until_both_hold() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let right_store = right.records();
        let left_presence = keep_findable(&sim, &beacon, &left).await?;
        let right_presence = keep_findable(&sim, &beacon, &right).await?;
        let (first_left, first_right) = pair_together(
            &sim,
            Pairing::new(&left, &right, &left_presence, &right_presence),
        )
        .await?;
        if !paired(&first_left) || !paired(&first_right) {
            return Err("the first ceremony did not pair both sides".to_owned());
        }
        right
            .storage()
            .remove_record(&left.fingerprint())
            .map_err(io_error)?;
        right_store.reload().str_err()?;
        if right_store.is_paired(&left.fingerprint()) {
            return Err("the removed record was still trusted".to_owned());
        }
        let left_shown = Shown::accepting();
        let right_shown = Shown::accepting();
        let (second_left, second_right) = pair_together(
            &sim,
            Pairing {
                left_person: left_shown.clone(),
                right_person: right_shown.clone(),
                ..Pairing::new(&left, &right, &left_presence, &right_presence)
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
        let left_shown = Shown::accepting();
        let right_shown = Shown::accepting();
        let (third_left, third_right) = pair_together(
            &sim,
            Pairing {
                left_person: left_shown.clone(),
                right_person: right_shown.clone(),
                ..Pairing::new(&left, &right, &left_presence, &right_presence)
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
        let (sim, beacon) = world()?;
        let machine = sim.machine().map_err(io_error)?;
        let store = machine.records();
        let presence = keep_findable(&sim, &beacon, &machine).await?;
        let outcome = run_one(
            &sim,
            BUDGET,
            &presence,
            &machine,
            Opening::Initiate(machine.fingerprint()),
        )
        .await?
        .str_err();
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
        let (sim, beacon) = world()?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let left_store = left.records();
        let left_presence = keep_findable(&sim, &beacon, &left).await?;
        let right_presence = keep_findable(&sim, &beacon, &right).await?;
        for attempt in 1..=3 {
            // The second rejection's confirmation send fails: the beacon's answer is cut off, so
            // the local rejection must still count its failure.
            let cut = attempt == 2;
            let (left_outcome, right_outcome) = pair_together(
                &sim,
                Pairing {
                    left_person: if cut {
                        Shown::rejecting_cut(beacon.address(), left.addr(), sim.link())
                    } else {
                        Shown::rejecting()
                    },
                    right_person: Shown::accepting(),
                    ..Pairing::new(&left, &right, &left_presence, &right_presence)
                },
            )
            .await?;
            if cut {
                sim.link().unblocks(beacon.address(), left.addr());
                if !matches!(right_outcome, Ok(Outcome::PeerRejected { .. })) {
                    return Err(format!(
                        "the peer heard the rejection but ended {right_outcome:?}"
                    ));
                }
            }
            if !matches!(left_outcome, Ok(Outcome::Rejected { .. })) {
                return Err(format!("attempt {attempt} ended {left_outcome:?}"));
            }
            if attempt < 3 && left_store.is_closed(&right.fingerprint()) {
                return Err(format!("the pair closed after only {attempt} rejections"));
            }
        }
        if !left_store.is_closed(&right.fingerprint()) {
            return Err("three rejections did not close the pair".to_owned());
        }
        if left
            .storage()
            .record_exists(&right.fingerprint())
            .map_err(io_error)?
        {
            return Err("a rejected stranger ceremony left a record file".to_owned());
        }
        let moment = crate::messages::layer_moment(left.clock.clone());
        match pair::run(
            &left_presence,
            &left.identity,
            Opening::Initiate(right.fingerprint()),
            &left_store,
            &*moment,
            Shown::accepting(),
            write_grants,
        )
        .await
        {
            Err(PairError::Closed { peer }) if peer == right.fingerprint() => {}
            other => {
                return Err(format!(
                    "a closed pair refused a new ceremony as `{other:?}`, not Closed"
                ));
            }
        }
        let managed = Managed::start(&sim, &beacon, &left, &left_store)?;
        let (state, failure) = within(
            &sim,
            BUDGET,
            managed
                .connections
                .ensure(&managed.endpoint, &right.fingerprint()),
        )
        .await?;
        if !matches!(
            failure,
            Some(ConnectFailure::NotTrusted {
                cause: NotTrustedCause::Closed,
                ..
            })
        ) {
            return Err(format!(
                "a dial to an in-memory closed stranger answered `{failure:?}`, not Closed"
            ));
        }
        if !matches!(
            state,
            Recovery::Stopped {
                cause: StopCause::NotTrusted(NotTrustedCause::Closed)
            }
        ) {
            return Err(format!(
                "an in-memory closed stranger's recovery reads `{state}`, not Closed"
            ));
        }
        drop(managed);
        mahbot_peers::internals::peer::rights::new(
            left_store.clone(),
            left.audit()?,
            crate::messages::layer_moment(left.clock.clone()),
        )
        .clear_attempt_lock(&right.fingerprint(), person("egor")?)
        .str_err()?;
        if left_store.is_closed(&right.fingerprint()) {
            return Err("a person's clear did not reopen the pair".to_owned());
        }
        drop(left_store);
        if left.reopen_records()?.get(&right.fingerprint()).is_some() {
            return Err("a stranger's rejection left a record file behind".to_owned());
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
        let first = store.begin_attempt(&peer.fingerprint(), NOW).str_err()?;
        if first.expires_at() <= NOW || first.lifetime() != limits.attempt_lifetime() {
            return Err(format!("the attempt reads {first:?}"));
        }
        match store.begin_attempt(&peer.fingerprint(), NOW.plus(Duration::from_secs(1))) {
            Err(RecordError::AttemptInProgress { .. }) => {}
            other => return Err(format!("a live attempt was not refused: {other:?}")),
        }
        let later = NOW
            .plus(limits.attempt_lifetime())
            .plus(Duration::from_secs(1));
        if store.begin_attempt(&peer.fingerprint(), later).is_err() {
            return Err("an expired attempt still blocked a new one".to_owned());
        }
        let huge = Limits::default().with_attempt_lifetime(Duration::MAX);
        let config = crate::runner::Runner::config(
            &sim,
            None,
            &machine,
            machine.root.path().to_owned(),
            Supplies::default(),
            None,
            None,
            huge,
            mahbot_peers::peer::Transport::default(),
            sim.clock().runtime(),
        );
        match mahbot_peers::peer::Machine::open(config) {
            Err(mahbot_peers::peer::MachineError::Limits(
                LimitsError::AttemptLifetimeTooLong { .. },
            )) => {}
            Err(other) => {
                return Err(format!(
                    "an unrepresentable attempt lifetime was answered {other}"
                ));
            }
            Ok(_) => {
                return Err("an unrepresentable attempt lifetime was accepted".to_owned());
            }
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
            NOW,
        )
        .str_err()?;
        sent.push(first.clone());
        let opening = signed_introduction(&left, &right, first)?;
        let (mut right_ceremony, step) = Ceremony::respond(
            right.identity.public_key(),
            &opening,
            Some(right.addr()),
            false,
            NOW,
        )
        .str_err()?;
        let second = step.send.ok_or("the responder sent nothing")?;
        sent.push(second.clone());
        let to_left = signed_introduction(&right, &left, second)?;
        let left_step = left_ceremony.receive(&to_left).str_err()?;
        let third = left_step.send.ok_or("the initiator sent no fresh value")?;
        sent.push(third.clone());
        let to_right = signed_introduction(&left, &right, third)?;
        let right_step = right_ceremony.receive(&to_right).str_err()?;
        let left_comparison = left_step.show.ok_or("the initiator showed no comparison")?;
        let right_comparison = right_step
            .show
            .ok_or("the responder showed no comparison")?;
        if left_comparison != right_comparison {
            return Err("the two sides showed different comparisons".to_owned());
        }
        let fourth = left_ceremony
            .confirm(true)
            .str_err()?
            .send
            .ok_or("the initiator sent no confirmation")?;
        sent.push(fourth.clone());
        right_ceremony
            .receive(&signed_introduction(&left, &right, fourth)?)
            .str_err()?;
        let fifth = right_ceremony
            .confirm(true)
            .str_err()?
            .send
            .ok_or("the responder sent no confirmation")?;
        sent.push(fifth.clone());
        left_ceremony
            .receive(&signed_introduction(&right, &left, fifth)?)
            .str_err()?;
        if !left_ceremony.finished() || !right_ceremony.finished() {
            return Err("a side did not finish after both confirmations".to_owned());
        }
        let comparison = mahbot_peers::internals::peer::comparison_bytes(&left_comparison);
        for bytes in &sent {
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

pub(crate) fn a_flight_byte_this_build_does_not_write_is_refused() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let mut tampered = initiate_opening(&left, &right, Some(left.addr()), NOW)?;
        tampered[2] = 2;
        match Ceremony::respond(
            right.identity.public_key(),
            &signed_introduction(&left, &right, tampered)?,
            Some(right.addr()),
            false,
            NOW,
        ) {
            Err(PairError::Malformed(said))
                if said.contains("the flags are not one this build writes") => {}
            Err(error) => {
                return Err(format!("an opening with flags 2 was refused as `{error}`"));
            }
            Ok(_) => return Err("an opening with flags 2 was answered".to_owned()),
        }
        let (mut left_ceremony, first) = Ceremony::initiate(
            left.identity.public_key(),
            right.fingerprint(),
            Some(left.addr()),
            false,
            NOW,
        )
        .str_err()?;
        let (mut right_ceremony, step) = Ceremony::respond(
            right.identity.public_key(),
            &signed_introduction(&left, &right, first)?,
            Some(right.addr()),
            false,
            NOW,
        )
        .str_err()?;
        let second = step.send.ok_or("the responder sent nothing")?;
        let left_step = left_ceremony
            .receive(&signed_introduction(&right, &left, second)?)
            .str_err()?;
        let third = left_step.send.ok_or("the initiator sent no fresh value")?;
        right_ceremony
            .receive(&signed_introduction(&left, &right, third)?)
            .str_err()?;
        let mut confirmation = left_ceremony
            .confirm(true)
            .str_err()?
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

pub(crate) fn pairing_comparison_covers_the_keys() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let left = sim.machine().map_err(io_error)?;
        let first_peer = sim.machine().map_err(io_error)?;
        let second_peer = sim.machine().map_err(io_error)?;
        if first_peer.identity.public_key().as_bytes()
            == second_peer.identity.public_key().as_bytes()
        {
            return Err("the two peers hold the same key".to_owned());
        }
        let left_presence = keep_findable(&sim, &beacon, &left).await?;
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
                    left_person: left_shown.clone(),
                    right_person: peer_shown.clone(),
                    ..Pairing::new(&left, peer, &left_presence, &peer_presence)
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

pub(crate) fn pairing_failure_leaves_no_attempt() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let dead = TestBeacon::start(&sim).map_err(io_error)?;
        let live = TestBeacon::start(&sim).map_err(io_error)?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let left_store = left.records();
        let dead_presence = keep_findable(&sim, &dead, &left).await?;
        dead.close();
        let failed = run_one(
            &sim,
            Duration::from_secs(60),
            &dead_presence,
            &left,
            Opening::Initiate(right.fingerprint()),
        )
        .await?
        .str_err();
        if !matches!(failed, Err(ref error) if error.contains("beacon")) {
            return Err(format!("a dead beacon ended {failed:?}"));
        }
        if left_store
            .get(&right.fingerprint())
            .is_some_and(|record| record.attempt().is_some())
        {
            return Err("a failure before the first flight left an attempt behind".to_owned());
        }
        drop(dead_presence);
        let left_presence = keep_findable(&sim, &live, &left).await?;
        let right_presence = keep_findable(&sim, &live, &right).await?;
        let (left_outcome, right_outcome) = pair_together(
            &sim,
            Pairing::new(&left, &right, &left_presence, &right_presence),
        )
        .await?;
        if !paired(&left_outcome) || !paired(&right_outcome) {
            return Err(format!(
                "the retry after a beacon failure was blocked: {left_outcome:?} / {right_outcome:?}"
            ));
        }

        // Dropping a ceremony at the comparison clears a recorded peer's durable attempt and an
        // unrecorded peer's in-memory one, so the next pairing starts.
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let left_store = left.records();
        let right_store = right.records();
        record_pair(&left_store, &right)?;
        let left_presence = keep_findable(&sim, &live, &left).await?;
        let right_presence = keep_findable(&sim, &live, &right).await?;
        let (left_person, left_asked) = Waiting::new();
        let (right_person, right_asked) = Waiting::new();
        let moment = FixedMoment(NOW);
        let mut left_pair = Box::pin(pair::run(
            &left_presence,
            &left.identity,
            Opening::Initiate(right.fingerprint()),
            &left_store,
            &moment,
            left_person,
            write_grants,
        ));
        let mut right_pair = Box::pin(pair::run(
            &right_presence,
            &right.identity,
            Opening::Respond,
            &right_store,
            &moment,
            right_person,
            write_grants,
        ));
        within(&sim, PAIRING_BUDGET, async {
            tokio::select! {
                _ = &mut left_pair => {
                    Err("the initiator ended before it could be cancelled".to_owned())
                }
                _ = &mut right_pair => {
                    Err("the responder ended before it could be cancelled".to_owned())
                }
                () = async {
                    while !(left_asked.load(Ordering::SeqCst) && right_asked.load(Ordering::SeqCst)) {
                        tokio::task::yield_now().await;
                    }
                } => Ok(()),
            }
        })
        .await??;
        drop(left_pair);
        drop(right_pair);
        if left_store
            .get(&right.fingerprint())
            .is_some_and(|record| record.attempt().is_some())
        {
            return Err("cancelling a pending attempt left the durable attempt behind".to_owned());
        }
        let (left_outcome, right_outcome) = pair_together(
            &sim,
            Pairing::new(&left, &right, &left_presence, &right_presence),
        )
        .await?;
        if !paired(&left_outcome) || !paired(&right_outcome) {
            return Err(format!(
                "the retry after a cancelled attempt was blocked: {left_outcome:?} / \
                 {right_outcome:?}"
            ));
        }

        // An opening taken from the peer stays answerable when the attempt cannot begin.
        let opener = sim.machine().map_err(io_error)?;
        let responder = sim.machine().map_err(io_error)?;
        let responder_store = responder.records();
        record_pair(&responder_store, &opener)?;
        let responder_presence = keep_findable(&sim, &live, &responder).await?;
        let opening = initiate_opening(&opener, &responder, None, NOW)?;
        route_push(
            &responder_presence,
            signed_introduction(&opener, &responder, opening)?,
        );
        let live_claim = responder_store
            .begin_attempt(&opener.fingerprint(), NOW)
            .str_err()?;
        let outcome = run_one(
            &sim,
            BUDGET,
            &responder_presence,
            &responder,
            Opening::Respond,
        )
        .await?;
        if !matches!(
            outcome,
            Err(PairError::Record(RecordError::AttemptInProgress { .. }))
        ) {
            return Err(format!(
                "an opening whose attempt could not begin ended {outcome:?}"
            ));
        }
        let restored = within(&sim, BUDGET, responder_presence.openings().next()).await?;
        if restored.from() != opener.fingerprint() {
            return Err(format!(
                "the opening whose attempt could not begin was not kept: it came from {}",
                restored.from()
            ));
        }
        responder_store
            .end_attempt(&opener.fingerprint(), live_claim)
            .str_err()?;

        // Dropping a responder after its attempt began but before its answer flight was sent
        // clears the attempt and returns the opening.
        let opening = initiate_opening(&opener, &responder, None, NOW)?;
        route_push(
            &responder_presence,
            signed_introduction(&opener, &responder, opening)?,
        );
        sim.link().blocks(responder.addr(), live.address());
        let mut responder_pair = Box::pin(pair::run(
            &responder_presence,
            &responder.identity,
            Opening::Respond,
            &responder_store,
            &moment,
            Shown::accepting(),
            write_grants,
        ));
        within(&sim, Duration::from_secs(60), async {
            tokio::select! {
                outcome = &mut responder_pair => Err(format!(
                    "the responder ended before it could be cancelled: {outcome:?}"
                )),
                () = async {
                    loop {
                        if responder_store
                            .get(&opener.fingerprint())
                            .is_some_and(|record| record.attempt().is_some())
                        {
                            return;
                        }
                        tokio::task::yield_now().await;
                    }
                } => Ok(()),
            }
        })
        .await??;
        drop(responder_pair);
        sim.link().unblocks(responder.addr(), live.address());
        if responder_store
            .get(&opener.fingerprint())
            .is_some_and(|record| record.attempt().is_some())
        {
            return Err("cancelling a responder left its attempt behind".to_owned());
        }
        let restored = within(&sim, BUDGET, responder_presence.openings().next()).await?;
        if restored.from() != opener.fingerprint() {
            return Err(format!(
                "the cancelled responder's opening was not kept: it came from {}",
                restored.from()
            ));
        }

        // A claim from an earlier ceremony clears only its own attempt.
        let owner_machine = sim.machine().map_err(io_error)?;
        let owner_peer = sim.machine().map_err(io_error)?;
        let owner_store = owner_machine.records();
        record_pair(&owner_store, &owner_peer)?;
        let first = owner_store
            .begin_attempt(&owner_peer.fingerprint(), NOW)
            .str_err()?;
        owner_store
            .end_attempt(&owner_peer.fingerprint(), first)
            .str_err()?;
        let second = owner_store
            .begin_attempt(&owner_peer.fingerprint(), NOW)
            .str_err()?;
        owner_store
            .end_attempt(&owner_peer.fingerprint(), first)
            .str_err()?;
        if owner_store
            .get(&owner_peer.fingerprint())
            .is_none_or(|record| record.attempt().is_none())
        {
            return Err("a stale claim cleared a later ceremony's attempt".to_owned());
        }
        let restarted = owner_store
            .restart_attempt(&owner_peer.fingerprint(), NOW.plus(Duration::from_secs(1)))
            .str_err()?;
        owner_store
            .end_attempt(&owner_peer.fingerprint(), second)
            .str_err()?;
        if owner_store
            .get(&owner_peer.fingerprint())
            .is_none_or(|record| record.attempt().is_none())
        {
            return Err("a claim from before a restart cleared the restarted attempt".to_owned());
        }
        owner_store
            .end_attempt(&owner_peer.fingerprint(), restarted)
            .str_err()?;
        if owner_store
            .get(&owner_peer.fingerprint())
            .is_some_and(|record| record.attempt().is_some())
        {
            return Err("the owner's claim did not clear its own attempt".to_owned());
        }

        // Dropping a ceremony after the person answered still records the rejection and counts it
        // toward the three-strike lock.
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let left_store = left.records();
        let right_store = right.records();
        record_pair(&left_store, &right)?;
        let left_presence = keep_findable(&sim, &live, &left).await?;
        let right_presence = keep_findable(&sim, &live, &right).await?;
        let moment = FixedMoment(NOW);
        for rejection in 1..=3 {
            let left_person = Shown::rejecting_cut(live.address(), left.addr(), sim.link());
            let left_seen = left_person.clone();
            let mut left_pair = Box::pin(pair::run(
                &left_presence,
                &left.identity,
                Opening::Initiate(right.fingerprint()),
                &left_store,
                &moment,
                left_person,
                write_grants,
            ));
            let mut right_pair = Box::pin(pair::run(
                &right_presence,
                &right.identity,
                Opening::Respond,
                &right_store,
                &moment,
                Shown::accepting(),
                write_grants,
            ));
            let right_outcome = within(&sim, PAIRING_BUDGET, async {
                tokio::select! {
                    outcome = &mut left_pair => Err(format!(
                        "the rejecting initiator ended before it could be cancelled: {outcome:?}"
                    )),
                    outcome = &mut right_pair => Ok(Some(outcome)),
                    () = async {
                        while left_seen.confirmations().is_empty() {
                            tokio::task::yield_now().await;
                        }
                    } => Ok(None),
                }
            })
            .await??;
            drop(left_pair);
            sim.link().unblocks(live.address(), left.addr());
            let Some(record) = left_store.get(&right.fingerprint()) else {
                return Err("dropping a rejection removed the peer record".to_owned());
            };
            if record.attempt().is_some() || record.failures() != rejection {
                return Err(format!(
                    "dropping rejection {rejection} left attempt={:?} and {} failures",
                    record.attempt(),
                    record.failures()
                ));
            }
            let right_outcome = match right_outcome {
                Some(outcome) => outcome,
                None => within(&sim, BUDGET, &mut right_pair).await?,
            };
            if !matches!(right_outcome, Ok(Outcome::PeerRejected { .. })) {
                return Err(format!(
                    "the responder ended {right_outcome:?} after the rejection was dropped"
                ));
            }
            if rejection < 3 && left_store.is_closed(&right.fingerprint()) {
                return Err(format!(
                    "the pair closed after only {rejection} dropped rejections"
                ));
            }
        }
        if !left_store.is_closed(&right.fingerprint()) {
            return Err("three dropped rejections did not close the pair".to_owned());
        }

        // A binding commits with the pair: when the audit row the default needs cannot be written,
        // nothing is recorded as paired and no record file is left; once repaired, the pair, its
        // binding and the default right land together.
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let left_runner =
            crate::runner::Runner::bare(&sim, Some(&live), &left, Some(pairing::binding("left")?))?;
        let right_runner = crate::runner::Runner::bare(
            &sim,
            Some(&live),
            &right,
            Some(pairing::binding("right")?),
        )?;
        left_runner.run();
        right_runner.run();
        pairing::registered(&sim, &left_runner, &right_runner).await?;
        left.storage()
            .write_audit(b"not an audit log")
            .map_err(io_error)?;
        let (left_outcome, _right_outcome) = within(&sim, PAIRING_BUDGET, async {
            tokio::join!(
                left_runner
                    .machine
                    .pair(Opening::Initiate(right.fingerprint()), Shown::accepting()),
                right_runner
                    .machine
                    .pair(Opening::Respond, Shown::accepting()),
            )
        })
        .await?;
        if !matches!(left_outcome, Err(PairError::Rights(RightsError::Audit(_)))) {
            return Err(format!(
                "a failed binding commit ended {left_outcome:?}, not an audit refusal"
            ));
        }
        if left.records().is_paired(&right.fingerprint())
            || left
                .storage()
                .record_exists(&right.fingerprint())
                .map_err(io_error)?
        {
            return Err("a failed binding commit still recorded the pair".to_owned());
        }
        left.storage().remove_audit().map_err(io_error)?;
        pairing::ceremony(
            &sim,
            &left_runner,
            &right_runner,
            &right,
            Shown::accepting(),
            Shown::accepting(),
        )
        .await?;
        let record = left
            .records()
            .reread(&right.fingerprint())
            .str_err()?
            .ok_or("the repaired pairing recorded no pair")?;
        if !record.is_paired() || record.binding().is_none() {
            return Err("the repaired pairing did not record the pair and its binding".to_owned());
        }
        let Some(pair) = record.pair() else {
            return Err("the repaired pairing recorded no binding".to_owned());
        };
        if record
            .right(&pair, Capability::WRITE)
            .is_none_or(|right| right.issuer() != &Issuer::Default)
        {
            return Err("the repaired pairing did not issue the default write right".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn pairing_flight_timeout_is_not_a_beacon_outage() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let left_store = left.records();
        let left_presence = keep_findable(&sim, &beacon, &left).await?;
        let _right_presence = keep_findable(&sim, &beacon, &right).await?;
        let failed = run_one(
            &sim,
            Duration::from_secs(120),
            &left_presence,
            &left,
            Opening::Initiate(right.fingerprint()),
        )
        .await?
        .str_err();
        match &failed {
            Err(error) if error.contains("no ceremony flight") && !error.contains("beacon") => {}
            other => return Err(format!("a silent peer ended {other:?}")),
        }
        if left_store
            .get(&right.fingerprint())
            .is_some_and(|record| record.attempt().is_some())
        {
            return Err("a flight timeout left an unfinished attempt".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn peer_record_refuses_an_oversized_write() -> Result<(), String> {
    block_on(async {
        let (_sim, machine, peer, _store) = recorded_pair()?;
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
        if machine.reopen_records()?.get(&peer.fingerprint()).is_none() {
            return Err("the refused write left the record unreadable".to_owned());
        }
        Ok(())
    })
}

/// A record refuses a repeated assistant, so every marker names a distinct one.
fn pad_with_defaults(bytes: &mut Vec<u8>, room: usize) -> Result<(), String> {
    let mut index = 0u32;
    while bytes.len() < room {
        // `[tag][len u16]`, the label's own `[len u16]`, and the marker's moment.
        let width = (room - bytes.len()).saturating_sub(13).min(MAX_LABEL_BYTES);
        if width == 0 {
            return Err("the record cannot be padded to the cap with markers".to_owned());
        }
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

#[cfg(unix)]
pub(crate) fn peer_record_refuses_a_symlinked_directory() -> Result<(), String> {
    block_on(async {
        let (_sim, machine, _peer, _store) = recorded_pair()?;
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

/// The storage root is the caller's fact and is never created here.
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

pub(crate) fn peer_record_drops_expired_attempts() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let stranger = sim.machine().map_err(io_error)?;
        let paired = sim.machine().map_err(io_error)?;
        let durable = sim.machine().map_err(io_error)?;
        let restarted = sim.machine().map_err(io_error)?;
        let short = machine
            .records_with(Limits::default().with_attempt_lifetime(Duration::from_secs(1)))?;
        let store = machine
            .records_with(Limits::default().with_attempt_lifetime(Duration::from_mins(15)))?;

        // A stranger's attempt lives in memory and writes no file.
        short
            .begin_attempt(&stranger.fingerprint(), NOW)
            .str_err()?;
        if machine
            .storage()
            .record_exists(&stranger.fingerprint())
            .map_err(io_error)?
        {
            return Err("an unrecorded peer's attempt wrote a record file".to_owned());
        }
        match short.begin_attempt(&stranger.fingerprint(), NOW) {
            Err(RecordError::AttemptInProgress { .. }) => {}
            other => return Err(format!("a live attempt was not refused: {other:?}")),
        }
        short
            .prune_expired(NOW.plus(Duration::from_secs(2)))
            .str_err()?;
        short
            .begin_attempt(&stranger.fingerprint(), NOW.plus(Duration::from_secs(2)))
            .str_err()?;
        if machine
            .storage()
            .record_exists(&stranger.fingerprint())
            .map_err(io_error)?
        {
            return Err("pruning an in-memory attempt wrote a record file".to_owned());
        }

        // A recorded peer's attempt is durable and survives an unexpired prune.
        record_pair(&store, &paired)?;
        store.record_failure(&paired.fingerprint()).str_err()?;
        record_pair(&store, &durable)?;
        store.begin_attempt(&durable.fingerprint(), NOW).str_err()?;
        record_pair(&store, &restarted)?;
        if !machine
            .storage()
            .record_exists(&durable.fingerprint())
            .map_err(io_error)?
        {
            return Err("a recorded peer's attempt wrote no file".to_owned());
        }
        store
            .prune_expired(NOW.plus(Duration::from_secs(2)))
            .str_err()?;
        let kept = store
            .get(&paired.fingerprint())
            .ok_or("the prune dropped a paired record")?;
        if kept.failures() != 1 || !store.is_paired(&paired.fingerprint()) {
            return Err("the prune lost the pairing or the failure count".to_owned());
        }
        let reopened = machine.reopen_records()?;
        if reopened
            .get(&durable.fingerprint())
            .is_none_or(|record| record.attempt().is_none())
        {
            return Err("opening the store dropped a live attempt".to_owned());
        }

        short
            .begin_attempt(&restarted.fingerprint(), NOW)
            .str_err()?;
        let other = machine.reopen_records()?;
        let later = NOW.plus(Duration::from_secs(5));
        other
            .restart_attempt(&restarted.fingerprint(), later)
            .str_err()?;
        short.prune_expired(later).str_err()?;
        let fresh = machine
            .reopen_records()?
            .get(&restarted.fingerprint())
            .and_then(|record| record.attempt())
            .ok_or("the prune dropped an attempt another process had restarted")?;
        if fresh.expires_at <= later {
            return Err("the prune kept the wrong attempt".to_owned());
        }

        let first = sim.machine().map_err(io_error)?;
        let second = sim.machine().map_err(io_error)?;
        let (unreadable, doomed) = if first.fingerprint() < second.fingerprint() {
            (first, second)
        } else {
            (second, first)
        };
        record_pair(&short, &unreadable)?;
        short
            .begin_attempt(&unreadable.fingerprint(), NOW)
            .str_err()?;
        record_pair(&short, &doomed)?;
        short.begin_attempt(&doomed.fingerprint(), NOW).str_err()?;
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
        let swept = short
            .get(&doomed.fingerprint())
            .ok_or("the sweep dropped the paired record")?;
        if swept.attempt().is_some() {
            return Err("the sweep stopped at the unreadable record".to_owned());
        }
        Ok(())
    })
}

/// A stranger's opening and coordination live in their own bounded pools and never evict a known
/// peer's.
pub(crate) fn a_stranger_cannot_evict_a_known_peer_at_the_beacon() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let left = sim.machine().map_err(io_error)?;
        let known = sim.machine().map_err(io_error)?;
        let store = left.records();
        record_pair(&store, &known)?;
        let presence = keep_findable(&sim, &beacon, &left).await?;

        let opening = initiate_opening(&known, &left, None, NOW)?;
        send_via_beacon(&sim, &beacon, &known, &left, &opening).await?;
        let coordinated =
            coordination_payload(&[known.addr()]).ok_or("the known candidate did not encode")?;
        send_via_beacon(&sim, &beacon, &known, &left, &coordinated).await?;

        let mut strangers = Vec::new();
        for index in 0..9 {
            let stranger = sim.machine().map_err(io_error)?;
            if index < 4 {
                let opening = initiate_opening(&stranger, &left, None, NOW)?;
                send_via_beacon(&sim, &beacon, &stranger, &left, &opening).await?;
            }
            let coordinated = coordination_payload(&[stranger.addr()])
                .ok_or("a stranger candidate did not encode")?;
            send_via_beacon(&sim, &beacon, &stranger, &left, &coordinated).await?;
            strangers.push(stranger);
        }
        let last = strangers.last().ok_or("no strangers were made")?;
        poll_until(&sim, BUDGET, || {
            Ok(held_candidates(&presence, &last.fingerprint())
                .is_some()
                .then_some(()))
        })
        .await?;

        let held = held_candidates(&presence, &known.fingerprint())
            .ok_or("a stranger evicted the known peer's coordination")?;
        if held != vec![known.addr()] {
            return Err(format!(
                "the known peer's coordination reads {held:?}, not its own address"
            ));
        }
        let mut senders = Vec::new();
        for _ in 0..5 {
            let introduction = within(&sim, BUDGET, presence.openings().next()).await?;
            senders.push(introduction.from());
        }
        if senders[0] != known.fingerprint() {
            return Err(format!(
                "a stranger evicted the known peer's held opening: {senders:?}"
            ));
        }
        for stranger in &strangers[..4] {
            if !senders[1..].contains(&stranger.fingerprint()) {
                return Err("a stranger's opening was not held in its own pool".to_owned());
            }
        }
        Ok(())
    })
}

/// One sender cannot exceed its push burst, and a known sender's push is not spent from the
/// stranger pool's global budget.
pub(crate) fn a_sender_cannot_exceed_its_push_burst() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let recipient = sim.machine().map_err(io_error)?;
        let presence = keep_findable(&sim, &beacon, &recipient).await?;
        let sender = sim.machine().map_err(io_error)?;
        let payload = coordination_payload(&[sender.addr()]).ok_or("a candidate did not encode")?;
        let placeholder = b"mahbot-peers coordinate".len();
        if payload.get(placeholder) != Some(&1) {
            return Err(format!(
                "a coordination payload wrote placeholder {:?}, not 1",
                payload.get(placeholder)
            ));
        }
        let mut flipped = payload.clone();
        flipped[placeholder] = PROTOCOL_VERSION.wrapping_add(1);
        let before = coordination_generation(&presence, &sender.fingerprint()).unwrap_or(0);
        for index in 0..=SENDER_PUSH_BURST {
            let body = if index == 0 { &flipped } else { &payload };
            let introduction = signed_introduction(&sender, &recipient, body.clone())?;
            route_push(&presence, introduction);
        }
        let after = coordination_generation(&presence, &sender.fingerprint()).unwrap_or(0);
        if after.saturating_sub(before) != u64::from(SENDER_PUSH_BURST) {
            return Err(format!(
                "one sender's pushes advanced coordination by {}, not {SENDER_PUSH_BURST}",
                after.saturating_sub(before)
            ));
        }

        let known = sim.machine().map_err(io_error)?;
        let store = recipient.records();
        record_pair(&store, &known)?;
        let known_payload =
            coordination_payload(&[known.addr()]).ok_or("a known candidate did not encode")?;
        let strangers = usize::try_from(STRANGER_PUSH_BURST.div_ceil(SENDER_PUSH_BURST))
            .expect("the push burst fits usize");
        for _ in 0..strangers {
            let stranger = sim.machine().map_err(io_error)?;
            let payload = coordination_payload(&[stranger.addr()])
                .ok_or("a stranger candidate did not encode")?;
            for _ in 0..SENDER_PUSH_BURST {
                let introduction = signed_introduction(&stranger, &recipient, payload.clone())?;
                route_push(&presence, introduction);
            }
        }
        let before = coordination_generation(&presence, &known.fingerprint()).unwrap_or(0);
        let introduction = signed_introduction(&known, &recipient, known_payload.clone())?;
        route_push(&presence, introduction);
        let after = coordination_generation(&presence, &known.fingerprint()).unwrap_or(0);
        if after <= before {
            return Err("the stranger global budget dropped a known sender's push".to_owned());
        }

        // A stranger flood must not evict the known sender's own bucket and reset its allowance.
        sim.clock().advance(Duration::from_secs(8)).await;
        let mut accepted = 0;
        for _ in 0..SENDER_PUSH_BURST {
            let before = coordination_generation(&presence, &known.fingerprint()).unwrap_or(0);
            let introduction = signed_introduction(&known, &recipient, known_payload.clone())?;
            route_push(&presence, introduction);
            if coordination_generation(&presence, &known.fingerprint()).unwrap_or(0) > before {
                accepted += 1;
            }
        }
        if accepted != SENDER_PUSH_BURST {
            return Err(format!(
                "a known sender's refilled burst accepted {accepted} pushes, not \
                 {SENDER_PUSH_BURST}"
            ));
        }
        sim.clock().advance(Duration::from_millis(1)).await;
        for _ in 0..MAX_PUSH_SENDERS {
            let stranger = sim.machine().map_err(io_error)?;
            let payload = coordination_payload(&[stranger.addr()])
                .ok_or("a stranger candidate did not encode")?;
            let introduction = signed_introduction(&stranger, &recipient, payload)?;
            route_push(&presence, introduction);
        }
        let before = coordination_generation(&presence, &known.fingerprint()).unwrap_or(0);
        let introduction = signed_introduction(&known, &recipient, known_payload)?;
        route_push(&presence, introduction);
        let after = coordination_generation(&presence, &known.fingerprint()).unwrap_or(0);
        if after > before {
            return Err(
                "a stranger flood evicted a known sender's bucket and reset its push allowance"
                    .to_owned(),
            );
        }
        Ok(())
    })
}

/// A replayed or clock-skewed opening is refused as stale before a person is asked.
pub(crate) fn a_replayed_pairing_opening_is_stale() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let stale_at = Timestamp::from_unix_seconds(
            NOW.unix_seconds()
                .saturating_sub(PAIR_OPENING_WINDOW.as_secs() + PAIR_CLOCK_SKEW.as_secs() + 1),
        );
        let opening = initiate_opening(&left, &right, None, stale_at)?;
        let introduction = signed_introduction(&left, &right, opening)?;
        if (PairError::Stale {
            peer: left.fingerprint(),
        })
        .person_can_help()
        {
            return Err("a stale opening claimed a person's act could make it fresh".to_owned());
        }
        match Ceremony::respond(right.identity.public_key(), &introduction, None, false, NOW) {
            Err(PairError::Stale { peer }) if peer == left.fingerprint() => {}
            other => return Err(format!("a replayed opening answered {other:?}")),
        }
        let future_at = NOW.plus(Duration::from_secs(PAIR_CLOCK_SKEW.as_secs() + 1));
        let opening = initiate_opening(&left, &right, None, future_at)?;
        let introduction = signed_introduction(&left, &right, opening)?;
        match Ceremony::respond(right.identity.public_key(), &introduction, None, false, NOW) {
            Err(PairError::Stale { .. }) => {}
            other => return Err(format!("a future-dated opening answered {other:?}")),
        }
        let inside = NOW.plus(Duration::from_secs(PAIR_CLOCK_SKEW.as_secs()));
        let opening = initiate_opening(&left, &right, None, inside)?;
        let introduction = signed_introduction(&left, &right, opening)?;
        Ceremony::respond(right.identity.public_key(), &introduction, None, false, NOW)
            .map_err(|error| format!("an opening inside the window was refused: {error}"))?;
        Ok(())
    })
}

/// A replayed opening is retired without ending the responder's wait: a fresh opening still pairs.
pub(crate) fn a_replayed_opening_does_not_end_the_responders_wait() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let left_presence = keep_findable(&sim, &beacon, &left).await?;
        let right_presence = keep_findable(&sim, &beacon, &right).await?;
        let stale_at = Timestamp::from_unix_seconds(
            NOW.unix_seconds()
                .saturating_sub(PAIR_OPENING_WINDOW.as_secs() + PAIR_CLOCK_SKEW.as_secs() + 1),
        );
        let stale = initiate_opening(&left, &right, None, stale_at)?;
        route_push(&right_presence, signed_introduction(&left, &right, stale)?);
        let (left_outcome, right_outcome) =
            run_both(&sim, &left, &right, &left_presence, &right_presence).await?;
        if !matches!(left_outcome, Ok(Outcome::Paired { .. })) {
            return Err(format!(
                "a stale opening ended the responder's wait: {left_outcome:?} / {right_outcome:?}"
            ));
        }
        if !matches!(right_outcome, Ok(Outcome::Paired { .. })) {
            return Err(format!(
                "the responder did not pair after a stale opening: {right_outcome:?}"
            ));
        }

        // Waiting for an opening is bounded once for the whole wait: stale and malformed openings
        // arriving partway do not extend it, and the refusal names the wait and a person's part.
        let waiter = sim.machine().map_err(io_error)?;
        let opener = sim.machine().map_err(io_error)?;
        let waiter_presence = keep_findable(&sim, &beacon, &waiter).await?;
        let waiter_store = waiter.records();
        let moment = FixedMoment(NOW);
        let start = sim.clock().elapsed();
        let (pairing, pushed) = within_by(
            &sim,
            PAIR_OPENING_WAIT + Duration::from_secs(10),
            Duration::from_secs(10),
            async {
                tokio::join!(
                    pair::run(
                        &waiter_presence,
                        &waiter.identity,
                        Opening::Respond,
                        &waiter_store,
                        &moment,
                        Shown::accepting(),
                        write_grants,
                    ),
                    async {
                        while sim.clock().elapsed() < start + Duration::from_secs(200) {
                            tokio::task::yield_now().await;
                        }
                        let stale_at =
                            Timestamp::from_unix_seconds(NOW.unix_seconds().saturating_sub(
                                PAIR_OPENING_WINDOW.as_secs() + PAIR_CLOCK_SKEW.as_secs() + 1,
                            ));
                        let stale = initiate_opening(&opener, &waiter, None, stale_at)?;
                        route_push(
                            &waiter_presence,
                            signed_introduction(&opener, &waiter, stale)?,
                        );
                        route_push(
                            &waiter_presence,
                            signed_introduction(&opener, &waiter, vec![0xff])?,
                        );
                        Ok::<(), String>(())
                    },
                )
            },
        )
        .await?;
        pushed?;
        match pairing {
            Err(PairError::OpeningTimeout { after }) if after == PAIR_OPENING_WAIT => {}
            other => {
                return Err(format!(
                    "a responder waiting for an opening ended {other:?}, not an opening timeout"
                ));
            }
        }
        let refusal = PairError::OpeningTimeout {
            after: PAIR_OPENING_WAIT,
        };
        if !refusal.person_can_help() {
            return Err("the opening timeout did not say a person can help".to_owned());
        }
        let said = refusal.to_string();
        if !said.contains("opening") || !said.contains("person") {
            return Err(format!(
                "the opening timeout does not name the wait: {said}"
            ));
        }
        let waited = sim.clock().elapsed() - start;
        if waited < PAIR_OPENING_WAIT || waited > PAIR_OPENING_WAIT + Duration::from_secs(10) {
            return Err(format!(
                "the opening wait lasted {waited:?}, not one bound of {PAIR_OPENING_WAIT:?}"
            ));
        }
        Ok(())
    })
}

/// The confirmation names the other machine's fingerprint and what accepting grants on this machine.
pub(crate) fn the_confirmation_names_the_asker_and_its_grant() -> Result<(), String> {
    block_on(async {
        let scenarios = [
            (
                Some(pairing::binding("left")?),
                Some(pairing::binding("right")?),
                true,
            ),
            (None, Some(pairing::binding("right")?), true),
            (
                Some(pairing::binding("left")?),
                Some(pairing::binding("right")?),
                false,
            ),
        ];
        for (left_binding, right_binding, deliveries) in scenarios {
            let scaffold = pairing::scaffold()?;
            let left_supplies = if deliveries {
                Supplies::default()
            } else {
                Supplies {
                    deliveries: None,
                    ..Supplies::default()
                }
            };
            let (left_runner, right_runner) = pairing::runners(
                &scaffold,
                left_supplies,
                Supplies::default(),
                left_binding.clone(),
                right_binding.clone(),
            )?;
            pairing::registered(&scaffold.sim, &left_runner, &right_runner).await?;
            let left_shown = Shown::accepting();
            let right_shown = Shown::accepting();
            let left_capture = left_shown.clone();
            let right_capture = right_shown.clone();
            pairing::ceremony(
                &scaffold.sim,
                &left_runner,
                &right_runner,
                &scaffold.right,
                left_shown,
                right_shown,
            )
            .await?;
            let left = left_capture
                .confirmations()
                .pop()
                .ok_or("the initiator saw no confirmation")?;
            let right = right_capture
                .confirmations()
                .pop()
                .ok_or("the responder saw no confirmation")?;
            if left.other() != scaffold.right.fingerprint()
                || right.other() != scaffold.left.fingerprint()
            {
                return Err(format!(
                    "the confirmation named {} and {}, not the other machine",
                    left.other(),
                    right.other()
                ));
            }
            let left_expected = (deliveries && left_binding.is_some()).then_some(Capability::WRITE);
            let right_expected = right_binding.is_some().then_some(Capability::WRITE);
            if left.grants() != left_expected || right.grants() != right_expected {
                return Err(format!(
                    "accepting grants read {:?} and {:?}, not {left_expected:?} and \
                     {right_expected:?}",
                    left.grants(),
                    right.grants()
                ));
            }
            let shown = left.to_string();
            if !shown.contains(&scaffold.right.fingerprint().to_string())
                || !shown.contains("pairing with")
            {
                return Err(format!(
                    "the initiator's confirmation does not name the other machine: {shown}"
                ));
            }
            let right_shown = right.to_string();
            if !right_shown.contains(&scaffold.left.fingerprint().to_string())
                || !right_shown.contains("asking")
            {
                return Err(format!(
                    "the responder's confirmation does not name the asker: {right_shown}"
                ));
            }
            match left_expected {
                Some(capability) => {
                    if !shown.contains(&capability.to_string()) || !shown.contains("no other right")
                    {
                        return Err(format!(
                            "the confirmation does not say what accepting grants: {shown}"
                        ));
                    }
                }
                None => {
                    if !shown.contains("grants nothing") || !shown.contains("no other right") {
                        return Err(format!(
                            "the confirmation does not say accepting grants nothing: {shown}"
                        ));
                    }
                }
            }
        }

        // An existing binding and a withdrawn write mean accepting changes no right: the
        // confirmation must not promise a grant the bind will skip.
        let scaffold = pairing::scaffold()?;
        let left_binding = pairing::binding("left")?;
        let (left_runner, right_runner) = pairing::runners(
            &scaffold,
            Supplies::default(),
            Supplies::default(),
            Some(left_binding.clone()),
            Some(pairing::binding("right")?),
        )?;
        pairing::registered(&scaffold.sim, &left_runner, &right_runner).await?;
        let right_id = scaffold.right.fingerprint();
        record_pair(&scaffold.left.records(), &scaffold.right)?;
        left_runner
            .machine
            .rights()
            .bind(&right_id, left_binding)
            .str_err()?;
        let pair = Pair::new(right_id, &Label::new("left").str_err()?);
        left_runner
            .machine
            .rights()
            .withdraw(&pair, Capability::WRITE, PersonName::new("egor").str_err()?)
            .str_err()?;
        let left_shown = Shown::accepting();
        let left_capture = left_shown.clone();
        pairing::ceremony(
            &scaffold.sim,
            &left_runner,
            &right_runner,
            &scaffold.right,
            left_shown,
            Shown::accepting(),
        )
        .await?;
        let left = left_capture
            .confirmations()
            .pop()
            .ok_or("the initiator saw no confirmation")?;
        if left.grants().is_some() {
            return Err(format!(
                "the confirmation promised {:?} though accepting grants nothing",
                left.grants()
            ));
        }
        Ok(())
    })
}

/// A valid opening with another placeholder byte still parses; a flight this build cannot parse
/// is not an opening, ends no responder's wait and leaves a pending ceremony to pair.
pub(crate) fn a_flight_this_build_cannot_parse_is_not_an_opening() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let other = PROTOCOL_VERSION.wrapping_add(1);

        // A valid opening whose placeholder byte is not this build's is still parsed as an opening.
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let mut opening = initiate_opening(&left, &right, None, NOW)?;
        if opening.first() != Some(&1) {
            return Err(format!(
                "a pairing flight wrote placeholder {:?}, not 1",
                opening.first()
            ));
        }
        opening[0] = other;
        Ceremony::respond(
            right.identity.public_key(),
            &signed_introduction(&left, &right, opening)?,
            None,
            false,
            NOW,
        )
        .map_err(|error| {
            format!("a valid opening with placeholder {other} was refused: {error}")
        })?;

        // A flight this build cannot parse is not an opening.
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let mut unparseable = initiate_opening(&left, &right, None, NOW)?;
        unparseable[1] = 0x7f;
        match Ceremony::respond(
            right.identity.public_key(),
            &signed_introduction(&left, &right, unparseable)?,
            None,
            false,
            NOW,
        ) {
            Err(PairError::Malformed(_)) => {}
            other => {
                return Err(format!(
                    "a flight this build cannot parse answered {other:?}, not a malformed refusal"
                ));
            }
        }

        // An unparseable opening is not an opening: the responder waits out its bounded wait.
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let right_presence = keep_findable(&sim, &beacon, &right).await?;
        let mut unparseable = initiate_opening(&left, &right, None, NOW)?;
        unparseable[1] = 0x7f;
        route_push(
            &right_presence,
            signed_introduction(&left, &right, unparseable)?,
        );
        let store = right.records();
        let moment = FixedMoment(NOW);
        let outcome = within_by(
            &sim,
            PAIR_OPENING_WAIT + Duration::from_secs(10),
            Duration::from_secs(10),
            pair::run(
                &right_presence,
                &right.identity,
                Opening::Respond,
                &store,
                &moment,
                Shown::accepting(),
                write_grants,
            ),
        )
        .await?;
        match outcome {
            Err(PairError::OpeningTimeout { after }) if after == PAIR_OPENING_WAIT => {}
            other => {
                return Err(format!(
                    "an unparseable flight ended the responder's wait as {other:?}, not an \
                     opening timeout"
                ));
            }
        }

        // A pending ceremony pairs around an unparseable commitment flight.
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let left_presence = keep_findable(&sim, &beacon, &left).await?;
        let right_presence = keep_findable(&sim, &beacon, &right).await?;
        let mut unparseable = initiate_opening(&right, &left, None, NOW)?;
        unparseable[1] = 0x7f;
        route_push(
            &left_presence,
            signed_introduction(&right, &left, unparseable)?,
        );
        let (left_outcome, right_outcome) =
            run_both(&sim, &left, &right, &left_presence, &right_presence).await?;
        if !matches!(left_outcome, Ok(Outcome::Paired { .. }))
            || !matches!(right_outcome, Ok(Outcome::Paired { .. }))
        {
            return Err(format!(
                "an unparseable commitment ended a pending ceremony: {left_outcome:?} / \
                 {right_outcome:?}"
            ));
        }

        // Unparseable answer, nonce and confirmation flights are not openings: the responder drops
        // them and the real ceremony still pairs.
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let left_presence = keep_findable(&sim, &beacon, &left).await?;
        let right_presence = keep_findable(&sim, &beacon, &right).await?;
        for kind in [0x02u8, 0x03, 0x04] {
            let unparseable = vec![PROTOCOL_VERSION, kind, 0x00, 0x00];
            route_push(
                &right_presence,
                signed_introduction(&left, &right, unparseable)?,
            );
        }
        let (left_outcome, right_outcome) =
            run_both(&sim, &left, &right, &left_presence, &right_presence).await?;
        if !matches!(left_outcome, Ok(Outcome::Paired { .. }))
            || !matches!(right_outcome, Ok(Outcome::Paired { .. }))
        {
            return Err(format!(
                "an unparseable non-opening flight ended the responder's wait: \
                 {left_outcome:?} / {right_outcome:?}"
            ));
        }
        Ok(())
    })
}

/// A replayed commitment arriving while the initiator waits for the answer is retired; the real
/// answer still pairs both machines.
pub(crate) fn a_replayed_commit_does_not_end_the_initiators_wait() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let first = sim.machine().map_err(io_error)?;
        let second = sim.machine().map_err(io_error)?;
        let (left, right) = if first.fingerprint() > second.fingerprint() {
            (first, second)
        } else {
            (second, first)
        };
        let left_presence = keep_findable(&sim, &beacon, &left).await?;
        let right_presence = keep_findable(&sim, &beacon, &right).await?;
        let stale_at = Timestamp::from_unix_seconds(
            NOW.unix_seconds()
                .saturating_sub(PAIR_OPENING_WINDOW.as_secs() + PAIR_CLOCK_SKEW.as_secs() + 1),
        );
        let stale = initiate_opening(&right, &left, None, stale_at)?;
        route_push(&left_presence, signed_introduction(&right, &left, stale)?);
        let (left_outcome, right_outcome) =
            run_both(&sim, &left, &right, &left_presence, &right_presence).await?;
        if !matches!(left_outcome, Ok(Outcome::Paired { .. }))
            || !matches!(right_outcome, Ok(Outcome::Paired { .. }))
        {
            return Err(format!(
                "a replayed commitment ended the initiator's wait: {left_outcome:?} / \
                 {right_outcome:?}"
            ));
        }
        Ok(())
    })
}

/// A stale answer from an earlier exchange is retired while the initiator waits; the real
/// answer still pairs both machines.
pub(crate) fn a_replayed_answer_does_not_end_the_initiators_wait() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let left_presence = keep_findable(&sim, &beacon, &left).await?;
        let right_presence = keep_findable(&sim, &beacon, &right).await?;
        let earlier = initiate_opening(&left, &right, None, NOW)?;
        let earlier = signed_introduction(&left, &right, earlier)?;
        let (_, turn) =
            Ceremony::respond(right.identity.public_key(), &earlier, None, false, NOW).str_err()?;
        let answer = turn.send.ok_or("the responder sent no answer")?;
        route_push(&left_presence, signed_introduction(&right, &left, answer)?);
        let (left_outcome, right_outcome) =
            run_both(&sim, &left, &right, &left_presence, &right_presence).await?;
        if !matches!(left_outcome, Ok(Outcome::Paired { .. }))
            || !matches!(right_outcome, Ok(Outcome::Paired { .. }))
        {
            return Err(format!(
                "a replayed answer ended the initiator's wait: {left_outcome:?} / \
                 {right_outcome:?}"
            ));
        }
        Ok(())
    })
}

/// A peer paired in this process is known for pushes even after its opening flight made a stranger
/// bucket: its opening stays in the known pool.
pub(crate) fn a_freshly_paired_sender_is_held_as_known() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let recipient = sim.machine().map_err(io_error)?;
        let presence = keep_findable(&sim, &beacon, &recipient).await?;
        let sender = sim.machine().map_err(io_error)?;
        let payload = coordination_payload(&[sender.addr()]).ok_or("a candidate did not encode")?;
        route_push(
            &presence,
            signed_introduction(&sender, &recipient, payload)?,
        );
        let store = recipient.records();
        record_pair(&store, &sender)?;
        let opening = initiate_opening(&sender, &recipient, None, NOW)?;
        route_push(
            &presence,
            signed_introduction(&sender, &recipient, opening)?,
        );
        for _ in 0..MAX_STRANGER_HELD {
            let stranger = sim.machine().map_err(io_error)?;
            let opening = initiate_opening(&stranger, &recipient, None, NOW)?;
            route_push(
                &presence,
                signed_introduction(&stranger, &recipient, opening)?,
            );
        }
        let first = within(&sim, BUDGET, presence.openings().next()).await?;
        if first.from() != sender.fingerprint() {
            return Err(format!(
                "a freshly paired sender's opening was held as a stranger's: {}",
                first.from()
            ));
        }
        Ok(())
    })
}
