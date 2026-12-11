//! Connection cases: the manager's two sources, the failures, the address
//! rule, the tie-break, the keeper's two stops, the registration refresh, and the
//! restart that keeps only the root.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use mahbot_peers::identity::PeerId;
use mahbot_peers::internals::beacon::{BEACON_REQUEST_TIMEOUT, Beacon, BeaconError};
use mahbot_peers::internals::peer::actions;
use mahbot_peers::internals::peer::{
    ActionError, ActionId, ConnectFailure, Connections, KEEPER_SETTLE, MAX_EXCHANGE_BYTES, Moment,
    NoFloor, NotTrustedCause, Presence, RECOVERY_DIALS, RECOVERY_FIRST_GAP, RECOVERY_FORGET,
    RECOVERY_RECHECK, RecordStore, Recovery, Refusal, Registration, Started, StopCause, TRUST_POLL,
    TunnelReason, VANISH_BOUND,
};

use crate::beacon::TestBeacon;
use crate::clock::block_on;
use crate::machine::Machine;
use crate::sim::{Sim, within};

use super::peer::NOW;
use super::rights::{label, person};
use super::support::{
    BUDGET, carries, counted_dial, io_error, keep_findable, pair, round_trip, spawn_keeper,
};

/// A machine's manager, its endpoint and the accept loop the case spawned.
///
/// The loop is the case's own task: the library returns the future and the
/// caller keeps the handle, which is what lets this case stop it.
pub(super) struct Managed {
    pub(super) connections: Arc<Connections>,
    pub(super) endpoint: quinn::Endpoint,
    accept: tokio::task::JoinHandle<()>,
}

impl Managed {
    pub(super) fn start(
        sim: &Sim,
        beacon: &TestBeacon,
        machine: &Machine,
        store: &RecordStore,
    ) -> Result<Self, String> {
        Self::start_over(
            sim.clock().runtime(),
            crate::messages::manager_moment(sim),
            beacon,
            machine,
            store,
        )
    }

    /// The same manager with no beacon of its own and no presence: nothing carries the punch and
    /// the tunnel stage never runs, so the direct answer stands. A manager given a presence has a
    /// beacon with it, which is why this one is given neither.
    pub(super) fn start_without_beacon(
        sim: &Sim,
        machine: &Machine,
        store: &RecordStore,
    ) -> Result<Self, String> {
        Self::build(
            sim.clock().runtime(),
            crate::messages::manager_moment(sim),
            None,
            machine,
            store,
        )
    }

    /// The same manager over a runtime the caller names: a case that has to make the manager's
    /// own reader unable to run hands in a runtime that drops the tasks spawned through it.
    pub(super) fn start_over(
        runtime: Arc<dyn quinn::Runtime>,
        moment: Arc<dyn Moment>,
        beacon: &TestBeacon,
        machine: &Machine,
        store: &RecordStore,
    ) -> Result<Self, String> {
        Self::build(
            runtime,
            moment,
            Some(beacon.client(machine)?),
            machine,
            store,
        )
    }

    fn build(
        runtime: Arc<dyn quinn::Runtime>,
        moment: Arc<dyn Moment>,
        beacon: Option<Beacon>,
        machine: &Machine,
        store: &RecordStore,
    ) -> Result<Self, String> {
        let endpoint = machine.endpoint().map_err(|error| error.to_string())?;
        let connections = Connections::new(
            &machine.identity,
            store.clone(),
            moment,
            beacon,
            runtime,
            &machine.transport,
        )
        .map_err(|error| error.to_string())?;
        let connections = Arc::new(connections);
        // The same rights the seam attaches, so a claim for a paired peer issues the default
        // here too: the rig's manager behaves like the product's.
        mahbot_peers::internals::peer::connect::attach_rights(
            &connections,
            Arc::new(mahbot_peers::internals::peer::rights::new(
                store.clone(),
                machine.audit().map_err(|error| error.to_string())?,
                crate::messages::layer_moment(machine.clock.clone()),
            )),
        );
        // One accept loop: it hands each incoming connection to a task of its own, so a
        // stalled handshake never blocks the next accept.
        let accept = tokio::spawn(Arc::clone(&connections).serve(endpoint.clone()));
        Ok(Self {
            connections,
            endpoint,
            accept,
        })
    }
}

impl Drop for Managed {
    fn drop(&mut self) {
        self.accept.abort();
        self.endpoint.close(0u32.into(), b"the case is done");
    }
}

/// Two machines a person already paired, each remembering the other's address.
fn paired_machines(sim: &Sim) -> Result<(Machine, Machine, RecordStore, RecordStore), String> {
    let left = sim.machine().map_err(io_error)?;
    let right = sim.machine().map_err(io_error)?;
    let left_store = pair_records(&left, &right)?;
    let right_store = right.records();
    Ok((left, right, left_store, right_store))
}

pub(crate) fn pairing_then_direct_connection() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        // Each machine keeps itself findable for the whole case, as a running machine does:
        // the ceremony runs over its one registration.
        let (left, right, _left_presence, _right_presence) = super::peer::pair_with_delay(
            &sim,
            &beacon,
            Duration::ZERO,
            Duration::ZERO,
            "the ceremony",
        )
        .await?;
        let left_store = left.records();
        let right_store = right.records();
        let managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        // The pairing wrote no address, so this first connect asks the beacon for one — a
        // lookup, which is the beacon's part. The data path that follows must not
        // touch it.
        sim.clock().advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        let connection = within(
            &sim,
            Duration::from_secs(60),
            managed_left
                .connections
                .connect(&managed_left.endpoint, &right.fingerprint()),
        )
        .await?
        .map_err(|error| error.to_string())?;
        if connection.remote_address() != right.addr() {
            return Err(format!(
                "the connection reached {} instead of {}",
                connection.remote_address(),
                right.addr()
            ));
        }
        // From here the connection must add no datagram to the beacon.
        sim.clock().advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        // It is a real connection, and the two halves this case holds are one connection: the
        // accepting side's own half is taken first, the binding exchange it answers is waited
        // for, and then a word written on the dialling half is read on the accepting one.
        let live =
            wait_connected(&sim, &managed_right.connections, &left.fingerprint(), None).await?;
        let mark = sim.link().trace().len();
        within(&sim, Duration::from_secs(5), round_trip(&connection, &live)).await??;
        if live.remote_address() != left.addr() {
            return Err(format!(
                "the accepting side holds a connection to {} instead of {}",
                live.remote_address(),
                left.addr()
            ));
        }
        let trace = sim.link().trace();
        if trace[mark..]
            .iter()
            .any(|event| event.to == beacon.address())
        {
            return Err("the direct data path touched the beacon".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn reconnect_uses_remembered_address_first() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (left, right, left_store, right_store) = paired_machines(&sim)?;
        // Give the accepting side a wrong address for the left, so the assertion below
        // cannot pass on what the pairing wrote: only the accept can correct it.
        let wrong = sim.link().alloc_addr();
        right_store
            .record_address(&left.fingerprint(), wrong, NOW)
            .map_err(|error| error.to_string())?;
        let _managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        let mark = sim.link().trace().len();
        let connection = within(
            &sim,
            Duration::from_secs(60),
            managed_left
                .connections
                .connect(&managed_left.endpoint, &right.fingerprint()),
        )
        .await?
        .map_err(|error| error.to_string())?;
        if connection.remote_address() != right.addr() {
            return Err("the remembered address was not the one dialed".to_owned());
        }
        let trace = sim.link().trace();
        if trace[mark..]
            .iter()
            .any(|event| event.to == beacon.address())
        {
            return Err(
                "the beacon was consulted although the remembered address worked".to_owned(),
            );
        }
        // The accepting side learned the address authenticated data arrived from.
        let recorded = right_store
            .get(&left.fingerprint())
            .and_then(|record| record.last_address());
        if recorded != Some(left.addr()) {
            return Err(format!(
                "the accepted side recorded {recorded:?} instead of {:?}",
                left.addr()
            ));
        }
        Ok(())
    })
}

pub(crate) fn reconnect_falls_back_to_the_beacon() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (left, mut right, left_store, _right_store) = paired_machines(&sim)?;
        let stale = right.addr();
        // The restart always comes back at a fresh address.
        right.restart().await?;
        let fresh = right.addr();
        // The machine that came back registers itself; the side that stayed up
        // does not poll for it.
        let right_store = right.records();
        let _managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        // The machine keeps itself findable the way it does in a running process:
        // the registration is refreshed while it runs, not held by one request.
        let _right_presence = keep_findable(&sim, &beacon, &right).await?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        let mark = sim.link().trace().len();
        let connection = within(
            &sim,
            Duration::from_secs(120),
            managed_left
                .connections
                .connect(&managed_left.endpoint, &right.fingerprint()),
        )
        .await?
        .map_err(|error| error.to_string())?;
        if connection.remote_address() != fresh {
            return Err(format!(
                "the connection reached {} instead of the fresh {fresh}",
                connection.remote_address()
            ));
        }
        let trace = sim.link().trace();
        let fresh_events = &trace[mark..];
        let first_stale = fresh_events
            .iter()
            .position(|event| event.to == stale)
            .ok_or("the remembered address was not tried first")?;
        let first_beacon = fresh_events
            .iter()
            .position(|event| event.to == beacon.address())
            .ok_or("the beacon was not asked after the stale address")?;
        if first_beacon < first_stale {
            return Err("the beacon was asked before the remembered address".to_owned());
        }
        // The address the dial completed at is authenticated data: the peer answered there
        // with the key this machine trusts, so the record holds it — and the next dial reaches
        // the peer without the beacon.
        if left_store
            .get(&right.fingerprint())
            .and_then(|record| record.last_address())
            != Some(fresh)
        {
            return Err("the address a completed dial reached was not remembered".to_owned());
        }
        let again = within(
            &sim,
            Duration::from_secs(120),
            managed_left
                .connections
                .connect(&managed_left.endpoint, &right.fingerprint()),
        )
        .await?
        .map_err(|error| error.to_string())?;
        if again.remote_address() != fresh {
            return Err(format!(
                "the second dial reached {} instead of the remembered {fresh}",
                again.remote_address()
            ));
        }
        Ok(())
    })
}

/// One call to the manager's `connect` makes one direct attempt, and — only when that attempt
/// failed and a beacon is configured — one tunnel stage, and then no more: the tunnel stage is
/// the last part of the same dial, so it still spends one dial of the recovery episode. After the
/// remembered address and the tunnel both fail it reports the tunnel's refusal as itself, naming
/// why the beacon would not carry the pair, and moves nothing afterwards — the retry belongs to
/// the keeper and the pair's policy, not to the call.
pub(crate) fn reconnect_stops_after_both_fail() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let left = sim.machine().map_err(io_error)?;
        let left_store = left.records();
        let peer = sim.machine().map_err(io_error)?;
        // A paired peer whose remembered address answers nothing and which the
        // beacon does not know.
        let silent = sim.link().attach_next();
        let silent_addr = silent.addr();
        left_store
            .record_pairing(peer.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        left_store
            .record_address(&peer.fingerprint(), silent_addr, NOW)
            .map_err(|error| error.to_string())?;
        let managed = Managed::start(&sim, &beacon, &left, &left_store)?;
        let failure = within(
            &sim,
            Duration::from_secs(120),
            managed
                .connections
                .connect(&managed.endpoint, &peer.fingerprint()),
        )
        .await?;
        // The direct attempt tried the remembered address and the peer never asked for a
        // tunnel, so the one dial ends with the tunnel's own refusal — a single dial, not a
        // second attempt hidden behind the first.
        match failure {
            Err(ConnectFailure::TunnelRefused {
                reason: TunnelReason::NotAsked,
                ..
            }) => {}
            other => return Err(format!("the failure reads {other:?}")),
        }
        // The beacon session the dial opened is dropped and its close flushed;
        // from here nothing may move.
        sim.clock().advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        let mark = sim.link().trace().len();
        sim.clock().advance(Duration::from_secs(600)).await;
        tokio::task::yield_now().await;
        let trace = sim.link().trace();
        if !trace[mark..].is_empty() {
            return Err(format!(
                "the manager moved {} time(s) after the one dial ended",
                trace[mark..].len()
            ));
        }
        Ok(())
    })
}

pub(crate) fn one_connection_per_pair() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (left, right, left_store, right_store) = paired_machines(&sim)?;
        let managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        let left_fingerprint = left.fingerprint();
        let right_fingerprint = right.fingerprint();
        let (left_out, right_out) = within(&sim, Duration::from_secs(120), async {
            tokio::join!(
                managed_left
                    .connections
                    .connect(&managed_left.endpoint, &right_fingerprint),
                managed_right
                    .connections
                    .connect(&managed_right.endpoint, &left_fingerprint),
            )
        })
        .await?;
        left_out.map_err(|error| error.to_string())?;
        right_out.map_err(|error| error.to_string())?;
        // Both sides kept the connection started by the smaller fingerprint.
        let expected_left = if left.fingerprint() < right.fingerprint() {
            Started::Here
        } else {
            Started::There
        };
        let expected_right = if right.fingerprint() < left.fingerprint() {
            Started::Here
        } else {
            Started::There
        };
        // The two accept loops apply the tie-break after the dials return, so wait
        // until both sides have answered, then name the side that kept the wrong one.
        let (left_started, right_started) = within(&sim, Duration::from_secs(60), async {
            loop {
                if let (Some(left), Some(right)) = (
                    managed_left.connections.started_by(&right.fingerprint()),
                    managed_right.connections.started_by(&left.fingerprint()),
                ) {
                    return (left, right);
                }
                tokio::task::yield_now().await;
            }
        })
        .await?;
        if left_started != expected_left {
            return Err(format!(
                "the left kept the connection started {left_started:?}, not {expected_left:?}"
            ));
        }
        if right_started != expected_right {
            return Err(format!(
                "the right kept the connection started {right_started:?}, not {expected_right:?}"
            ));
        }
        let left_live = managed_left
            .connections
            .live(&right.fingerprint())
            .ok_or("the left side kept no connection")?;
        let right_live = managed_right
            .connections
            .live(&left.fingerprint())
            .ok_or("the right side kept no connection")?;
        // It is one connection, not two halves of different ones: both sides' keepers
        // are a direct path to each other, and a word written on the half that started it
        // is read on the other.
        if left_live.remote_address() != right.addr() || right_live.remote_address() != left.addr()
        {
            return Err("a keeper is not a direct path to the peer".to_owned());
        }
        // The version exchange runs before adoption, so both sides' managers hold a connection
        // the exchange has already finished on: a round trip's stream is the next one.
        let (client, server) = if left_started == Started::Here {
            (&left_live, &right_live)
        } else {
            (&right_live, &left_live)
        };
        within(&sim, Duration::from_secs(5), round_trip(client, server)).await??;
        Ok(())
    })
}

pub(crate) fn same_starter_tie_break_keeps_one() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (left, right, left_store, right_store) = paired_machines(&sim)?;
        // The tie-break is a direct-path rule, so neither manager carries a beacon: a dial that
        // failed would answer the direct fact rather than spend the tunnel's stage.
        let managed_right = Managed::start_without_beacon(&sim, &right, &right_store)?;
        let managed_left = Managed::start_without_beacon(&sim, &left, &left_store)?;
        let right_fingerprint = right.fingerprint();
        // Both connections are started by the same machine: the exporter rule, not
        // the fingerprint rule, decides, and both sides compute the same value.
        let (first, second) = within(&sim, Duration::from_secs(120), async {
            tokio::join!(
                managed_left
                    .connections
                    .connect(&managed_left.endpoint, &right_fingerprint),
                managed_left
                    .connections
                    .connect(&managed_left.endpoint, &right_fingerprint),
            )
        })
        .await?;
        // The two dials race the tie-break: one may answer the direct failure while the other's
        // connection is still being adopted. The pair's one connection is what the case is about,
        // so a failed answer is followed by the live connection the tie-break kept.
        if first.is_err() || second.is_err() {
            within(&sim, Duration::from_secs(60), async {
                loop {
                    if managed_left
                        .connections
                        .live(&right.fingerprint())
                        .is_some()
                        && managed_right
                            .connections
                            .live(&left.fingerprint())
                            .is_some()
                    {
                        return Ok::<(), String>(());
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await??;
        }
        let left_live = managed_left
            .connections
            .live(&right.fingerprint())
            .ok_or("the dialing side kept no connection")?;
        let right_live = managed_right
            .connections
            .live(&left.fingerprint())
            .ok_or("the accepting side kept no connection")?;
        if managed_left.connections.started_by(&right.fingerprint()) != Some(Started::Here) {
            return Err("the dialing side did not keep its own connection".to_owned());
        }
        if managed_right.connections.started_by(&left.fingerprint()) != Some(Started::There) {
            return Err("the accepting side did not keep the dialer's connection".to_owned());
        }
        // One connection, not two: a word written on the side that dialled is read on the
        // side that accepted, whose own exchange the manager finished before adopting it.
        within(
            &sim,
            Duration::from_secs(5),
            round_trip(&left_live, &right_live),
        )
        .await??;
        Ok(())
    })
}

/// The tie-break closes the connection it does not keep: a dial the manager adopts
/// and drops reports closed with the tie-break's reason, and one connection is left.
pub(crate) fn tie_break_closes_the_dropped_connection() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (first, second, first_store, second_store) = paired_machines(&sim)?;
        // The rule keeps the connection the smaller fingerprint started, so the
        // smaller machine keeps its own and drops the larger one's.
        let (small, large, small_store, large_store) = if first.fingerprint() < second.fingerprint()
        {
            (first, second, first_store, second_store)
        } else {
            (second, first, second_store, first_store)
        };
        let managed_small = Managed::start(&sim, &beacon, &small, &small_store)?;
        let managed_large = Managed::start(&sim, &beacon, &large, &large_store)?;
        let kept = within(
            &sim,
            Duration::from_secs(60),
            managed_small
                .connections
                .connect(&managed_small.endpoint, &large.fingerprint()),
        )
        .await?
        .map_err(|error| error.to_string())?;
        // A second dial, made outside the manager so the case keeps its handle: the
        // small side adopts it and drops it as the tie-break says.
        let connecting = managed_large
            .endpoint
            .connect(small.addr(), mahbot_peers::internals::net::SERVER_NAME)
            .map_err(|error| error.to_string())?;
        let dropped = within(&sim, Duration::from_secs(60), connecting)
            .await?
            .map_err(|error| error.to_string())?;
        // A dial the manager takes must speak the version first: the small side reads it before
        // the tie-break runs, and a dial that says nothing is not adopted at all.
        let (mut send, mut recv) = dropped.open_bi().await.map_err(|error| error.to_string())?;
        send.write_all(&[mahbot_peers::internals::peer::PROTOCOL_VERSION])
            .await
            .map_err(|error| error.to_string())?;
        send.finish().map_err(|error| error.to_string())?;
        let _ = recv.read_to_end(MAX_EXCHANGE_BYTES).await;
        let end = within(&sim, Duration::from_secs(10), dropped.closed())
            .await
            .map_err(|_| "the dropped dial stayed open".to_owned())?;
        // The dropped dial ends with the tie-break's words. The substring is enough:
        // the other tie-break close is the exporter failure, and that one keeps
        // neither connection, while this case leaves the kept one carrying data.
        match end {
            quinn::ConnectionError::ApplicationClosed(close)
                if std::str::from_utf8(&close.reason)
                    .is_ok_and(|text| text.contains("tie-break")) => {}
            other => return Err(format!("the dropped dial closed with {other:?}")),
        }
        if managed_small.connections.started_by(&large.fingerprint()) != Some(Started::Here) {
            return Err("the small side did not keep its own connection".to_owned());
        }
        let there =
            wait_connected(&sim, &managed_large.connections, &small.fingerprint(), None).await?;
        if there.stable_id() == dropped.stable_id() {
            return Err("the manager kept the connection the rule dropped".to_owned());
        }
        within(&sim, Duration::from_secs(5), round_trip(&kept, &there)).await??;
        Ok(())
    })
}

/// A dial whose connection loses the tie-break writes no address: the record keeps the address
/// the pair's kept connection is at, and the address the losing dial completed at is not copied
/// over it.
pub(crate) fn tie_break_drop_records_no_address() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (left, right, left_store, right_store) = paired_machines(&sim)?;
        let managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        let (small, large, small_managed, large_managed, large_store) =
            if left.fingerprint() < right.fingerprint() {
                (&left, &right, &managed_left, &managed_right, &right_store)
            } else {
                (&right, &left, &managed_right, &managed_left, &left_store)
            };
        // The smaller fingerprint's dial is the one the tie-break keeps.
        within(
            &sim,
            Duration::from_secs(60),
            small_managed
                .connections
                .connect(&small_managed.endpoint, &large.fingerprint()),
        )
        .await?
        .map_err(|error| error.to_string())?;
        // The larger machine's record is given an address no dial of this run could produce, so a
        // write by its losing dial would be visible. It is tried and fails, which is the point:
        // the address is a hint, not a promise.
        let sentinel = SocketAddr::from(([10, 9, 9, 9], 1));
        large_store
            .record_address(&small.fingerprint(), sentinel, NOW)
            .map_err(|error| error.to_string())?;
        // The larger dials the smaller. Its handshake completes and loses the tie-break to the
        // connection the smaller started.
        within(
            &sim,
            Duration::from_secs(60),
            large_managed
                .connections
                .connect(&large_managed.endpoint, &small.fingerprint()),
        )
        .await?
        .map_err(|error| error.to_string())?;
        sim.clock().advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        // The drop this case is about really happened: the smaller still holds the connection it
        // dialled, not the larger machine's incoming one.
        if small_managed.connections.started_by(&large.fingerprint()) != Some(Started::Here) {
            return Err(
                "the tie-break kept the larger machine's dial, so no drop was produced".to_owned(),
            );
        }
        let record = large_store
            .get(&small.fingerprint())
            .ok_or("the larger machine kept no record")?;
        if record.last_address() != Some(sentinel) {
            return Err(format!(
                "the losing dial wrote {:?} over the address the record held",
                record.last_address()
            ));
        }
        Ok(())
    })
}

pub(crate) fn machine_restarts_over_the_same_root() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let mut machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let fingerprint = machine.fingerprint();
        let root = machine.root_id();
        let first = machine.addr();
        let store = machine.records();
        store
            .record_pairing(peer.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        store
            .record_address(&peer.fingerprint(), peer.addr(), NOW)
            .map_err(|error| error.to_string())?;
        let second = machine.restart().await?;
        if machine.root_id() != root {
            return Err("the restart changed the root".to_owned());
        }
        if machine.fingerprint() != fingerprint {
            return Err("the restart changed the identity".to_owned());
        }
        if second == first {
            return Err("the restart kept the address it had before".to_owned());
        }
        if !machine.records().is_paired(&peer.fingerprint()) {
            return Err("the restart lost the pairing".to_owned());
        }
        Ok(())
    })
}

/// Neither side recorded an unfinished attempt: the reconnection ran no ceremony.
fn no_second_ceremony(
    left_store: &RecordStore,
    right: &PeerId,
    right_store: &RecordStore,
    left: &PeerId,
) -> Result<(), String> {
    let recorded = |store: &RecordStore, peer: &PeerId| {
        store
            .get(peer)
            .and_then(|record| record.attempt())
            .is_some()
    };
    if recorded(left_store, right) || recorded(right_store, left) {
        return Err("the reconnection ran a ceremony".to_owned());
    }
    Ok(())
}

/// Two machines paired by a real ceremony, with a manager and its accept loop on
/// the left. The right is left un-managed, so a case can restart it first.
///
/// The presences the ceremony ran over are returned with the machines: the caller decides how
/// long each machine stays registered, and dropping one takes that machine's registration with it.
async fn paired_by_ceremony(
    sim: &Sim,
    beacon: &TestBeacon,
) -> Result<(Machine, Machine, RecordStore, Managed, (Presence, Presence)), String> {
    let (left, right, left_presence, right_presence) =
        super::peer::pair_with_delay(sim, beacon, Duration::ZERO, Duration::ZERO, "the ceremony")
            .await?;
    let left_store = left.records();
    let managed_left = Managed::start(sim, beacon, &left, &left_store)?;
    Ok((
        left,
        right,
        left_store,
        managed_left,
        (left_presence, right_presence),
    ))
}

pub(crate) fn pairing_then_reconnect_after_restart() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (left, mut right, left_store, managed_left, (_left_presence, right_presence)) =
            paired_by_ceremony(&sim, &beacon).await?;
        // The peer goes away and comes back over the same root. The pairing
        // ceremony wrote no address, so the left has no remembered one to try: the
        // beacon is its first source, and it is still a lookup, not a path.
        drop(right_presence);
        right.restart().await?;
        let right_store = right.records();
        let _managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        let _right_presence = keep_findable(&sim, &beacon, &right).await?;
        // The reconnection is watched on its own, after the registration is in place.
        sim.clock().advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        let second = within(
            &sim,
            Duration::from_secs(120),
            managed_left
                .connections
                .connect(&managed_left.endpoint, &right.fingerprint()),
        )
        .await?
        .map_err(|error| error.to_string())?;
        if second.remote_address() != right.addr() {
            return Err(format!(
                "the reconnection reached {} instead of {}",
                second.remote_address(),
                right.addr()
            ));
        }
        if !left_store.is_paired(&right.fingerprint())
            || !right_store.is_paired(&left.fingerprint())
        {
            return Err("the reconnection changed the pairing".to_owned());
        }
        no_second_ceremony(
            &left_store,
            &right.fingerprint(),
            &right_store,
            &left.fingerprint(),
        )?;
        Ok(())
    })
}

/// A real ceremony, then a restart, then the keeper alone: the pair comes back with
/// no human action, no second ceremony and no caller dialling.
pub(crate) fn pairing_restart_then_keeper_reconnects() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (left, mut right, left_store, managed_left, (_left_presence, right_presence)) =
            paired_by_ceremony(&sim, &beacon).await?;
        // The right is registered by this case below, at the moment it needs it.
        drop(right_presence);
        let right_store = right.records();
        let managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        // The right keeps itself findable while it runs, so the left's first dial has
        // a beacon answer to use.
        let right_presence = keep_findable(&sim, &beacon, &right).await?;
        // The left dials once, so the right learns the address authenticated data
        // arrives from — the one its keeper tries first after the restart.
        let first = within(
            &sim,
            Duration::from_secs(120),
            managed_left
                .connections
                .connect(&managed_left.endpoint, &right.fingerprint()),
        )
        .await?
        .map_err(|error| error.to_string())?;
        let learned = right_store
            .get(&left.fingerprint())
            .and_then(|record| record.last_address());
        if learned != Some(left.addr()) {
            return Err(format!(
                "the right learned {learned:?} instead of {}",
                left.addr()
            ));
        }
        // The peer goes away and comes back over the same root at a fresh address,
        // as a machine that restarted does; everything in memory is gone.
        drop(first);
        drop(right_presence);
        drop(managed_right);
        right.restart().await?;
        let right_store = right.records();
        let managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        let _right_presence = keep_findable(&sim, &beacon, &right).await?;
        // No caller dials: the restarted machine's own start is the trigger, and its
        // keeper works through the remembered address by itself.
        let keeper = spawn_keeper(&managed_right, &left);
        let after =
            wait_connected(&sim, &managed_right.connections, &left.fingerprint(), None).await?;
        if after.remote_address() != left.addr() {
            return Err(format!(
                "the keeper reconnected to {} instead of {}",
                after.remote_address(),
                left.addr()
            ));
        }
        if keeper.is_finished() {
            let end = keeper.await.map_err(|error| error.to_string())?;
            return Err(format!("the keeper stopped after the restart: {end}"));
        }
        let there =
            wait_connected(&sim, &managed_left.connections, &right.fingerprint(), None).await?;
        within(&sim, Duration::from_secs(10), round_trip(&after, &there)).await??;
        if !left_store.is_paired(&right.fingerprint())
            || !right_store.is_paired(&left.fingerprint())
        {
            return Err("the reconnection changed the pairing".to_owned());
        }
        no_second_ceremony(
            &left_store,
            &right.fingerprint(),
            &right_store,
            &left.fingerprint(),
        )?;
        keeper.abort();
        Ok(())
    })
}

/// A fresh address from an introduction is tried before the remembered one.
pub(crate) fn connect_with_tries_the_hint_first() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (left, right, left_store, right_store) = paired_machines(&sim)?;
        // The remembered address is stale: a machine that never answers. The hint is
        // where the peer is now.
        let stale = sim.machine().map_err(io_error)?.addr();
        left_store
            .record_address(&right.fingerprint(), stale, NOW)
            .map_err(|error| error.to_string())?;
        let _managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        // No beacon on the dialing side: only the hint can make this work.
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
        let mark = sim.link().trace().len();
        let connection = within(
            &sim,
            Duration::from_secs(60),
            manager.connect_with(&endpoint, &right.fingerprint(), Some(right.addr())),
        )
        .await?
        .map_err(|error| error.to_string())?;
        if connection.remote_address() != right.addr() {
            return Err("the hint was not the address dialed".to_owned());
        }
        if sim.link().trace()[mark..]
            .iter()
            .any(|event| event.to == stale)
        {
            return Err("the stale remembered address was tried before the hint".to_owned());
        }
        Ok(())
    })
}

/// A record that is there and cannot be read is not a machine this one never paired:
/// the manager fails closed and names the record, so a person looks at the file that
/// exists rather than for a pairing that was never made.
#[cfg(unix)]
pub(crate) fn an_unreadable_record_is_not_an_unpaired_machine() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (left, right, left_store, _right_store) = paired_machines(&sim)?;
        let record = left
            .storage()
            .record_name(&right.fingerprint())
            .map_err(io_error)?;
        left.storage()
            .set_record_mode(&right.fingerprint(), 0o644)
            .map_err(io_error)?;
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
        match within(
            &sim,
            Duration::from_secs(60),
            manager.connect(&endpoint, &right.fingerprint()),
        )
        .await?
        {
            Err(ConnectFailure::NotTrusted {
                cause: NotTrustedCause::Unreadable { detail },
                ..
            }) => {
                if !detail.contains(&record) {
                    return Err(format!("the refusal does not name the record: {detail}"));
                }
            }
            other => {
                return Err(format!(
                    "an unreadable record was reported as {other:?}, not as unreadable"
                ));
            }
        }
        // The handshake reads the same predicate, and fails closed the same way.
        if within(
            &sim,
            Duration::from_secs(60),
            crate::connect::connect(&right, &left),
        )
        .await?
        .is_ok()
        {
            return Err("the transport completed a handshake over an unreadable record".to_owned());
        }
        Ok(())
    })
}

/// Await the pair's live connection while the clock moves, optionally one whose
/// `stable_id` differs from `different_from`.
///
/// Unlike [`super::support::wait_live`] this one waits for the manager's connection and not for
/// the binding exchange, which is what a case about the connection itself needs.
pub(super) async fn wait_connected(
    sim: &Sim,
    connections: &Connections,
    peer: &PeerId,
    different_from: Option<usize>,
) -> Result<quinn::Connection, String> {
    within(sim, Duration::from_secs(60), async {
        loop {
            if let Some(connection) = connections.live(peer)
                && Some(connection.stable_id()) != different_from
            {
                return connection;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .map_err(|_| "no live connection within the budget".to_owned())
}

/// The bound `connections` states once its own liveness reader has been heard from.
///
/// [`Connections::vanish_bound`] answers [`Vanish::Unmeasured`] until the manager's reader has
/// made its first pass, and the pass is a [`TRUST_POLL`]-scale wait after the connection the
/// reader samples was adopted. A case that asserts a bound drives the clock until the reading
/// is measured, and answers what it read if it never is.
async fn measured_bound(sim: &Sim, connections: &Connections) -> Result<Duration, String> {
    let mut spent = Duration::ZERO;
    loop {
        let reading = connections.vanish_bound();
        if reading.measured() {
            return Ok(reading.bound());
        }
        if spent >= TRUST_POLL {
            return Err(format!(
                "the manager's own reader was never heard from: after {spent:?} of virtual time \
                 the bound still reads `{reading}`"
            ));
        }
        sim.clock().advance(Duration::from_millis(100)).await;
        tokio::task::yield_now().await;
        spent += Duration::from_millis(100);
    }
}

/// The default transport pings, so a pair with nothing to carry stays connected for
/// twice the idle timeout.
pub(crate) fn quiet_pair_stays_connected() -> Result<(), String> {
    // The manager refuses a keep-alive that is not below the timeout; that the
    // default has one at all is this case's own assertion.
    if mahbot_peers::internals::net::Transport::default()
        .keep_alive()
        .is_none()
    {
        return Err("the default transport has no keep-alive".to_owned());
    }
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (left, right, left_store, right_store) = paired_machines(&sim)?;
        let managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        within(
            &sim,
            Duration::from_secs(30),
            managed_left
                .connections
                .connect(&managed_left.endpoint, &right.fingerprint()),
        )
        .await?
        .map_err(|error| error.to_string())?;
        // Twice the idle timeout with nothing to carry: only the keep-alive keeps
        // this connection.
        sim.clock()
            .advance(mahbot_peers::internals::net::DEFAULT_IDLE_TIMEOUT * 2)
            .await;
        tokio::task::yield_now().await;
        let live = managed_left
            .connections
            .live(&right.fingerprint())
            .ok_or("the quiet pair was closed")?;
        let there = managed_right
            .connections
            .live(&left.fingerprint())
            .ok_or("the quiet pair was closed on the other side")?;
        within(&sim, Duration::from_secs(10), round_trip(&live, &there))
            .await?
            .map_err(|error| format!("the pair did not carry it: {error}"))?;
        Ok(())
    })
}

/// A quiet, live pair is not declared gone by its own bound: with the default transport both
/// keepers run over a connection that carries nothing for longer than `vanish_bound()`, the
/// connection is the same one afterwards, both keepers are still running, the state reads
/// connected, and data still crosses.
pub(crate) fn a_quiet_pair_outlives_the_vanish_bound() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (left, right, left_store, right_store) = paired_machines(&sim)?;
        let managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        let left_keeper = spawn_keeper(&managed_left, &right);
        let right_keeper = spawn_keeper(&managed_right, &left);
        let first =
            wait_connected(&sim, &managed_left.connections, &right.fingerprint(), None).await?;
        wait_connected(&sim, &managed_right.connections, &left.fingerprint(), None).await?;
        let stated = VANISH_BOUND + 2 * TRUST_POLL;
        let read = measured_bound(&sim, &managed_left.connections).await?;
        if read != stated {
            return Err(format!(
                "with a keep-alive the bound is {read:?}, not {stated:?}"
            ));
        }
        let id = first.stable_id();
        // Nothing is sent: only each side's own keep-alive can keep the pair alive. The clock
        // moves in keeper rounds, and every timer due on the way fires, so the bound is crossed
        // with both keepers running rather than jumped over in one step.
        let total = Duration::from_secs(90);
        if total < read + 2 * TRUST_POLL {
            return Err("the case does not run past the bound it proves".to_owned());
        }
        let mut spent = Duration::ZERO;
        while spent < total {
            sim.clock().advance(TRUST_POLL).await;
            sim.clock().settle().await;
            spent += TRUST_POLL;
        }
        // The same connection is still the pair's, and the state says so.
        let live = managed_left
            .connections
            .live(&right.fingerprint())
            .ok_or("a quiet, live pair was declared gone by its own bound")?;
        if live.stable_id() != id {
            return Err("the quiet pair was re-dialled to a different connection".to_owned());
        }
        if managed_left.connections.recovery(&right.fingerprint()) != Recovery::Connected {
            return Err(format!(
                "the quiet pair reads `{}`, not connected",
                managed_left.connections.recovery(&right.fingerprint())
            ));
        }
        if left_keeper.is_finished() || right_keeper.is_finished() {
            return Err("a keeper stopped while the quiet pair was still live".to_owned());
        }
        let there = managed_right
            .connections
            .live(&left.fingerprint())
            .ok_or("the quiet pair was closed on the other side")?;
        // Both keepers run, so which half dialled is read rather than assumed: the round
        // trip is opened on that half and read on the other. The exchange runs before
        // adoption, so a live connection's first stream is free for it.
        let left_dialled =
            managed_left.connections.started_by(&right.fingerprint()) == Some(Started::Here);
        let (client, server) = if left_dialled {
            (&live, &there)
        } else {
            (&there, &live)
        };
        within(&sim, Duration::from_secs(10), round_trip(client, server))
            .await?
            .map_err(|error| format!("the quiet pair did not carry it: {error}"))?;
        left_keeper.abort();
        right_keeper.abort();
        Ok(())
    })
}

/// The manager owns recovery: its keeper re-dials the pair when the link fails,
/// with no caller dialling, and keeps the new connection.
pub(crate) fn keeper_reconnects_without_a_caller() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (left, right, left_store, right_store) = paired_machines(&sim)?;
        let managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        let keeper = spawn_keeper(&managed_left, &right);
        let first =
            wait_connected(&sim, &managed_left.connections, &right.fingerprint(), None).await?;
        // The link fails: the far side closes the pair's connection.
        let there = managed_right
            .connections
            .live(&left.fingerprint())
            .ok_or("the far side holds no connection")?;
        there.close(0u32.into(), b"the link failed");
        // The close reaches this side first, and only then does the keeper dial.
        let second = wait_connected(
            &sim,
            &managed_left.connections,
            &right.fingerprint(),
            Some(first.stable_id()),
        )
        .await?;
        // The new connection carries traffic, and the keeper is still running.
        let there = managed_right
            .connections
            .live(&left.fingerprint())
            .ok_or("the far side did not adopt the new connection")?;
        within(&sim, Duration::from_secs(10), round_trip(&second, &there))
            .await?
            .map_err(|error| format!("the new connection carried nothing: {error}"))?;
        if keeper.is_finished() {
            return Err("the keeper stopped while the pair was connected".to_owned());
        }
        keeper.abort();
        Ok(())
    })
}

/// A peer that accepts and closes a fresh connection does not turn the keeper into a
/// handshake loop, and does not end the pair either: the episode is used up after the
/// stated number of dials, the pair waits a stated re-check, the keeper keeps running,
/// and when the peer stops doing it the pair comes back with nobody acting.
pub(crate) fn keeper_bounds_a_peer_that_keeps_closing() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (left, right, left_store, right_store) = paired_machines(&sim)?;
        // The far side completes the handshake but keeps each connection only for a
        // moment — shorter than the keeper's settle window — so every dial is a fresh
        // connection the peer then drops.
        let (closer, _accepted) = closing_peer(&sim, &right, |_, _| Duration::from_secs(1))?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        let keeper = spawn_keeper(&managed_left, &right);
        let state = wait_exhausted(&sim, &managed_left.connections, &right.fingerprint()).await?;
        let Recovery::Exhausted { until, dials, last } = &state else {
            return Err(format!(
                "the pair's recovery reads `{state}`, not an episode used up"
            ));
        };
        if *dials != RECOVERY_DIALS {
            return Err(format!(
                "the episode was used up after {dials} dials, not {RECOVERY_DIALS}"
            ));
        }
        match last {
            Some(ConnectFailure::Ended { peer, cause, .. }) if *peer == right.fingerprint() => {
                if cause.is_empty() {
                    return Err("the failure names no cause for the last close".to_owned());
                }
            }
            other => {
                return Err(format!(
                    "the used-up episode names `{other:?}`, not the last connection that carried \
                     nothing"
                ));
            }
        }
        // The wait is the stated re-check, not the next gap of a run of dials.
        let now = sim.clock().now();
        let wait = until.saturating_duration_since(now);
        if wait > RECOVERY_RECHECK {
            return Err(format!(
                "the pair waits {wait:?} after its episode, longer than {RECOVERY_RECHECK:?}"
            ));
        }
        let words = state.to_string();
        if !words.contains("not connected") || !words.contains("the episode is used up") {
            return Err(format!("a used-up episode reads `{words}`"));
        }
        // A sentence a product may show states a condition and never a schedule: a reason to
        // dial can move the moment, so a sentence about the moment cannot stay true.
        if words.contains("next") || words.contains("re-check") {
            return Err(format!(
                "a used-up episode predicts its next dial: `{words}`"
            ));
        }
        // Bounded, and not finished: the keeper is still running.
        if keeper.is_finished() {
            return Err("the keeper stopped after a peer that keeps closing".to_owned());
        }
        // The peer stops closing and keeps what it is given: the pair recovers by itself,
        // inside one re-check, with no caller dialling and no keeper restarted.
        closer.abort();
        let _managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        within(&sim, RECOVERY_RECHECK + Duration::from_secs(60), async {
            loop {
                if managed_left
                    .connections
                    .live(&right.fingerprint())
                    .is_some()
                {
                    return Ok::<(), String>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        keeper.abort();
        Ok(())
    })
}

/// The wait a used-up episode names, read at the instant the state was sampled.
fn exhausted_wait(sim: &Sim, state: &Recovery) -> Result<Duration, String> {
    let Recovery::Exhausted { until, .. } = state else {
        return Err(format!("the pair reads `{state}`, not an episode used up"));
    };
    Ok(until.saturating_duration_since(sim.clock().now()))
}

/// One machine's used-up episode, and the wait it names.
///
/// The pair is the shape `keeper_bounds_a_peer_that_keeps_closing` uses: the machine runs a
/// manager and a keeper, and the far side only accepts and closes, so every dial is the
/// dialling machine's own.
async fn recheck_wait(
    sim: &Sim,
    beacon: &TestBeacon,
    dialler: &Machine,
) -> Result<Duration, String> {
    let far = sim.machine().map_err(io_error)?;
    let store = pair_records(dialler, &far)?;
    let (closer, _accepted) = closing_peer(sim, &far, |_, _| Duration::from_secs(1))?;
    let managed = Managed::start(sim, beacon, dialler, &store)?;
    let keeper = spawn_keeper(&managed, &far);
    let state = wait_exhausted(sim, &managed.connections, &far.fingerprint()).await?;
    let wait = exhausted_wait(sim, &state)?;
    keeper.abort();
    closer.abort();
    Ok(wait)
}

/// The slow re-check is spread by the machine, so two machines that lost the same peer do not
/// come back at the same instant, and the stated bound is still the bound.
///
/// Three properties, and no copy of the derivation: a used-up episode waits no longer than
/// [`RECOVERY_RECHECK`], the same machine names the same wait each time, and two machines name
/// different ones. The wait is read immediately after the state became used up, so it is at most
/// one [`SAMPLE`] short of the moment itself; that sampling step is the tolerance below, not
/// padding on the bound.
///
/// The episodes are run one after the other because the clock is shared: a second keeper running
/// while the first episode is sampled would leave its own moment already in the past.
pub(crate) fn a_recheck_is_spread_by_the_machine() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let first = sim.machine().map_err(io_error)?;
        let one = recheck_wait(&sim, &beacon, &first).await?;
        if one > RECOVERY_RECHECK {
            return Err(format!(
                "a machine waits {one:?} after its episode, longer than the {RECOVERY_RECHECK:?} \
                 bound"
            ));
        }
        let again = recheck_wait(&sim, &beacon, &first).await?;
        if one.abs_diff(again) > SAMPLE {
            return Err(format!(
                "the same machine named {one:?} and then {again:?}: the re-check is not its own \
                 key's"
            ));
        }
        // Two keys can land within one `SAMPLE` of each other with probability around one in
        // thirteen, so a near-collision draws a fresh second machine rather than failing a case
        // that has nothing to do with the keys it drew. Eight draws make the chance that every one
        // of them is within the tolerance about one in seven hundred million.
        for _ in 0..8 {
            let second = sim.machine().map_err(io_error)?;
            let two = recheck_wait(&sim, &beacon, &second).await?;
            if two > RECOVERY_RECHECK {
                return Err(format!(
                    "a machine waits {two:?} after its episode, longer than the \
                     {RECOVERY_RECHECK:?} bound"
                ));
            }
            if two.abs_diff(one) > SAMPLE {
                return Ok(());
            }
        }
        Err(
            "nine machines drew the same re-check moment as the first: the re-check is not spread"
                .to_owned(),
        )
    })
}

/// Advance the clock until the pair's recovery is used up, and answer that state.
///
/// The clock is moved in steps rather than polled: a run of dials takes a minute of
/// virtual time, and one poll per instant would spend the case's whole poll budget on it.
async fn wait_exhausted(
    sim: &Sim,
    connections: &Connections,
    peer: &PeerId,
) -> Result<Recovery, String> {
    let mut spent = Duration::ZERO;
    loop {
        let state = connections.recovery(peer);
        if matches!(state, Recovery::Exhausted { .. }) {
            return Ok(state);
        }
        if spent > Duration::from_secs(600) {
            return Err(format!(
                "the pair never used up its episode: it reads `{state}` after {spent:?}"
            ));
        }
        sim.clock().advance(Duration::from_millis(200)).await;
        tokio::task::yield_now().await;
        spent += Duration::from_millis(200);
    }
}

/// A keeper whose dial fails with the pair holding nothing does not stop: the failure
/// keeps its own name in the state, the pause before each next dial is the gap that dial
/// earned, the episode is used up, and the pair is then tried once a re-check — bounded, paced
/// and readable the whole time.
///
/// The manager is built with no beacon of its own and no presence, so the tunnel stage never runs
/// and the direct answer stands: the remembered address's own dial failure, with the missing
/// beacon named beside it. A configured beacon would add the tunnel's refusal to that answer,
/// which is its own case.
pub(crate) fn keeper_retries_a_failed_dial() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        // The far side is paired but never runs: its address answers nothing, and there is no
        // beacon to ask, so every dial ends with the address's own failure and the missing
        // beacon named beside it.
        let (left, right, left_store, _) = paired_machines(&sim)?;
        let managed_left = Managed::start_without_beacon(&sim, &left, &left_store)?;
        let keeper = spawn_keeper(&managed_left, &right);
        // The first dial fails and the state says which failure, in its own name, and
        // names the remembered address that did not answer.
        let (dial, failure) = within(&sim, Duration::from_secs(600), async {
            loop {
                match managed_left.connections.recovery(&right.fingerprint()) {
                    Recovery::Waiting {
                        last: Some(failure),
                        dial,
                        ..
                    } => return Ok::<_, String>((dial, failure)),
                    _ => tokio::task::yield_now().await,
                }
            }
        })
        .await??;
        if dial != 1 {
            return Err(format!("the first failed dial is numbered {dial}, not 1"));
        }
        let ConnectFailure::BeaconUnreachable { peer, cause } = &failure else {
            return Err(format!(
                "a failed dial is reported as `{failure}`, not the beacon it could not ask"
            ));
        };
        if *peer != right.fingerprint() {
            return Err("the failure names another peer".to_owned());
        }
        if !cause.contains(&right.addr().to_string()) {
            return Err(format!(
                "the failure does not name the remembered address {}: {cause}",
                right.addr()
            ));
        }
        // The episode is used up at the stated cap, and its pacing is read rather than counted:
        // the pause between the end of one dial and the start of the next is the gap that dial
        // earned. A keeper that paused one round instead of the gap would add a round to every
        // pause, and the dials would be far enough apart for the growth check below to pass
        // while the policy's own pacing was not being kept at all.
        let mut starts: Vec<Duration> = Vec::new();
        let mut ends: Vec<Duration> = Vec::new();
        let mut dialling = false;
        let mut spent = Duration::ZERO;
        let state = loop {
            let state = managed_left.connections.recovery(&right.fingerprint());
            if matches!(state, Recovery::Exhausted { .. }) {
                break state;
            }
            let now_dialling = matches!(state, Recovery::Dialling { .. });
            if now_dialling && !dialling {
                starts.push(spent);
            } else if dialling && matches!(state, Recovery::Waiting { .. }) {
                ends.push(spent);
            }
            dialling = now_dialling;
            if spent >= Duration::from_secs(600) {
                return Err(format!(
                    "the episode was never used up: the pair reads `{state}` after {spent:?}"
                ));
            }
            sim.clock().advance(SAMPLE).await;
            tokio::task::yield_now().await;
            spent += SAMPLE;
        };
        if ends.len() < 3 || starts.len() < 4 {
            return Err(format!(
                "the episode's dials were sampled {} times: starts {starts:?}, ends {ends:?}",
                starts.len()
            ));
        }
        for (k, (end, next)) in ends.iter().zip(starts.iter().skip(1)).enumerate() {
            let pause = *next - *end;
            // The first dial's failure was already folded in when the sampling began, so the
            // first pause read here is the one dial 2 earned.
            let expected = RECOVERY_FIRST_GAP * (1 << (k + 1));
            if pause + SAMPLE * 3 < expected || pause > expected + SAMPLE * 3 {
                return Err(format!(
                    "the pause before dial {} reads {pause:?}, not the {expected:?} its \
                     predecessor earned",
                    k + 3
                ));
            }
        }
        let Recovery::Exhausted { dials, last, .. } = &state else {
            return Err(format!("the pair reads `{state}`, not an episode used up"));
        };
        if *dials != RECOVERY_DIALS {
            return Err(format!(
                "the episode was used up after {dials} dials, not {RECOVERY_DIALS}"
            ));
        }
        if !matches!(last, Some(ConnectFailure::BeaconUnreachable { .. })) {
            return Err(format!("the used-up episode names `{last:?}`"));
        }
        if keeper.is_finished() {
            return Err("the keeper stopped after one failed dial".to_owned());
        }
        // And the peer that was never there is not hammered: a whole re-check window adds
        // one dial, not a run of them, and never restarts the episode. A re-check goes
        // `Exhausted -> begin(dial = RECOVERY_DIALS) -> failed -> Exhausted`, so the count
        // stays at the cap and only the moment moves.
        let before = managed_left.connections.recovery(&right.fingerprint());
        let Recovery::Exhausted {
            until: before_until,
            dials: before_dials,
            ..
        } = before
        else {
            return Err(format!("the pair reads `{before}`, not an episode used up"));
        };
        sim.clock().advance(RECOVERY_RECHECK).await;
        // The re-check's one dial takes its connect budget to fail, so drive only until its
        // outcome is folded in — never far enough for a second re-check.
        let mut waited = Duration::ZERO;
        let after = loop {
            let state = managed_left.connections.recovery(&right.fingerprint());
            if matches!(state, Recovery::Exhausted { .. }) {
                break state;
            }
            if waited >= Duration::from_secs(30) {
                return Err(format!(
                    "the re-check never settled: the pair reads `{state}`"
                ));
            }
            sim.clock().advance(Duration::from_secs(1)).await;
            sim.clock().settle().await;
            tokio::task::yield_now().await;
            waited += Duration::from_secs(1);
        };
        let Recovery::Exhausted { dials, until, .. } = &after else {
            return Err(format!(
                "a re-check left the pair at `{after}`, not the used-up episode"
            ));
        };
        if *dials != before_dials || *dials > RECOVERY_DIALS {
            return Err(format!(
                "a re-check changed the episode's dial count from {before_dials} to {dials}"
            ));
        }
        if *until <= before_until {
            return Err(format!(
                "a re-check did not schedule the next one: the moment stayed at {before_until:?}"
            ));
        }
        if keeper.is_finished() {
            return Err("the keeper stopped when its re-check failed".to_owned());
        }
        // A caller's own one-shot dial does not move the keeper's wait: it leaves the policy
        // alone and folds only what its dial produced, so a caller dialling every round does
        // not make the keeper dial every round as well.
        let Recovery::Exhausted { until: wait, .. } =
            managed_left.connections.recovery(&right.fingerprint())
        else {
            return Err("the pair left its used-up episode before the caller dialled".to_owned());
        };
        let _ = within(
            &sim,
            Duration::from_secs(30),
            managed_left
                .connections
                .connect(&managed_left.endpoint, &right.fingerprint()),
        )
        .await?;
        let Recovery::Exhausted { until, .. } =
            managed_left.connections.recovery(&right.fingerprint())
        else {
            return Err("a caller's own dial moved the pair out of its used-up episode".to_owned());
        };
        if until != wait {
            return Err(format!(
                "a caller's own dial moved the keeper's next one from {wait:?} to {until:?}"
            ));
        }
        keeper.abort();
        Ok(())
    })
}

/// A dial that fails while an inbound connection has already been accepted does not
/// stop the keeper: it asks whether the pair is connected before it reports the failure.
pub(crate) fn keeper_survives_a_failed_dial_while_the_pair_connects() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (left, right, left_store, right_store) = paired_machines(&sim)?;
        // The left's remembered address for the right goes stale, and the beacon does
        // not know the right, so the left's dial ends with the tunnel's refusal: the direct
        // attempt at the stale address, then a beacon nobody is asking to pair through.
        right.rebind_next();
        let managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        // The left dials the stale address first; the right's dial reaches the left's
        // accept loop while that dial is still in flight.
        let left_keeper = spawn_keeper(&managed_left, &right);
        let right_keeper = spawn_keeper(&managed_right, &left);
        within(&sim, Duration::from_secs(30), async {
            loop {
                if managed_left
                    .connections
                    .live(&right.fingerprint())
                    .is_some()
                {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await?;
        // Past the left's connect budget its dial fails, with the pair connected.
        sim.clock().advance(Duration::from_secs(20)).await;
        tokio::task::yield_now().await;
        if left_keeper.is_finished() {
            let end = left_keeper.await.map_err(|error| error.to_string())?;
            right_keeper.abort();
            return Err(format!(
                "the keeper stopped on a failed dial while the pair was connected: {end}"
            ));
        }
        // The pair really is the one the inbound connection took, and it carries: the round
        // trip is opened on the peer's half and read on this machine's.
        let live = managed_left
            .connections
            .live(&right.fingerprint())
            .ok_or("the pair lost its connection")?;
        let there = managed_right
            .connections
            .live(&left.fingerprint())
            .ok_or("the far side lost its connection")?;
        within(&sim, Duration::from_secs(10), round_trip(&there, &live)).await??;
        left_keeper.abort();
        right_keeper.abort();
        Ok(())
    })
}

/// Write the pairing and the other's address on both sides, as a completed
/// comparison would, and answer the left's store.
fn pair_records(left: &Machine, right: &Machine) -> Result<RecordStore, String> {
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
    Ok(left_store)
}

/// A far side that accepts every connection and closes it after `script(connection,
/// index)` of virtual time, counting the accepts: the peer the keeper's bound cases
/// script. The closure receives the accepted connection, so a case can make it carry
/// traffic before it closes.
///
/// The peer answers the binding exchange with this build's version and an empty fact, as a peer
/// speaking this crate's protocol does. Without that answer the exchange would end only when the
/// connection does, and everything the dialler sent in between would be measured as part of the
/// exchange rather than as the pair's traffic.
pub(super) fn closing_peer(
    sim: &Sim,
    right: &Machine,
    script: impl Fn(&quinn::Connection, usize) -> Duration + Send + 'static,
) -> Result<(tokio::task::JoinHandle<()>, Arc<AtomicUsize>), String> {
    let endpoint = right.endpoint().map_err(|error| error.to_string())?;
    let clock = sim.clock().clone();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepted);
    let task = tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let Ok(connection) = incoming.await else {
                continue;
            };
            let exchange = connection.clone();
            tokio::spawn(async move {
                super::support::answer_exchange(&exchange).await;
            });
            let after = script(&connection, counter.fetch_add(1, Ordering::SeqCst));
            clock.schedule(after, move || connection.close(0u32.into(), b"draining"));
        }
    });
    Ok((task, accepted))
}

/// A connection the peer kept past the settle window is not a strike: when it is lost
/// to an idle timeout, the keeper re-dials, three times over, and keeps running.
pub(crate) fn keeper_redials_a_link_failure() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        // Both sides time out together, so neither keeps a dead connection it would
        // hold against the new one. The idle timeout is past the keeper's settle
        // window, so each connection is one the peer kept: its loss is ordinary churn
        // and clears the count.
        let idle = KEEPER_SETTLE + Duration::from_secs(2);
        let left = sim
            .machine()
            .map_err(io_error)?
            .with_idle_timeout(idle)
            .with_keep_alive(None);
        let right = sim
            .machine()
            .map_err(io_error)?
            .with_idle_timeout(idle)
            .with_keep_alive(None);
        let left_store = pair_records(&left, &right)?;
        let right_store = right.records();
        let managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        let keeper = spawn_keeper(&managed_left, &right);
        let mut live =
            wait_connected(&sim, &managed_left.connections, &right.fingerprint(), None).await?;
        for round in 0..3 {
            // Nothing is carried and no keep-alive pings, so both idle timers fire
            // on a clean link: a link failure, not the peer closing.
            sim.clock().advance(idle + Duration::from_secs(1)).await;
            live = wait_connected(
                &sim,
                &managed_left.connections,
                &right.fingerprint(),
                Some(live.stable_id()),
            )
            .await
            .map_err(|error| format!("round {round}: the keeper did not re-dial: {error}"))?;
            if keeper.is_finished() {
                let end = keeper.await.map_err(|error| error.to_string())?;
                return Err(format!(
                    "the keeper stopped after link failure {round}: {end}"
                ));
            }
        }
        let there = managed_right
            .connections
            .live(&left.fingerprint())
            .ok_or("the far side holds no connection after the link failures")?;
        within(&sim, Duration::from_secs(10), round_trip(&live, &there)).await??;
        keeper.abort();
        Ok(())
    })
}

/// A connection that carried data and then died is a link failure, not a
/// strike: the keeper re-dials it more times than the episode's cap of dials and keeps
/// running.
pub(crate) fn keeper_redials_a_used_connection() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (left, right, left_store, _) = paired_machines(&sim)?;
        // Every connection is used by the pair and is then closed inside the settle
        // window. Under a lifetime rule these would be strikes in a row; carrying traffic
        // makes each one a link failure.
        let (closer, accepted) = closing_peer(&sim, &right, |_, _| Duration::from_secs(1))?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        let keeper = spawn_keeper(&managed_left, &right);
        let enough = RECOVERY_DIALS as usize + 2;
        // Each connection is carried before the peer closes it: the stream is opened by this
        // machine once the manager holds the connection, which is after the exchange, so it is
        // traffic the pair made rather than part of the exchange.
        let mut carried: Option<usize> = None;
        within(&sim, Duration::from_secs(600), async {
            loop {
                if keeper.is_finished() || accepted.load(Ordering::SeqCst) >= enough {
                    return;
                }
                if let Some(traffic) = managed_left.connections.traffic(&right.fingerprint())
                    && carried != Some(traffic.connection().stable_id())
                {
                    carried = Some(traffic.connection().stable_id());
                    let connection = traffic.connection().clone();
                    tokio::spawn(async move {
                        let _ = carries(&connection).await;
                    });
                }
                tokio::task::yield_now().await;
            }
        })
        .await?;
        closer.abort();
        if keeper.is_finished() {
            let end = keeper.await.map_err(|error| error.to_string())?;
            return Err(format!(
                "the keeper stopped on a connection that carried traffic: {end}"
            ));
        }
        keeper.abort();
        Ok(())
    })
}

/// A peer that stops answering is noticed within [`Connections::vanish_bound`] and
/// re-dialled, and its silence is not counted as a strike against the pair.
///
/// The state the case produces: both machines' addresses are silenced on the link, so
/// neither this machine's pings reach the peer nor the peer's own keep-alives reach this
/// machine. That is a peer whose process is gone, which both answers nothing and sends
/// nothing. Silencing only the peer's address is not the same state and does not prove
/// this bound: the link's silence drops datagrams *addressed to* one machine, and a peer
/// that is merely deaf still sends its own pings, so this machine's reading of the peer's
/// life keeps moving and the connection is not called vanished until the transport itself
/// gives up. What is asserted here is the keeper's own close, not the transport's timeout:
/// the connection ends locally (a `LocallyClosed`), before the idle timeout could end it
/// with `TimedOut`.
pub(crate) fn a_vanished_peer_is_noticed_within_the_bound() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (left, right, left_store, right_store) = paired_machines(&sim)?;
        let _managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        // The default transport pings, so the stated bound is the one the case proves.
        // With a keep-alive the bound is the peer's silence plus the two keeper rounds it
        // takes to notice and to close; the branch without one is its own case, which measures
        // it rather than asserting the arithmetic.
        let stated = VANISH_BOUND + 2 * TRUST_POLL;
        let keeper = spawn_keeper(&managed_left, &right);
        let first =
            wait_connected(&sim, &managed_left.connections, &right.fingerprint(), None).await?;
        // Read once the manager's own reader has been heard from: before that nothing measures
        // the peer's silence and the reading is unmeasured.
        let read = measured_bound(&sim, &managed_left.connections).await?;
        if read != stated {
            return Err(format!(
                "with a keep-alive the bound is {read:?}, not {stated:?}"
            ));
        }
        // The peer's process is gone: nothing addressed to either machine is delivered.
        sim.link().silence(right.addr());
        sim.link().silence(left.addr());
        // The bound the crate states, and nothing more: a bound a case has to pad is not a
        // bound a product can show.
        let allowance = read;
        let mut spent = Duration::ZERO;
        let state = loop {
            if managed_left
                .connections
                .live(&right.fingerprint())
                .is_none()
            {
                break managed_left.connections.recovery(&right.fingerprint());
            }
            if spent >= allowance {
                sim.link().resume(right.addr());
                sim.link().resume(left.addr());
                return Err(format!(
                    "a vanished peer was not noticed within {allowance:?}: the connection \
                     still reads live after {spent:?}"
                ));
            }
            sim.clock().advance(Duration::from_secs(1)).await;
            tokio::task::yield_now().await;
            spent += Duration::from_secs(1);
        };
        // The manager closed it, not the transport: a peer that went quiet is noticed by
        // this machine's own reading of the peer's life.
        match first.close_reason() {
            Some(quinn::ConnectionError::LocallyClosed) => {}
            other => {
                sim.link().resume(right.addr());
                sim.link().resume(left.addr());
                return Err(format!(
                    "the vanished connection ended as `{other:?}`, not by the manager's close"
                ));
            }
        }
        // A silence is a redial, not a failure counted against the pair: the episode is
        // not used up and the dial count is the one the redial is, not a run of strikes.
        let dial = match &state {
            Recovery::Waiting { dial, .. } | Recovery::Dialling { dial, .. } => *dial,
            Recovery::Exhausted { dials, .. } => {
                sim.link().resume(right.addr());
                sim.link().resume(left.addr());
                return Err(format!(
                    "a vanished peer was counted as {dials} failed dials in one episode"
                ));
            }
            other => {
                sim.link().resume(right.addr());
                sim.link().resume(left.addr());
                return Err(format!(
                    "after the peer vanished the pair reads `{other}`, not a dial due again"
                ));
            }
        };
        if dial > 1 {
            sim.link().resume(right.addr());
            sim.link().resume(left.addr());
            return Err(format!(
                "the redial after a vanished peer is numbered {dial}, not the first dial"
            ));
        }
        keeper.abort();
        sim.link().resume(right.addr());
        sim.link().resume(left.addr());
        Ok(())
    })
}

/// A record the operating system cannot read defers the dial, and does not end the pair.
///
/// The records directory is replaced by an empty directory no account may enter, so every record
/// read under this root fails the way an operating-system fault does — the bytes are not seen at
/// all, rather than a file being refused. The manager classifies the fault as one that may pass,
/// and the answer it reports is [`ConnectFailure::Deferred`] rather than a record that is insecure
/// or malformed.
///
/// Nothing is decided about the peer — the file is one a person must repair, and until they do
/// the dial is deferred by one keeper round. The keeper therefore keeps running, the dial count
/// does not advance (a deferred dial is not counted, so a fault that lasts an hour does not use
/// up an episode), and a caller that dials anyway still gets the fail-closed answer, with the
/// record's own fault in it.
///
/// A pair whose last dial met a network failure keeps that reason through the same fault: the
/// state still names it, and the answer a caller gets names the same reason rather than the
/// fault — asked of the policy for one dial, or dialled once — so the deferral never stands in
/// for the reason the pair is down for.
#[cfg(unix)]
pub(crate) fn a_transient_record_fault_defers_the_dial() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (left, right, left_store, _right_store) = paired_machines(&sim)?;
        let record = left
            .storage()
            .record_name(&right.fingerprint())
            .map_err(io_error)?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        // Every record read under the root meets an operating-system fault: unreadable, not
        // insecure and not malformed.
        let hidden = left.storage().hide_records_dir().map_err(io_error)?;
        // The answer is a deferral, not a refusal: the fault is this machine's, and nothing is
        // decided about the peer.
        match within(
            &sim,
            Duration::from_secs(60),
            managed_left
                .connections
                .connect(&managed_left.endpoint, &right.fingerprint()),
        )
        .await?
        {
            Err(ConnectFailure::Deferred { peer, detail }) => {
                if peer != right.fingerprint() {
                    return Err(format!(
                        "a deferred dial names {peer}, not the peer that was dialled"
                    ));
                }
                if !detail.contains(&record) {
                    return Err(format!("the deferral does not name the record: {detail}"));
                }
            }
            other => {
                return Err(format!(
                    "a record the OS refused was reported as {other:?}, not as deferred"
                ));
            }
        }
        // The keeper runs, and every round defers rather than counting a failure.
        let keeper = spawn_keeper(&managed_left, &right);
        let mut dials = Vec::new();
        for _ in 0..4 {
            sim.clock().advance(TRUST_POLL).await;
            tokio::task::yield_now().await;
            let state = managed_left.connections.recovery(&right.fingerprint());
            // The sentence a person reads names this machine's own fault: never a trust decision,
            // and never a dial that did not happen. `Deferred` is the outcome's name, not a word
            // its sentence uses: what is put off is a reading, and the words say what it is.
            let words = state.to_string();
            if words.contains("not trusted") || words.contains("deferred") {
                return Err(format!("a deferred wait's sentence reads `{words}`"));
            }
            let Recovery::Waiting {
                dial,
                last: Some(ConnectFailure::Deferred { detail, .. }),
                ..
            } = state
            else {
                return Err(format!(
                    "a deferred dial reads `{state}`, not a wait after an unreadable record"
                ));
            };
            if !detail.contains(&record) {
                return Err(format!(
                    "the deferred state does not name the record: {detail}"
                ));
            }
            dials.push(dial);
        }
        if keeper.is_finished() {
            let end = keeper.await.map_err(|error| error.to_string())?;
            return Err(format!(
                "the keeper stopped on a record the OS refused: {end}"
            ));
        }
        let [first, .., last] = &dials[..] else {
            return Err("the case observed no dial".to_owned());
        };
        if first != last || *last >= RECOVERY_DIALS {
            return Err(format!(
                "the deferred dial was counted: {dials:?}, with {RECOVERY_DIALS} using up an \
                 episode"
            ));
        }
        keeper.abort();
        // A deferral over a pair whose last dial met something else keeps that reason, in the
        // state and in the answer: the fault is this machine's and does not replace what the
        // network said. The records are readable again, so the keeper's next dial is a real one
        // and the far side — which serves nothing — gives it a failure of its own.
        hidden.restore().map_err(io_error)?;
        let dialling = spawn_keeper(&managed_left, &right);
        let mut real = None;
        drive_until(&sim, Duration::from_secs(120), || {
            let state = managed_left.connections.recovery(&right.fingerprint());
            match &state {
                Recovery::Waiting {
                    last: Some(last), ..
                } if !matches!(last, ConnectFailure::Deferred { .. }) => {
                    real = Some(last.clone());
                    Ok(())
                }
                _ => Err(format!(
                    "the pair's first real dial has not failed yet: it reads `{state}`"
                )),
            }
        })
        .await?;
        let Some(real) = real else {
            return Err("the pair never named the failure its first real dial met".to_owned());
        };
        dialling.abort();
        // The fault returns before the next dial is due, and a caller asks for one. The state
        // keeps the reason the last dial met, and the answer is that reason: a deferral over a
        // pair that has already dialled is not a reason of its own, and a caller is never told
        // "deferred" while the state says something else.
        let hidden = left.storage().hide_records_dir().map_err(io_error)?;
        sim.clock().advance(TRUST_POLL).await;
        let (state, named) = managed_left
            .connections
            .ensure(&managed_left.endpoint, &right.fingerprint())
            .await;
        let state_last = match &state {
            Recovery::Waiting { last, .. } => last.clone(),
            Recovery::Exhausted { last, .. } => last.clone(),
            _ => None,
        };
        if state_last.as_ref() != Some(&real) {
            return Err(format!(
                "a local record fault replaced the reason the last dial met: the state reads \
                 `{state}`, not `{real}`"
            ));
        }
        // The ask really did read the record — a caller that did not ask it is answered
        // nothing — and the answer is the state's own reason, not the fault it met.
        if named.as_ref() != Some(&real) {
            return Err(format!(
                "the ask was deferred, but the answer names `{named:?}` while the state reads \
                 `{state}`"
            ));
        }
        // The deferral moved the wait on, and to a short one: a fault that counted as a failed
        // dial would park the pair for the slow re-check instead.
        let moved = match &state {
            Recovery::Waiting { until, .. } => until.saturating_duration_since(sim.clock().now()),
            _ => Duration::ZERO,
        };
        if moved.is_zero() || moved >= RECOVERY_RECHECK {
            return Err(format!(
                "the ask left a {moved:?} wait, not the short one a deferral earns: the state \
                 reads `{state}`"
            ));
        }
        // A one-shot dial over the same pair is answered the same way: it meets the same fault,
        // and it reports the reason the state names rather than the fault. A caller that dialled
        // once is never told "deferred" while the state says something else.
        match managed_left
            .connections
            .connect(&managed_left.endpoint, &right.fingerprint())
            .await
        {
            Err(named) if named == real => {}
            other => {
                return Err(format!(
                    "a one-shot dial under a record fault was answered `{other:?}`, not \
                     `{real}`: the answer is not the reason the pair is down"
                ));
            }
        }
        hidden.restore().map_err(io_error)?;
        Ok(())
    })
}

/// The same record fault while a connection is up is a deferral, not a refusal.
///
/// The records directory is replaced by an empty directory no account may enter, so every record
/// read fails the way an operating-system fault does on a unix host, and the left's keeper asks it
/// every round. A dial a caller asks for anyway is answered [`ConnectFailure::Deferred`] naming
/// the record, and that answer tears nothing down: the pair still holds the same connection. The
/// keeper's own rounds defer too — nothing is trusted on a file nobody could read, and nothing is
/// torn down for it either — so the connection stays the one the pair holds and still carries, the
/// state names no stop, and the keeper goes on asking. A terminal refusal would have closed the
/// connection and returned `StopCause::NotTrusted`. Once the records directory is back the pair is
/// still connected and still carries.
#[cfg(unix)]
pub(crate) fn a_transient_record_fault_keeps_the_connection() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (left, right, left_store, right_store) = paired_machines(&sim)?;
        let record = left
            .storage()
            .record_name(&right.fingerprint())
            .map_err(io_error)?;
        let managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        let keeper = spawn_keeper(&managed_left, &right);
        let first =
            wait_connected(&sim, &managed_left.connections, &right.fingerprint(), None).await?;
        // Every record read under the left's root meets an operating-system fault.
        let hidden = left.storage().hide_records_dir().map_err(io_error)?;
        // The read really is failing, and it is the transient fault: a dial asked for anyway
        // fails closed with the record's own fault, so the connection below is kept despite a
        // fault the manager has seen, not because nothing was asked.
        match within(
            &sim,
            Duration::from_secs(10),
            managed_left
                .connections
                .connect(&managed_left.endpoint, &right.fingerprint()),
        )
        .await?
        {
            Err(ConnectFailure::Deferred { detail, .. }) => {
                if !detail.contains(&record) {
                    return Err(format!("the deferral does not name the record: {detail}"));
                }
            }
            other => {
                return Err(format!(
                    "a record the OS refused was reported as {other:?} while the pair was \
                     connected"
                ));
            }
        }
        // The answer tore nothing down: the pair still holds the connection it had.
        let held = managed_left
            .connections
            .live(&right.fingerprint())
            .ok_or("the answer to a dial tore the live connection down")?;
        if held.stable_id() != first.stable_id() {
            return Err(format!(
                "the answer to a dial replaced the pair's connection ({} for {})",
                held.stable_id(),
                first.stable_id()
            ));
        }
        // The keeper's own rounds read the record too, and none of them concludes anything: the
        // pair is never stopped, the connection stays the one the pair holds, and the keeper goes
        // on asking.
        for _ in 0..4 {
            sim.clock().advance(TRUST_POLL).await;
            tokio::task::yield_now().await;
            let state = managed_left.connections.recovery(&right.fingerprint());
            if matches!(state, Recovery::Stopped { .. }) {
                return Err(format!(
                    "a deferred fault stopped the pair: it reads `{state}`"
                ));
            }
        }
        let live = managed_left
            .connections
            .live(&right.fingerprint())
            .ok_or("a record the OS refused tore the live connection down")?;
        if live.stable_id() != first.stable_id() {
            return Err(format!(
                "the pair replaced its connection ({} for {}) on a local record fault",
                live.stable_id(),
                first.stable_id()
            ));
        }
        let there = managed_right
            .connections
            .live(&left.fingerprint())
            .ok_or("the far side lost its connection on a local record fault")?;
        within(&sim, Duration::from_secs(10), round_trip(&live, &there)).await??;
        // A refusal would have ended the keeper; a deferral leaves it asking every round.
        if keeper.is_finished() {
            let end = keeper.await.map_err(|error| error.to_string())?;
            return Err(format!(
                "the keeper stopped on a record the OS refused while the pair was connected: {end}"
            ));
        }
        // The record is readable again: the pair is still connected on the connection it held,
        // and still carries, with nobody acting.
        hidden.restore().map_err(io_error)?;
        let after = managed_left
            .connections
            .live(&right.fingerprint())
            .ok_or("the pair lost its connection after the record was readable again")?;
        if after.stable_id() != first.stable_id() {
            return Err(format!(
                "the pair replaced its connection once the record was readable ({} for {})",
                after.stable_id(),
                first.stable_id()
            ));
        }
        let there = managed_right
            .connections
            .live(&left.fingerprint())
            .ok_or("the far side lost its connection once the record was readable again")?;
        within(&sim, Duration::from_secs(10), round_trip(&after, &there)).await??;
        keeper.abort();
        Ok(())
    })
}

/// How far the clock is moved between two samples of a state that only changes with time.
///
/// The retry policy's shortest gap is a second, and the states a case samples last at
/// least that long, so a step this size sees each of them without spending the case's poll
/// budget on one poll per instant.
const SAMPLE: Duration = Duration::from_millis(200);

/// Move the clock in [`SAMPLE`] steps until `done` answers, or fail with what it last
/// observed once `budget` of virtual time is spent.
///
/// A run of dials takes minutes of virtual time, and [`within`] would spend the case's
/// poll budget driving every 10 ms of it; a case that only samples between advances asks
/// here.
async fn drive_until(
    sim: &Sim,
    budget: Duration,
    mut done: impl FnMut() -> Result<(), String>,
) -> Result<(), String> {
    let mut spent = Duration::ZERO;
    loop {
        let observed = match done() {
            Ok(()) => return Ok(()),
            Err(observed) => observed,
        };
        if spent >= budget {
            return Err(format!("{observed}, {spent:?} of virtual time later"));
        }
        sim.clock().advance(SAMPLE).await;
        tokio::task::yield_now().await;
        spent += SAMPLE;
    }
}

/// The pair's recovery is readable at any time, and it names each thing it is doing: the
/// dial in flight, the wait before the next one with the moment it is due, and the episode
/// used up with its stated re-check. The gap between dials doubles from
/// [`RECOVERY_FIRST_GAP`] — 1, 2, 4, 8 and 16 seconds for the episode's dials — and a peer
/// that comes back is then found again by the keeper's own re-check, with nobody dialling.
///
/// The far side is paired and never runs: its remembered address answers nothing and there is no
/// beacon to ask, so every dial meets the address's own failure with the missing beacon named
/// beside it — the honest failure for a machine that is not there, not a silence.
///
/// The manager is built with no beacon of its own and no presence, so the tunnel stage never runs
/// and the direct answer stands. A configured beacon would add the tunnel's refusal, which is the
/// subject of its own cases.
pub(crate) fn the_recovery_state_is_readable() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (left, right, left_store, right_store) = paired_machines(&sim)?;
        let managed_left = Managed::start_without_beacon(&sim, &left, &left_store)?;
        // No keeper has run for the pair, and the state says exactly that.
        let untouched = managed_left.connections.recovery(&right.fingerprint());
        if untouched != Recovery::Unwatched {
            return Err(format!(
                "a pair no keeper has run for reads `{untouched}`, not unwatched"
            ));
        }
        let keeper = spawn_keeper(&managed_left, &right);
        // Sample the episode while it runs: the dial in flight, the wait after it with the
        // moment the next one is due, and the count growing.
        let mut saw_dialling = false;
        let mut saw_waiting = false;
        let mut wait_ahead = false;
        let mut counts: Vec<u32> = Vec::new();
        // The wait after each dial, as first sampled: the gap doubles from the first one.
        let mut gaps: Vec<(u32, Duration)> = Vec::new();
        let mut spent = Duration::ZERO;
        let exhausted = loop {
            let state = managed_left.connections.recovery(&right.fingerprint());
            match &state {
                Recovery::Dialling { dial, .. } => {
                    saw_dialling = true;
                    counts.push(*dial);
                }
                Recovery::Waiting {
                    until,
                    dial,
                    last: Some(failure),
                } => {
                    if !matches!(failure, ConnectFailure::BeaconUnreachable { .. }) {
                        return Err(format!(
                            "a dial to a machine that never ran met `{failure}`"
                        ));
                    }
                    saw_waiting = true;
                    if *until > sim.clock().now() {
                        wait_ahead = true;
                    }
                    counts.push(*dial);
                    if *dial >= 1 && !gaps.iter().any(|(seen, _)| seen == dial) {
                        gaps.push((*dial, until.saturating_duration_since(sim.clock().now())));
                    }
                }
                Recovery::Exhausted { .. } => break state,
                Recovery::Connected => {
                    return Err("the pair connected to a machine that never ran".to_owned());
                }
                _ => {}
            }
            if spent >= Duration::from_secs(600) {
                return Err(format!(
                    "the episode was never used up: the pair reads `{state}` after {spent:?}"
                ));
            }
            sim.clock().advance(SAMPLE).await;
            tokio::task::yield_now().await;
            spent += SAMPLE;
        };
        if !saw_dialling {
            return Err("the state never named the dial in flight".to_owned());
        }
        if !saw_waiting {
            return Err("the state never named the wait after a failed dial".to_owned());
        }
        if !wait_ahead {
            return Err("a wait named a moment that was not in the future".to_owned());
        }
        let (first, last) = match (counts.first(), counts.last()) {
            (Some(first), Some(last)) => (*first, *last),
            _ => return Err("the state named no dial at all".to_owned()),
        };
        if counts.windows(2).any(|pair| pair[1] < pair[0]) {
            return Err(format!("the dial count went backwards: {counts:?}"));
        }
        if last <= first {
            return Err(format!(
                "the dial count did not grow: it reads {first} and then {last}"
            ));
        }
        // The gap doubles from one second to sixteen: dials one to five of the episode wait
        // 1, 2, 4, 8 and 16 seconds, and there is no cap below the episode's own end. Each is
        // measured from the sample that first saw the wait, so it reads at most one sample
        // short of the gap the policy set.
        for dial in 1..RECOVERY_DIALS {
            let expected = RECOVERY_FIRST_GAP * (1 << (dial - 1));
            let Some((_, gap)) = gaps.iter().find(|(seen, _)| *seen == dial) else {
                return Err(format!(
                    "the wait after dial {dial} was never sampled: the pair named {gaps:?}"
                ));
            };
            if !(*gap > expected - SAMPLE && *gap <= expected) {
                return Err(format!(
                    "the wait after dial {dial} reads {gap:?}, not about {expected:?}"
                ));
            }
        }
        let Recovery::Exhausted {
            until,
            dials,
            last: Some(failure),
        } = &exhausted
        else {
            return Err(format!(
                "the pair reads `{exhausted}`, not an episode used up"
            ));
        };
        if *dials != RECOVERY_DIALS {
            return Err(format!(
                "the episode was used up after {dials} dials, not {RECOVERY_DIALS}"
            ));
        }
        if !matches!(failure, ConnectFailure::BeaconUnreachable { .. }) {
            return Err(format!(
                "the used-up episode names `{failure:?}`, not the address and the missing beacon"
            ));
        }
        // The wait is the slow re-check, not the next gap of a run of dials: longer than every
        // gap this episode's own dials earned, and no longer than the stated bound. The state is
        // sampled every `SAMPLE`, so the wait observed is at most one sample short.
        let wait = until.saturating_duration_since(sim.clock().now());
        let longest = gaps.iter().map(|(_, gap)| *gap).max().unwrap_or_default();
        if wait <= longest || wait > RECOVERY_RECHECK {
            return Err(format!(
                "the pair waits {wait:?} after its episode, not the slow re-check: its longest \
                 gap was {longest:?} and the bound is {RECOVERY_RECHECK:?}"
            ));
        }
        let words = exhausted.to_string();
        if !words.contains("not connected") || !words.contains("the episode is used up") {
            return Err(format!("a used-up episode reads `{words}`"));
        }
        if words.contains("next") || words.contains("re-check") {
            return Err(format!(
                "a used-up episode predicts its next dial: `{words}`"
            ));
        }
        // Bounded, and not finished: the keeper still runs for the pair.
        if keeper.is_finished() {
            return Err("the keeper stopped when the episode was used up".to_owned());
        }
        // The peer comes back and nobody dials: the keeper's own re-check finds it.
        let _managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        drive_until(&sim, RECOVERY_RECHECK + Duration::from_secs(30), || {
            let state = managed_left.connections.recovery(&right.fingerprint());
            if state == Recovery::Connected {
                Ok(())
            } else {
                Err(format!(
                    "the pair did not come back after its peer did: it reads `{state}`"
                ))
            }
        })
        .await?;
        keeper.abort();
        Ok(())
    })
}

/// A pair with no beacon and no remembered address stops the keeper with `Nowhere` and
/// dials nothing: there is nowhere to dial, which is configuration rather than a network
/// state that can pass.
///
/// The two records hold the comparison and no address, as a pairing made over a link that
/// carried no address does, and the manager is built without a beacon.
pub(crate) fn nowhere_to_dial_stops_the_keeper() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let left_store = left.records();
        let right_store = right.records();
        for (store, key) in [
            (&left_store, right.identity.public_key()),
            (&right_store, left.identity.public_key()),
        ] {
            store
                .record_pairing(key, NOW)
                .map_err(|error| error.to_string())?;
        }
        // No beacon is configured, so the record is the only place an address could come
        // from — and it holds none.
        let connections = Connections::new(
            &left.identity,
            left_store.clone(),
            crate::messages::manager_moment(&sim),
            None,
            sim.clock().runtime(),
            &left.transport,
        )
        .map_err(|error| error.to_string())?;
        let endpoint = left.endpoint().map_err(|error| error.to_string())?;
        let mark = sim.link().trace().len();
        let end = within(
            &sim,
            Duration::from_secs(10),
            connections.keep_connected(&endpoint, &right.fingerprint()),
        )
        .await?;
        match &end {
            StopCause::Nowhere => {}
            other => {
                return Err(format!(
                    "the keeper ended `{other}`, not a stop with nowhere to dial"
                ));
            }
        }
        match connections.recovery(&right.fingerprint()) {
            Recovery::Stopped {
                cause: StopCause::Nowhere,
            } => {}
            other => {
                return Err(format!(
                    "a pair with nowhere to dial reads `{other}`, not a stop"
                ));
            }
        }
        // A direct dial of a pair with nowhere to go answers that failure itself, and does not
        // silently un-stop the pair.
        match connections.connect(&endpoint, &right.fingerprint()).await {
            Err(ConnectFailure::Nowhere { peer }) if peer == right.fingerprint() => {}
            Err(other) => {
                return Err(format!(
                    "a direct connect to a pair with nowhere to dial answered `{other}`"
                ));
            }
            Ok(_) => {
                return Err("a direct connect to a pair with nowhere to dial connected".to_owned());
            }
        }
        match connections.recovery(&right.fingerprint()) {
            Recovery::Stopped {
                cause: StopCause::Nowhere,
            } => {}
            other => {
                return Err(format!(
                    "a direct connect left the pair reading `{other}`, not a stop"
                ));
            }
        }
        // A service asking for one delivery is answered the stop and no dial, and the stop
        // stays in place: nothing has changed the cause. The answer names the cause whether the
        // stop was written by this call or found by it, so a caller is never told only that
        // nothing happened.
        let (state, failure) = connections.ensure(&endpoint, &right.fingerprint()).await;
        if !matches!(
            state,
            Recovery::Stopped {
                cause: StopCause::Nowhere
            }
        ) {
            return Err(format!(
                "ensure on a pair with nowhere to dial answered `{state}`, not the stop"
            ));
        }
        match failure {
            Some(ConnectFailure::Nowhere { peer }) if peer == right.fingerprint() => {}
            other => {
                return Err(format!(
                    "ensure on a pair with nowhere to dial reported `{other:?}`, not the stop's \
                     own cause"
                ));
            }
        }
        match connections.recovery(&right.fingerprint()) {
            Recovery::Stopped {
                cause: StopCause::Nowhere,
            } => {}
            other => {
                return Err(format!(
                    "ensure left the pair reading `{other}`, not the stop in place"
                ));
            }
        }
        // A person's action asked for on that pair answers the same failure: nothing will
        // dial it, and "nowhere to dial" is what a person needs to see rather than a bare
        // "nothing was ready".
        let messaging = crate::messages::Messaging::open(&sim, &left, Arc::new(NoFloor))
            .map_err(|error| error.to_string())?;
        let asked = actions::request(
            &messaging.actions,
            &connections,
            &endpoint,
            &right.fingerprint(),
            ActionId::from_bytes([7u8; 16]),
            b"a command",
        )
        .await;
        match asked {
            Err(ActionError::Refused(Refusal::Nowhere)) => {}
            other => {
                return Err(format!(
                    "an action to a pair with nowhere to dial was answered `{other:?}`, not the \
                     same failure"
                ));
            }
        }
        // Nothing was dialled: the record answered no address and there is no beacon to ask.
        let trace = sim.link().trace();
        if let Some(event) = trace[mark..]
            .iter()
            .find(|event| event.from == left.addr() && event.to == right.addr())
        {
            return Err(format!(
                "a pair with nowhere to dial sent {} -> {} anyway",
                event.from, event.to
            ));
        }
        // A service path that meets the same state makes the same stop rather than counting it
        // as a failed dial: a manager no keeper has run for dials once, finds nothing to dial,
        // and stops with the reason. A second ask is answered the stop and dials nothing.
        let fresh = Connections::new(
            &left.identity,
            left_store.clone(),
            crate::messages::manager_moment(&sim),
            None,
            sim.clock().runtime(),
            &left.transport,
        )
        .map_err(|error| error.to_string())?;
        let mark = sim.link().trace().len();
        let (state, failure) = fresh.ensure(&endpoint, &right.fingerprint()).await;
        if !matches!(
            state,
            Recovery::Stopped {
                cause: StopCause::Nowhere
            }
        ) {
            return Err(format!(
                "a service's first dial with nowhere to go left the pair reading `{state}`, not \
                 the stop"
            ));
        }
        match failure {
            Some(ConnectFailure::Nowhere { peer }) if peer == right.fingerprint() => {}
            other => {
                return Err(format!(
                    "a service's first dial with nowhere to go reported `{other:?}`, not the \
                     same failure"
                ));
            }
        }
        // A second ask inside the same round is answered from the policy — a stop's cause is
        // re-asked at most once a round — and it still names the cause and dials nothing.
        let (again, failure) = fresh.ensure(&endpoint, &right.fingerprint()).await;
        if !matches!(
            again,
            Recovery::Stopped {
                cause: StopCause::Nowhere
            }
        ) || !matches!(failure, Some(ConnectFailure::Nowhere { .. }))
        {
            return Err(format!(
                "a second ask on a stopped pair answered `{again}` / `{failure:?}`, not the stop \
                 with no dial"
            ));
        }
        if sim.link().trace()[mark..]
            .iter()
            .any(|event| event.from == left.addr() && event.to == right.addr())
        {
            return Err("a pair with nowhere to dial was dialled anyway".to_owned());
        }
        Ok(())
    })
}

/// A stop that outlives the proof of an address is the pair dead for good, and that is what
/// the retry policy exists to prevent: a hint that reaches the peer, and an address the peer's
/// own connection taught the record, both re-open a pair that had nowhere to dial.
///
/// The state the case produces: two paired machines, no beacon anywhere, and a record that
/// remembers no address — so the left's keeper stops with [`StopCause::Nowhere`]. The left then
/// dials with a hint, which is somewhere to dial and re-opens the stop. The hinted address is
/// not written to the record (it is self-asserted), so the left has nowhere to go again once
/// that connection is gone and stops again — and this time the right dials in, which teaches
/// the left's record a real address and re-opens the stop for good: a keeper the caller starts
/// afterwards brings the pair up with nobody supplying an address.
pub(crate) fn a_learned_address_reopens_a_stop() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let left_store = left.records();
        let right_store = right.records();
        for (store, key) in [
            (&left_store, right.identity.public_key()),
            (&right_store, left.identity.public_key()),
        ] {
            store
                .record_pairing(key, NOW)
                .map_err(|error| error.to_string())?;
        }
        // No beacon is configured on either side, so the record is the only place an address
        // could come from — and neither record holds one.
        let left_manager = Arc::new(
            Connections::new(
                &left.identity,
                left_store.clone(),
                crate::messages::manager_moment(&sim),
                None,
                sim.clock().runtime(),
                &left.transport,
            )
            .map_err(|error| error.to_string())?,
        );
        let right_manager = Arc::new(
            Connections::new(
                &right.identity,
                right_store,
                crate::messages::manager_moment(&sim),
                None,
                sim.clock().runtime(),
                &right.transport,
            )
            .map_err(|error| error.to_string())?,
        );
        let left_endpoint = left.endpoint().map_err(|error| error.to_string())?;
        let right_endpoint = right.endpoint().map_err(|error| error.to_string())?;
        let left_accept = tokio::spawn(Arc::clone(&left_manager).serve(left_endpoint.clone()));
        let right_accept = tokio::spawn(Arc::clone(&right_manager).serve(right_endpoint.clone()));
        // The keeper stops: nowhere to dial.
        let end = within(
            &sim,
            Duration::from_secs(10),
            left_manager.keep_connected(&left_endpoint, &right.fingerprint()),
        )
        .await?;
        if !matches!(end, StopCause::Nowhere) {
            return Err(format!(
                "the keeper ended `{end}`, not a stop with nowhere to dial"
            ));
        }
        // A hint that reaches the peer is somewhere to dial: the stop is open again. The state
        // is read with the connection gone, because a live pair answers `Connected` whatever
        // the policy says, and a stop that is still there afterwards is one nothing re-opened.
        left_manager
            .connect_with(&left_endpoint, &right.fingerprint(), Some(right.addr()))
            .await
            .map_err(|error| format!("a hinted dial to a reachable peer failed: {error}"))?;
        wait_connected(&sim, &right_manager, &left.fingerprint(), None).await?;
        left_manager.disconnect(&right.fingerprint());
        sim.clock().advance(KEEPER_SETTLE + TRUST_POLL).await;
        if matches!(
            left_manager.recovery(&right.fingerprint()),
            Recovery::Stopped { .. }
        ) {
            return Err(
                "the stop came back once the hinted connection went: a hint that reached \
                        the peer is an address"
                    .to_owned(),
            );
        }
        // A completed dial is authenticated data, so the address the hint reached is in the
        // record now and the pair has somewhere to dial: it does not stop.
        if left_store
            .get(&right.fingerprint())
            .and_then(|record| record.last_address())
            != Some(right.addr())
        {
            return Err(
                "the address a completed hinted dial reached was not remembered".to_owned(),
            );
        }
        let (state, failure) = left_manager
            .ensure(&left_endpoint, &right.fingerprint())
            .await;
        if failure.is_some() || matches!(state, Recovery::Stopped { .. }) {
            return Err(format!(
                "the pair stopped although a completed dial left an address: `{state}` / \
                 `{failure:?}`"
            ));
        }
        // The right learned the left's address from accepting, so its dial reaches the left —
        // and the left's record learns the right's address from that connection. The stop has
        // no cause left.
        right_manager
            .connect(&right_endpoint, &left.fingerprint())
            .await
            .map_err(|error| format!("the right could not dial the left: {error}"))?;
        wait_connected(&sim, &left_manager, &right.fingerprint(), None).await?;
        // And the stop does not come back once that connection goes: the address it taught the
        // record is the pair's, so there is somewhere to dial again. This is the read that
        // shows the inbound connection re-opened the stop — while it was live the answer would
        // have been `Connected` whatever the policy said.
        left_manager.disconnect(&right.fingerprint());
        sim.clock().advance(KEEPER_SETTLE + TRUST_POLL).await;
        if matches!(
            left_manager.recovery(&right.fingerprint()),
            Recovery::Stopped { .. }
        ) {
            return Err("a stop came back once the inbound connection went".to_owned());
        }
        // The record is rebuilt without an address, as a restored backup that predates one
        // leaves it, and the pair has nowhere to dial again.
        left.storage()
            .remove_record(&right.fingerprint())
            .map_err(io_error)?;
        left.reopen_records()
            .map_err(|error| error.to_string())?
            .record_pairing(right.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        left_manager.disconnect(&right.fingerprint());
        sim.clock().advance(KEEPER_SETTLE + TRUST_POLL).await;
        let (state, _) = left_manager
            .ensure(&left_endpoint, &right.fingerprint())
            .await;
        if !matches!(
            state,
            Recovery::Stopped {
                cause: StopCause::Nowhere
            }
        ) {
            return Err(format!(
                "a record rebuilt without an address left the pair reading `{state}`, not a stop \
                 with nowhere to dial"
            ));
        }
        // An address another handle writes to the same root is a real address: the stop has no
        // cause left, and the ask after that must find it in the file rather than in a cached
        // record. The store the manager holds is a different handle from this one, so nothing
        // but the read can tell it. A stop's cause is re-asked once a round, so the clock moves
        // one on.
        left.reopen_records()
            .map_err(|error| error.to_string())?
            .record_address(&right.fingerprint(), right.addr(), NOW)
            .map_err(|error| error.to_string())?;
        sim.clock().advance(TRUST_POLL).await;
        let (state, failure) = left_manager
            .ensure(&left_endpoint, &right.fingerprint())
            .await;
        if failure.is_some() || state != Recovery::Connected {
            return Err(format!(
                "an address written by another handle did not re-open the stop: the pair read \
                 `{state}` / `{failure:?}`"
            ));
        }
        // And it is a real address, not the moment: a keeper started now brings the pair up
        // with nobody handing it one.
        left_manager.disconnect(&right.fingerprint());
        right_manager.disconnect(&left.fingerprint());
        sim.clock().advance(KEEPER_SETTLE + TRUST_POLL).await;
        let keeper = tokio::spawn({
            let connections = Arc::clone(&left_manager);
            let endpoint = left_endpoint.clone();
            let peer = right.fingerprint();
            async move { connections.keep_connected(&endpoint, &peer).await }
        });
        wait_connected(&sim, &left_manager, &right.fingerprint(), None).await?;
        keeper.abort();
        left_accept.abort();
        right_accept.abort();
        left_endpoint.close(0u32.into(), b"the case is done");
        right_endpoint.close(0u32.into(), b"the case is done");
        Ok(())
    })
}

/// A pair this machine does not trust is never retried: the keeper closes what is live and
/// stops naming the withdrawal, the state reads `Stopped` with the same cause, and no
/// re-check of any length puts a datagram back on the wire.
pub(crate) fn a_withdrawn_pair_is_never_retried() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (left, right, left_store, right_store) = paired_machines(&sim)?;
        let _managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        let keeper = spawn_keeper(&managed_left, &right);
        wait_connected(&sim, &managed_left.connections, &right.fingerprint(), None).await?;
        // A person on the left withdraws the machine it is connected to.
        left.rights()?
            .withdraw_trust(&right.fingerprint(), person("egor")?)
            .map_err(|error| error.to_string())?;
        // The keeper closes what is live and stops, naming the withdrawal rather than a
        // lost path.
        let end = within(&sim, Duration::from_secs(120), keeper)
            .await?
            .map_err(|error| format!("the keeper's task did not finish: {error}"))?;
        match &end {
            StopCause::NotTrusted(NotTrustedCause::Withdrawn) => {}
            other => {
                return Err(format!(
                    "the keeper ended `{other}`, not a refusal naming the withdrawal"
                ));
            }
        }
        if managed_left
            .connections
            .live(&right.fingerprint())
            .is_some()
        {
            return Err("the withdrawn pair still has a live connection".to_owned());
        }
        match managed_left.connections.recovery(&right.fingerprint()) {
            Recovery::Stopped {
                cause: StopCause::NotTrusted(NotTrustedCause::Withdrawn),
            } => {}
            other => {
                return Err(format!(
                    "a withdrawn pair's recovery reads `{other}`, not a stop naming the \
                     withdrawal"
                ));
            }
        }
        // A stop's cause is taken from the record the ask just read, not from the state's
        // memory of it: the record this stop named is removed — a restored backup or a
        // deleted file does that — and the next ask must answer, and store, the cause the
        // file now gives, so the answer and the readable state cannot name two reasons.
        left.storage()
            .remove_record(&right.fingerprint())
            .map_err(io_error)?;
        sim.clock().advance(TRUST_POLL).await;
        let (state, failure) = managed_left
            .connections
            .ensure(&managed_left.endpoint, &right.fingerprint())
            .await;
        if !matches!(
            failure,
            Some(ConnectFailure::NotTrusted {
                cause: NotTrustedCause::NoRecord,
                ..
            })
        ) {
            return Err(format!(
                "a stop whose record was removed was answered `{failure:?}`, not the cause the \
                 file now gives"
            ));
        }
        if !matches!(
            state,
            Recovery::Stopped {
                cause: StopCause::NotTrusted(NotTrustedCause::NoRecord)
            }
        ) {
            return Err(format!(
                "the answer named one cause and the readable state `{state}` another"
            ));
        }
        // The close is flushed and its retransmissions are done before the mark: from here
        // nothing this machine sends may be aimed at the peer again.
        sim.clock().advance(2 * RECOVERY_RECHECK).await;
        tokio::task::yield_now().await;
        let mark = sim.link().trace().len();
        for _ in 0..3 {
            sim.clock().advance(RECOVERY_RECHECK).await;
            tokio::task::yield_now().await;
        }
        let trace = sim.link().trace();
        if let Some(event) = trace[mark..]
            .iter()
            .find(|event| event.from == left.addr() && event.to == right.addr())
        {
            return Err(format!(
                "a withdrawn pair was dialled again: {} -> {}",
                event.from, event.to
            ));
        }
        Ok(())
    })
}

/// A service's dial to a pair this machine does not trust is answered with the refusal, the
/// pair is stopped naming the same cause, and a trust a person restores is dialled by the next
/// call rather than refused for ever.
///
/// The state the case produces: a person withdraws this machine's trust in the peer, a
/// service with something to deliver asks for a dial, and the ask is answered
/// [`ConnectFailure::NotTrusted`] with the withdrawal as its cause while the pair's readable
/// state is [`Recovery::Stopped`] with that same cause — one reason, not two. The person then
/// restores trust, and the same call re-opens the stop and dials: the pair becomes live and
/// carries data.
pub(crate) fn a_restored_trust_is_dialled_again() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (left, right, left_store, right_store) = paired_machines(&sim)?;
        let managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        let egor = person("egor")?;
        left.rights()?
            .withdraw_trust(&right.fingerprint(), egor.clone())
            .map_err(|error| error.to_string())?;
        // A service asks for a dial: it is told why the pair cannot be dialled, and the
        // state it is told about is the stop this call wrote.
        let (state, failed) = within(
            &sim,
            Duration::from_secs(30),
            managed_left
                .connections
                .ensure(&managed_left.endpoint, &right.fingerprint()),
        )
        .await?;
        match &failed {
            Some(ConnectFailure::NotTrusted {
                peer,
                cause: NotTrustedCause::Withdrawn,
            }) if *peer == right.fingerprint() => {}
            other => {
                return Err(format!(
                    "a dial to a withdrawn peer was answered `{other:?}`, not the withdrawal"
                ));
            }
        }
        // The answer and the readable state name the same thing: a refusal is a decision, so
        // the ask stops the pair with the cause it read rather than leaving a stale reason
        // behind. It is not permanent — the next call after a restoration re-opens it.
        if !matches!(
            state,
            Recovery::Stopped {
                cause: StopCause::NotTrusted(NotTrustedCause::Withdrawn)
            }
        ) {
            return Err(format!(
                "a service's ask to a withdrawn pair reads `{state}`, not the stop its answer names"
            ));
        }
        // A person restores the trust.
        left.rights()?
            .restore_trust(&pair(&right, &label("admin")?), egor)
            .map_err(|error| error.to_string())?;
        // The next ask dials, and the pair is live and carries.
        let (state, failed) = within(
            &sim,
            Duration::from_secs(60),
            managed_left
                .connections
                .ensure(&managed_left.endpoint, &right.fingerprint()),
        )
        .await?;
        if let Some(failure) = failed {
            return Err(format!(
                "a restored trust was still refused: the dial met `{failure}`"
            ));
        }
        if state != Recovery::Connected {
            return Err(format!(
                "the pair reads `{state}` after a restored trust, not connected"
            ));
        }
        let live = managed_left
            .connections
            .live(&right.fingerprint())
            .ok_or("a restored trust dialled but the pair holds no connection")?;
        let there = managed_right
            .connections
            .live(&left.fingerprint())
            .ok_or("the far side holds no connection after the trust was restored")?;
        // The version exchange runs before adoption, so the side that accepted has already
        // finished it: the round trip's stream is the next one.
        within(&sim, Duration::from_secs(10), round_trip(&live, &there)).await??;
        // A stop a keeper wrote is the state a person's restoration has to get past: the
        // keeper stops the pair naming the withdrawal, and the next ask re-opens it and dials
        // with no keeper running.
        let keeper = spawn_keeper(&managed_left, &right);
        left.rights()?
            .withdraw_trust(&right.fingerprint(), person("egor")?)
            .map_err(|error| error.to_string())?;
        let stopped = within(&sim, Duration::from_secs(30), keeper)
            .await?
            .map_err(|error| error.to_string())?;
        if !matches!(stopped, StopCause::NotTrusted(NotTrustedCause::Withdrawn)) {
            return Err(format!(
                "the keeper ended `{stopped}`, not a stop naming the withdrawal"
            ));
        }
        let held = managed_left.connections.recovery(&right.fingerprint());
        if !matches!(
            held,
            Recovery::Stopped {
                cause: StopCause::NotTrusted(NotTrustedCause::Withdrawn)
            }
        ) {
            return Err(format!(
                "a keeper's stop reads `{held}`, not the stop with its cause"
            ));
        }
        left.rights()?
            .restore_trust(&pair(&right, &label("admin")?), person("egor")?)
            .map_err(|error| error.to_string())?;
        let (state, failed) = within(
            &sim,
            Duration::from_secs(60),
            managed_left
                .connections
                .ensure(&managed_left.endpoint, &right.fingerprint()),
        )
        .await?;
        if let Some(failure) = failed {
            return Err(format!(
                "a stop left by a keeper outlived the restored trust: the dial met `{failure}`"
            ));
        }
        if state != Recovery::Connected {
            return Err(format!(
                "the pair reads `{state}` after a keeper's stop was re-opened, not connected"
            ));
        }
        // A plain dial is the other way a stop's cause is disproved: the record said the pair
        // is trusted and the peer answered, so a stop a keeper left does not outlive that
        // either, even though no `ensure` re-opened it.
        managed_left.connections.disconnect(&right.fingerprint());
        left.rights()?
            .withdraw_trust(&right.fingerprint(), person("egor")?)
            .map_err(|error| error.to_string())?;
        let keeper = spawn_keeper(&managed_left, &right);
        let stopped = within(&sim, Duration::from_secs(30), keeper)
            .await?
            .map_err(|error| error.to_string())?;
        if !matches!(stopped, StopCause::NotTrusted(NotTrustedCause::Withdrawn)) {
            return Err(format!("the second keeper ended `{stopped}`, not a stop"));
        }
        left.rights()?
            .restore_trust(&pair(&right, &label("admin")?), person("egor")?)
            .map_err(|error| error.to_string())?;
        managed_left
            .connections
            .connect(&managed_left.endpoint, &right.fingerprint())
            .await
            .map_err(|error| format!("a plain dial after a restored trust failed: {error}"))?;
        managed_left.connections.disconnect(&right.fingerprint());
        sim.clock().advance(KEEPER_SETTLE + TRUST_POLL).await;
        let after = managed_left.connections.recovery(&right.fingerprint());
        if matches!(after, Recovery::Stopped { .. }) {
            return Err(format!(
                "a plain dial that reached the peer left the pair reading `{after}`"
            ));
        }
        Ok(())
    })
}

/// A beacon that was down and comes back recovers the pair with no person and no restart.
///
/// Both machines keep themselves findable and both keepers run, so either side may be the
/// one that re-checks first. The records are made to remember addresses that answer
/// nothing — a pair whose path changed — so the beacon is the only thing that knows where
/// the machines are; the case therefore proves the keepers' beacon leg across an outage,
/// and says nothing about an outage on a pair whose remembered address still works, which
/// needs no beacon at all.
pub(crate) fn pair_recovers_after_the_beacon_returns() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let mut beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (left, right, left_store, right_store) = paired_machines(&sim)?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        let managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        let left_presence = keep_findable(&sim, &beacon, &left).await?;
        let right_presence = keep_findable(&sim, &beacon, &right).await?;
        let left_keeper = spawn_keeper(&managed_left, &right);
        let right_keeper = spawn_keeper(&managed_right, &left);
        drive_until(&sim, Duration::from_secs(120), || {
            if managed_left
                .connections
                .live(&right.fingerprint())
                .is_some()
            {
                Ok(())
            } else {
                Err("the pair did not connect over the beacon to begin with".to_owned())
            }
        })
        .await?;
        // Both records are rebuilt to remember one address that answers nothing, as a
        // restored backup that predates a working address leaves them: only the beacon can
        // say where the machines are. A completed dial would otherwise have left a working
        // address behind, and the pair would not need the beacon at all.
        let stale_for_left = sim.link().alloc_addr();
        let stale_for_right = sim.link().alloc_addr();
        sim.link().silence(stale_for_left);
        sim.link().silence(stale_for_right);
        for (machine, peer, key, stale) in [
            (
                &left,
                right.fingerprint(),
                right.identity.public_key(),
                stale_for_left,
            ),
            (
                &right,
                left.fingerprint(),
                left.identity.public_key(),
                stale_for_right,
            ),
        ] {
            machine.storage().remove_record(&peer).map_err(io_error)?;
            let store = machine
                .reopen_records()
                .map_err(|error| error.to_string())?;
            store
                .record_pairing(key, NOW)
                .map_err(|error| error.to_string())?;
            store
                .record_address(&peer, stale, NOW)
                .map_err(|error| error.to_string())?;
        }
        // The beacon goes away, and both sides lose the connection they held.
        beacon.close();
        managed_left.connections.disconnect(&right.fingerprint());
        managed_right.connections.disconnect(&left.fingerprint());
        // Neither side can reach the other and neither can reach the beacon: the state names
        // the beacon, which is the honest failure, and not a silence.
        drive_until(&sim, Duration::from_secs(900), || {
            let here = managed_left.connections.recovery(&right.fingerprint());
            let there = managed_right.connections.recovery(&left.fingerprint());
            let names_the_beacon = |state: &Recovery| {
                matches!(
                    state,
                    Recovery::Waiting {
                        last: Some(ConnectFailure::BeaconUnreachable { .. }),
                        ..
                    } | Recovery::Exhausted {
                        last: Some(ConnectFailure::BeaconUnreachable { .. }),
                        ..
                    }
                )
            };
            if names_the_beacon(&here) && names_the_beacon(&there) {
                Ok(())
            } else {
                Err(format!(
                    "with the beacon down the pair reads `{here}` here and `{there}` there"
                ))
            }
        })
        .await?;
        // The beacon comes back at the same address with the same key, and remembers
        // nothing: both machines register again by themselves.
        beacon.restart().await?;
        drive_until(&sim, 3 * RECOVERY_RECHECK, || {
            let held = beacon
                .registry()
                .lock()
                .expect("the beacon registry is not poisoned")
                .snapshot();
            let registered = |peer: &PeerId| held.iter().any(|(id, _)| *id == *peer);
            if registered(&left.fingerprint()) && registered(&right.fingerprint()) {
                Ok(())
            } else {
                Err("the restarted beacon did not hold both machines again".to_owned())
            }
        })
        .await?;
        // Nobody dials: the keepers' own re-check finds the pair.
        let mark = sim.link().trace().len();
        drive_until(&sim, RECOVERY_RECHECK + Duration::from_secs(60), || {
            let here = managed_left.connections.live(&right.fingerprint());
            let there = managed_right.connections.live(&left.fingerprint());
            if here.is_some() && there.is_some() {
                Ok(())
            } else {
                Err(format!(
                    "the pair did not come back after the beacon did: it reads `{}` here",
                    managed_left.connections.recovery(&right.fingerprint())
                ))
            }
        })
        .await?;
        // An address a record remembers answered nothing on the way back, so the beacon is
        // what brought the pair together: whichever keeper re-checked first had to find the
        // peer there.
        let after = sim.link().trace();
        let tried_what_was_remembered = |from: SocketAddr, to: SocketAddr| {
            after[mark..]
                .iter()
                .any(|event| event.from == from && event.to == to && !event.delivered())
        };
        if !tried_what_was_remembered(left.addr(), stale_for_left)
            && !tried_what_was_remembered(right.addr(), stale_for_right)
        {
            return Err(
                "the pair came back without trying the address its record remembers".to_owned(),
            );
        }
        // It is a real connection: application data crosses it.
        let here = managed_left
            .connections
            .live(&right.fingerprint())
            .ok_or("the pair lost its connection the moment it came back")?;
        let there = managed_right
            .connections
            .live(&left.fingerprint())
            .ok_or("the far side did not adopt the recovered connection")?;
        // Both keepers ran, so which half dialled is read rather than assumed: the round trip is
        // opened on that half, and the exchange ran before the manager adopted the connection.
        let left_dialled =
            managed_left.connections.started_by(&right.fingerprint()) == Some(Started::Here);
        let (client, server) = if left_dialled {
            (&here, &there)
        } else {
            (&there, &here)
        };
        within(&sim, Duration::from_secs(10), round_trip(client, server)).await??;
        drop(left_presence);
        drop(right_presence);
        left_keeper.abort();
        right_keeper.abort();
        Ok(())
    })
}

/// A peer that restarted on a new port is found again through the beacon by the other
/// machine's own re-check: the remembered address answers nothing, the beacon answers with
/// the new one, and the pair connects with nobody dialling.
///
/// What the record learns is authenticated data on both sides: the dialling side remembers
/// the address its dial completed at, and the accepting side remembers the source address
/// the connection arrived from. The list keeps the address the peer moved from behind the
/// new one, so the next dial tries the fresh address first.
pub(crate) fn pair_recovers_after_the_peer_moves() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (left, right, left_store, right_store) = paired_machines(&sim)?;
        // The right comes back on a fresh port, as a machine that restarted does, so the
        // address the left's record remembers is stale from here on.
        let stale = right.addr();
        let fresh = right.rebind_next();
        // Nothing answers on the port the peer left, as with a process that is gone.
        sim.link().silence(stale);
        let managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        // Both machines keep themselves findable, so the beacon knows where the right is
        // now.
        let left_presence = keep_findable(&sim, &beacon, &left).await?;
        let right_presence = keep_findable(&sim, &beacon, &right).await?;
        // Only the left's keeper dials: the beacon is what has to answer for the peer that
        // moved, and the right's own keeper would reach the left at the address that never
        // moved.
        let keeper = spawn_keeper(&managed_left, &right);
        drive_until(&sim, Duration::from_secs(300), || {
            let state = managed_left.connections.recovery(&right.fingerprint());
            if state == Recovery::Connected {
                Ok(())
            } else {
                Err(format!(
                    "the pair did not come back after the peer moved: it reads `{state}`"
                ))
            }
        })
        .await?;
        // The stale address was tried first and answered nothing, and the beacon was asked
        // after it.
        let trace = sim.link().trace();
        let tried_stale = trace
            .iter()
            .position(|event| event.from == left.addr() && event.to == stale && !event.delivered())
            .ok_or("the remembered address was not tried")?;
        if !trace[tried_stale..]
            .iter()
            .any(|event| event.from == left.addr() && event.to == beacon.address())
        {
            return Err("the beacon was not asked after the remembered address failed".to_owned());
        }
        let live = managed_left
            .connections
            .live(&right.fingerprint())
            .ok_or("the pair lost its connection the moment it came back")?;
        if live.remote_address() != fresh {
            return Err(format!(
                "the connection reached {} instead of the fresh {fresh}",
                live.remote_address()
            ));
        }
        // It is a real connection: application data crosses it.
        let there = managed_right
            .connections
            .live(&left.fingerprint())
            .ok_or("the far side did not adopt the connection")?;
        within(&sim, Duration::from_secs(10), round_trip(&live, &there)).await??;
        // The address the dial completed at is authenticated data, so the record holds it:
        // the peer answered there with the key this machine trusts. The address it moved from
        // stays behind it in the list, so the next dial tries the fresh one first.
        let record = left
            .reopen_records()?
            .get(&right.fingerprint())
            .ok_or("the left lost the peer's record")?;
        if record.last_address() != Some(fresh) {
            return Err(format!(
                "the dialling side did not remember the address it completed at: the record \
                 holds {:?}, not the fresh {fresh}",
                record.last_address()
            ));
        }
        if !record.addresses().contains(&stale) {
            return Err(format!(
                "the record lost the address the peer moved from: it holds {:?}",
                record.addresses()
            ));
        }
        drop(left_presence);
        drop(right_presence);
        keeper.abort();
        Ok(())
    })
}

/// A beacon that is asked to stop tells every connection it is going away, so a client learns it
/// at once: a request on the session it held answers `Unavailable` on the spot rather than after
/// its own request bound, and the machine's registration reads `Unreachable` after one failed
/// dial rather than after a refresh interval. Once the beacon returns, the registration is held
/// again within one recovery gap — the dial pacing, not the refresh a third of the lifetime away
/// and not the slow re-check an episode that was used up would wait. A dial already in flight
/// when the beacon returns can be the one that lands, so the gap is what is pinned, not which
/// dial.
pub(crate) fn a_stop_is_learned_at_once_and_rearms_after_the_return() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let mut beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let presence = keep_findable(&sim, &beacon, &machine).await?;
        // A second session on the machine's own endpoint, registered on nothing: the close the
        // beacon sends on its way down reaches it just the same.
        let session = within(&sim, BUDGET, beacon.client(&machine)?.connect())
            .await?
            .map_err(|error| error.to_string())?;
        // The orderly stop a service manager's signal produces: every connection is told the
        // beacon is going away.
        beacon.close();
        // A client that is told does not wait out its own request bound: the close is what the
        // request meets, so it comes back `Unavailable` at once rather than after
        // `BEACON_REQUEST_TIMEOUT`.
        let answered = within(
            &sim,
            Duration::from_secs(1),
            session.lookup(&machine.fingerprint()),
        )
        .await?;
        match answered {
            Err(BeaconError::Unavailable) => {}
            other => {
                return Err(format!(
                    "a request on a session whose beacon closed answered {other:?}, not the \
                     beacon being unavailable"
                ));
            }
        }
        // The close ends the registration's wait at once, so the first dial is made now; its
        // failure, one request bound later, is the one that names the beacon gone, where the
        // refresh a third of the lifetime away would have taken far longer.
        drive_until(
            &sim,
            BEACON_REQUEST_TIMEOUT + Duration::from_secs(1),
            || match presence.state() {
                Registration::Unreachable { dials: 1, .. } => Ok(()),
                state => Err(format!(
                    "the machine one dial after a beacon's close reads `{state}`, not one failed \
                     dial"
                )),
            },
        )
        .await?;
        beacon.restart().await?;
        // Within one recovery gap of the return the registration is held again.
        drive_until(&sim, RECOVERY_FIRST_GAP + Duration::from_secs(1), || {
            let held = beacon
                .registry()
                .lock()
                .expect("the beacon registry is not poisoned")
                .snapshot();
            let registered = held
                .iter()
                .any(|(id, address)| *id == machine.fingerprint() && *address == machine.addr());
            match presence.state() {
                Registration::Registered if registered => Ok(()),
                state => Err(format!(
                    "the registration did not come back within a gap of the beacon's return: \
                     the machine reads `{state}`"
                )),
            }
        })
        .await?;
        Ok(())
    })
}

/// A connection that completes, carries nothing and outlives the settle window is paced, not
/// struck: the wait after each such loss is the growing stall gap — one second, two, four, and so
/// on until the slow re-check, which it holds from the sixth loss on — the loss adds no dial to
/// the episode and never uses it up, and the pair comes back by itself once the peer keeps what it
/// is given.
///
/// The far side takes every connection and closes it a second after the window, so every loss is
/// a connection the pair never used. A peer built with a shorter idle timeout than this machine's
/// is the same loss one branch over — a timeout — and the wait is the same: this is what keeps an
/// ordinary quiet drop from becoming a dial at handshake rate.
pub(crate) fn an_empty_connection_is_paced() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (left, right, left_store, right_store) = paired_machines(&sim)?;
        // Past the settle window and not a timeout: the connection was the pair's for longer than
        // the window and still carried nothing.
        let kept = KEEPER_SETTLE + Duration::from_secs(1);
        let (closer, _accepted) = closing_peer(&sim, &right, move |_, _| kept)?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        let keeper = spawn_keeper(&managed_left, &right);
        // The wait after each loss: the first stall gap and each double after it, up to the slow
        // re-check, which is the cap it holds from then on. Each loss also leaves the episode where
        // it found it — no dial spent — which is what the count in the state says.
        let mut expected = RECOVERY_FIRST_GAP;
        let mut after = sim.clock().now();
        let mut capped: Option<Duration> = None;
        for loss in 1..=RECOVERY_DIALS + 1 {
            let (counted, wait) =
                stall_wait(&sim, &managed_left.connections, &right.fingerprint(), after).await?;
            if counted != 0 {
                return Err(format!(
                    "loss {loss} of a connection that carried nothing left the episode at \
                     {counted} dials, not at none"
                ));
            }
            match capped {
                // Past the fifth stall the gap stops doubling and waits the slow re-check.
                Some(previous) => {
                    if wait > previous + Duration::from_millis(500)
                        || wait + Duration::from_millis(500) < previous
                    {
                        return Err(format!(
                            "loss {loss} of a connection that carried nothing waited {wait:?}, not \
                             the capped {previous:?}"
                        ));
                    }
                }
                None if loss < RECOVERY_DIALS => {
                    if wait > expected || wait + Duration::from_millis(500) < expected {
                        return Err(format!(
                            "loss {loss} of a connection that carried nothing waited {wait:?}, not \
                             the {expected:?} stall gap"
                        ));
                    }
                }
                None => {
                    // The sixth stall is past the last doubling: the wait is the slow re-check,
                    // less this machine's spread of at most five seconds and the keeper round that
                    // noticed the close. A gap that kept doubling would be 32 s here, and one that
                    // waited past the re-check would show it too, so either is caught.
                    if wait > RECOVERY_RECHECK || wait + Duration::from_secs(6) < RECOVERY_RECHECK {
                        return Err(format!(
                            "loss {loss} of a connection that carried nothing waited {wait:?}, not \
                             the slow re-check the gap is capped at"
                        ));
                    }
                    capped = Some(wait);
                }
            }
            after = sim.clock().now() + wait;
            expected = expected.saturating_mul(2);
        }
        // Never used up: a stall is not a dial of the episode, so the cap is never reached and the
        // keeper keeps dialling at the stall's pace.
        if let Recovery::Exhausted { dials, .. } =
            managed_left.connections.recovery(&right.fingerprint())
        {
            return Err(format!(
                "connections that carried nothing used the episode up after {dials} dials"
            ));
        }
        // The sentence is the pair's, not a refusal: the connection had a path and the pair was
        // not refused, so nothing may say "no direct path".
        if let Recovery::Waiting {
            last: Some(failure),
            ..
        } = managed_left.connections.recovery(&right.fingerprint())
        {
            let sentence = failure.to_string();
            for needed in ["ended before the pair used it", "not refused"] {
                if !sentence.contains(needed) {
                    return Err(format!(
                        "a quiet connection says {sentence:?}, without {needed:?}"
                    ));
                }
            }
            if sentence.contains("no direct path") {
                return Err(format!(
                    "a pair that had a path is described as having none: {sentence:?}"
                ));
            }
        } else {
            return Err("the pair does not read as waiting after a quiet connection".to_owned());
        }
        if keeper.is_finished() {
            let end = keeper.await.map_err(|error| error.to_string())?;
            return Err(format!("the keeper stopped on a quiet peer: {end}"));
        }
        // The peer stops closing and keeps what it is given: the pair comes back by itself, with
        // nobody dialling and no keeper restarted.
        closer.abort();
        let _managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        within(&sim, Duration::from_secs(120), async {
            loop {
                if managed_left
                    .connections
                    .live(&right.fingerprint())
                    .is_some()
                {
                    return Ok::<(), String>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        keeper.abort();
        Ok(())
    })
}

/// A network change never gives an episode's count back: a used-up episode whose re-check dial is
/// in flight is left used up with its count and its slow re-check, and only a pair with nothing in
/// flight starts over.
///
/// The re-check is one dial of a used-up episode and not a fresh one, so news that this machine's
/// own address moved must not give the episode's count back: a peer that keeps dropping a
/// connection would otherwise be dialled at handshake rate every time the product reported a new
/// network. A dial that was already running when the news arrived is left as it was for the same
/// reason — its outcome is still coming, and it belongs to the episode that is used up, so the
/// slow re-check that dial began is kept too. What the news does reach is a pair with nothing in
/// flight: a used-up episode starts over with no count and no reason behind it, and a mid-episode
/// wait goes back to its first dial.
pub(crate) fn a_network_change_does_not_refund_a_used_up_episode() -> Result<(), String> {
    block_on(async {
        // The news arrives while the used-up episode's re-check is in flight: the episode stays
        // used up, with its count and the slow re-check its dial began.
        {
            let sim = Sim::new().map_err(io_error)?;
            let beacon = TestBeacon::start(&sim).map_err(io_error)?;
            let (left, right, left_store, _) = paired_machines(&sim)?;
            // The far side is paired and not running, so every dial reaches nothing and the
            // episode is used up the ordinary way.
            let managed = Managed::start(&sim, &beacon, &left, &left_store)?;
            let keeper = spawn_keeper(&managed, &right);
            let Recovery::Exhausted { dials, until, .. } =
                wait_exhausted(&sim, &managed.connections, &right.fingerprint()).await?
            else {
                return Err("the pair never used up its episode".to_owned());
            };
            keeper.abort();
            // Past the slow re-check, so the product's next ask dials at once and the dial is the
            // one in flight when the news arrives.
            let wait = until.saturating_duration_since(sim.clock().now());
            let mut waited = Duration::ZERO;
            while waited < wait + Duration::from_secs(1) {
                sim.clock().advance(Duration::from_secs(1)).await;
                tokio::task::yield_now().await;
                waited += Duration::from_secs(1);
            }
            let connections = Arc::clone(&managed.connections);
            let endpoint = managed.endpoint.clone();
            let peer = right.fingerprint();
            let dial = tokio::spawn(async move { connections.ensure(&endpoint, &peer).await });
            let mut spent = Duration::ZERO;
            loop {
                if matches!(
                    managed.connections.recovery(&right.fingerprint()),
                    Recovery::Dialling { .. }
                ) {
                    break;
                }
                if spent > Duration::from_secs(120) {
                    return Err(format!(
                        "the re-check dial never began: the pair reads `{}`",
                        managed.connections.recovery(&right.fingerprint())
                    ));
                }
                sim.clock().advance(Duration::from_millis(50)).await;
                tokio::task::yield_now().await;
                spent += Duration::from_millis(50);
            }
            managed.connections.network_changed();
            // The dial is dropped as a service that stops is: nobody judges it.
            dial.abort();
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            let state = managed.connections.recovery(&right.fingerprint());
            let Recovery::Exhausted {
                dials: after,
                until: recheck,
                ..
            } = &state
            else {
                return Err(format!(
                    "a network change refunded a used-up episode whose re-check dial was in \
                     flight: it reads `{state}`"
                ));
            };
            if *after != dials {
                return Err(format!(
                    "a network change moved a used-up episode's count from {dials} to {after}"
                ));
            }
            // The moment the dial began is still the pair's: the news did not replace it with the
            // dial's own outcome, and nothing made it due at once.
            let kept = recheck.saturating_duration_since(sim.clock().now());
            if kept < RECOVERY_RECHECK / 2 {
                return Err(format!(
                    "a network change left a used-up episode whose re-check dial was in flight \
                     waiting {kept:?}, not the slow re-check that dial began"
                ));
            }
        }
        // The news arrives at a used-up episode with nothing in flight: a fresh episode starts at
        // once, remembering nothing.
        {
            let sim = Sim::new().map_err(io_error)?;
            let beacon = TestBeacon::start(&sim).map_err(io_error)?;
            let (left, right, left_store, _) = paired_machines(&sim)?;
            let managed = Managed::start(&sim, &beacon, &left, &left_store)?;
            let keeper = spawn_keeper(&managed, &right);
            wait_exhausted(&sim, &managed.connections, &right.fingerprint()).await?;
            // A keeper waiting out the slow re-check has no dial in flight, and `recovery` would
            // answer `Dialling` if one were.
            keeper.abort();
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            let state = managed.connections.recovery(&right.fingerprint());
            if !matches!(state, Recovery::Exhausted { .. }) {
                return Err(format!(
                    "a pair with no dial in flight reads `{state}`, not a used-up episode"
                ));
            }
            managed.connections.network_changed();
            let now = sim.clock().now();
            match managed.connections.recovery(&right.fingerprint()) {
                Recovery::Waiting {
                    dial: 0,
                    last: None,
                    until,
                } if until <= now => {}
                other => {
                    return Err(format!(
                        "a network change left a used-up episode with no dial in flight reading \
                         `{other}`, not a fresh episode due at once"
                    ));
                }
            }
        }
        // The news arrives mid-episode with nothing in flight: the wait goes back to the first
        // dial, and the count it had is not kept.
        {
            let sim = Sim::new().map_err(io_error)?;
            let beacon = TestBeacon::start(&sim).map_err(io_error)?;
            let (left, right, left_store, _) = paired_machines(&sim)?;
            let managed = Managed::start(&sim, &beacon, &left, &left_store)?;
            let keeper = spawn_keeper(&managed, &right);
            // Two dials of the episode reached nothing: the pair is waiting out the second gap,
            // and `recovery` would answer `Dialling` if a dial were in flight.
            wait_count(&sim, &managed.connections, &right.fingerprint(), 2).await?;
            keeper.abort();
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            let state = managed.connections.recovery(&right.fingerprint());
            let Recovery::Waiting { dial: counted, .. } = &state else {
                return Err(format!(
                    "a pair mid-episode reads `{state}`, not a wait with no dial in flight"
                ));
            };
            managed.connections.network_changed();
            let now = sim.clock().now();
            match managed.connections.recovery(&right.fingerprint()) {
                Recovery::Waiting { dial: 0, until, .. } if until <= now => {}
                other => {
                    return Err(format!(
                        "a network change left a pair that had dialled {counted} times reading \
                         `{other}`, not a fresh episode due at once"
                    ));
                }
            }
        }
        Ok(())
    })
}

/// Wait until the pair is waiting with exactly `dial` dials behind it, answering the moment its
/// next dial is due.
async fn wait_count(
    sim: &Sim,
    connections: &Connections,
    peer: &PeerId,
    dial: u32,
) -> Result<Instant, String> {
    let mut spent = Duration::ZERO;
    loop {
        let state = connections.recovery(peer);
        if let Recovery::Waiting {
            dial: counted,
            until,
            ..
        } = state
            && counted == dial
        {
            return Ok(until);
        }
        if spent > Duration::from_secs(600) {
            return Err(format!(
                "the pair never reached {dial} dials: it reads `{}` after {spent:?}",
                connections.recovery(peer)
            ));
        }
        sim.clock().advance(Duration::from_millis(200)).await;
        tokio::task::yield_now().await;
        spent += Duration::from_millis(200);
    }
}

/// The wait the pair names after the next connection that carried nothing, and the episode's count
/// at that moment, read as soon as the stall is written.
///
/// Successive stalls are told apart by their `until` and not by the count: a stall never spends a
/// dial, so the count is the same after every one of them. The state shows a stall for the length
/// of the gap that follows it, so the first sample after the loss is within one step of the gap.
async fn stall_wait(
    sim: &Sim,
    connections: &Connections,
    peer: &PeerId,
    after: Instant,
) -> Result<(u32, Duration), String> {
    let mut spent = Duration::ZERO;
    loop {
        if let Recovery::Waiting {
            dial: counted,
            until,
            last: Some(ConnectFailure::Ended { .. }),
        } = connections.recovery(peer)
            && until > after
        {
            return Ok((counted, until.saturating_duration_since(sim.clock().now())));
        }
        if spent > Duration::from_secs(120) {
            return Err(format!(
                "no stall after {after:?} within {spent:?}: the pair reads `{}`",
                connections.recovery(peer)
            ));
        }
        sim.clock().advance(Duration::from_millis(100)).await;
        tokio::task::yield_now().await;
        spent += Duration::from_millis(100);
    }
}

/// A pair nothing has asked about for longer than the stated period loses its bookkeeping — the
/// dead connection it last adopted and the state of its recovery, a stop included — so a manager
/// that is used stays bounded, and a peer that comes back is a peer that was gone: its next
/// episode is a fresh one.
///
/// A pair with a keeper running keeps its entry, and so does a pair the case is reading: asking
/// about a pair is what keeps it. The walk that releases the pair is the keeper's own round:
/// the peer runner a product runs for every pair owns that keeper, and nothing else the product
/// calls is needed for the bound.
pub(crate) fn a_pair_nothing_asks_about_is_released() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (left, right, left_store, _) = paired_machines(&sim)?;
        // The peer takes every connection and drops it inside the window: each dial is a strike,
        // so the pair has an episode and a dead connection on file.
        let (closer, _accepted) = closing_peer(&sim, &right, |_, _| Duration::from_secs(1))?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        let keeper = spawn_keeper(&managed_left, &right);
        let dials = counted_dial(&sim, &managed_left.connections, &right.fingerprint()).await?;
        if dials != 1 {
            return Err(format!(
                "the dial that met a connection which carried nothing is numbered {dials}, not 1"
            ));
        }
        // A keeper running for the pair keeps its entry: the period passes and the pair is still
        // watched, with its episode where the keeper left it.
        sim.clock().advance(RECOVERY_FORGET).await;
        tokio::task::yield_now().await;
        if !managed_left.connections.watched(&right.fingerprint()) {
            return Err("a keeper running for the pair lost its entry".to_owned());
        }
        if matches!(
            managed_left.connections.recovery(&right.fingerprint()),
            Recovery::Unwatched
        ) {
            return Err("a pair a keeper watches was released".to_owned());
        }
        // The keeper goes and the peer stops answering: nothing asks about the pair again.
        keeper.abort();
        if keeper.await.is_ok() {
            return Err("the keeper ran to its answer instead of being dropped".to_owned());
        }
        closer.abort();
        sim.clock().advance(Duration::from_secs(1)).await;
        sim.clock().settle().await;
        sim.clock().advance(RECOVERY_FORGET).await;
        // The next ask walks the maps and releases it: the dead connection and the episode are
        // gone. The ask is about another peer, because a pair that is being asked about is one the
        // walk keeps. It is a keeper round, and the peer runner a product runs for every pair
        // owns it: a product that runs nothing else is still bounded. The walk is
        // rate-limited to one per `TRUST_POLL`, and this read happens at the instant the keeper's
        // own walk ran, so the read cannot perform one and what it answers is what the keeper left.
        let bystander = sim.machine().map_err(io_error)?;
        let cause = managed_left
            .connections
            .keep_connected(&managed_left.endpoint, &bystander.fingerprint())
            .await;
        if !matches!(cause, StopCause::NotTrusted(NotTrustedCause::NoRecord)) {
            return Err(format!(
                "a keeper for an unpaired peer answered `{cause}`, not the record's refusal"
            ));
        }
        if managed_left.connections.recovery(&right.fingerprint()) != Recovery::Unwatched {
            return Err(format!(
                "a pair nothing asked about for {RECOVERY_FORGET:?} reads `{}`, not `Unwatched`",
                managed_left.connections.recovery(&right.fingerprint())
            ));
        }
        if managed_left
            .connections
            .live(&right.fingerprint())
            .is_some()
        {
            return Err("the dead connection of a released pair is still reported".to_owned());
        }
        // A peer that comes back starts a fresh episode: the next dial is the first of one, not
        // the next of the run that was released.
        let (state, _) = within(
            &sim,
            Duration::from_secs(120),
            managed_left
                .connections
                .ensure(&managed_left.endpoint, &right.fingerprint()),
        )
        .await?;
        match state {
            // The fresh episode's first dial may still be in flight, or it may have completed and
            // left the pair waiting. Either way it is dial 1, and its last refusal is the fresh
            // one — the tunnel's or the direct path's — not the released run's.
            Recovery::Dialling { dial: 1, .. } => {}
            Recovery::Waiting {
                dial: 1,
                last:
                    Some(ConnectFailure::TunnelRefused { .. } | ConnectFailure::NoDirectPath { .. }),
                ..
            } => {}
            other => {
                return Err(format!(
                    "the dial after a release is `{other}`, not the first of a fresh episode"
                ));
            }
        }
        // A stop is released too, and answered again from the record when a product asks: a
        // decision nobody has asked about for the period is one the next ask re-derives.
        let unpaired = sim.machine().map_err(io_error)?;
        let stopped = |state: &Recovery| matches!(state, Recovery::Stopped { .. });
        let (state, _) = within(
            &sim,
            Duration::from_secs(120),
            managed_left
                .connections
                .ensure(&managed_left.endpoint, &unpaired.fingerprint()),
        )
        .await?;
        if !stopped(&state) {
            return Err(format!("an unpaired peer is `{state}`, not a stop"));
        }
        sim.clock().advance(RECOVERY_FORGET * 2).await;
        // The walk that releases it is another pair's ask: a pair being asked about is kept.
        let _ = managed_left.connections.recovery(&right.fingerprint());
        if managed_left.connections.recovery(&unpaired.fingerprint()) != Recovery::Unwatched {
            return Err(format!(
                "a stop nothing asked about for {RECOVERY_FORGET:?} reads `{}`, not `Unwatched`",
                managed_left.connections.recovery(&unpaired.fingerprint())
            ));
        }
        let (state, _) = within(
            &sim,
            Duration::from_secs(120),
            managed_left
                .connections
                .ensure(&managed_left.endpoint, &unpaired.fingerprint()),
        )
        .await?;
        if !stopped(&state) {
            return Err(format!(
                "the ask after a released stop is `{state}`, not the stop the record says"
            ));
        }
        Ok(())
    })
}
