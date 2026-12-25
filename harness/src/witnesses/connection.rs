//! Connection cases: the manager's two sources, the failures, the address rule, the tie-break,
//! the keeper's stops and the restart that keeps only the root.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use mahbot_peers::identity::{Fingerprint, PeerId};
use mahbot_peers::internals::beacon::{
    BEACON_REQUEST_TIMEOUT, Beacon, BeaconError, Request, handle_of, handles_for,
};
use mahbot_peers::internals::peer::actions;
use mahbot_peers::internals::peer::connect::{exchanging, reach};
use mahbot_peers::internals::peer::{
    ActionError, ActionId, ConnectFailure, Connections, HANDSHAKE_BURST, HANDSHAKE_SOURCE_BURST,
    KEEPER_SETTLE, MAX_EXCHANGE_BYTES, Moment, NoFloor, NotTrustedCause, PROTOCOL_VERSION,
    PersonName, Presence, REACH_BUDGET, RECOVERY_DIALS, RECOVERY_FIRST_GAP, RECOVERY_FORGET,
    RECOVERY_RECHECK, RecordStore, Recovery, Refusal, Registration, Rights, Started, StopCause,
    TRUST_POLL, TunnelReason, VANISH_BOUND, coordination_payload, handshake_rate, rearmed_at,
};

use crate::beacon::TestBeacon;
use crate::clock::block_on;
use crate::machine::Machine;
use crate::pairing::{LEFT_ASSISTANT, RIGHT_ASSISTANT, binding};
use crate::runner::Runner;
use crate::sim::{Sim, poll_until, within};

use super::messages::raw_peer;
use super::peer::NOW;
use super::rights::{label, person};
use super::support::{
    BUDGET, StrErr, carries, counted_dial, exchange_frame, io_error, keep_findable, moment_now,
    pair, pair_both, pair_without_address, record_pair, round_trip, send_via_beacon, snapshot,
    spawn_keeper, world,
};

/// The accept loop is the case's own task: the library returns the future and the caller keeps
/// the handle, so a case can stop it.
pub(super) struct Managed {
    pub(super) connections: Arc<Connections>,
    pub(super) endpoint: quinn::Endpoint,
    accept: tokio::task::JoinHandle<()>,
}

impl Managed {
    /// Dial the peer under a time bound, reporting a failed dial as its message.
    pub(super) async fn dial(
        &self,
        sim: &Sim,
        peer: &Fingerprint,
        budget: Duration,
    ) -> Result<quinn::Connection, String> {
        within(
            sim,
            budget,
            crate::connect::dial(sim.clock(), &self.connections, &self.endpoint, peer),
        )
        .await?
        .str_err()
    }

    /// Close the pair's live connection, or report that there was none to close.
    pub(super) fn disconnect(&self, peer: &PeerId) -> Result<(), String> {
        if self.connections.disconnect(peer) {
            Ok(())
        } else {
            Err("the pair had no live connection to close".to_owned())
        }
    }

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

    /// A manager given a presence has a beacon with it, so a direct-only manager is given neither.
    pub(super) fn start_without_beacon(
        sim: &Sim,
        machine: &Machine,
        store: &RecordStore,
    ) -> Result<Self, String> {
        Self::build(
            sim.clock().runtime(),
            crate::messages::manager_moment(sim),
            None,
            None,
            machine,
            store,
        )
    }

    pub(super) fn start_with_presence(
        sim: &Sim,
        machine: &Machine,
        store: &RecordStore,
        presence: Arc<Presence>,
    ) -> Result<Self, String> {
        Self::build(
            sim.clock().runtime(),
            crate::messages::manager_moment(sim),
            None,
            Some(presence),
            machine,
            store,
        )
    }

    /// A runtime that drops the tasks spawned through it is what makes the manager's own reader
    /// unable to run.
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
            None,
            machine,
            store,
        )
    }

    fn build(
        runtime: Arc<dyn quinn::Runtime>,
        moment: Arc<dyn Moment>,
        beacon: Option<Beacon>,
        presence: Option<Arc<Presence>>,
        machine: &Machine,
        store: &RecordStore,
    ) -> Result<Self, String> {
        let endpoint = machine.endpoint().str_err()?;
        let connections = Connections::new(
            &machine.identity,
            store.clone(),
            moment,
            beacon,
            runtime,
            &machine.transport,
        )
        .str_err()?;
        let connections = match presence {
            Some(presence) => connections.with_presence(presence),
            None => connections,
        };
        let connections = Arc::new(connections);
        mahbot_peers::internals::peer::connect::attach_rights(
            &connections,
            Arc::new(mahbot_peers::internals::peer::rights::new(
                store.clone(),
                machine.audit()?,
                crate::messages::layer_moment(machine.clock.clone()),
            )),
        );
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

fn paired_machines(sim: &Sim) -> Result<(Machine, Machine, RecordStore, RecordStore), String> {
    let left = sim.machine().map_err(io_error)?;
    let right = sim.machine().map_err(io_error)?;
    let left_store = pair_records(&left, &right)?;
    let right_store = right.records();
    Ok((left, right, left_store, right_store))
}

pub(crate) fn pairing_then_direct_connection() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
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
        sim.clock().advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        let connection = managed_left
            .dial(&sim, &right.fingerprint(), Duration::from_secs(60))
            .await?;
        if connection.remote_address() != right.addr() {
            return Err(format!(
                "the connection reached {} instead of {}",
                connection.remote_address(),
                right.addr()
            ));
        }
        sim.clock().advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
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
        let (sim, beacon) = world()?;
        let (left, right, left_store, right_store) = paired_machines(&sim)?;
        let wrong = sim.link().alloc_addr();
        right_store
            .record_address(&left.fingerprint(), wrong, NOW)
            .str_err()?;
        // Another paired machine answering at a remembered address of the peer proves the wrong
        // key: the dial still reaches the peer, and `reach` answers the live pair rather than the
        // wrong-key address.
        let other = sim.machine().map_err(io_error)?;
        let other_store = other.records();
        record_pair(&left_store, &other)?;
        record_pair(&other_store, &left)?;
        left_store
            .record_address(&right.fingerprint(), other.addr(), NOW)
            .str_err()?;
        let _managed_other = Managed::start(&sim, &beacon, &other, &other_store)?;
        let _managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        let mark = sim.link().trace().len();
        let connection = within(
            &sim,
            Duration::from_secs(60),
            reach(
                &managed_left.connections,
                &managed_left.endpoint,
                &right.fingerprint(),
                sim.clock().now() + REACH_BUDGET,
            ),
        )
        .await?
        .map_err(|refusal| format!("reach on a live pair answered {refusal:?}"))?
        .connection()
        .clone();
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
        if !trace[mark..]
            .iter()
            .any(|event| event.from == left.addr() && event.to == other.addr())
        {
            return Err("the wrong-key address was never dialled".to_owned());
        }
        let record = left_store
            .reread(&right.fingerprint())
            .str_err()?
            .ok_or("the pair's record vanished")?;
        if record.addresses().contains(&other.addr()) || !record.disproved().contains(&other.addr())
        {
            return Err("the wrong-key address was not forgotten".to_owned());
        }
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
        let (sim, beacon) = world()?;
        let (left, mut right, left_store, _right_store) = paired_machines(&sim)?;
        let stale = right.addr();
        right.restart().await?;
        let fresh = right.addr();
        let right_store = right.records();
        let _managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        let _right_presence = keep_findable(&sim, &beacon, &right).await?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        let mark = sim.link().trace().len();
        let connection = managed_left
            .dial(&sim, &right.fingerprint(), Duration::from_secs(120))
            .await?;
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
        if left_store
            .get(&right.fingerprint())
            .and_then(|record| record.last_address())
            != Some(fresh)
        {
            return Err("the address a completed dial reached was not remembered".to_owned());
        }
        let again = managed_left
            .dial(&sim, &right.fingerprint(), Duration::from_secs(120))
            .await?;
        if again.remote_address() != fresh {
            return Err(format!(
                "the second dial reached {} instead of the remembered {fresh}",
                again.remote_address()
            ));
        }
        Ok(())
    })
}

pub(crate) fn reconnect_stops_after_both_fail() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let left = sim.machine().map_err(io_error)?;
        let left_store = left.records();
        let peer = sim.machine().map_err(io_error)?;
        let silent = sim.link().attach_next();
        let silent_addr = silent.addr();
        record_pair(&left_store, &peer)?;
        left_store
            .record_address(&peer.fingerprint(), silent_addr, NOW)
            .str_err()?;
        let managed = Managed::start(&sim, &beacon, &left, &left_store)?;
        let failure = within(
            &sim,
            Duration::from_secs(120),
            crate::connect::dial(
                sim.clock(),
                &managed.connections,
                &managed.endpoint,
                &peer.fingerprint(),
            ),
        )
        .await?;
        match failure {
            Err(ConnectFailure::TunnelRefused {
                reason: TunnelReason::NotAsked,
                ..
            }) => {}
            other => return Err(format!("the failure reads {other:?}")),
        }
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
        let (sim, beacon) = world()?;
        let (left, right, left_store, right_store) = paired_machines(&sim)?;
        let managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        let left_fingerprint = left.fingerprint();
        let right_fingerprint = right.fingerprint();
        let (left_out, right_out) = within(&sim, Duration::from_secs(120), async {
            tokio::join!(
                crate::connect::dial(
                    sim.clock(),
                    &managed_left.connections,
                    &managed_left.endpoint,
                    &right_fingerprint
                ),
                crate::connect::dial(
                    sim.clock(),
                    &managed_right.connections,
                    &managed_right.endpoint,
                    &left_fingerprint
                ),
            )
        })
        .await?;
        left_out.str_err()?;
        right_out.str_err()?;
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
        let (left_started, right_started) = poll_until(&sim, Duration::from_secs(60), || {
            Ok(managed_left
                .connections
                .started_by(&right.fingerprint())
                .zip(managed_right.connections.started_by(&left.fingerprint())))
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
        if left_live.remote_address() != right.addr() || right_live.remote_address() != left.addr()
        {
            return Err("a keeper is not a direct path to the peer".to_owned());
        }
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
        let managed_right = Managed::start_without_beacon(&sim, &right, &right_store)?;
        let managed_left = Managed::start_without_beacon(&sim, &left, &left_store)?;
        let right_fingerprint = right.fingerprint();
        let (first, second) = within(&sim, Duration::from_secs(120), async {
            tokio::join!(
                crate::connect::dial(
                    sim.clock(),
                    &managed_left.connections,
                    &managed_left.endpoint,
                    &right_fingerprint
                ),
                crate::connect::dial(
                    sim.clock(),
                    &managed_left.connections,
                    &managed_left.endpoint,
                    &right_fingerprint
                ),
            )
        })
        .await?;
        if first.is_err() || second.is_err() {
            poll_until(&sim, Duration::from_secs(60), || {
                let both = managed_left
                    .connections
                    .live(&right.fingerprint())
                    .is_some()
                    && managed_right
                        .connections
                        .live(&left.fingerprint())
                        .is_some();
                Ok(both.then_some(()))
            })
            .await?;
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
        within(
            &sim,
            Duration::from_secs(5),
            round_trip(&left_live, &right_live),
        )
        .await??;
        Ok(())
    })
}

pub(crate) fn tie_break_closes_the_dropped_connection() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let (first, second, first_store, second_store) = paired_machines(&sim)?;
        let (small, large, small_store, large_store) = if first.fingerprint() < second.fingerprint()
        {
            (first, second, first_store, second_store)
        } else {
            (second, first, second_store, first_store)
        };
        let managed_small = Managed::start(&sim, &beacon, &small, &small_store)?;
        let managed_large = Managed::start(&sim, &beacon, &large, &large_store)?;
        let kept = managed_small
            .dial(&sim, &large.fingerprint(), Duration::from_secs(60))
            .await?;
        let connecting = managed_large
            .endpoint
            .connect(small.addr(), mahbot_peers::internals::net::SERVER_NAME)
            .str_err()?;
        let dropped = within(&sim, Duration::from_secs(60), connecting)
            .await?
            .str_err()?;
        let (mut send, mut recv) = dropped.open_bi().await.str_err()?;
        send.write_all(&exchange_frame(
            mahbot_peers::internals::peer::PROTOCOL_VERSION,
        ))
        .await
        .str_err()?;
        send.finish().str_err()?;
        let _ = recv.read_to_end(MAX_EXCHANGE_BYTES).await;
        let end = within(&sim, Duration::from_secs(10), dropped.closed())
            .await
            .map_err(|_| "the dropped dial stayed open".to_owned())?;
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

pub(crate) fn tie_break_drop_records_no_address() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let (left, right, left_store, right_store) = paired_machines(&sim)?;
        let managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        let (small, large, small_managed, large_managed, large_store) =
            if left.fingerprint() < right.fingerprint() {
                (&left, &right, &managed_left, &managed_right, &right_store)
            } else {
                (&right, &left, &managed_right, &managed_left, &left_store)
            };
        small_managed
            .dial(&sim, &large.fingerprint(), Duration::from_secs(60))
            .await?;
        let sentinel = SocketAddr::from(([10, 9, 9, 9], 1));
        large_store
            .record_address(&small.fingerprint(), sentinel, NOW)
            .str_err()?;
        large_managed
            .dial(&sim, &small.fingerprint(), Duration::from_secs(60))
            .await?;
        sim.clock().advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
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
        record_pair(&store, &peer)?;
        store
            .record_address(&peer.fingerprint(), peer.addr(), NOW)
            .str_err()?;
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
        let (sim, beacon) = world()?;
        let (left, mut right, left_store, managed_left, (_left_presence, right_presence)) =
            paired_by_ceremony(&sim, &beacon).await?;
        drop(right_presence);
        right.restart().await?;
        let right_store = right.records();
        let _managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        let _right_presence = keep_findable(&sim, &beacon, &right).await?;
        sim.clock().advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        let second = managed_left
            .dial(&sim, &right.fingerprint(), Duration::from_secs(120))
            .await?;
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

pub(crate) fn pairing_restart_then_keeper_reconnects() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let (left, mut right, left_store, managed_left, (_left_presence, right_presence)) =
            paired_by_ceremony(&sim, &beacon).await?;
        drop(right_presence);
        let right_store = right.records();
        let managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        let right_presence = keep_findable(&sim, &beacon, &right).await?;
        let first = managed_left
            .dial(&sim, &right.fingerprint(), Duration::from_secs(120))
            .await?;
        let learned = right_store
            .get(&left.fingerprint())
            .and_then(|record| record.last_address());
        if learned != Some(left.addr()) {
            return Err(format!(
                "the right learned {learned:?} instead of {}",
                left.addr()
            ));
        }
        drop(first);
        drop(right_presence);
        drop(managed_right);
        right.restart().await?;
        let right_store = right.records();
        let managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        let _right_presence = keep_findable(&sim, &beacon, &right).await?;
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
            let end = keeper.await.str_err()?;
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
        let endpoint = left.endpoint().str_err()?;
        let manager = Connections::new(
            &left.identity,
            left_store.clone(),
            crate::messages::manager_moment(&sim),
            None,
            sim.clock().runtime(),
            &left.transport,
        )
        .str_err()?;
        match within(
            &sim,
            Duration::from_secs(60),
            crate::connect::dial(sim.clock(), &manager, &endpoint, &right.fingerprint()),
        )
        .await?
        {
            Err(ConnectFailure::NotTrusted {
                cause: NotTrustedCause::Unreadable { detail, .. },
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

pub(super) async fn wait_connected(
    sim: &Sim,
    connections: &Connections,
    peer: &PeerId,
    different_from: Option<usize>,
) -> Result<quinn::Connection, String> {
    poll_until(sim, Duration::from_secs(60), || {
        Ok(connections
            .live(peer)
            .filter(|connection| Some(connection.stable_id()) != different_from))
    })
    .await
    .map_err(|_| "no live connection within the budget".to_owned())
}

/// The bound answers an unmeasured reading until the manager's reader has made its first pass.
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

pub(crate) fn quiet_pair_stays_connected() -> Result<(), String> {
    if mahbot_peers::internals::net::Transport::default()
        .keep_alive()
        .is_none()
    {
        return Err("the default transport has no keep-alive".to_owned());
    }
    block_on(async {
        let (sim, beacon) = world()?;
        let (left, right, left_store, right_store) = paired_machines(&sim)?;
        let managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        managed_left
            .dial(&sim, &right.fingerprint(), Duration::from_secs(30))
            .await?;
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

pub(crate) fn a_quiet_pair_outlives_the_vanish_bound() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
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

pub(crate) fn keeper_reconnects_without_a_caller() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let (left, right, left_store, right_store) = paired_machines(&sim)?;
        let managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        let keeper = spawn_keeper(&managed_left, &right);
        let first =
            wait_connected(&sim, &managed_left.connections, &right.fingerprint(), None).await?;
        let there = managed_right
            .connections
            .live(&left.fingerprint())
            .ok_or("the far side holds no connection")?;
        there.close(0u32.into(), b"the link failed");
        let second = wait_connected(
            &sim,
            &managed_left.connections,
            &right.fingerprint(),
            Some(first.stable_id()),
        )
        .await?;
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

pub(crate) fn keeper_bounds_a_peer_that_keeps_closing() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let (left, right, left_store, right_store) = paired_machines(&sim)?;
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
        // A sentence a product may show states a condition and never a schedule: a reason to dial
        // can move the moment.
        if words.contains("next") || words.contains("re-check") {
            return Err(format!(
                "a used-up episode predicts its next dial: `{words}`"
            ));
        }
        if keeper.is_finished() {
            return Err("the keeper stopped after a peer that keeps closing".to_owned());
        }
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

fn exhausted_wait(sim: &Sim, state: &Recovery) -> Result<Duration, String> {
    let Recovery::Exhausted { until, .. } = state else {
        return Err(format!("the pair reads `{state}`, not an episode used up"));
    };
    Ok(until.saturating_duration_since(sim.clock().now()))
}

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

/// A used-up episode waits no longer than `RECOVERY_RECHECK`; the same machine names the same
/// wait twice, and two machines spread it.
pub(crate) fn a_recheck_is_spread_by_the_machine() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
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
        // Two keys land within one `SAMPLE` of each other about once in thirteen runs, so a
        // near-collision draws a fresh machine.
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

pub(crate) fn keeper_retries_a_failed_dial() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (left, right, left_store, right_store) = paired_machines(&sim)?;
        let managed_left = Managed::start_without_beacon(&sim, &left, &left_store)?;
        let keeper = spawn_keeper(&managed_left, &right);
        let (dial, failure) = poll_until(&sim, Duration::from_secs(600), || {
            Ok(
                match managed_left.connections.recovery(&right.fingerprint()) {
                    Recovery::Waiting {
                        last: Some(failure),
                        dial,
                        ..
                    } => Some((dial, failure)),
                    _ => None,
                },
            )
        })
        .await?;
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
        // A product request on a used-up pair leaves the episode used up with its count; the floor
        // it cannot cross is witnessed in `keeper_redials_a_used_connection`.
        managed_left.connections.wake(&right.fingerprint());
        match managed_left.connections.recovery(&right.fingerprint()) {
            Recovery::Exhausted { dials, .. } => {
                if dials != RECOVERY_DIALS {
                    return Err(format!(
                        "a product request moved a used-up episode's count from {RECOVERY_DIALS} \
                         to {dials}"
                    ));
                }
            }
            other => {
                return Err(format!(
                    "a product request on a used-up episode left it reading `{other}`, not still \
                     used up"
                ));
            }
        }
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
        let Recovery::Exhausted { until: wait, .. } =
            managed_left.connections.recovery(&right.fingerprint())
        else {
            return Err("the pair left its used-up episode before the caller asked".to_owned());
        };
        let (state, failure) = within(
            &sim,
            Duration::from_secs(30),
            managed_left
                .connections
                .ensure(&managed_left.endpoint, &right.fingerprint()),
        )
        .await?;
        let Recovery::Exhausted { until, .. } = state else {
            return Err(format!(
                "a caller's ask moved the pair out of its used-up episode: it reads `{state}`"
            ));
        };
        if until != wait {
            return Err(format!(
                "a caller's ask moved the keeper's next one from {wait:?} to {until:?}"
            ));
        }
        if failure.is_some() {
            return Err(format!(
                "a caller's ask on a used-up episode named `{failure:?}`, not nothing"
            ));
        }
        // A request waiting through the used-up episode's pause wakes when the peer connects,
        // without the clock reaching that pause.
        let peer = right.fingerprint();
        let pause = wait.saturating_duration_since(sim.clock().now());
        sim.clock().advance(pause).await;
        for _ in 0..32 {
            tokio::task::yield_now().await;
        }
        let mut started = Duration::ZERO;
        while !matches!(
            managed_left.connections.recovery(&peer),
            Recovery::Dialling { .. }
        ) {
            if started >= Duration::from_secs(5) {
                return Err(format!(
                    "the keeper never started its re-check dial: the pair reads `{}`",
                    managed_left.connections.recovery(&peer)
                ));
            }
            sim.clock().advance(Duration::from_millis(100)).await;
            tokio::task::yield_now().await;
            started += Duration::from_millis(100);
        }
        let connections = Arc::clone(&managed_left.connections);
        let endpoint = managed_left.endpoint.clone();
        let deadline = sim.clock().now() + REACH_BUDGET;
        let asking =
            tokio::spawn(async move { reach(&connections, &endpoint, &peer, deadline).await });
        wait_exhausted(&sim, &managed_left.connections, &peer).await?;
        sim.clock().advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        let Recovery::Exhausted { until: paused, .. } = managed_left.connections.recovery(&peer)
        else {
            return Err(format!(
                "the pair left its used-up episode while the request slept: it reads `{}`",
                managed_left.connections.recovery(&peer)
            ));
        };
        if paused.saturating_duration_since(sim.clock().now()) < Duration::from_secs(10) {
            return Err(format!(
                "the request did not have a long pause to sleep through: the next attempt is \
                 {paused:?} away from {:?}",
                sim.clock().now()
            ));
        }
        if asking.is_finished() {
            return Err("the waiting request ended before the peer connected".to_owned());
        }
        let managed_right = Managed::start_without_beacon(&sim, &right, &right_store)?;
        let _right_live = managed_right
            .dial(&sim, &left.fingerprint(), Duration::from_millis(500))
            .await?;
        let traffic = within(&sim, Duration::from_millis(500), asking)
            .await?
            .str_err()?
            .map_err(|refusal| format!("a waiting request was refused: {refusal:?}"))?;
        if traffic.connection().close_reason().is_some()
            || traffic.connection().remote_address() != right.addr()
        {
            return Err(format!(
                "the waiting request did not use the connection the peer adopted: {:?}",
                traffic.connection().remote_address()
            ));
        }
        keeper.abort();
        Ok(())
    })
}

pub(crate) fn keeper_survives_a_failed_dial_while_the_pair_connects() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let (left, right, left_store, right_store) = paired_machines(&sim)?;
        right.rebind_next();
        let managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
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
        sim.clock().advance(Duration::from_secs(20)).await;
        tokio::task::yield_now().await;
        if left_keeper.is_finished() {
            let end = left_keeper.await.str_err()?;
            right_keeper.abort();
            return Err(format!(
                "the keeper stopped on a failed dial while the pair was connected: {end}"
            ));
        }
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

fn pair_records(left: &Machine, right: &Machine) -> Result<RecordStore, String> {
    pair_both(left, right)?;
    Ok(left.records())
}

pub(super) fn closing_peer(
    sim: &Sim,
    right: &Machine,
    script: impl Fn(&quinn::Connection, usize) -> Duration + Send + 'static,
) -> Result<(tokio::task::JoinHandle<()>, Arc<AtomicUsize>), String> {
    let endpoint = right.endpoint().str_err()?;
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

pub(crate) fn keeper_redials_a_link_failure() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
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
                let end = keeper.await.str_err()?;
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

pub(crate) fn keeper_redials_a_used_connection() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let (left, right, left_store, _) = paired_machines(&sim)?;
        // The first connection carries a little and drops inside the dial floor; the rest last a
        // second, so the case proves both that a carried link is redialled and that the floor
        // holds for a carried drop and a product request alike.
        let (closer, accepted) = closing_peer(&sim, &right, |_, index| {
            if index == 0 {
                Duration::from_millis(500)
            } else {
                Duration::from_secs(1)
            }
        })?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        let keeper = spawn_keeper(&managed_left, &right);
        let enough = RECOVERY_DIALS as usize + 2;
        let peer = right.fingerprint();
        let mut carried: Option<usize> = None;
        let mut floor_held = false;
        within(&sim, Duration::from_secs(600), async {
            loop {
                if keeper.is_finished() || accepted.load(Ordering::SeqCst) >= enough {
                    return Ok::<(), String>(());
                }
                if let Some(traffic) = managed_left.connections.traffic(&peer)
                    && carried != Some(traffic.connection().stable_id())
                {
                    carried = Some(traffic.connection().stable_id());
                    let connection = traffic.connection().clone();
                    tokio::spawn(async move {
                        let _ = carries(&connection).await;
                    });
                } else if carried.is_some()
                    && managed_left.connections.live(&peer).is_none()
                    && !floor_held
                {
                    let now = sim.clock().now();
                    // A product request cannot dial before the floor either.
                    managed_left.connections.wake(&peer);
                    match managed_left.connections.recovery(&peer) {
                        Recovery::Waiting { dial: 0, until, .. } if until > now => {
                            if until.saturating_duration_since(now) > RECOVERY_FIRST_GAP {
                                return Err(format!(
                                    "a carried connection's drop waits past the floor: {until:?} \
                                     from {now:?}"
                                ));
                            }
                            floor_held = true;
                        }
                        Recovery::Dialling { .. } => {}
                        other => {
                            return Err(format!(
                                "a carried connection's drop reads `{other}`, not a wait for the \
                                 floor"
                            ));
                        }
                    }
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        closer.abort();
        if keeper.is_finished() {
            let end = keeper.await.str_err()?;
            return Err(format!(
                "the keeper stopped on a connection that carried traffic: {end}"
            ));
        }
        if !floor_held {
            return Err(
                "no carried connection was dropped inside the floor to witness it".to_owned(),
            );
        }
        keeper.abort();
        Ok(())
    })
}

pub(crate) fn a_vanished_peer_is_noticed_within_the_bound() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let (left, right, left_store, right_store) = paired_machines(&sim)?;
        let _managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        let stated = VANISH_BOUND + 2 * TRUST_POLL;
        let keeper = spawn_keeper(&managed_left, &right);
        let first =
            wait_connected(&sim, &managed_left.connections, &right.fingerprint(), None).await?;
        let read = measured_bound(&sim, &managed_left.connections).await?;
        if read != stated {
            return Err(format!(
                "with a keep-alive the bound is {read:?}, not {stated:?}"
            ));
        }
        sim.link().silence(right.addr());
        sim.link().silence(left.addr());
        // The bound the crate states, and nothing more: a bound a case has to pad is not a bound a
        // product can show.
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

#[cfg(unix)]
pub(crate) fn a_transient_record_fault_defers_the_dial() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let (left, right, left_store, _right_store) = paired_machines(&sim)?;
        let record = left
            .storage()
            .record_name(&right.fingerprint())
            .map_err(io_error)?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        let hidden = left.storage().hide_records_dir().map_err(io_error)?;
        let failure = match within(
            &sim,
            Duration::from_secs(60),
            crate::connect::dial(
                sim.clock(),
                &managed_left.connections,
                &managed_left.endpoint,
                &right.fingerprint(),
            ),
        )
        .await?
        {
            Err(failure @ ConnectFailure::RecordUnreadable { .. }) => {
                let ConnectFailure::RecordUnreadable { peer, detail, .. } = &failure else {
                    unreachable!("the arm matched a record fault")
                };
                if *peer != right.fingerprint() {
                    return Err(format!(
                        "a record fault names {peer}, not the peer that was dialled"
                    ));
                }
                if !detail.contains(&record) {
                    return Err(format!(
                        "the record fault does not name the record: {detail}"
                    ));
                }
                failure
            }
            other => {
                return Err(format!(
                    "a record the OS refused was reported as {other:?}, not as an unreadable \
                     record"
                ));
            }
        };
        match mahbot_peers::internals::peer::refusal::from_connect(failure) {
            Refusal::RecordUnusable { detail } if detail.contains(&record) => {}
            other => {
                return Err(format!(
                    "a record the OS refused is refused as `{other:?}`, not as a record to repair"
                ));
            }
        }
        // A record read that keeps failing is paced like any other failure: each failed read
        // spends a dial, waits its growing gap and reaches the sparse re-check, without stopping
        // the pair.
        let keeper = spawn_keeper(&managed_left, &right);
        let mut seen = 0u32;
        let mut waits: Vec<Duration> = Vec::new();
        let mut spent = Duration::ZERO;
        loop {
            let state = managed_left.connections.recovery(&right.fingerprint());
            match &state {
                Recovery::Waiting {
                    dial,
                    last: Some(ConnectFailure::RecordUnreadable { detail, .. }),
                    until,
                } => {
                    if !detail.contains(&record) {
                        return Err(format!("the state does not name the record: {detail}"));
                    }
                    if *dial < seen {
                        return Err(format!(
                            "the record-fault episode went from dial {seen} back to {dial}"
                        ));
                    }
                    if *dial > seen {
                        if *dial != seen + 1 {
                            return Err(format!(
                                "the record-fault episode jumped from dial {seen} to {dial}"
                            ));
                        }
                        let expected = RECOVERY_FIRST_GAP * (1u32 << (*dial - 1));
                        let wait = until.saturating_duration_since(sim.clock().now());
                        if wait > expected || wait + SAMPLE * 3 < expected {
                            return Err(format!(
                                "the wait after failed read {dial} is {wait:?}, not the \
                                 {expected:?} its dial earned"
                            ));
                        }
                        waits.push(wait);
                        seen = *dial;
                    }
                }
                Recovery::Exhausted {
                    dials,
                    last: Some(ConnectFailure::RecordUnreadable { detail, .. }),
                    until,
                } => {
                    if !detail.contains(&record) {
                        return Err(format!("the state does not name the record: {detail}"));
                    }
                    if *dials != RECOVERY_DIALS {
                        return Err(format!(
                            "the record-fault episode used up after {dials} dials, not \
                             {RECOVERY_DIALS}"
                        ));
                    }
                    let wait = until.saturating_duration_since(sim.clock().now());
                    if wait.is_zero() || wait > RECOVERY_RECHECK {
                        return Err(format!(
                            "the used-up record-fault episode waits {wait:?}, not at most \
                             {RECOVERY_RECHECK:?}"
                        ));
                    }
                    break;
                }
                Recovery::Stopped { cause } => {
                    return Err(format!("a record the OS refused stopped the pair: {cause}"));
                }
                _ => {}
            }
            if spent >= Duration::from_secs(600) {
                return Err(format!(
                    "the record-fault episode was never used up: the pair reads `{state}` after \
                     {spent:?}"
                ));
            }
            sim.clock().advance(SAMPLE).await;
            tokio::task::yield_now().await;
            spent += SAMPLE;
        }
        if waits.len() < 4 {
            return Err(format!(
                "the record-fault episode's waits were sampled {} times: {waits:?}",
                waits.len()
            ));
        }
        if keeper.is_finished() {
            let end = keeper.await.str_err()?;
            return Err(format!(
                "the keeper stopped on a record the OS refused: {end}"
            ));
        }
        keeper.abort();
        hidden.restore().map_err(io_error)?;
        let dialling = spawn_keeper(&managed_left, &right);
        drive_until(&sim, Duration::from_secs(120), || {
            let state = managed_left.connections.recovery(&right.fingerprint());
            match &state {
                Recovery::Waiting {
                    last: Some(last), ..
                } if !matches!(
                    last,
                    ConnectFailure::Deferred { .. } | ConnectFailure::RecordUnreadable { .. }
                ) =>
                {
                    Ok(())
                }
                _ => Err(format!(
                    "the pair's first real dial has not failed yet: it reads `{state}`"
                )),
            }
        })
        .await?;
        dialling.abort();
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
        let Some(record_failure) = state_last else {
            return Err(format!(
                "a failed record read did not name the record in the state: it reads `{state}`"
            ));
        };
        let ConnectFailure::RecordUnreadable { detail, .. } = &record_failure else {
            return Err(format!(
                "a failed record read did not name the record in the state: it reads `{state}`"
            ));
        };
        if !detail.contains(&record) {
            return Err(format!(
                "the record fault does not name the record: {detail}"
            ));
        }
        if named.as_ref() != Some(&record_failure) {
            return Err(format!(
                "the ask was answered `{named:?}` while the state reads `{state}`"
            ));
        }
        let moved = match &state {
            Recovery::Waiting { until, .. } => until.saturating_duration_since(sim.clock().now()),
            _ => Duration::ZERO,
        };
        if moved.is_zero() || moved > RECOVERY_RECHECK {
            return Err(format!(
                "the ask left a {moved:?} wait, not the backoff the failed read earned: the \
                 state reads `{state}`"
            ));
        }
        match crate::connect::dial(
            sim.clock(),
            &managed_left.connections,
            &managed_left.endpoint,
            &right.fingerprint(),
        )
        .await
        {
            Err(named) if named == record_failure => {}
            other => {
                return Err(format!(
                    "a one-shot dial under a record fault was answered `{other:?}`, not the \
                     record's own failure"
                ));
            }
        }
        hidden.restore().map_err(io_error)?;
        Ok(())
    })
}

#[cfg(unix)]
pub(crate) fn a_transient_record_fault_keeps_the_connection() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let (left, right, left_store, right_store) = paired_machines(&sim)?;
        let managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        let keeper = spawn_keeper(&managed_left, &right);
        let first =
            wait_connected(&sim, &managed_left.connections, &right.fingerprint(), None).await?;
        let hidden = left.storage().hide_records_dir().map_err(io_error)?;
        match within(
            &sim,
            Duration::from_secs(10),
            crate::connect::dial(
                sim.clock(),
                &managed_left.connections,
                &managed_left.endpoint,
                &right.fingerprint(),
            ),
        )
        .await?
        {
            Ok(answered) if answered.stable_id() == first.stable_id() => {}
            other => {
                return Err(format!(
                    "a record the OS refused was answered `{other:?}` while the pair was \
                     connected, not the connection the pair holds"
                ));
            }
        }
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
        if keeper.is_finished() {
            let end = keeper.await.str_err()?;
            return Err(format!(
                "the keeper stopped on a record the OS refused while the pair was connected: {end}"
            ));
        }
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

/// The retry policy's shortest gap is a second, so a 200 ms step sees every state without one
/// poll per instant.
const SAMPLE: Duration = Duration::from_millis(200);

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

/// The gap between dials doubles from `RECOVERY_FIRST_GAP`: 1, 2, 4, 8 and 16 seconds.
pub(crate) fn the_recovery_state_is_readable() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let (left, right, left_store, right_store) = paired_machines(&sim)?;
        let managed_left = Managed::start_without_beacon(&sim, &left, &left_store)?;
        let untouched = managed_left.connections.recovery(&right.fingerprint());
        if untouched != Recovery::Unwatched {
            return Err(format!(
                "a pair no keeper has run for reads `{untouched}`, not unwatched"
            ));
        }
        let keeper = spawn_keeper(&managed_left, &right);
        let mut saw_dialling = false;
        let mut saw_waiting = false;
        let mut wait_ahead = false;
        let mut counts: Vec<u32> = Vec::new();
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
        if keeper.is_finished() {
            return Err("the keeper stopped when the episode was used up".to_owned());
        }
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

/// Nowhere to dial is configuration, not a network state that can pass.
pub(crate) fn nowhere_to_dial_stops_the_keeper() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let left_store = left.records();
        pair_without_address(&left, &right)?;
        let connections = Connections::new(
            &left.identity,
            left_store.clone(),
            crate::messages::manager_moment(&sim),
            None,
            sim.clock().runtime(),
            &left.transport,
        )
        .str_err()?;
        let endpoint = left.endpoint().str_err()?;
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
        match crate::connect::dial(sim.clock(), &connections, &endpoint, &right.fingerprint()).await
        {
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
        let messaging = crate::messages::Messaging::open(&sim, &left, Arc::new(NoFloor))?;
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
        let fresh = Arc::new(
            Connections::new(
                &left.identity,
                left_store.clone(),
                crate::messages::manager_moment(&sim),
                None,
                sim.clock().runtime(),
                &left.transport,
            )
            .str_err()?,
        );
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
        // An inbound connection from another build on the pair already stopped with nowhere to
        // dial re-opens the stop and spends the episode naming the two versions: the arrival is
        // proof the peer is somewhere.
        let accept = tokio::spawn(Arc::clone(&fresh).serve(endpoint.clone()));
        let theirs = PROTOCOL_VERSION + 1;
        let (_raw_endpoint, connection) = raw_peer(
            &sim,
            &right,
            left.fingerprint(),
            left.addr(),
            None,
            Some(theirs),
        )
        .await?;
        within(&sim, Duration::from_secs(60), connection.closed()).await?;
        accept.abort();
        let _ = accept.await;
        let (state, failure) = fresh.ensure(&endpoint, &right.fingerprint()).await;
        let until = match &state {
            Recovery::Exhausted {
                until,
                dials,
                last:
                    Some(ConnectFailure::Version {
                        spoken,
                        theirs: answered,
                        ..
                    }),
            } if *spoken == PROTOCOL_VERSION && *answered == theirs && *dials == RECOVERY_DIALS => {
                *until
            }
            other => {
                return Err(format!(
                    "an inbound version refusal on a stopped pair left it reading `{other}`, not \
                     an episode spent naming the two versions"
                ));
            }
        };
        if failure.is_some() {
            return Err(format!(
                "an inbound version refusal on a stopped pair reported `{failure:?}` before its \
                 re-check was due"
            ));
        }
        sim.clock()
            .advance(until.saturating_duration_since(sim.clock().now()))
            .await;
        let (state, failure) = fresh.ensure(&endpoint, &right.fingerprint()).await;
        match (&state, &failure) {
            (
                Recovery::Exhausted {
                    dials,
                    last: Some(ConnectFailure::Version { .. }),
                    ..
                },
                Some(ConnectFailure::Version {
                    spoken,
                    theirs: answered,
                    ..
                }),
            ) if *dials == RECOVERY_DIALS && *spoken == PROTOCOL_VERSION && *answered == theirs => {
            }
            other => {
                return Err(format!(
                    "a re-check on a pair refused for its version answered `{other:?}`, not \
                     the same disagreement"
                ));
            }
        }
        // An inbound connection from another build is refused by its version; the next dial has
        // nowhere to go, and the episode is spent rather than paced as an ordinary failure.
        let managed = Managed::start_without_beacon(&sim, &left, &left_store)?;
        let theirs = PROTOCOL_VERSION + 1;
        let (_raw_endpoint, connection) = raw_peer(
            &sim,
            &right,
            left.fingerprint(),
            left.addr(),
            None,
            Some(theirs),
        )
        .await?;
        within(&sim, Duration::from_secs(60), connection.closed()).await?;
        let (state, failure) = managed
            .connections
            .ensure(&managed.endpoint, &right.fingerprint())
            .await;
        match state {
            Recovery::Exhausted {
                dials,
                last:
                    Some(ConnectFailure::Version {
                        spoken,
                        theirs: answered,
                        ..
                    }),
                ..
            } if spoken == PROTOCOL_VERSION && answered == theirs && dials == RECOVERY_DIALS => {}
            other => {
                return Err(format!(
                    "an inbound version refusal with nowhere to dial left the pair reading \
                     `{other}`, not an episode spent naming the two versions"
                ));
            }
        }
        match failure {
            Some(ConnectFailure::Version {
                spoken,
                theirs: answered,
                ..
            }) if spoken == PROTOCOL_VERSION && answered == theirs => {}
            other => {
                return Err(format!(
                    "an inbound version refusal with nowhere to dial reported `{other:?}`, not \
                     the version disagreement"
                ));
            }
        }
        // The product's projection re-evaluates the stop: a network change with no address keeps
        // it stopped, and an address in the record turns it idle so the product may start the
        // runner again.
        drop(managed);
        drop(endpoint);
        if let Some(old) = left.endpoint_slot().take() {
            old.close(0u32.into(), b"the peer runner opens its own endpoint");
        }
        let runner = Runner::bare(&sim, None, &left, Some(binding(LEFT_ASSISTANT)?))?;
        let peer = runner.machine.peer(&right.fingerprint()).str_err()?;
        runner.run_peer(&right)?;
        let reason = within(&sim, Duration::from_secs(10), runner.wait_end())
            .await?
            .ok_or("the peer runner did not end on a stop")?;
        if reason != Refusal::Nowhere {
            return Err(format!(
                "a peer runner with nowhere to dial ended as {reason}, not nowhere"
            ));
        }
        let stopped = peer.state().ok_or("the peer runner has no state")?;
        if !matches!(
            stopped.recovery,
            mahbot_peers::peer::Recovery::Stopped {
                cause: Refusal::Nowhere
            }
        ) {
            return Err(format!(
                "a pair with nowhere to dial reads {:?}, not a stop",
                stopped.recovery
            ));
        }
        runner.machine.network_changed();
        let still = peer.state().ok_or("the peer runner has no state")?;
        if !matches!(
            still.recovery,
            mahbot_peers::peer::Recovery::Stopped {
                cause: Refusal::Nowhere
            }
        ) {
            return Err(format!(
                "a network change with nowhere to dial cleared the stop: it reads {:?}",
                still.recovery
            ));
        }
        left.records()
            .record_address(&right.fingerprint(), right.addr(), NOW)
            .str_err()?;
        let open = peer.state().ok_or("the peer runner has no state")?;
        if !matches!(open.recovery, mahbot_peers::peer::Recovery::Idle) {
            return Err(format!(
                "a pair with an address in its record reads {:?}, not idle",
                open.recovery
            ));
        }
        if open.last.is_some() {
            return Err(format!(
                "a stop whose cause is gone still names {:?} as last",
                open.last
            ));
        }
        runner.machine.network_changed();
        let changed = peer.state().ok_or("the peer runner has no state")?;
        if !matches!(changed.recovery, mahbot_peers::peer::Recovery::Idle) {
            return Err(format!(
                "a network change with an address in the record left the stopped pair reading \
                 {:?}, not idle",
                changed.recovery
            ));
        }
        if changed.last.is_some() {
            return Err(format!(
                "a network change with an address in the record still names {:?} as last",
                changed.last
            ));
        }
        if runner.machine.peer(&right.fingerprint()).is_err() {
            return Err("a pair that is eligible again refused its runner".to_owned());
        }
        let right_runner = Runner::bare(&sim, None, &right, Some(binding(RIGHT_ASSISTANT)?))?;
        right_runner.run();
        right_runner.run_peer(&left)?;
        runner.run();
        runner.run_peer(&right)?;
        crate::pairing::connected(&sim, &runner, &right_runner, &left, &right).await?;
        Ok(())
    })
}

pub(crate) fn a_learned_address_reopens_a_stop() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        let left_store = left.records();
        let right_store = right.records();
        pair_without_address(&left, &right)?;
        let left_manager = Arc::new(
            Connections::new(
                &left.identity,
                left_store.clone(),
                crate::messages::manager_moment(&sim),
                None,
                sim.clock().runtime(),
                &left.transport,
            )
            .str_err()?,
        );
        let right_manager = Arc::new(
            Connections::new(
                &right.identity,
                right_store.clone(),
                crate::messages::manager_moment(&sim),
                None,
                sim.clock().runtime(),
                &right.transport,
            )
            .str_err()?,
        );
        let left_endpoint = left.endpoint().str_err()?;
        let right_endpoint = right.endpoint().str_err()?;
        let left_accept = tokio::spawn(Arc::clone(&left_manager).serve(left_endpoint.clone()));
        let right_accept = tokio::spawn(Arc::clone(&right_manager).serve(right_endpoint.clone()));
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
        // The right knows where the left is and dials it. The left learns the right's address from
        // the completed handshake — the only thing that writes one — and a stop whose cause has gone
        // is not a stop: the pair is open to dial again.
        right_store
            .record_address(&left.fingerprint(), left.addr(), NOW)
            .str_err()?;
        crate::connect::dial(
            sim.clock(),
            &right_manager,
            &right_endpoint,
            &left.fingerprint(),
        )
        .await
        .map_err(|error| format!("the right could not dial the left: {error}"))?;
        wait_connected(&sim, &left_manager, &right.fingerprint(), None).await?;
        left_manager.disconnect(&right.fingerprint());
        sim.clock().advance(KEEPER_SETTLE + TRUST_POLL).await;
        if matches!(
            left_manager.recovery(&right.fingerprint()),
            Recovery::Stopped { .. }
        ) {
            return Err(
                "the stop came back once the learned connection went: an address that reached \
                        the peer is one the pair keeps"
                    .to_owned(),
            );
        }
        if left_store
            .get(&right.fingerprint())
            .and_then(|record| record.last_address())
            != Some(right.addr())
        {
            return Err("the address a completed dial reached was not remembered".to_owned());
        }
        left.storage()
            .remove_record(&right.fingerprint())
            .map_err(io_error)?;
        record_pair(&left.reopen_records()?, &right)?;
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
        left_manager.network_changed(&left_endpoint);
        if !matches!(
            left_manager.recovery(&right.fingerprint()),
            Recovery::Stopped {
                cause: StopCause::Nowhere
            }
        ) {
            return Err(
                "a network change with still nowhere to dial cleared the stop instead of keeping \
                 it"
                .to_owned(),
            );
        }
        left.reopen_records()?
            .record_address(&right.fingerprint(), right.addr(), NOW)
            .str_err()?;
        left_manager.network_changed(&left_endpoint);
        match left_manager.recovery(&right.fingerprint()) {
            Recovery::Waiting { dial: 0, .. } => {}
            other => {
                return Err(format!(
                    "a network change with an address in the record left the stopped pair \
                     reading `{other}`, not re-opened for a fresh dial"
                ));
            }
        }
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

/// Restore trust, connect, drop the connection and ensure the next episode still starts at dial
/// one: the close a trust stop caused is not a failed dial.
async fn restore_then_no_strike(
    sim: &Sim,
    managed: &Managed,
    machine: &Machine,
    peer: &Machine,
    egor: PersonName,
    context: &str,
) -> Result<(), String> {
    machine
        .rights()?
        .restore_trust(&pair(peer, &label("admin")?), egor)
        .str_err()?;
    managed.connections.wake(&peer.fingerprint());
    managed
        .dial(sim, &peer.fingerprint(), Duration::from_secs(60))
        .await
        .map_err(|failure| format!("{context} met `{failure}`, not a connection"))?;
    let state = managed.connections.recovery(&peer.fingerprint());
    if state != Recovery::Connected {
        return Err(format!("{context} met `{state}`, not a connection"));
    }
    managed.disconnect(&peer.fingerprint())?;
    let (state, _) = within(
        sim,
        Duration::from_secs(30),
        managed
            .connections
            .ensure(&managed.endpoint, &peer.fingerprint()),
    )
    .await?;
    match state {
        Recovery::Waiting { dial: 1, .. } => Ok(()),
        other => Err(format!(
            "{context} was counted as a failed dial: the episode reads `{other}`"
        )),
    }
}

/// Withdraw trust once this machine has a connection in its binding exchange.
async fn withdraw_during_exchange(
    connections: Arc<Connections>,
    rights: Rights,
    peer: Fingerprint,
    by: PersonName,
) -> Result<(), String> {
    while exchanging(&connections) == 0 {
        tokio::task::yield_now().await;
    }
    rights.withdraw_trust(&peer, by).str_err()?;
    Ok(())
}

/// The pair holds no live connection and stopped for the withdrawal.
fn stopped_after_withdrawal(
    managed: &Managed,
    peer: &Fingerprint,
    context: &str,
) -> Result<(), String> {
    if managed.connections.live(peer).is_some() {
        return Err(format!("{context} left a live connection"));
    }
    match managed.connections.recovery(peer) {
        Recovery::Stopped {
            cause: StopCause::NotTrusted(NotTrustedCause::Withdrawn),
        } => Ok(()),
        other => Err(format!(
            "{context} left the pair reading `{other}`, not a stop naming the withdrawal"
        )),
    }
}

pub(crate) fn a_withdrawn_pair_is_never_retried() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let (left, right, left_store, right_store) = paired_machines(&sim)?;
        let managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        let keeper = spawn_keeper(&managed_left, &right);
        wait_connected(&sim, &managed_left.connections, &right.fingerprint(), None).await?;
        let egor = person("egor")?;
        left.rights()?
            .withdraw_trust(&right.fingerprint(), egor.clone())
            .str_err()?;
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
        stopped_after_withdrawal(&managed_left, &right.fingerprint(), "the withdrawn pair")?;
        // Restoring trust starts a fresh episode: the connection the trust stop closed is not
        // counted as a failed dial.
        restore_then_no_strike(
            &sim,
            &managed_left,
            &left,
            &right,
            egor.clone(),
            "the connection a trust stop closed",
        )
        .await?;
        // A withdrawal landing while an incoming connection is in its version exchange keeps the
        // connection out: no adoption, no live connection, and the pair stops as not trusted.
        let rights = left.rights()?;
        let connections = Arc::clone(&managed_left.connections);
        let right_peer = right.fingerprint();
        let withdraw = egor.clone();
        let (endpoint, connection, _answer) = within(
            &sim,
            Duration::from_secs(30),
            super::messages::raw_peer_exchange_after_answer(
                &sim,
                &right,
                left.fingerprint(),
                left.addr(),
                &exchange_frame(PROTOCOL_VERSION),
                move || withdraw_during_exchange(connections, rights, right_peer, withdraw),
            ),
        )
        .await??;
        within(&sim, Duration::from_secs(30), connection.closed()).await?;
        endpoint.close(0u32.into(), b"done");
        stopped_after_withdrawal(
            &managed_left,
            &right.fingerprint(),
            "a connection withdrawn during its exchange",
        )?;
        // The same withdrawal during an outgoing direct dial: adoption refuses, no later stage
        // runs, and the pair stops as not trusted.
        left.rights()?
            .restore_trust(&pair(&right, &label("admin")?), egor.clone())
            .str_err()?;
        managed_left.connections.wake(&right.fingerprint());
        let connections = Arc::clone(&managed_left.connections);
        let rights = left.rights()?;
        let right_peer = right.fingerprint();
        let withdraw = egor.clone();
        let mark = sim.link().trace().len();
        let (dialled, withdrawn) = within(&sim, Duration::from_secs(60), async {
            tokio::join!(
                crate::connect::dial(
                    sim.clock(),
                    &managed_left.connections,
                    &managed_left.endpoint,
                    &right_peer,
                ),
                withdraw_during_exchange(connections, rights, right_peer, withdraw),
            )
        })
        .await?;
        withdrawn?;
        if !matches!(
            dialled,
            Err(ConnectFailure::NotTrusted {
                cause: NotTrustedCause::Withdrawn,
                ..
            })
        ) {
            return Err(format!(
                "a direct dial withdrawn during its exchange answered `{dialled:?}`, not the \
                 withdrawal"
            ));
        }
        stopped_after_withdrawal(
            &managed_left,
            &right.fingerprint(),
            "a direct dial withdrawn during its exchange",
        )?;
        if let Some(event) = sim.link().trace()[mark..]
            .iter()
            .find(|event| event.from == left.addr() && event.to == beacon.address())
        {
            return Err(format!(
                "a direct dial whose adoption was refused went on to the beacon at {}",
                event.to
            ));
        }
        // A trust stop also marks a connection that had already closed but was not judged: it is
        // not a failed dial when trust is restored. The connection is adopted through the
        // incoming path while the pair is still stopped, so closing it leaves an unjudged entry.
        left.rights()?
            .restore_trust(&pair(&right, &label("admin")?), egor.clone())
            .str_err()?;
        if managed_right
            .connections
            .live(&left.fingerprint())
            .is_some()
        {
            managed_right.disconnect(&left.fingerprint())?;
        }
        managed_right
            .dial(&sim, &left.fingerprint(), Duration::from_secs(60))
            .await?;
        if managed_left
            .connections
            .live(&right.fingerprint())
            .is_none()
        {
            return Err("the incoming connection before the trust stop was not adopted".to_owned());
        }
        managed_left.disconnect(&right.fingerprint())?;
        left.rights()?
            .withdraw_trust(&right.fingerprint(), egor.clone())
            .str_err()?;
        managed_left.connections.wake(&right.fingerprint());
        let (state, failure) = within(
            &sim,
            Duration::from_secs(60),
            managed_left
                .connections
                .ensure(&managed_left.endpoint, &right.fingerprint()),
        )
        .await?;
        if !matches!(
            failure,
            Some(ConnectFailure::NotTrusted {
                cause: NotTrustedCause::Withdrawn,
                ..
            })
        ) || !matches!(
            state,
            Recovery::Stopped {
                cause: StopCause::NotTrusted(NotTrustedCause::Withdrawn)
            }
        ) {
            return Err(format!(
                "a trust stop on an already-closed connection answered `{state}` and \
                 `{failure:?}`, not the withdrawal"
            ));
        }
        restore_then_no_strike(
            &sim,
            &managed_left,
            &left,
            &right,
            egor.clone(),
            "a closed connection judged by a trust stop",
        )
        .await?;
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

pub(crate) fn a_restored_trust_is_dialled_again() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let (left, right, left_store, right_store) = paired_machines(&sim)?;
        let managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        let egor = person("egor")?;
        left.rights()?
            .withdraw_trust(&right.fingerprint(), egor.clone())
            .str_err()?;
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
        left.rights()?
            .restore_trust(&pair(&right, &label("admin")?), egor)
            .str_err()?;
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
        within(&sim, Duration::from_secs(10), round_trip(&live, &there)).await??;
        let keeper = spawn_keeper(&managed_left, &right);
        left.rights()?
            .withdraw_trust(&right.fingerprint(), person("egor")?)
            .str_err()?;
        let stopped = within(&sim, Duration::from_secs(30), keeper)
            .await?
            .str_err()?;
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
            .str_err()?;
        crate::connect::dial(
            sim.clock(),
            &managed_left.connections,
            &managed_left.endpoint,
            &right.fingerprint(),
        )
        .await
        .map_err(|failure| {
            format!("a stop left by a keeper outlived the restored trust: the dial met `{failure}`")
        })?;
        let state = managed_left.connections.recovery(&right.fingerprint());
        if state != Recovery::Connected {
            return Err(format!(
                "the pair reads `{state}` after a keeper's stop was re-opened, not connected"
            ));
        }
        managed_left.connections.disconnect(&right.fingerprint());
        left.rights()?
            .withdraw_trust(&right.fingerprint(), person("egor")?)
            .str_err()?;
        let keeper = spawn_keeper(&managed_left, &right);
        let stopped = within(&sim, Duration::from_secs(30), keeper)
            .await?
            .str_err()?;
        if !matches!(stopped, StopCause::NotTrusted(NotTrustedCause::Withdrawn)) {
            return Err(format!("the second keeper ended `{stopped}`, not a stop"));
        }
        left.rights()?
            .restore_trust(&pair(&right, &label("admin")?), person("egor")?)
            .str_err()?;
        crate::connect::dial(
            sim.clock(),
            &managed_left.connections,
            &managed_left.endpoint,
            &right.fingerprint(),
        )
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
        let stale_for_left = sim.link().alloc_addr();
        let stale_for_right = sim.link().alloc_addr();
        sim.link().silence(stale_for_left);
        sim.link().silence(stale_for_right);
        for (machine, peer, other, stale) in [
            (&left, right.fingerprint(), &right, stale_for_left),
            (&right, left.fingerprint(), &left, stale_for_right),
        ] {
            machine.storage().remove_record(&peer).map_err(io_error)?;
            let store = machine.reopen_records()?;
            record_pair(&store, other)?;
            store.record_address(&peer, stale, NOW).str_err()?;
        }
        beacon.close();
        managed_left.connections.disconnect(&right.fingerprint());
        managed_right.connections.disconnect(&left.fingerprint());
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
        beacon.restart().await?;
        drive_until(&sim, 3 * RECOVERY_RECHECK, || {
            let held = snapshot(&beacon);
            let registered = |peer: &PeerId| {
                let now = moment_now(&sim);
                handles_for(peer, now)
                    .iter()
                    .any(|handle| held.iter().any(|(id, _)| id == handle))
            };
            if registered(&left.fingerprint()) && registered(&right.fingerprint()) {
                Ok(())
            } else {
                Err("the restarted beacon did not hold both machines again".to_owned())
            }
        })
        .await?;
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
        let here = managed_left
            .connections
            .live(&right.fingerprint())
            .ok_or("the pair lost its connection the moment it came back")?;
        let there = managed_right
            .connections
            .live(&left.fingerprint())
            .ok_or("the far side did not adopt the recovered connection")?;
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

pub(crate) fn pair_recovers_after_the_peer_moves() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let (left, right, left_store, right_store) = paired_machines(&sim)?;
        let stale = right.addr();
        let fresh = right.rebind_next();
        sim.link().silence(stale);
        let managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        let left_presence = keep_findable(&sim, &beacon, &left).await?;
        let right_presence = keep_findable(&sim, &beacon, &right).await?;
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
        let there = managed_right
            .connections
            .live(&left.fingerprint())
            .ok_or("the far side did not adopt the connection")?;
        within(&sim, Duration::from_secs(10), round_trip(&live, &there)).await??;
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

pub(crate) fn a_stop_is_learned_at_once_and_rearms_after_the_return() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let mut beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let presence = keep_findable(&sim, &beacon, &machine).await?;
        let session = within(&sim, BUDGET, beacon.client(&machine)?.connect())
            .await?
            .str_err()?;
        beacon.close();
        let answered = within(
            &sim,
            Duration::from_secs(1),
            session.lookup(handle_of(&machine.fingerprint(), moment_now(&sim))),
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
        drive_until(&sim, RECOVERY_FIRST_GAP + Duration::from_secs(1), || {
            let held = snapshot(&beacon);
            let now = moment_now(&sim);
            let registered = held.iter().any(|(id, address)| {
                handles_for(&machine.fingerprint(), now).contains(id) && *address == machine.addr()
            });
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

/// The wait after each empty connection is the growing stall gap — 1, 2, 4 seconds and on —
/// held at the slow re-check from the sixth loss on.
pub(crate) fn an_empty_connection_is_paced() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let (left, right, left_store, right_store) = paired_machines(&sim)?;
        let kept = KEEPER_SETTLE + Duration::from_secs(1);
        let (closer, _accepted) = closing_peer(&sim, &right, move |_, _| kept)?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        let keeper = spawn_keeper(&managed_left, &right);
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
        if let Recovery::Exhausted { dials, .. } =
            managed_left.connections.recovery(&right.fingerprint())
        {
            return Err(format!(
                "connections that carried nothing used the episode up after {dials} dials"
            ));
        }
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
            let end = keeper.await.str_err()?;
            return Err(format!("the keeper stopped on a quiet peer: {end}"));
        }
        closer.abort();
        let _managed_right = Managed::start(&sim, &beacon, &right, &right_store)?;
        poll_until(&sim, Duration::from_secs(120), || {
            Ok(managed_left
                .connections
                .live(&right.fingerprint())
                .is_some()
                .then_some(()))
        })
        .await?;
        keeper.abort();
        Ok(())
    })
}

/// Replaying a genuine coordination payload does not hurry a used-up episode's slow re-check.
pub(crate) fn a_replayed_coordination_does_not_hurry_an_exhausted_episode() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let (left, right, left_store, _) = paired_machines(&sim)?;
        let presence = Arc::new(keep_findable(&sim, &beacon, &left).await?);
        let managed =
            Managed::start_with_presence(&sim, &left, &left_store, Arc::clone(&presence))?;
        let keeper = spawn_keeper(&managed, &right);
        let Recovery::Exhausted { until, dials, .. } =
            wait_exhausted(&sim, &managed.connections, &right.fingerprint()).await?
        else {
            return Err("the pair never used up its episode".to_owned());
        };
        let payload = coordination_payload(&[right.addr()]).ok_or("a candidate did not encode")?;
        let before_rearm = rearmed_at(&managed.connections, &right.fingerprint());
        send_via_beacon(&sim, &beacon, &right, &left, &payload).await?;
        poll_until(&sim, Duration::from_secs(10), || {
            Ok(
                (rearmed_at(&managed.connections, &right.fingerprint()) != before_rearm)
                    .then_some(()),
            )
        })
        .await?;
        let state = managed.connections.recovery(&right.fingerprint());
        let Recovery::Exhausted {
            until: after,
            dials: after_dials,
            ..
        } = state
        else {
            return Err(format!(
                "a replayed coordination moved a used-up episode to `{state}`"
            ));
        };
        if after != until || after_dials != dials {
            return Err(format!(
                "a replayed coordination hurried an exhausted episode from {until:?}/{dials} to \
                 {after:?}/{after_dials}"
            ));
        }
        keeper.abort();
        Ok(())
    })
}

pub(crate) fn a_network_change_does_not_refund_a_used_up_episode() -> Result<(), String> {
    block_on(async {
        {
            let (sim, beacon) = world()?;
            let (left, right, left_store, _) = paired_machines(&sim)?;
            let managed = Managed::start(&sim, &beacon, &left, &left_store)?;
            let keeper = spawn_keeper(&managed, &right);
            let Recovery::Exhausted { dials, until, .. } =
                wait_exhausted(&sim, &managed.connections, &right.fingerprint()).await?
            else {
                return Err("the pair never used up its episode".to_owned());
            };
            keeper.abort();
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
            managed.connections.network_changed(&managed.endpoint);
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
            let kept = recheck.saturating_duration_since(sim.clock().now());
            if kept < RECOVERY_RECHECK / 2 {
                return Err(format!(
                    "a network change left a used-up episode whose re-check dial was in flight \
                     waiting {kept:?}, not the slow re-check that dial began"
                ));
            }
        }
        {
            let (sim, beacon) = world()?;
            let (left, right, left_store, _) = paired_machines(&sim)?;
            let managed = Managed::start(&sim, &beacon, &left, &left_store)?;
            let keeper = spawn_keeper(&managed, &right);
            wait_exhausted(&sim, &managed.connections, &right.fingerprint()).await?;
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
            managed.connections.network_changed(&managed.endpoint);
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
        {
            let (sim, beacon) = world()?;
            let (left, right, left_store, _) = paired_machines(&sim)?;
            let managed = Managed::start(&sim, &beacon, &left, &left_store)?;
            let keeper = spawn_keeper(&managed, &right);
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
            managed.connections.network_changed(&managed.endpoint);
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

pub(crate) fn a_pair_nothing_asks_about_is_released() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let (left, right, left_store, _) = paired_machines(&sim)?;
        let (closer, _accepted) = closing_peer(&sim, &right, |_, _| Duration::from_secs(1))?;
        let managed_left = Managed::start(&sim, &beacon, &left, &left_store)?;
        let keeper = spawn_keeper(&managed_left, &right);
        let dials = counted_dial(&sim, &managed_left.connections, &right.fingerprint()).await?;
        if dials != 1 {
            return Err(format!(
                "the dial that met a connection which carried nothing is numbered {dials}, not 1"
            ));
        }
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
        keeper.abort();
        if keeper.await.is_ok() {
            return Err("the keeper ran to its answer instead of being dropped".to_owned());
        }
        closer.abort();
        sim.clock().advance(Duration::from_secs(1)).await;
        sim.clock().settle().await;
        sim.clock().advance(RECOVERY_FORGET).await;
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
        let (state, _) = within(
            &sim,
            Duration::from_secs(120),
            managed_left
                .connections
                .ensure(&managed_left.endpoint, &right.fingerprint()),
        )
        .await?;
        match state {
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

/// A lookup answer and a remembered address that fail the candidate filter are neither dialled
/// nor kept.
pub(crate) fn a_filtered_address_is_never_dialled() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let left = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let store = left.records();
        record_pair(&store, &peer)?;
        let filtered = SocketAddr::from(([127, 0, 0, 1], 4433));
        {
            let registry = beacon.registry();
            let mut registry = registry
                .lock()
                .expect("the beacon registry is not poisoned");
            registry.handle(
                mahbot_beacon::core::ConnectionId(999),
                filtered,
                Duration::ZERO,
                Request::Register {
                    handle: handle_of(&peer.fingerprint(), moment_now(&sim)),
                    key: mahbot_peers::internals::identity::sealed_key(
                        &peer.fingerprint(),
                        peer.identity.public_key(),
                    )
                    .expect("the peer's key seals"),
                },
            );
        }
        let managed = Managed::start(&sim, &beacon, &left, &store)?;
        let answer = within(
            &sim,
            Duration::from_secs(60),
            crate::connect::dial(
                sim.clock(),
                &managed.connections,
                &managed.endpoint,
                &peer.fingerprint(),
            ),
        )
        .await?;
        if answer.is_ok() {
            return Err("a filtered lookup answer connected".to_owned());
        }
        if sim
            .link()
            .trace()
            .iter()
            .any(|event| event.to == filtered || event.from == filtered)
        {
            return Err("a filtered lookup answer was dialled".to_owned());
        }
        if store
            .reread(&peer.fingerprint())
            .str_err()?
            .and_then(|record| record.addresses().first().copied())
            .is_some()
        {
            return Err("a filtered lookup answer was remembered".to_owned());
        }

        let second = sim.machine().map_err(io_error)?;
        let second_store = second.records();
        record_pair(&second_store, &peer)?;
        let stored = SocketAddr::from(([127, 0, 0, 1], 4444));
        second_store
            .record_address(&peer.fingerprint(), stored, NOW)
            .str_err()?;
        let managed = Managed::start_without_beacon(&sim, &second, &second_store)?;
        let answer = within(
            &sim,
            Duration::from_secs(60),
            crate::connect::dial(
                sim.clock(),
                &managed.connections,
                &managed.endpoint,
                &peer.fingerprint(),
            ),
        )
        .await?;
        if answer.is_ok() {
            return Err("a stored address failing the filter connected".to_owned());
        }
        if sim
            .link()
            .trace()
            .iter()
            .any(|event| event.to == stored || event.from == stored)
        {
            return Err("a stored address failing the filter was dialled".to_owned());
        }
        Ok(())
    })
}

/// A flood of new handshakes from one source is shed at the coarse limit, and a connection from
/// another source is still admitted.
pub(crate) fn the_handshake_rate_sheds_a_flood_and_spares_another_source() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let target = sim.machine().map_err(io_error)?;
        let source = sim.machine().map_err(io_error)?;
        let other = sim.machine().map_err(io_error)?;
        let target_store = target.records();
        for machine in [&source, &other] {
            record_pair(&target_store, machine)?;
            machine.trust(&target);
        }
        let _managed = Managed::start_without_beacon(&sim, &target, &target_store)?;
        let endpoint = source.endpoint().str_err()?;
        let mut kept = Vec::new();
        for attempt in 0..=HANDSHAKE_SOURCE_BURST {
            let connecting = endpoint
                .connect(target.addr(), crate::connect::SERVER_NAME)
                .str_err()?;
            let answer = within(&sim, BUDGET, connecting).await?;
            if attempt < HANDSHAKE_SOURCE_BURST {
                let connection = answer.map_err(|error| {
                    format!("handshake {attempt} of the burst was refused: {error}")
                })?;
                kept.push(connection);
            } else if answer.is_ok() {
                return Err("a handshake past the per-source burst was admitted".to_owned());
            }
        }
        let endpoint = other.endpoint().str_err()?;
        let connecting = endpoint
            .connect(target.addr(), crate::connect::SERVER_NAME)
            .str_err()?;
        within(&sim, BUDGET, connecting)
            .await?
            .map_err(|error| format!("another source was starved by the flood: {error}"))?;
        drop(kept);

        // A flood spread over many sources empties the global bucket, but a fresh source is still
        // admitted once the global refill has produced a token.
        let now = sim.clock().now();
        let mut rate = handshake_rate(now);
        for index in 0..HANDSHAKE_BURST {
            let source = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + index));
            if !rate.admit(source, now) {
                return Err(format!("a distributed flood was shed at handshake {index}"));
            }
        }
        let fresh = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 0));
        if rate.admit(fresh, now) {
            return Err(
                "a distributed flood admitted a handshake past the global burst".to_owned(),
            );
        }
        sim.clock().advance(Duration::from_secs(1)).await;
        if !rate.admit(fresh, sim.clock().now()) {
            return Err(
                "a distributed flood kept the global bucket empty after its refill".to_owned(),
            );
        }
        Ok(())
    })
}
