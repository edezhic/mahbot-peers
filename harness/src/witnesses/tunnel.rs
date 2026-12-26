//! Tunnel cases: the beacon's fallback link, from the pair's side.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use mahbot_peers::internals::beacon::{
    Beacon, HANDLE_EPOCH_SECS, Refusal as BeaconRefusal, Response, TUNNEL_EXPIRED_CODE, handle_of,
};
use mahbot_peers::internals::peer::connect::exchanging;
use mahbot_peers::internals::peer::screen::{clear_live_views, seed_live_view};
use mahbot_peers::internals::peer::tunnel::{
    TUNNEL_EXPIRED_CAUSE, TUNNEL_GONE_CAUSE, TUNNEL_LIMIT_CAUSE, TUNNEL_PEER,
};
use mahbot_peers::internals::peer::{
    ConnectFailure, Connections, MAX_EXCHANGE_BYTES, Recovery as DialRecovery, Route, StopCause,
};
use mahbot_peers::internals::tls::PeerPolicy;
use mahbot_peers::peer::{
    ActionAnswer, ActionId, Capability, Catalogue, Direction, Label, Listing, MAX_FRAME_BYTES,
    MAX_IN_FLIGHT_BYTES, MIN_INTERVAL, MIN_THROTTLE_WAIT, Pair, PersonName,
    Recovery as StateRecovery, Refusal, Tool, TransferName, TransferState, TunnelReason, Want,
};
use quinn::Connection;

use mahbot_beacon::server::TUNNEL_HOLD;

use crate::beacon::TestBeacon;
use crate::clock::block_on;
use crate::link::FaultPlan;
use crate::machine::Machine;
use crate::messages::{Collected, NOW};
use crate::pairing::{self, LEFT_ASSISTANT, RIGHT_ASSISTANT};
use crate::runner::{SEAM_BUDGET, Supplies};
use crate::screen::{Reel, Viewer};
use crate::sim::{Sim, poll_until, within};
use crate::transfers::{Generated, Store};

use crate::raw::{Rogue, RogueBeacon};

use super::connection::Managed;
use super::support::{
    StrErr, answer_version, io_error, moment_now, open_session as session, pair_both,
    pair_without_address, paired_tunnels, record_pair, rendered, spawn_keeper, world,
};

struct TunnelPair {
    left: Machine,
    right: Machine,
    left_managed: Managed,
    right_managed: Managed,
    left_live: Connection,
    right_live: Connection,
    left_keeper: tokio::task::JoinHandle<StopCause>,
    right_keeper: tokio::task::JoinHandle<StopCause>,
}

async fn tunnelled(sim: &Sim, beacon: &TestBeacon) -> Result<TunnelPair, String> {
    let left = sim.machine().map_err(io_error)?;
    let right = sim.machine().map_err(io_error)?;
    tunnelled_with(sim, beacon, left, right).await
}

async fn tunnelled_with(
    sim: &Sim,
    beacon: &TestBeacon,
    left: Machine,
    right: Machine,
) -> Result<TunnelPair, String> {
    pair_without_address(&left, &right)?;
    let left_managed = Managed::start(sim, beacon, &left, &left.records())?;
    let right_managed = Managed::start(sim, beacon, &right, &right.records())?;
    sim.link().blocks(left.addr(), right.addr());
    sim.link().blocks(right.addr(), left.addr());
    let left_dials = right.fingerprint();
    let right_dials = left.fingerprint();
    let (left_answer, right_answer) = within(sim, Duration::from_secs(180), async {
        tokio::join!(
            crate::connect::dial(
                sim.clock(),
                &left_managed.connections,
                &left_managed.endpoint,
                &left_dials
            ),
            crate::connect::dial(
                sim.clock(),
                &right_managed.connections,
                &right_managed.endpoint,
                &right_dials
            ),
        )
    })
    .await?;
    let left_live = left_answer.map_err(|failure| format!("the left dial answered {failure}"))?;
    let right_live =
        right_answer.map_err(|failure| format!("the right dial answered {failure}"))?;
    let left_keeper = spawn_keeper(&left_managed, &right);
    let right_keeper = spawn_keeper(&right_managed, &left);
    Ok(TunnelPair {
        left,
        right,
        left_managed,
        right_managed,
        left_live,
        right_live,
        left_keeper,
        right_keeper,
    })
}

impl TunnelPair {
    fn assert_tunnelled(&self) -> Result<(), String> {
        assert_carried([
            (
                "left",
                &self.left_managed.connections,
                self.right.fingerprint(),
                &self.left_live,
            ),
            (
                "right",
                &self.right_managed.connections,
                self.left.fingerprint(),
                &self.right_live,
            ),
        ])
    }
}

fn assert_carried(
    sides: [(
        &str,
        &Connections,
        mahbot_peers::identity::PeerId,
        &Connection,
    ); 2],
) -> Result<(), String> {
    for (side, manager, peer, live) in sides {
        if manager.route(&peer) != Some(Route::Beacon) {
            return Err(format!(
                "the {side} side's live connection is not carried by the beacon: {:?}",
                manager.route(&peer)
            ));
        }
        if live.remote_address() != TUNNEL_PEER {
            return Err(format!(
                "the {side} side reports {} as its peer's address, not the tunnel's synthetic end",
                live.remote_address()
            ));
        }
    }
    Ok(())
}

impl Drop for TunnelPair {
    fn drop(&mut self) {
        self.left_keeper.abort();
        self.right_keeper.abort();
    }
}

pub(crate) fn never_when_direct() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        pair_both(&left, &right)?;
        let left_managed = Managed::start(&sim, &beacon, &left, &left.records())?;
        let right_managed = Managed::start(&sim, &beacon, &right, &right.records())?;
        let left_live = within(
            &sim,
            Duration::from_secs(60),
            crate::connect::dial(
                sim.clock(),
                &left_managed.connections,
                &left_managed.endpoint,
                &right.fingerprint(),
            ),
        )
        .await?
        .map_err(|failure| format!("a direct dial answered {failure}"))?;
        within(
            &sim,
            Duration::from_secs(60),
            crate::connect::dial(
                sim.clock(),
                &right_managed.connections,
                &right_managed.endpoint,
                &left.fingerprint(),
            ),
        )
        .await?
        .map_err(|failure| format!("the right's direct dial answered {failure}"))?;
        if left_managed.connections.route(&right.fingerprint()) != Some(Route::Direct) {
            return Err(format!(
                "a direct pair's route is {:?}, not direct",
                left_managed.connections.route(&right.fingerprint())
            ));
        }
        if left_live.remote_address() != right.addr() {
            return Err(format!(
                "the direct connection reached {}, not {}",
                left_live.remote_address(),
                right.addr()
            ));
        }
        let render = rendered(&beacon, &sim);
        if render.contains("tunnel") {
            return Err(format!(
                "a direct pair used the tunnel: the beacon shows {render:?}"
            ));
        }
        Ok(())
    })
}

/// The two machines' clocks sit in adjacent epochs: each side asks for the three tunnel handles
/// around its own clock, so an epoch the two windows share pairs them.
pub(crate) fn tunnel_pairs_across_a_clock_skew() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        pair_without_address(&left, &right)?;
        let left_moment = crate::messages::layer_moment(sim.clock().clone());
        let right_moment = crate::messages::layer_moment(sim.clock().clone());
        right_moment.shift(Duration::from_secs(HANDLE_EPOCH_SECS + 17));
        let runtime = sim.clock().runtime();
        let left_client = beacon.client(&left)?;
        let right_client = beacon.client(&right)?;
        let left_id = left.fingerprint();
        let right_id = right.fingerprint();
        let left_identity = left.identity.clone();
        let right_identity = right.identity.clone();
        let left_policy: Arc<dyn PeerPolicy> = Arc::new(left.records());
        let right_policy: Arc<dyn PeerPolicy> = Arc::new(right.records());
        let left_transport = left.transport;
        let right_transport = right.transport;
        let (left_outcome, right_outcome) = within(&sim, Duration::from_secs(60), async {
            tokio::join!(
                mahbot_peers::internals::peer::tunnel::open(
                    &left_client,
                    &right_id,
                    &left_identity,
                    &runtime,
                    Arc::clone(&left_policy),
                    &left_transport,
                    &*left_moment,
                ),
                mahbot_peers::internals::peer::tunnel::open(
                    &right_client,
                    &left_id,
                    &right_identity,
                    &runtime,
                    Arc::clone(&right_policy),
                    &right_transport,
                    &*right_moment,
                ),
            )
        })
        .await?;
        let left_outcome =
            left_outcome.map_err(|error| format!("the left machine's tunnel failed: {error:?}"))?;
        let right_outcome = right_outcome
            .map_err(|error| format!("the right machine's tunnel failed: {error:?}"))?;
        let _held = (left_outcome, right_outcome);
        let render = rendered(&beacon, &sim);
        let carried = render.matches("carried between").count();
        if carried != 1 {
            return Err(format!(
                "the beacon carries {carried} tunnels for the pair, not one: {render:?}"
            ));
        }
        Ok(())
    })
}

pub(crate) fn teaches_no_address() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let pair = tunnelled(&sim, &beacon).await?;
        pair.assert_tunnelled()?;
        for (side, machine, peer) in [
            ("left", &pair.left, pair.right.fingerprint()),
            ("right", &pair.right, pair.left.fingerprint()),
        ] {
            let record = machine
                .records()
                .get(&peer)
                .ok_or_else(|| format!("the {side} side lost the pair's record"))?;
            if record.last_address().is_some() || !record.addresses().is_empty() {
                return Err(format!(
                    "a tunnelled connection taught the {side} side's record an address"
                ));
            }
        }
        pair.left_keeper.abort();
        pair.right_keeper.abort();
        pair.left_live
            .close(0u32.into(), b"the case ends the connection");
        pair.right_live
            .close(0u32.into(), b"the case ends the connection");
        let next = within(
            &sim,
            Duration::from_secs(180),
            crate::connect::dial(
                sim.clock(),
                &pair.left_managed.connections,
                &pair.left_managed.endpoint,
                &pair.right.fingerprint(),
            ),
        )
        .await?;
        match &next {
            Err(
                ConnectFailure::TunnelRefused { .. } | ConnectFailure::BeaconUnreachable { .. },
            ) => {}
            Ok(_) => {
                return Err(
                    "a dial with neither side asking for a tunnel was answered a connection"
                        .to_owned(),
                );
            }
            other => {
                return Err(format!(
                    "the next dial was answered {other:?}, not the direct path and then the tunnel"
                ));
            }
        }
        let record = pair
            .left
            .records()
            .get(&pair.right.fingerprint())
            .ok_or("the left's record vanished")?;
        if record.last_address().is_some() || !record.addresses().is_empty() {
            return Err("the next dial taught the record an address".to_owned());
        }
        let sentence = next
            .err()
            .map(|failure| failure.to_string())
            .unwrap_or_default();
        if sentence.contains("127.0.0.1:1") || sentence.contains("127.0.0.1:2") {
            return Err(format!(
                "a refusal names the tunnel's synthetic address: {sentence}"
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_tunnel_of_another_build_is_refused() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let spoken = mahbot_peers::internals::peer::PROTOCOL_VERSION;
        let theirs = spoken + 1;
        let main = sim.machine().map_err(io_error)?;
        let laptop = sim.machine().map_err(io_error)?;
        let laptop_id = laptop.fingerprint();
        let main_id = main.fingerprint();
        pair_without_address(&main, &laptop)?;
        sim.link().blocks(main.addr(), laptop.addr());
        sim.link().blocks(laptop.addr(), main.addr());
        let managed = Managed::start(&sim, &beacon, &main, &main.records())?;
        let client = beacon.client(&laptop)?;
        let runtime = sim.clock().runtime();
        let policy: Arc<dyn PeerPolicy> = Arc::new(laptop.records());
        let identity = laptop.identity.clone();
        let transport = laptop.transport;
        let moment = crate::messages::layer_moment(sim.clock().clone());
        let asking = tokio::spawn(async move {
            let mut last = String::from("the beacon never answered");
            for _ in 0..120 {
                match mahbot_peers::internals::peer::tunnel::open(
                    &client,
                    &main_id,
                    &identity,
                    &runtime,
                    Arc::clone(&policy),
                    &transport,
                    &*moment,
                )
                .await
                {
                    Ok(tunnelled) => {
                        let connection = tunnelled.connection.clone();
                        if laptop_id < main_id {
                            if let Ok((mut send, mut recv)) = connection.open_bi().await {
                                let _ = send.write_all(&[theirs]).await;
                                let _ = send.finish();
                                let _ = recv.read_to_end(MAX_EXCHANGE_BYTES).await;
                            }
                        } else {
                            answer_version(&connection, theirs).await;
                        }
                        let _ = connection.closed().await;
                        return Ok::<(), String>(());
                    }
                    Err(error) => last = format!("{error:?}"),
                }
                tokio::task::yield_now().await;
            }
            Err(format!("the tunnel was never carried: {last}"))
        });
        let (state, failure) = within(
            &sim,
            Duration::from_secs(120),
            managed.connections.ensure(&managed.endpoint, &laptop_id),
        )
        .await?;
        asking.abort();
        match &failure {
            Some(ConnectFailure::Version {
                spoken: ours,
                theirs: answered,
                ..
            }) if *ours == spoken && *answered == theirs => {}
            other => {
                return Err(format!(
                    "a tunnel of another build was answered `{other:?}`, not as its version"
                ));
            }
        }
        if managed.connections.live(&laptop_id).is_some() {
            return Err("a tunnel of another build was adopted".to_owned());
        }
        match state {
            DialRecovery::Exhausted {
                last:
                    Some(ConnectFailure::Version {
                        spoken: ours,
                        theirs: answered,
                        ..
                    }),
                ..
            } if ours == spoken && answered == theirs => {}
            other => {
                return Err(format!(
                    "a tunnel of another build left the pair reading `{other}`, not the version \
                     fact"
                ));
            }
        }
        let refusal = mahbot_peers::internals::peer::refusal::from_connect(
            failure.expect("the match above proved the dial answered a version"),
        );
        let text = refusal.to_string();
        if !text.contains("a connection that answered with") || text.contains("address") {
            return Err(format!(
                "the refusal a tunnelled disagreement becomes names an address: {text}"
            ));
        }
        let rows = main
            .audit()?
            .entries()
            .str_err()?
            .into_iter()
            .filter(|entry| {
                matches!(
                    entry.act,
                    mahbot_peers::internals::peer::Act::VersionRefused { .. }
                )
            })
            .count();
        if rows != 1 {
            return Err(format!("the dial wrote {rows} version rows, not one"));
        }
        Ok(())
    })
}

/// A dial that abandons a tunnel setup once the beacon carries the pair, and the beacon frees the
/// carried place promptly rather than at its hold.
async fn abandoned_setup(sim: &Sim, beacon: &TestBeacon) -> Result<(), String> {
    let outcome = {
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        pair_without_address(&left, &right)?;
        let left_managed = Managed::start(sim, beacon, &left, &left.records())?;
        let right_managed = Managed::start(sim, beacon, &right, &right.records())?;
        sim.link().blocks(left.addr(), right.addr());
        sim.link().blocks(right.addr(), left.addr());
        // With every datagram on the clock, the setup stays in flight between advances, so the
        // case can drop it while it is carried and not yet adopted.
        sim.link()
            .set_plan(FaultPlan::Latency(Duration::from_millis(200)));
        let left_peer = right.fingerprint();
        let right_peer = left.fingerprint();
        let left_dial = spawn_dial(sim, &left_managed, left_peer);
        let right_dial = spawn_dial(sim, &right_managed, right_peer);
        let abort = || {
            left_dial.abort();
            right_dial.abort();
        };
        let carried = sim
            .clock()
            .advance_until(Duration::from_secs(120), Duration::from_millis(10), || {
                rendered(beacon, sim).contains(" carried ")
            })
            .await;
        if !carried {
            abort();
            return Err("the beacon never carried the tunnel the case abandons".to_owned());
        }
        // A side reading the peer's version has finished the tunnel handshake and not adopted.
        let exchanging = sim
            .clock()
            .advance_until(Duration::from_secs(60), Duration::from_millis(10), || {
                exchanging(&left_managed.connections) > 0
                    || exchanging(&right_managed.connections) > 0
            })
            .await;
        if !exchanging {
            abort();
            return Err("the tunnel setup never reached the version exchange".to_owned());
        }
        if left_dial.is_finished() || right_dial.is_finished() {
            abort();
            return Err("the dial finished before the case could abandon it".to_owned());
        }
        for (side, manager, peer) in [
            ("left", &left_managed.connections, left_peer),
            ("right", &right_managed.connections, right_peer),
        ] {
            if manager.route(&peer) == Some(Route::Beacon) {
                abort();
                return Err(format!(
                    "the {side} side adopted the tunnel before it was abandoned"
                ));
            }
        }
        abort();
        let _ = left_dial.await;
        let _ = right_dial.await;
        let released = sim
            .clock()
            .advance_until(Duration::from_secs(5), Duration::from_millis(50), || {
                !rendered(beacon, sim).contains(" carried ")
            })
            .await;
        if !released {
            return Err(format!(
                "an abandoned tunnel setup kept the beacon's carried place, not freed within 5s \
                 of its {TUNNEL_HOLD:?} hold"
            ));
        }
        Ok(())
    };
    sim.link().set_plan(FaultPlan::Clean);
    outcome
}

fn spawn_dial(
    sim: &Sim,
    managed: &Managed,
    peer: mahbot_peers::identity::PeerId,
) -> tokio::task::JoinHandle<Result<Connection, ConnectFailure>> {
    let clock = sim.clock().clone();
    let connections = Arc::clone(&managed.connections);
    let endpoint = managed.endpoint.clone();
    tokio::spawn(async move { crate::connect::dial(&clock, &connections, &endpoint, &peer).await })
}

pub(crate) fn tunnel_teardown() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        abandoned_setup(&sim, &beacon).await?;
        let pair = tunnelled(&sim, &beacon).await?;
        pair.assert_tunnelled()?;
        pair.left_keeper.abort();
        pair.right_keeper.abort();
        pair.left_live
            .close(0u32.into(), b"the case ends the connection");
        pair.right_live
            .close(0u32.into(), b"the case ends the connection");
        within(&sim, Duration::from_secs(120), async {
            loop {
                let render = rendered(&beacon, &sim);
                if !render.contains("carried") {
                    return Ok::<(), String>(());
                }
                sim.clock().advance(Duration::from_millis(100)).await;
            }
        })
        .await??;
        let left_dials = pair.right.fingerprint();
        let right_dials = pair.left.fingerprint();
        let (left_again, right_again) = within(&sim, Duration::from_secs(180), async {
            tokio::join!(
                crate::connect::dial(
                    sim.clock(),
                    &pair.left_managed.connections,
                    &pair.left_managed.endpoint,
                    &left_dials
                ),
                crate::connect::dial(
                    sim.clock(),
                    &pair.right_managed.connections,
                    &pair.right_managed.endpoint,
                    &right_dials
                ),
            )
        })
        .await?;
        left_again.map_err(|failure| format!("the second left dial answered {failure}"))?;
        right_again.map_err(|failure| format!("the second right dial answered {failure}"))?;
        for (side, manager, peer) in [
            (
                "left",
                &pair.left_managed.connections,
                pair.right.fingerprint(),
            ),
            (
                "right",
                &pair.right_managed.connections,
                pair.left.fingerprint(),
            ),
        ] {
            if manager.route(&peer) != Some(Route::Beacon) {
                return Err(format!(
                    "the {side} side's second dial is not carried by the beacon: {:?}",
                    manager.route(&peer)
                ));
            }
        }
        let render = rendered(&beacon, &sim);
        if render.matches(" carried ").count() != 1 {
            return Err(format!(
                "the beacon carries {} tunnels after the second dial, not one: {render:?}",
                render.matches(" carried ").count()
            ));
        }
        Ok(())
    })
}

/// A live direct connection always wins, and a pair is never carried by the beacon while a
/// direct path works.
pub(crate) fn direct_wins() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let pair = tunnelled(&sim, &beacon).await?;
        pair.assert_tunnelled()?;
        pair.right_keeper.abort();
        sim.link().unblocks(pair.left.addr(), pair.right.addr());
        sim.link().unblocks(pair.right.addr(), pair.left.addr());
        // The case tells the left where the right is and drops the tunnel: the left's own keeper
        // dials again, and a direct path is what it finds.
        pair.left
            .records()
            .record_address(&pair.right.fingerprint(), pair.right.addr(), NOW)
            .str_err()?;
        pair.left_managed
            .connections
            .disconnect(&pair.right.fingerprint());
        let settled = within(&sim, Duration::from_secs(120), async {
            loop {
                let left = pair
                    .left_managed
                    .connections
                    .route(&pair.right.fingerprint());
                let right = pair
                    .right_managed
                    .connections
                    .route(&pair.left.fingerprint());
                if left == Some(Route::Direct)
                    && right == Some(Route::Direct)
                    && pair.left_live.close_reason().is_some()
                    && pair.right_live.close_reason().is_some()
                {
                    return Ok::<(), String>(());
                }
                sim.clock().advance(Duration::from_millis(100)).await;
            }
        })
        .await;
        if settled.is_err() {
            return Err(format!(
                "the pair did not settle on the direct connection: left {:?}, right {:?}, the \
                 tunnel's connections {} and {}",
                pair.left_managed
                    .connections
                    .route(&pair.right.fingerprint()),
                pair.right_managed
                    .connections
                    .route(&pair.left.fingerprint()),
                pair.left_live.close_reason().map_or("open", |_| "closed"),
                pair.right_live.close_reason().map_or("open", |_| "closed"),
            ));
        }
        within(&sim, Duration::from_secs(120), async {
            loop {
                let render = rendered(&beacon, &sim);
                if !render.contains("carried") {
                    return Ok::<(), String>(());
                }
                sim.clock().advance(Duration::from_millis(100)).await;
            }
        })
        .await??;
        Ok(())
    })
}

/// The beacon holds a request for one consent window, so a peer asking seconds later is still
/// carried in the same attempt.
pub(crate) fn asks_apart() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        pair_without_address(&left, &right)?;
        let left_managed = Managed::start(&sim, &beacon, &left, &left.records())?;
        let right_managed = Managed::start(&sim, &beacon, &right, &right.records())?;
        sim.link().blocks(left.addr(), right.addr());
        sim.link().blocks(right.addr(), left.addr());
        let left_dial = {
            let clock = sim.clock().clone();
            let connections = Arc::clone(&left_managed.connections);
            let endpoint = left_managed.endpoint.clone();
            let peer = right.fingerprint();
            tokio::spawn(async move {
                crate::connect::dial(&clock, &connections, &endpoint, &peer).await
            })
        };
        let registry = beacon.registry();
        let held = sim
            .clock()
            .advance_until(Duration::from_secs(60), Duration::from_millis(100), || {
                registry
                    .lock()
                    .expect("the beacon registry is not poisoned")
                    .render(sim.clock().elapsed())
                    .contains("waiting")
            })
            .await;
        if !held {
            return Err("the beacon never held the left's tunnel request".to_owned());
        }
        sim.clock().advance(Duration::from_secs(2)).await;
        let right_dials = left.fingerprint();
        let right_live = within(
            &sim,
            Duration::from_secs(120),
            crate::connect::dial(
                sim.clock(),
                &right_managed.connections,
                &right_managed.endpoint,
                &right_dials,
            ),
        )
        .await?
        .map_err(|failure| format!("the right dial answered {failure}"))?;
        let left_live = within(&sim, Duration::from_secs(120), left_dial)
            .await?
            .map_err(|error| format!("the left's dial task failed: {error}"))?
            .map_err(|failure| format!("the left dial answered {failure}"))?;
        assert_carried([
            (
                "left",
                &left_managed.connections,
                right.fingerprint(),
                &left_live,
            ),
            (
                "right",
                &right_managed.connections,
                left.fingerprint(),
                &right_live,
            ),
        ])
    })
}

pub(crate) fn a_withdrawal_is_not_bypassed() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        pair_without_address(&left, &right)?;
        let left_managed = Managed::start(&sim, &beacon, &left, &left.records())?;
        let right_managed = Managed::start(&sim, &beacon, &right, &right.records())?;
        sim.link().blocks(left.addr(), right.addr());
        sim.link().blocks(right.addr(), left.addr());
        let egor = PersonName::new("egor").str_err()?;
        right
            .rights()?
            .withdraw_trust(&left.fingerprint(), egor.clone())
            .str_err()?;
        let left_dials = right.fingerprint();
        let right_dials = left.fingerprint();
        let (left_answer, right_answer) = within(&sim, Duration::from_secs(180), async {
            tokio::join!(
                crate::connect::dial(
                    sim.clock(),
                    &left_managed.connections,
                    &left_managed.endpoint,
                    &left_dials
                ),
                crate::connect::dial(
                    sim.clock(),
                    &right_managed.connections,
                    &right_managed.endpoint,
                    &right_dials
                ),
            )
        })
        .await?;
        match &left_answer {
            Err(
                ConnectFailure::TunnelRefused { .. } | ConnectFailure::BeaconUnreachable { .. },
            ) => {}
            other => {
                return Err(format!(
                    "a dial to a pair that withdrew this machine was answered {other:?}, not a \
                     tunnel that could not form"
                ));
            }
        }
        match &right_answer {
            Err(ConnectFailure::NotTrusted { .. }) => {}
            other => {
                return Err(format!(
                    "the machine that withdrew answered {other:?}, not the withdrawal"
                ));
            }
        }
        for (side, manager, peer) in [
            ("left", &left_managed.connections, right.fingerprint()),
            ("right", &right_managed.connections, left.fingerprint()),
        ] {
            if manager.live(&peer).is_some() {
                return Err(format!(
                    "the {side} side holds a connection for a pair whose trust was withdrawn"
                ));
            }
        }
        // Restoring right's trust and withdrawing left's during the tunnel's exchange keeps the
        // tunnel out.
        right
            .rights()?
            .restore_trust(
                &super::support::pair(&left, &super::rights::label("admin")?),
                egor.clone(),
            )
            .str_err()?;
        left_managed.connections.wake(&right.fingerprint());
        right_managed.connections.wake(&left.fingerprint());
        let connections = Arc::clone(&left_managed.connections);
        let rights = left.rights()?;
        let right_peer = right.fingerprint();
        let withdraw = egor;
        let (left_answer, _right_answer, withdrawn) =
            within(&sim, Duration::from_secs(180), async {
                tokio::join!(
                    crate::connect::dial(
                        sim.clock(),
                        &left_managed.connections,
                        &left_managed.endpoint,
                        &left_dials,
                    ),
                    crate::connect::dial(
                        sim.clock(),
                        &right_managed.connections,
                        &right_managed.endpoint,
                        &right_dials,
                    ),
                    async move {
                        while exchanging(&connections) == 0 {
                            tokio::task::yield_now().await;
                        }
                        rights.withdraw_trust(&right_peer, withdraw).str_err()?;
                        Ok::<(), String>(())
                    }
                )
            })
            .await?;
        withdrawn?;
        if !matches!(left_answer, Err(ConnectFailure::NotTrusted { .. })) {
            return Err(format!(
                "a tunnel withdrawn during its exchange answered `{left_answer:?}`, not the \
                 withdrawal"
            ));
        }
        if left_managed
            .connections
            .live(&right.fingerprint())
            .is_some()
        {
            return Err(
                "the withdrawing side adopted a tunnel whose trust was withdrawn during its exchange"
                    .to_owned(),
            );
        }
        match left_managed.connections.recovery(&right.fingerprint()) {
            DialRecovery::Stopped {
                cause: StopCause::NotTrusted(_),
            } => {}
            other => {
                return Err(format!(
                    "a tunnel withdrawn during its exchange left the pair reading `{other}`"
                ));
            }
        }
        Ok(())
    })
}

pub(crate) fn no_beacon() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let left = sim.machine().map_err(io_error)?;
        let empty = sim.machine().map_err(io_error)?;
        let silent = sim.machine().map_err(io_error)?;
        record_pair(&left.records(), &empty)?;
        let managed = Managed::start_without_beacon(&sim, &left, &left.records())?;
        let nowhere = within(
            &sim,
            Duration::from_secs(60),
            crate::connect::dial(
                sim.clock(),
                &managed.connections,
                &managed.endpoint,
                &empty.fingerprint(),
            ),
        )
        .await?;
        match nowhere {
            Err(ConnectFailure::Nowhere { .. }) => {}
            other => {
                return Err(format!(
                    "a pair with no address and no beacon answered {other:?}, not nowhere"
                ));
            }
        }
        let dead: SocketAddr = "198.51.100.77:1".parse().expect("a valid address");
        record_pair(&left.records(), &silent)?;
        left.records()
            .record_address(&silent.fingerprint(), dead, NOW)
            .str_err()?;
        let direct = within(
            &sim,
            Duration::from_secs(60),
            crate::connect::dial(
                sim.clock(),
                &managed.connections,
                &managed.endpoint,
                &silent.fingerprint(),
            ),
        )
        .await?;
        match &direct {
            Err(ConnectFailure::BeaconUnreachable { cause, .. }) => {
                if !cause.contains(&dead.to_string()) {
                    return Err(format!(
                        "the refusal does not name the address it dialled: {cause}"
                    ));
                }
                if !cause.contains("no beacon is configured") {
                    return Err(format!(
                        "the refusal does not say there was no beacon: {cause}"
                    ));
                }
            }
            other => {
                return Err(format!(
                    "a remembered address that answered nothing answered {other:?}"
                ));
            }
        }
        if managed.connections.route(&silent.fingerprint()).is_some() {
            return Err("a pair with no beacon has a route".to_owned());
        }
        let render = rendered(&beacon, &sim);
        if render.contains("tunnel") {
            return Err(format!(
                "a pair with no beacon configured used one: {render:?}"
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_refusal_is_named() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let identity = crate::root::detached_identity().map_err(io_error)?;
        let mut texts = Vec::new();
        for (answer, expected) in [
            (BeaconRefusal::TunnelNotAsked, Some(TunnelReason::NotAsked)),
            (BeaconRefusal::TunnelFull, Some(TunnelReason::AtCapacity)),
            (BeaconRefusal::TunnelCarried, None),
        ] {
            let rogue = RogueBeacon::start(
                &sim,
                &identity,
                Rogue::Reply(Response::Refused(answer).encode()),
            )?;
            let left = sim.machine().map_err(io_error)?;
            let peer = sim.machine().map_err(io_error)?;
            record_pair(&left.records(), &peer)?;
            let endpoint = left.endpoint().str_err()?;
            let manager = Connections::new(
                &left.identity,
                left.records(),
                crate::messages::manager_moment(&sim),
                Some(Beacon::new(
                    endpoint.clone(),
                    sim.clock().runtime(),
                    rogue.address(),
                    identity.fingerprint(),
                    left.identity.clone(),
                )),
                sim.clock().runtime(),
                &left.transport,
            )
            .str_err()?;
            let failure = within(
                &sim,
                Duration::from_secs(120),
                crate::connect::dial(sim.clock(), &manager, &endpoint, &peer.fingerprint()),
            )
            .await?;
            let failure = match failure {
                Ok(_) => {
                    return Err(format!(
                        "a beacon answering {answer:?} to every tunnel request carried the pair"
                    ));
                }
                Err(failure) => failure,
            };
            let shape = match expected {
                Some(reason) => {
                    matches!(&failure, ConnectFailure::TunnelRefused { reason: held, .. } if *held == reason)
                }
                None => matches!(&failure, ConnectFailure::Carried),
            };
            if !shape {
                return Err(format!(
                    "a beacon answering {answer:?} was reported as {failure:?}, not as {expected:?}"
                ));
            }
            let refusal = mahbot_peers::internals::peer::refusal::from_connect(failure);
            match expected {
                Some(reason) => {
                    if refusal != (Refusal::Tunnel { reason }) {
                        return Err(format!(
                            "{answer:?} reaches the product as {refusal}, not the tunnel's own \
                             reason"
                        ));
                    }
                    if refusal.person_can_help() != (reason == TunnelReason::AtCapacity) {
                        return Err(format!(
                            "{answer:?} answers {} about a person's act, and only the beacon's \
                             capacity is a person's to enlarge",
                            refusal.person_can_help()
                        ));
                    }
                }
                None => {
                    if !matches!(refusal, Refusal::Momentary { .. }) {
                        return Err(format!(
                            "{answer:?} reaches the product as {refusal}, not as a moment"
                        ));
                    }
                }
            }
            texts.push(refusal.to_string());
        }
        for (at, text) in texts.iter().enumerate() {
            if texts[..at].contains(text) {
                return Err(format!(
                    "two of the beacon's answers reach a product as {text:?}"
                ));
            }
        }
        Ok(())
    })
}

/// The pair closes its own connection, so the link records the end as this machine's and neither
/// side blames the beacon.
pub(crate) fn a_close_is_not_blamed() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let pair = tunnelled(&sim, &beacon).await?;
        pair.assert_tunnelled()?;
        pair.left_live
            .close(0u32.into(), b"the pair's connection ends");
        for (side, manager, peer, ended) in [
            (
                "left",
                &pair.left_managed.connections,
                pair.right.fingerprint(),
                &pair.left_live,
            ),
            (
                "right",
                &pair.right_managed.connections,
                pair.left.fingerprint(),
                &pair.right_live,
            ),
        ] {
            let named = within(&sim, Duration::from_secs(120), async {
                loop {
                    let judged = match manager.recovery(&peer) {
                        DialRecovery::Stopped { cause } => {
                            return Err(format!(
                                "the pair stopped after closing its own tunnel: {cause}"
                            ));
                        }
                        DialRecovery::Unwatched => false,
                        DialRecovery::Connected => !manager
                            .live(&peer)
                            .is_some_and(|live| live.stable_id() == ended.stable_id()),
                        _ => true,
                    };
                    if judged {
                        return Ok::<Option<ConnectFailure>, String>(
                            mahbot_peers::internals::peer::last_failure(manager, &peer),
                        );
                    }
                    sim.clock().advance(Duration::from_millis(100)).await;
                }
            })
            .await??;
            if let Some(ConnectFailure::TunnelEnded { cause, .. }) = &named
                && (cause == TUNNEL_GONE_CAUSE || cause == TUNNEL_LIMIT_CAUSE)
            {
                return Err(format!(
                    "the {side} side blames the beacon for a tunnel the pair closed: {cause}"
                ));
            }
        }
        within(&sim, Duration::from_secs(180), async {
            loop {
                if pair
                    .left_managed
                    .connections
                    .route(&pair.right.fingerprint())
                    == Some(Route::Beacon)
                    && pair
                        .right_managed
                        .connections
                        .route(&pair.left.fingerprint())
                        == Some(Route::Beacon)
                {
                    return Ok::<(), String>(());
                }
                sim.clock().advance(Duration::from_millis(100)).await;
            }
        })
        .await??;
        Ok(())
    })
}

pub(crate) fn beacon_gone() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let pair = tunnelled(&sim, &beacon).await?;
        pair.assert_tunnelled()?;
        let other = sim.machine().map_err(io_error)?;
        pair_both(&pair.left, &other)?;
        let _other_managed = Managed::start(&sim, &beacon, &other, &other.records())?;
        let direct = within(
            &sim,
            Duration::from_secs(60),
            crate::connect::dial(
                sim.clock(),
                &pair.left_managed.connections,
                &pair.left_managed.endpoint,
                &other.fingerprint(),
            ),
        )
        .await?
        .map_err(|failure| format!("the direct dial answered {failure}"))?;
        if pair.left_managed.connections.route(&other.fingerprint()) != Some(Route::Direct) {
            return Err("the third machine's pair is not direct".to_owned());
        }
        beacon.close();
        poll_until(&sim, Duration::from_secs(120), || {
            Ok(pair
                .left_managed
                .connections
                .live(&pair.right.fingerprint())
                .is_none()
                .then_some(()))
        })
        .await?;
        if pair
            .left_managed
            .connections
            .route(&pair.right.fingerprint())
            .is_some()
        {
            return Err("a dead tunnel still names a route".to_owned());
        }
        let named = within(&sim, Duration::from_secs(120), async {
            loop {
                match pair
                    .left_managed
                    .connections
                    .recovery(&pair.right.fingerprint())
                {
                    DialRecovery::Stopped { cause } => {
                        return Err(format!(
                            "a dead tunnel stopped the pair instead of retrying: {cause}"
                        ));
                    }
                    DialRecovery::Waiting {
                        last: Some(failure),
                        ..
                    }
                    | DialRecovery::Exhausted {
                        last: Some(failure),
                        ..
                    } => {
                        let text = failure.to_string();
                        if text.contains("beacon") {
                            return Ok::<String, String>(text);
                        }
                    }
                    _ => {}
                }
                sim.clock().advance(Duration::from_millis(100)).await;
            }
        })
        .await??;
        if !named.contains("beacon") {
            return Err(format!(
                "the recovery does not name the beacon the tunnel lost: {named}"
            ));
        }
        if pair
            .left_managed
            .connections
            .live(&other.fingerprint())
            .is_none()
        {
            return Err("the beacon's death took a direct pair with it".to_owned());
        }
        within(
            &sim,
            Duration::from_secs(30),
            super::support::carries(&direct),
        )
        .await??;
        if pair.left_managed.connections.route(&other.fingerprint()) != Some(Route::Direct) {
            return Err("the surviving pair no longer names a direct route".to_owned());
        }
        Ok(())
    })
}

/// The limit is the beacon's own message inside the tunnel, resetting the stream with its code.
pub(crate) fn limit_is_named() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon =
            TestBeacon::start_with_tunnel(&sim, 4 * 1024 * 1024, 64 * 1024).map_err(io_error)?;
        let pair = tunnelled(&sim, &beacon).await?;
        pair.assert_tunnelled()?;
        let moved = within(&sim, Duration::from_secs(120), async {
            let (mut send, _recv) = pair
                .left_live
                .open_bi()
                .await
                .map_err(|error| format!("the pair opened no stream: {error}"))?;
            let block = vec![0x33u8; 128 * 1024];
            let _ = send.write_all(&block).await;
            let _ = send.finish();
            tokio::task::yield_now().await;
            Ok::<(), String>(())
        })
        .await
        .map_err(|spent| format!("the bytes did not move: {spent}"))?;
        moved?;
        within(&sim, Duration::from_secs(120), async {
            loop {
                if pair.left_live.close_reason().is_some()
                    && pair.right_live.close_reason().is_some()
                {
                    return Ok::<(), String>(());
                }
                sim.clock().advance(Duration::from_millis(100)).await;
            }
        })
        .await
        .map_err(|spent| format!("the connection never closed: {spent}"))??;
        within(&sim, Duration::from_secs(120), async {
            loop {
                if let Some(failure) = mahbot_peers::internals::peer::last_failure(
                    &pair.left_managed.connections,
                    &pair.right.fingerprint(),
                ) && failure.to_string().contains("byte limit")
                {
                    return Ok::<String, String>(failure.to_string());
                }
                if matches!(
                    pair.left_managed
                        .connections
                        .recovery(&pair.right.fingerprint()),
                    DialRecovery::Stopped { .. }
                ) {
                    return Err(format!(
                        "the limit stopped the pair instead of retrying: {:?}",
                        pair.left_managed
                            .connections
                            .recovery(&pair.right.fingerprint())
                    ));
                }
                sim.clock().advance(Duration::from_millis(10)).await;
            }
        })
        .await??;
        within(&sim, Duration::from_secs(180), async {
            loop {
                if pair
                    .left_managed
                    .connections
                    .route(&pair.right.fingerprint())
                    == Some(Route::Beacon)
                {
                    return Ok::<(), String>(());
                }
                sim.clock().advance(Duration::from_millis(100)).await;
            }
        })
        .await
        .map_err(|spent| format!("the pair did not come back on a fresh tunnel: {spent}"))??;
        Ok(())
    })
}

/// A tunnel whose connection carries nothing at all for `TUNNEL_HOLD` is reset: a pair that
/// disables keep-alives spends its place. A live keep-alive renews it, which
/// `a_tunnel_kept_alive_by_keep_alives_keeps_its_place` proves.
pub(crate) fn a_tunnel_that_earns_nothing_loses_its_place() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let idle = TUNNEL_HOLD + Duration::from_mins(10);
        let left = sim
            .machine()
            .map_err(io_error)?
            .with_keep_alive(None)
            .with_idle_timeout(idle);
        let right = sim
            .machine()
            .map_err(io_error)?
            .with_keep_alive(None)
            .with_idle_timeout(idle);
        let pair = tunnelled_with(&sim, &beacon, left, right).await?;
        pair.assert_tunnelled()?;
        within(&sim, TUNNEL_HOLD + Duration::from_secs(60), async {
            loop {
                if pair.left_live.close_reason().is_some()
                    && pair.right_live.close_reason().is_some()
                {
                    return Ok::<(), String>(());
                }
                sim.clock().advance(Duration::from_secs(10)).await;
            }
        })
        .await
        .map_err(|spent| format!("the place never ran out: {spent}"))??;
        within(&sim, Duration::from_secs(120), async {
            loop {
                if let Some(failure) = mahbot_peers::internals::peer::last_failure(
                    &pair.left_managed.connections,
                    &pair.right.fingerprint(),
                ) && failure.to_string().contains(TUNNEL_EXPIRED_CAUSE)
                {
                    return Ok::<String, String>(failure.to_string());
                }
                if matches!(
                    pair.left_managed
                        .connections
                        .recovery(&pair.right.fingerprint()),
                    DialRecovery::Stopped { .. }
                ) {
                    return Err(format!(
                        "the spent place stopped the pair instead of retrying: {:?}",
                        pair.left_managed
                            .connections
                            .recovery(&pair.right.fingerprint())
                    ));
                }
                sim.clock().advance(Duration::from_millis(100)).await;
            }
        })
        .await??;
        within(&sim, Duration::from_secs(180), async {
            loop {
                if pair
                    .left_managed
                    .connections
                    .route(&pair.right.fingerprint())
                    == Some(Route::Beacon)
                {
                    return Ok::<(), String>(());
                }
                sim.clock().advance(Duration::from_millis(100)).await;
            }
        })
        .await
        .map_err(|spent| format!("the pair did not come back on a fresh tunnel: {spent}"))??;
        Ok(())
    })
}

/// Keep-alive traffic counts as life for the tunnel: a live connection whose only traffic is its
/// keep-alives keeps its place past `TUNNEL_HOLD`, and stays on the beacon route. A write that
/// accepts no bytes for the hold still loses the place while the opposite direction is busy, and
/// frees it.
pub(crate) fn a_tunnel_kept_alive_by_keep_alives_keeps_its_place() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let pair = tunnelled(&sim, &beacon).await?;
        pair.assert_tunnelled()?;
        let mut waited = Duration::ZERO;
        let bound = TUNNEL_HOLD + Duration::from_secs(60);
        while waited < bound {
            sim.clock().advance(Duration::from_secs(10)).await;
            waited += Duration::from_secs(10);
            if pair.left_live.close_reason().is_some() || pair.right_live.close_reason().is_some() {
                return Err(format!(
                    "a live quiet connection lost its tunnel after {waited:?}, before {bound:?}"
                ));
            }
        }
        pair.assert_tunnelled()?;

        // A blocked write is the other way a place runs out: the second side never reads its tunnel
        // stream, the first floods it so the beacon's write blocks, and the opposite direction keeps
        // carrying traffic past the shared hold. The blocked direction must still expire after
        // `TUNNEL_HOLD`, reset both directions with `TUNNEL_EXPIRED_CODE`, and free the carried
        // place.
        let (sim, beacon) = world()?;
        let first = sim.machine().map_err(io_error)?;
        let second = sim.machine().map_err(io_error)?;
        let first_session = session(&sim, &beacon, &first).await?;
        let second_session = session(&sim, &beacon, &second).await?;
        let now = moment_now(&sim);
        let first_handle = handle_of(&first.fingerprint(), now);
        let second_handle = handle_of(&second.fingerprint(), now);
        let (first_tunnel, second_tunnel) = paired_tunnels(
            &sim,
            &first_session,
            &second_session,
            first_handle,
            second_handle,
        )
        .await?;
        if !rendered(&beacon, &sim).contains(" carried ") {
            return Err("the beacon did not carry the tunnel whose write will block".to_owned());
        }
        let (mut first_send, mut first_recv, _first_connection) = first_tunnel.into_parts();
        let (mut second_send, second_recv, _second_connection) = second_tunnel.into_parts();
        let filler = tokio::spawn(async move {
            let flood = vec![0x5au8; 3 * 1024 * 1024];
            first_send.write_all(&flood).await
        });
        let chunk = [0x33u8; 256];
        let mut got = [0u8; 256];
        let started = sim.clock().elapsed();
        let bound = TUNNEL_HOLD + Duration::from_secs(180);
        loop {
            if sim.clock().elapsed() - started > bound {
                filler.abort();
                return Err(format!(
                    "a blocked tunnel write outlived its {TUNNEL_HOLD:?} hold"
                ));
            }
            // The opposite direction keeps carrying traffic, so only the write bound can end it.
            match within(&sim, Duration::from_secs(5), second_send.write_all(&chunk)).await? {
                Ok(()) => {}
                Err(quinn::WriteError::Stopped(code))
                    if code.into_inner() == u64::from(TUNNEL_EXPIRED_CODE) =>
                {
                    break;
                }
                Err(other) => {
                    filler.abort();
                    return Err(format!(
                        "the opposite direction was stopped with {other:?}, not the expired code"
                    ));
                }
            }
            match within(
                &sim,
                Duration::from_secs(5),
                first_recv.read_exact(&mut got),
            )
            .await?
            {
                Ok(()) => {}
                Err(quinn::ReadExactError::ReadError(quinn::ReadError::Reset(code)))
                    if code.into_inner() == u64::from(TUNNEL_EXPIRED_CODE) => {}
                Err(other) => {
                    filler.abort();
                    return Err(format!(
                        "the opposite direction was reset with {other:?}, not the expired code"
                    ));
                }
            }
            sim.clock().advance(Duration::from_secs(10)).await;
        }
        let blocked = within(&sim, Duration::from_secs(5), filler)
            .await?
            .map_err(|error| format!("the blocked writer task failed: {error}"))?;
        match blocked {
            Err(quinn::WriteError::Stopped(code))
                if code.into_inner() == u64::from(TUNNEL_EXPIRED_CODE) => {}
            other => {
                return Err(format!(
                    "the blocked direction was stopped with {other:?}, not the expired code"
                ));
            }
        }
        let mut discard = vec![0u8; 64 * 1024];
        for (side, mut recv) in [("busy", first_recv), ("blocked", second_recv)] {
            within(&sim, Duration::from_secs(5), async {
                loop {
                    match recv.read(&mut discard).await {
                        Ok(Some(_)) => {}
                        Ok(None) => {
                            return Err(format!(
                                "the {side} direction finished instead of resetting"
                            ));
                        }
                        Err(quinn::ReadError::Reset(code))
                            if code.into_inner() == u64::from(TUNNEL_EXPIRED_CODE) =>
                        {
                            return Ok(());
                        }
                        Err(other) => {
                            return Err(format!(
                                "the {side} direction was reset with {other:?}, not the expired code"
                            ));
                        }
                    }
                }
            })
            .await??;
        }
        within(&sim, Duration::from_secs(5), async {
            loop {
                if !rendered(&beacon, &sim).contains(" carried ") {
                    return Ok::<(), String>(());
                }
                sim.clock().advance(Duration::from_millis(100)).await;
            }
        })
        .await??;
        Ok(())
    })
}

pub(crate) fn a_floor_holds_over_the_tunnel() -> Result<(), String> {
    block_on(async {
        let scaffold = pairing::scaffold()?;
        let words = "the host does not take messages";
        let floor: Arc<dyn mahbot_peers::peer::Floor> =
            Arc::new(|_pair: &Pair, capability: Capability| {
                (capability == Capability::WRITE).then(|| words.to_owned())
            });
        let (left_runner, right_runner) = pairing::runners(
            &scaffold,
            Supplies::default(),
            Supplies {
                floor,
                ..Supplies::default()
            },
            Some(pairing::binding(LEFT_ASSISTANT)?),
            Some(pairing::binding(RIGHT_ASSISTANT)?),
        )?;
        pairing::registered(&scaffold.sim, &left_runner, &right_runner).await?;
        scaffold
            .sim
            .link()
            .blocks(scaffold.left.addr(), scaffold.right.addr());
        scaffold
            .sim
            .link()
            .blocks(scaffold.right.addr(), scaffold.left.addr());
        pairing::joined_over(&scaffold, &left_runner, &right_runner, Route::Beacon).await?;
        left_runner
            .machine
            .send(&scaffold.right.fingerprint(), b"will you take this?")
            .str_err()?;
        super::support::floor_refused(
            &scaffold.sim,
            left_runner.machine.audit(),
            right_runner.machine.audit(),
            scaffold.right.fingerprint(),
            Capability::WRITE,
            words,
        )
        .await?;
        Ok(())
    })
}

pub(crate) fn carries_everything() -> Result<(), String> {
    block_on(async {
        let scaffold = pairing::scaffold()?;
        let source = Generated::new("tunnel-file", 2 * 1024 * 1024);
        let sink = Store::hashing();
        let reel = Reel::frames(1, 1024 * 1024);
        let viewer = Viewer::taking();
        let deliveries = Collected::new();
        let left = Supplies {
            source: Some(source.clone()),
            frames: Some(viewer.clone()),
            tools: Catalogue::new(vec![Tool::new("left-tool", "the left machine's one tool")]),
            ..Supplies::default()
        };
        let right = Supplies {
            deliveries: Some(deliveries.clone()),
            sink: Some(sink.clone()),
            capture: Some(reel.clone()),
            tools: Catalogue::new(vec![Tool::new(
                "right-tool",
                "the right machine's one tool",
            )]),
            ..Supplies::default()
        };
        let (left_runner, right_runner) = pairing::runners(
            &scaffold,
            left,
            right,
            Some(pairing::binding(LEFT_ASSISTANT)?),
            Some(pairing::binding(RIGHT_ASSISTANT)?),
        )?;
        pairing::registered(&scaffold.sim, &left_runner, &right_runner).await?;
        scaffold
            .sim
            .link()
            .blocks(scaffold.left.addr(), scaffold.right.addr());
        scaffold
            .sim
            .link()
            .blocks(scaffold.right.addr(), scaffold.left.addr());
        pairing::joined_over(&scaffold, &left_runner, &right_runner, Route::Beacon).await?;
        let pair = Pair::new(
            scaffold.left.fingerprint(),
            &Label::new(RIGHT_ASSISTANT).str_err()?,
        );
        let person = PersonName::new("egor").str_err()?;
        for capability in [
            Capability::WORK,
            Capability::PUT_FILES,
            Capability::SEE_SCREEN,
        ] {
            right_runner
                .machine
                .rights()
                .grant(&pair, capability, person.clone(), None)
                .str_err()?;
        }
        let body = b"carried by the beacon";
        left_runner
            .machine
            .send(&scaffold.right.fingerprint(), body)
            .str_err()?;
        poll_until(&scaffold.sim, SEAM_BUDGET, || {
            let held = deliveries.deliveries();
            let Some(first) = held.first() else {
                return Ok(None);
            };
            if first.sender != scaffold.left.fingerprint() {
                return Err("the delivered message names another author".to_owned());
            }
            if first.body != body {
                return Err("the delivered body is not the one composed".to_owned());
            }
            Ok(Some(()))
        })
        .await?;
        scaffold.executions.run(b"done".to_vec());
        let answer = within(
            &scaffold.sim,
            SEAM_BUDGET,
            left_runner.machine.request(
                &scaffold.right.fingerprint(),
                ActionId::from_bytes([0x21; 16]),
                b"do the thing",
            ),
        )
        .await?
        .str_err()?;
        match answer {
            ActionAnswer::Ran { result } if result == b"done" => {}
            other => return Err(format!("the action answered {other:?}")),
        }
        let offering = source.offering();
        let name = TransferName::new("tunnel-file").str_err()?;
        let transfer = left_runner
            .machine
            .offer(
                &scaffold.right.fingerprint(),
                name.clone(),
                offering.length,
                offering.digest,
            )
            .str_err()?;
        poll_until(&scaffold.sim, SEAM_BUDGET, || match transfer.state() {
            TransferState::Finished { .. } => Ok(Some(())),
            TransferState::Failed { failure } => Err(format!("the transfer failed: {failure:?}")),
            _ => Ok(None),
        })
        .await?;
        if !sink.finished(&scaffold.left.fingerprint(), &name) {
            return Err("the sink does not hold the whole file".to_owned());
        }
        if sink.held_bytes(&scaffold.left.fingerprint(), &name) != 2 * 1024 * 1024 {
            return Err("the sink holds the wrong number of bytes".to_owned());
        }
        let listing = within(
            &scaffold.sim,
            SEAM_BUDGET,
            left_runner
                .machine
                .list_tools(&scaffold.right.fingerprint()),
        )
        .await?
        .map_err(|refusal| refusal.to_string())?;
        match listing {
            Listing::Catalogue(tools) if tools.iter().any(|tool| tool.name() == "right-tool") => {}
            other => return Err(format!("the listing answered {other:?}")),
        }
        let view = within(
            &scaffold.sim,
            SEAM_BUDGET,
            left_runner.machine.view(
                &scaffold.right.fingerprint(),
                Want::new(1024 * 1024, MIN_INTERVAL),
            ),
        )
        .await?
        .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        poll_until(&scaffold.sim, SEAM_BUDGET, || {
            Ok((viewer.count() >= 1).then_some(()))
        })
        .await?;
        let frames = viewer.frames();
        if frames
            .first()
            .is_none_or(|frame| frame.len() != 1024 * 1024)
        {
            return Err(format!(
                "the view delivered {} frames of {:?} bytes, not one 1 MiB frame",
                frames.len(),
                frames.iter().map(Vec::len).collect::<Vec<_>>()
            ));
        }
        drop(view);
        poll_until(&scaffold.sim, SEAM_BUDGET, || {
            Ok(right_runner
                .machine
                .views()
                .running()
                .is_empty()
                .then_some(()))
        })
        .await?;
        let big = MAX_FRAME_BYTES;
        let views = MAX_IN_FLIGHT_BYTES / big;
        for _ in 0..views {
            if seed_live_view(
                right_runner.machine.views(),
                scaffold.left.fingerprint(),
                Direction::Watched,
                Some(&pair),
                Want::new(big, MIN_INTERVAL),
            )
            .is_none()
            {
                return Err("a watched view could not fill the in-flight budget".to_owned());
            }
        }
        let budget_name = TransferName::new("tunnel-budget").str_err()?;
        let throttled = left_runner
            .machine
            .offer(
                &scaffold.right.fingerprint(),
                budget_name.clone(),
                offering.length,
                offering.digest,
            )
            .str_err()?;
        poll_until(&scaffold.sim, SEAM_BUDGET, || match throttled.state() {
            TransferState::Throttled { retry_after } => {
                if retry_after < MIN_THROTTLE_WAIT {
                    Err(format!("a transfer budget wait was {retry_after:?}"))
                } else {
                    Ok(Some(()))
                }
            }
            TransferState::Failed { failure } => {
                Err(format!("a transfer past the budget failed: {failure:?}"))
            }
            _ => Ok(None),
        })
        .await?;
        clear_live_views(right_runner.machine.views());
        poll_until(&scaffold.sim, SEAM_BUDGET, || match throttled.state() {
            TransferState::Finished { .. } => Ok(Some(())),
            TransferState::Failed { failure } => Err(format!(
                "a transfer released from the budget failed: {failure:?}"
            )),
            _ => Ok(None),
        })
        .await?;
        if !sink.finished(&scaffold.left.fingerprint(), &budget_name) {
            return Err("the sink does not hold the released transfer".to_owned());
        }
        for _ in 0..views {
            if seed_live_view(
                left_runner.machine.views(),
                scaffold.right.fingerprint(),
                Direction::Watching,
                None,
                Want::new(big, MIN_INTERVAL),
            )
            .is_none()
            {
                return Err("a viewer view could not fill the outgoing in-flight budget".to_owned());
            }
        }
        let sender_name = TransferName::new("tunnel-sender-budget").str_err()?;
        let paused = left_runner
            .machine
            .offer(
                &scaffold.right.fingerprint(),
                sender_name.clone(),
                offering.length,
                offering.digest,
            )
            .str_err()?;
        poll_until(&scaffold.sim, SEAM_BUDGET, || match paused.state() {
            TransferState::Throttled { retry_after } => {
                if retry_after < MIN_THROTTLE_WAIT {
                    Err(format!("a sender budget wait was {retry_after:?}"))
                } else {
                    Ok(Some(()))
                }
            }
            TransferState::Failed { failure } => Err(format!(
                "a transfer past the sender budget failed: {failure:?}"
            )),
            _ => Ok(None),
        })
        .await?;
        clear_live_views(left_runner.machine.views());
        poll_until(&scaffold.sim, SEAM_BUDGET, || match paused.state() {
            TransferState::Finished { .. } => Ok(Some(())),
            TransferState::Failed { failure } => Err(format!(
                "a transfer released from the sender budget failed: {failure:?}"
            )),
            _ => Ok(None),
        })
        .await?;
        if !sink.finished(&scaffold.left.fingerprint(), &sender_name) {
            return Err("the sink does not hold the sender-released transfer".to_owned());
        }
        Ok(())
    })
}

fn named_refusal(state: &mahbot_peers::peer::PeerState) -> String {
    let mut named = state
        .last
        .as_ref()
        .map(ToString::to_string)
        .unwrap_or_default();
    match &state.recovery {
        StateRecovery::Waiting {
            last: Some(failure),
            ..
        } => named = failure.to_string(),
        StateRecovery::Exhausted {
            last: Some(failure),
            ..
        } => named = failure.to_string(),
        _ => {}
    }
    named
}

pub(crate) fn state_names_the_beacon() -> Result<(), String> {
    block_on(async {
        let scaffold = pairing::scaffold()?;
        let (left_runner, right_runner) = pairing::runners(
            &scaffold,
            Supplies::default(),
            Supplies::default(),
            Some(pairing::binding(LEFT_ASSISTANT)?),
            Some(pairing::binding(RIGHT_ASSISTANT)?),
        )?;
        pairing::registered(&scaffold.sim, &left_runner, &right_runner).await?;
        if left_runner
            .peer_state(&scaffold.right)
            .is_some_and(|state| state.route.is_some())
        {
            return Err("a pair with no runner names a route".to_owned());
        }
        scaffold
            .sim
            .link()
            .blocks(scaffold.left.addr(), scaffold.right.addr());
        scaffold
            .sim
            .link()
            .blocks(scaffold.right.addr(), scaffold.left.addr());
        pairing::joined_over(&scaffold, &left_runner, &right_runner, Route::Beacon).await?;
        scaffold.beacon.close();
        let state = poll_until(&scaffold.sim, SEAM_BUDGET, || {
            let Some(state) = left_runner.peer_state(&scaffold.right) else {
                return Ok(None);
            };
            if matches!(state.recovery, StateRecovery::Stopped { .. }) {
                return Ok(Some(state));
            }
            let named = named_refusal(&state);
            if state.route.is_none() && named.contains("beacon") {
                return Ok(Some(state));
            }
            Ok(None)
        })
        .await?;
        if state.route.is_some() {
            return Err(format!(
                "a dead tunnel still names the route {:?}",
                state.route
            ));
        }
        if matches!(state.recovery, StateRecovery::Stopped { .. }) {
            return Err(format!(
                "a dead tunnel stopped the pair instead of retrying: {:?}",
                state.recovery
            ));
        }
        let named = named_refusal(&state);
        if !named.contains("beacon") {
            return Err(format!(
                "the state does not name the beacon the tunnel lost: {named}"
            ));
        }
        for (store, peer, address) in [
            (
                scaffold.left.records(),
                scaffold.right.fingerprint(),
                scaffold.right.addr(),
            ),
            (
                scaffold.right.records(),
                scaffold.left.fingerprint(),
                scaffold.left.addr(),
            ),
        ] {
            store.record_address(&peer, address, NOW).str_err()?;
        }
        scaffold
            .sim
            .link()
            .unblocks(scaffold.left.addr(), scaffold.right.addr());
        scaffold
            .sim
            .link()
            .unblocks(scaffold.right.addr(), scaffold.left.addr());
        poll_until(&scaffold.sim, SEAM_BUDGET, || {
            let mut direct = true;
            for (side, state) in [
                ("left", left_runner.peer_state(&scaffold.right)),
                ("right", right_runner.peer_state(&scaffold.left)),
            ] {
                let Some(state) = state else {
                    return Err(format!("the {side} machine no longer describes the peer"));
                };
                if state.route != Some(Route::Direct) {
                    direct = false;
                    continue;
                }
                if matches!(
                    state.last,
                    Some(Refusal::Tunnel { .. } | Refusal::TunnelLost { .. })
                ) {
                    return Err(format!(
                        "the {side} side is direct and still names the tunnel as its last \
                         refusal: {:?}",
                        state.last
                    ));
                }
            }
            Ok(direct.then_some(()))
        })
        .await?;
        Ok(())
    })
}

pub(crate) fn a_mispaired_tunnel_proves_the_wrong_key() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let identity = crate::root::detached_identity().map_err(io_error)?;
        let rogue = RogueBeacon::start(&sim, &identity, Rogue::MisPair)?;
        let mut machines = vec![
            sim.machine().map_err(io_error)?,
            sim.machine().map_err(io_error)?,
            sim.machine().map_err(io_error)?,
        ];
        machines.sort_by_key(|machine| machine.fingerprint());
        let left = machines.pop().ok_or("no largest machine")?;
        let other = machines.pop().ok_or("no second machine")?;
        let asked_for = machines.pop().ok_or("no first machine")?;
        for peer in [&asked_for, &other] {
            record_pair(&left.records(), peer)?;
        }
        record_pair(&other.records(), &left)?;
        let client =
            |machine: &Machine| -> Result<mahbot_peers::internals::beacon::Beacon, String> {
                Ok(mahbot_peers::internals::beacon::Beacon::new(
                    machine.endpoint().str_err()?,
                    sim.clock().runtime(),
                    rogue.address(),
                    identity.fingerprint(),
                    machine.identity.clone(),
                ))
            };
        let left_manager = Arc::new(
            Connections::new(
                &left.identity,
                left.records(),
                crate::messages::manager_moment(&sim),
                Some(client(&left)?),
                sim.clock().runtime(),
                &left.transport,
            )
            .str_err()?,
        );
        let other_manager = Arc::new(
            Connections::new(
                &other.identity,
                other.records(),
                crate::messages::manager_moment(&sim),
                Some(client(&other)?),
                sim.clock().runtime(),
                &other.transport,
            )
            .str_err()?,
        );
        let left_endpoint = left.endpoint().str_err()?;
        let other_endpoint = other.endpoint().str_err()?;
        let left_accept = tokio::spawn(Arc::clone(&left_manager).serve(left_endpoint.clone()));
        let other_accept = tokio::spawn(Arc::clone(&other_manager).serve(other_endpoint.clone()));
        let wanted = asked_for.fingerprint();
        let asking = left.fingerprint();
        let (left_answer, other_answer) = within(&sim, Duration::from_secs(180), async {
            tokio::join!(
                crate::connect::dial(sim.clock(), &left_manager, &left_endpoint, &wanted),
                crate::connect::dial(sim.clock(), &other_manager, &other_endpoint, &asking),
            )
        })
        .await?;
        left_accept.abort();
        other_accept.abort();
        if !matches!(
            left_answer,
            Err(ConnectFailure::TunnelRefused {
                reason: mahbot_peers::peer::TunnelReason::WrongPeer,
                ..
            })
        ) {
            return Err(format!(
                "the mispaired dial answered {left_answer:?}, not the tunnel's wrong-key refusal"
            ));
        }
        if left_manager.live(&asked_for.fingerprint()).is_some() {
            return Err("the mispaired tunnel was adopted as the peer's connection".to_owned());
        }
        if left_manager.live(&other.fingerprint()).is_some() {
            return Err(
                "the mispaired tunnel was adopted as the other machine's connection".to_owned(),
            );
        }
        match other_answer {
            Err(ConnectFailure::TunnelEnded { .. }) => {}
            other => {
                return Err(format!(
                    "the side that got the peer it asked for answered `{other:?}`, not the \
                     tunnel's end"
                ));
            }
        }
        if other_manager.live(&asking).is_some() {
            return Err(
                "the side that got the peer it asked for adopted the mispaired tunnel".to_owned(),
            );
        }
        Ok(())
    })
}
