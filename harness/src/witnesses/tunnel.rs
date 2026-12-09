//! Tunnel cases: the beacon's fallback link, from the pair's side.
//!
//! A tunnelled connection is the pair's own QUIC/TLS connection carried by the beacon. These cases
//! prove the rules the `connect` module states for it: it is the last stage of one dial and never
//! the first choice, it is visible as [`Route::Beacon`] on both sides, it teaches no address, it
//! stops when the beacon does, and its teardown is what frees the beacon's side of it. They drive
//! the layers over the manager's live connection, so what travels is the crate's own traffic and
//! not a stand-in.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use mahbot_peers::internals::beacon::{Beacon, Refusal as BeaconRefusal, Response};
use mahbot_peers::internals::peer::tunnel::{
    TUNNEL_EXPIRED_CAUSE, TUNNEL_GONE_CAUSE, TUNNEL_LIMIT_CAUSE, TUNNEL_PEER,
};
use mahbot_peers::internals::peer::{
    ConnectFailure, Connections, MAX_EXCHANGE_BYTES, RECOVERY_DIALS, RECOVERY_FIRST_GAP,
    Recovery as DialRecovery, Route, StopCause, TRUST_POLL,
};
use mahbot_peers::internals::tls::PeerPolicy;
use mahbot_peers::peer::{
    ActionAnswer, ActionId, Capability, Catalogue, Label, Listing, MIN_INTERVAL, Pair, PersonName,
    Recovery as StateRecovery, Refusal, Tool, TransferName, TransferState, TunnelReason, Want,
};
use quinn::Connection;

use mahbot_beacon::server::{TUNNEL_CREDIT_BYTES, TUNNEL_HOLD};

use crate::beacon::TestBeacon;
use crate::clock::block_on;
use crate::machine::Machine;
use crate::messages::{Collected, NOW};
use crate::pairing::{self, LEFT_ASSISTANT, RIGHT_ASSISTANT};
use crate::runner::{SEAM_BUDGET, Supplies};
use crate::screen::{Reel, Viewer};
use crate::sim::{Sim, within};
use crate::transfers::{Generated, Store};

use crate::raw::{Rogue, RogueBeacon};

use super::connection::Managed;
use super::peer::Shown;
use super::support::{answer_version, io_error, spawn_keeper};

/// Two paired machines, a manager each, and the two connections their dials produced.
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

/// Pair two machines in their records, block the direct path between them, and dial both at once.
///
/// The records hold the pairing and no address, so the only way between the machines is the
/// beacon. Blocking both directions makes every direct attempt fail, and both dials then ask for
/// the tunnel in the same stage, which is the one way the beacon pairs them.
async fn tunnelled(sim: &Sim, beacon: &TestBeacon) -> Result<TunnelPair, String> {
    let left = sim.machine().map_err(io_error)?;
    let right = sim.machine().map_err(io_error)?;
    for (store, key) in [
        (left.records(), right.identity.public_key()),
        (right.records(), left.identity.public_key()),
    ] {
        store
            .record_pairing(key, NOW)
            .map_err(|error| error.to_string())?;
    }
    let left_managed = Managed::start(sim, beacon, &left, &left.records())?;
    let right_managed = Managed::start(sim, beacon, &right, &right.records())?;
    sim.link().blocks(left.addr(), right.addr());
    sim.link().blocks(right.addr(), left.addr());
    let left_dials = right.fingerprint();
    let right_dials = left.fingerprint();
    let (left_answer, right_answer) = within(sim, Duration::from_secs(180), async {
        tokio::join!(
            left_managed
                .connections
                .connect(&left_managed.endpoint, &left_dials),
            right_managed
                .connections
                .connect(&right_managed.endpoint, &right_dials),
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

/// Both sides name the beacon, and the connection each holds reports the tunnel's synthetic peer
/// rather than a place.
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

/// A pair that can reach each other directly connects directly and never touches the tunnel: the
/// route is [`Route::Direct`], and the beacon carried nothing.
pub(crate) fn never_when_direct() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        for (store, peer, key, address) in [
            (
                left.records(),
                right.fingerprint(),
                right.identity.public_key(),
                right.addr(),
            ),
            (
                right.records(),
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
        let left_managed = Managed::start(&sim, &beacon, &left, &left.records())?;
        let right_managed = Managed::start(&sim, &beacon, &right, &right.records())?;
        let left_live = within(
            &sim,
            Duration::from_secs(60),
            left_managed
                .connections
                .connect(&left_managed.endpoint, &right.fingerprint()),
        )
        .await?
        .map_err(|failure| format!("a direct dial answered {failure}"))?;
        within(
            &sim,
            Duration::from_secs(60),
            right_managed
                .connections
                .connect(&right_managed.endpoint, &left.fingerprint()),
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
        let render = beacon
            .registry()
            .lock()
            .expect("the beacon registry is not poisoned")
            .render(sim.clock().elapsed());
        if render.contains("tunnel") {
            return Err(format!(
                "a direct pair used the tunnel: the beacon shows {render:?}"
            ));
        }
        Ok(())
    })
}

/// A tunnelled connection teaches the record no address: the remembered set is exactly what it was
/// before — empty — the synthetic address appears in no record and no refusal, and the next dial
/// starts with the direct path again and ends in the tunnel's refusal, because neither side is
/// asking for it any more.
pub(crate) fn teaches_no_address() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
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
        // The live connection ends, and the next dial starts from the direct path: the record
        // still remembers nothing, and the answer is the tunnel's refusal — the direct attempt
        // first, then the tunnel — never a place the tunnel invented. Both keepers are stopped
        // before it, so the dial is this case's own and no side of it is asking: a tunnel cannot
        // form behind it, which is what makes the answer an error rather than a connection.
        pair.left_keeper.abort();
        pair.right_keeper.abort();
        pair.left_live
            .close(0u32.into(), b"the case ends the connection");
        pair.right_live
            .close(0u32.into(), b"the case ends the connection");
        let next = within(
            &sim,
            Duration::from_secs(180),
            pair.left_managed
                .connections
                .connect(&pair.left_managed.endpoint, &pair.right.fingerprint()),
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

/// A version disagreement met through the tunnel is the same fact as one met at an address.
///
/// The beacon carries the pair when no direct path does, and the peer's end of the tunnel answers
/// with another build: the dial answers `ConnectFailure::Version` naming both versions, nothing is
/// adopted, the episode is spent, and the refusal a product reads is `Refusal::Version` — worded
/// for a connection, because a tunnel teaches no address to forget.
pub(crate) fn a_tunnel_of_another_build_is_refused() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let spoken = mahbot_peers::internals::peer::PROTOCOL_VERSION;
        let theirs = spoken + 1;
        let main = sim.machine().map_err(io_error)?;
        let laptop = sim.machine().map_err(io_error)?;
        let laptop_id = laptop.fingerprint();
        let main_id = main.fingerprint();
        // Paired in their records and with no address either: the beacon is the only way between
        // the two machines.
        for (store, key) in [
            (main.records(), laptop.identity.public_key()),
            (laptop.records(), main.identity.public_key()),
        ] {
            store
                .record_pairing(key, NOW)
                .map_err(|error| error.to_string())?;
        }
        sim.link().blocks(main.addr(), laptop.addr());
        sim.link().blocks(laptop.addr(), main.addr());
        let managed = Managed::start(&sim, &beacon, &main, &main.records())?;
        // The peer's end of the tunnel, asked for as the laptop and answered with another build.
        // The beacon holds a lone request for its consent window and then refuses it, so the ask is
        // repeated until the main's own stage meets it.
        let client = beacon.client(&laptop).map_err(|error| error.to_string())?;
        let runtime = sim.clock().runtime();
        let policy: Arc<dyn PeerPolicy> = Arc::new(laptop.records());
        let identity = laptop.identity.clone();
        let transport = laptop.transport;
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
        // The refusal is worded for the connection, not for an address: the tunnel teaches none.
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
            .audit()
            .map_err(|error| error.to_string())?
            .entries()
            .map_err(|error| error.to_string())?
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

/// A tunnelled pair's own connection ending frees the beacon's side of the tunnel: the registry
/// stops showing a carried tunnel for the pair, and the next dial of the same two machines is
/// carried again instead of being answered as full. That is the leak's witness — a carried slot is
/// freed by the pair's teardown and not by a restart, so a pair that keeps dialling cannot exhaust
/// the beacon's `MAX_TUNNELS`.
pub(crate) fn tunnel_teardown() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let pair = tunnelled(&sim, &beacon).await?;
        pair.assert_tunnelled()?;
        // The second dial is the case's own: neither keeper is left to redial behind it.
        pair.left_keeper.abort();
        pair.right_keeper.abort();
        pair.left_live
            .close(0u32.into(), b"the case ends the connection");
        pair.right_live
            .close(0u32.into(), b"the case ends the connection");
        within(&sim, Duration::from_secs(120), async {
            loop {
                let render = beacon
                    .registry()
                    .lock()
                    .expect("the beacon registry is not poisoned")
                    .render(sim.clock().elapsed());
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
                pair.left_managed
                    .connections
                    .connect(&pair.left_managed.endpoint, &left_dials),
                pair.right_managed
                    .connections
                    .connect(&pair.right_managed.endpoint, &right_dials),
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
        let render = beacon
            .registry()
            .lock()
            .expect("the beacon registry is not poisoned")
            .render(sim.clock().elapsed());
        if render.matches(" carried ").count() != 1 {
            return Err(format!(
                "the beacon carries {} tunnels after the second dial, not one: {render:?}",
                render.matches(" carried ").count()
            ));
        }
        Ok(())
    })
}

/// A pair carried through the beacon loses the tunnel with the beacon's close: the pair's own
/// connection ends at once rather than at its liveness bound, and the keeper's next dial carries
/// it again within the six seconds the README's restart section states — the direct stages spent
/// before the fallback — rather than at the slow re-check.
pub(crate) fn a_carried_pair_learns_the_beacon_is_going_away() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let mut beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let pair = tunnelled(&sim, &beacon).await?;
        pair.assert_tunnelled()?;
        // The orderly stop: the beacon closes the connections it carries, so the pair's own
        // connection ends with them. Without a close the pair would keep the connection until
        // `VANISH_BOUND` and the keeper rounds that follow it, and the close ends it at once.
        beacon.close();
        let lost = sim
            .clock()
            .advance_until(Duration::from_secs(2), Duration::from_millis(200), || {
                pair.left_managed
                    .connections
                    .route(&pair.right.fingerprint())
                    != Some(Route::Beacon)
                    && pair
                        .right_managed
                        .connections
                        .route(&pair.left.fingerprint())
                        != Some(Route::Beacon)
            })
            .await;
        if !lost {
            return Err(format!(
                "the carried pair still reports the beacon after its close: left {:?}, right {:?}",
                pair.left_managed
                    .connections
                    .route(&pair.right.fingerprint()),
                pair.right_managed
                    .connections
                    .route(&pair.left.fingerprint())
            ));
        }
        beacon.restart().await?;
        // The keeper dials after its liveness poll and the first recovery gap, and the dial
        // spends the punch's candidate dial — five seconds — before the fallback. Six seconds is
        // the README's figure, and it is still far below `RECOVERY_RECHECK`, which is what a pair
        // that waited out its episode pays.
        let start = sim.clock().now();
        let carried = sim
            .clock()
            .advance_until(Duration::from_secs(6), Duration::from_millis(200), || {
                pair.left_managed
                    .connections
                    .route(&pair.right.fingerprint())
                    == Some(Route::Beacon)
                    && pair
                        .right_managed
                        .connections
                        .route(&pair.left.fingerprint())
                        == Some(Route::Beacon)
            })
            .await;
        if !carried {
            return Err(format!(
                "the pair was not carried again within six seconds of the beacon's return (it \
                 had gone {:?}): left {:?}, right {:?}",
                sim.clock().now() - start,
                pair.left_managed
                    .connections
                    .route(&pair.right.fingerprint()),
                pair.right_managed
                    .connections
                    .route(&pair.left.fingerprint())
            ));
        }
        Ok(())
    })
}

/// A direct connection that arrives while a tunnel is live replaces it on both sides: a live
/// direct connection always wins, and a pair is never carried by the beacon while a direct path
/// works.
///
/// The direct path comes back while the tunnel carries the pair. One side dials the other's real
/// address; both machines adopt the direct connection over the tunnel, the tunnel's connection is
/// closed, and the beacon stops carrying the pair — so the route a product shows is `Direct`, the
/// record learns the address that answered, and the next attempt starts from the direct path.
///
/// That is replacement and not conversion: the tunnel's connection is closed, never turned into a
/// direct one, and nothing tries to migrate a live tunnel.
pub(crate) fn direct_wins() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let pair = tunnelled(&sim, &beacon).await?;
        pair.assert_tunnelled()?;
        // The dial is the case's own: neither keeper is left to redial behind it.
        pair.left_keeper.abort();
        pair.right_keeper.abort();
        sim.link().unblocks(pair.left.addr(), pair.right.addr());
        sim.link().unblocks(pair.right.addr(), pair.left.addr());
        let right_dials = pair.right.fingerprint();
        let hint = pair.right.addr();
        within(&sim, Duration::from_secs(120), async {
            pair.left_managed
                .connections
                .connect_with(&pair.left_managed.endpoint, &right_dials, Some(hint))
                .await
        })
        .await?
        .map_err(|failure| format!("the direct dial answered {failure}"))?;
        // Both machines adopt the direct connection over the tunnel, and the tunnel's own
        // connection is closed rather than converted. Both facts are the peer's to settle, so the
        // case waits for them rather than reading a moment after its own dial.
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
                let render = beacon
                    .registry()
                    .lock()
                    .expect("the beacon registry is not poisoned")
                    .render(sim.clock().elapsed());
                if !render.contains("carried") {
                    return Ok::<(), String>(());
                }
                sim.clock().advance(Duration::from_millis(100)).await;
            }
        })
        .await??;
        // The direct handshake is authenticated data, so the address that answered is written.
        let record = pair
            .left
            .records()
            .get(&pair.right.fingerprint())
            .ok_or("the left's record vanished")?;
        if record.last_address() != Some(pair.right.addr()) {
            return Err(format!(
                "the direct connection wrote {:?} to the record, not {}",
                record.last_address(),
                pair.right.addr()
            ));
        }
        Ok(())
    })
}

/// The two machines need not ask at the same instant: the beacon holds a request for one consent
/// window, so a dial whose peer asks seconds later is still carried inside the same attempt.
pub(crate) fn asks_apart() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        for (store, key) in [
            (left.records(), right.identity.public_key()),
            (right.records(), left.identity.public_key()),
        ] {
            store
                .record_pairing(key, NOW)
                .map_err(|error| error.to_string())?;
        }
        let left_managed = Managed::start(&sim, &beacon, &left, &left.records())?;
        let right_managed = Managed::start(&sim, &beacon, &right, &right.records())?;
        sim.link().blocks(left.addr(), right.addr());
        sim.link().blocks(right.addr(), left.addr());
        let left_dial = {
            let connections = Arc::clone(&left_managed.connections);
            let endpoint = left_managed.endpoint.clone();
            let peer = right.fingerprint();
            tokio::spawn(async move { connections.connect(&endpoint, &peer).await })
        };
        // The left has asked and the beacon is holding its request: that is the state the right
        // must meet, so the case waits for it rather than for a number of turns.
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
        // Two seconds later the right asks, and the beacon pairs the two inside the one window.
        sim.clock().advance(Duration::from_secs(2)).await;
        let right_dials = left.fingerprint();
        let right_live = within(
            &sim,
            Duration::from_secs(120),
            right_managed
                .connections
                .connect(&right_managed.endpoint, &right_dials),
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

/// A withdrawal is not bypassed by the tunnel: with both directions blocked and a beacon
/// reachable, a machine whose trust was withdrawn refuses at its own record before it asks, and
/// the other side's dial — which still trusts it — reaches the tunnel stage and finds nobody to
/// pair with. Neither side holds a connection afterwards.
///
/// The tunnel is the last stage of a dial and never a way around a decision: the record, the same
/// one a direct connection is decided by, is what answers.
pub(crate) fn a_withdrawal_is_not_bypassed() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let left = sim.machine().map_err(io_error)?;
        let right = sim.machine().map_err(io_error)?;
        for (store, key) in [
            (left.records(), right.identity.public_key()),
            (right.records(), left.identity.public_key()),
        ] {
            store
                .record_pairing(key, NOW)
                .map_err(|error| error.to_string())?;
        }
        let left_managed = Managed::start(&sim, &beacon, &left, &left.records())?;
        let right_managed = Managed::start(&sim, &beacon, &right, &right.records())?;
        sim.link().blocks(left.addr(), right.addr());
        sim.link().blocks(right.addr(), left.addr());
        // A person on the right withdraws the left before either side dials.
        right
            .rights()?
            .withdraw_trust(
                &left.fingerprint(),
                PersonName::new("egor").map_err(|error| error.to_string())?,
            )
            .map_err(|error| error.to_string())?;
        // Both dial at once, exactly as two keepers would: the left's own record still trusts the
        // right, so its dial reaches the tunnel stage, while the right refuses at its record before
        // it ever asks. Without the withdrawal this is the shape `never_when_direct` and the
        // tunnel cases connect through.
        let left_dials = right.fingerprint();
        let right_dials = left.fingerprint();
        let (left_answer, right_answer) = within(&sim, Duration::from_secs(180), async {
            tokio::join!(
                left_managed
                    .connections
                    .connect(&left_managed.endpoint, &left_dials),
                right_managed
                    .connections
                    .connect(&right_managed.endpoint, &right_dials),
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
        Ok(())
    })
}

/// With no beacon configured there is no tunnel: the direct answer stands, and the beacon's
/// registry holds no tunnel at all.
pub(crate) fn no_beacon() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let left = sim.machine().map_err(io_error)?;
        let empty = sim.machine().map_err(io_error)?;
        let silent = sim.machine().map_err(io_error)?;
        // A pair with no remembered address and no beacon has nowhere to dial.
        left.records()
            .record_pairing(empty.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        let managed = Managed::start_without_beacon(&sim, &left, &left.records())?;
        let nowhere = within(
            &sim,
            Duration::from_secs(60),
            managed
                .connections
                .connect(&managed.endpoint, &empty.fingerprint()),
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
        // A remembered address that answers nothing names itself and the missing beacon.
        let dead: SocketAddr = "198.51.100.77:1".parse().expect("a valid address");
        left.records()
            .record_pairing(silent.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        left.records()
            .record_address(&silent.fingerprint(), dead, NOW)
            .map_err(|error| error.to_string())?;
        let direct = within(
            &sim,
            Duration::from_secs(60),
            managed
                .connections
                .connect(&managed.endpoint, &silent.fingerprint()),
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
        let render = beacon
            .registry()
            .lock()
            .expect("the beacon registry is not poisoned")
            .render(sim.clock().elapsed());
        if render.contains("tunnel") {
            return Err(format!(
                "a pair with no beacon configured used one: {render:?}"
            ));
        }
        Ok(())
    })
}

/// The beacon's answers to a tunnel request reach the product as their own facts with their own
/// words: a beacon at its limits, one whose peer never asked and one refusing this machine's
/// consent are three refusals, and a beacon already carrying the pair is the status
/// `ConnectFailure::Carried` describes, so it is a moment and not a refusal.
pub(crate) fn a_refusal_is_named() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let identity = crate::root::detached_identity().map_err(io_error)?;
        let mut texts = Vec::new();
        for (answer, expected) in [
            (BeaconRefusal::TunnelNotAsked, Some(TunnelReason::NotAsked)),
            (BeaconRefusal::TunnelFull, Some(TunnelReason::AtCapacity)),
            (BeaconRefusal::TunnelCarried, None),
            (BeaconRefusal::TunnelSignature, Some(TunnelReason::Refused)),
        ] {
            let rogue = RogueBeacon::start(
                &sim,
                &identity,
                Rogue::Reply(Response::Refused(answer).encode()),
            )?;
            let left = sim.machine().map_err(io_error)?;
            let peer = sim.machine().map_err(io_error)?;
            left.records()
                .record_pairing(peer.identity.public_key(), NOW)
                .map_err(|error| error.to_string())?;
            let endpoint = left.endpoint().map_err(|error| error.to_string())?;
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
            .map_err(|error| error.to_string())?;
            let failure = within(
                &sim,
                Duration::from_secs(120),
                manager.connect(&endpoint, &peer.fingerprint()),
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
            // The shape this machine's own dial reports, before the product's reading of it.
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
                    // Only the beacon's capacity is a person's to enlarge.
                    if refusal.person_can_help() != (reason == TunnelReason::AtCapacity) {
                        return Err(format!(
                            "{answer:?} answers {} about a person's act, and only the beacon's \
                             capacity is a person's to enlarge",
                            refusal.person_can_help()
                        ));
                    }
                }
                // A status, not a refusal: see `ConnectFailure::Carried`.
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

/// A beacon that already carries the pair is a status and not a failed dial: the attempt spends
/// no dial of the recovery episode, does not become the pair's last failure, and leaves the reason
/// the pair already had where it was — what `ConnectFailure::Carried` states.
///
/// The first dial meets a beacon nothing can reach — a failure the episode counts, and the reason
/// the pair then has. The link is opened again and every dial after it ends at a beacon that
/// answers `TunnelCarried`, which the case asks more times than an episode holds: the count stays
/// at the dial the failure spent, the earlier reason is still the one the pair names, the next dial
/// waits exactly one keeper round, and the status is recorded neither as the pair's state nor as
/// its last failure — so a beacon that keeps answering it cannot use an episode up and is asked
/// once a round rather than at handshake rate.
pub(crate) fn a_carried_answer_spends_no_dial() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let identity = crate::root::detached_identity().map_err(io_error)?;
        let rogue = RogueBeacon::start(
            &sim,
            &identity,
            Rogue::Reply(Response::Refused(BeaconRefusal::TunnelCarried).encode()),
        )?;
        let left = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        left.records()
            .record_pairing(peer.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        let endpoint = left.endpoint().map_err(|error| error.to_string())?;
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
        .map_err(|error| error.to_string())?;
        within(&sim, Duration::from_secs(900), async {
            // One failed dial, so the pair has a reason of its own before the status arrives.
            sim.link().blocks(left.addr(), rogue.address());
            let (state, failure) = manager.ensure(&endpoint, &peer.fingerprint()).await;
            if !matches!(failure, Some(ConnectFailure::BeaconUnreachable { .. })) {
                return Err(format!(
                    "a dial to a blocked beacon was answered {failure:?}, not that it could not \
                     be reached"
                ));
            }
            if !matches!(
                state,
                DialRecovery::Waiting {
                    dial: 1,
                    last: Some(ConnectFailure::BeaconUnreachable { .. }),
                    ..
                }
            ) {
                return Err(format!(
                    "a failed dial left the pair reading `{state}`, not one dial spent"
                ));
            }
            sim.link().unblocks(left.addr(), rogue.address());
            sim.clock().advance(RECOVERY_FIRST_GAP).await;
            // Two more attempts than an episode holds: one that counted would use the episode up.
            for attempt in 1..=RECOVERY_DIALS + 2 {
                let (state, failure) = manager.ensure(&endpoint, &peer.fingerprint()).await;
                if !matches!(failure, Some(ConnectFailure::Carried)) {
                    return Err(format!(
                        "attempt {attempt} was answered {failure:?}, not the beacon's carried status"
                    ));
                }
                // The wait a status earns is exactly one keeper round, which is what makes a
                // beacon that keeps answering it cost one ask a round.
                let until = match state {
                    DialRecovery::Waiting {
                        until,
                        dial: 1,
                        last: Some(ConnectFailure::BeaconUnreachable { .. }),
                    } => until,
                    state => {
                        return Err(format!(
                            "the carried answer left the pair reading `{state}` after {attempt} \
                             attempts"
                        ));
                    }
                };
                let wait = until.saturating_duration_since(sim.clock().now());
                if wait != TRUST_POLL {
                    return Err(format!(
                        "the carried answer left the next dial {wait:?} away after {attempt} \
                         attempts, not the one keeper round a status waits"
                    ));
                }
                if !matches!(
                    mahbot_peers::internals::peer::last_failure(&manager, &peer.fingerprint()),
                    Some(ConnectFailure::BeaconUnreachable { .. })
                ) {
                    return Err(format!(
                        "the carried answer became the pair's last failure after {attempt} \
                         attempts"
                    ));
                }
                sim.clock().advance(TRUST_POLL).await;
            }
            Ok::<(), String>(())
        })
        .await?
    })
}

/// A tunnel the pair itself ends is not reported as the beacon's doing.
///
/// The pair closes its connection while the beacon is still carrying it, as a restart or a
/// network change does. The link ends with the connection and records that end as this machine's,
/// so neither side's state blames the beacon — and the pair comes back over the same beacon, which
/// is what proves the beacon was never the thing that ended it.
pub(crate) fn a_close_is_not_blamed() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let pair = tunnelled(&sim, &beacon).await?;
        pair.assert_tunnelled()?;
        pair.left_live
            .close(0u32.into(), b"the pair's connection ends");
        // The side that closed it knows it did; the side that saw it end knows the peer did.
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
            // The keeper judges the connection it lost, and may already have dialled again: the
            // answer it kept must never be the beacon's own words. A connection the pair got use
            // of is ordinary churn and is judged with no cause named, so the wait is for the pair
            // to let the connection go rather than for one transient state — and the answer is
            // read from the failure the manager keeps, which outlives the reconnection.
            let named = within(&sim, Duration::from_secs(120), async {
                loop {
                    let judged = match manager.recovery(&peer) {
                        DialRecovery::Stopped { cause } => {
                            return Err(format!(
                                "the pair stopped after closing its own tunnel: {cause}"
                            ));
                        }
                        DialRecovery::Unwatched => false,
                        // A live connection is the one this case closed until the pair has let
                        // it go; a dial in flight or a wait is the keeper acting on that.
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
        // The beacon was never the problem: the pair is carried by it again.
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

/// A beacon that goes away ends the tunnelled pair's connection at once, names the beacon in the
/// pair's recovery, and leaves a direct pair on the same manager carrying traffic.
pub(crate) fn beacon_gone() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let pair = tunnelled(&sim, &beacon).await?;
        pair.assert_tunnelled()?;
        // A third machine with a direct path to the left: its connection must survive the
        // beacon's death.
        let other = sim.machine().map_err(io_error)?;
        for (store, peer, key, address) in [
            (
                pair.left.records(),
                other.fingerprint(),
                other.identity.public_key(),
                other.addr(),
            ),
            (
                other.records(),
                pair.left.fingerprint(),
                pair.left.identity.public_key(),
                pair.left.addr(),
            ),
        ] {
            store
                .record_pairing(key, NOW)
                .map_err(|error| error.to_string())?;
            store
                .record_address(&peer, address, NOW)
                .map_err(|error| error.to_string())?;
        }
        let _other_managed = Managed::start(&sim, &beacon, &other, &other.records())?;
        let direct = within(
            &sim,
            Duration::from_secs(60),
            pair.left_managed
                .connections
                .connect(&pair.left_managed.endpoint, &other.fingerprint()),
        )
        .await?
        .map_err(|failure| format!("the direct dial answered {failure}"))?;
        if pair.left_managed.connections.route(&other.fingerprint()) != Some(Route::Direct) {
            return Err("the third machine's pair is not direct".to_owned());
        }
        // The beacon goes, and the tunnel's link closes the pair's connection with it.
        beacon.close();
        within(&sim, Duration::from_secs(120), async {
            loop {
                if pair
                    .left_managed
                    .connections
                    .live(&pair.right.fingerprint())
                    .is_none()
                {
                    return Ok::<(), String>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        if pair
            .left_managed
            .connections
            .route(&pair.right.fingerprint())
            .is_some()
        {
            return Err("a dead tunnel still names a route".to_owned());
        }
        // The recovery names the beacon and keeps trying rather than stopping. A dial may be in
        // flight when the connection ends, so the state is sampled until a failure is recorded.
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
        // The direct pair keeps carrying: the beacon's death is not the pair's network.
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

/// A tunnel that passes the beacon's byte limit ends, and the pair comes back on a fresh tunnel
/// when it dials again.
///
/// The limit is the beacon's own message inside the tunnel — the direction that reaches it resets
/// the stream with the limit's code, which `library.beacon.tunnel_limits` proves at the beacon.
/// Here what the pair's side shows is that the tunnel ends rather than stalling, that the loss
/// names the limit rather than a dead link, that the pair is not stopped, and that the next dial
/// brings it back.
pub(crate) fn limit_is_named() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon =
            TestBeacon::start_with_tunnel(&sim, 4 * 1024 * 1024, 64 * 1024).map_err(io_error)?;
        let pair = tunnelled(&sim, &beacon).await?;
        pair.assert_tunnelled()?;
        // Move more than the quota through the pair's own connection: the beacon copies it and
        // resets the direction when the limit is reached.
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
        // The pair's connection ends when the limit is passed. The beacon's own code for it is
        // proved at the beacon (`library.beacon.tunnel_limits`); here what matters is that the
        // pair sees the tunnel end, that the loss names the limit, and that it comes back on a
        // fresh one.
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
        // The loss is not a stop, and it is not a dead link either: what the pair last met names
        // the limit. It is kept while the pair reconnects, which is what a product shows.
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
        // A fresh dial brings the pair back: the quota is per tunnel, not per pair.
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
                tokio::task::yield_now().await;
            }
        })
        .await
        .map_err(|spent| format!("the pair did not come back on a fresh tunnel: {spent}"))??;
        Ok(())
    })
}

/// A carried place that earns no hold is spent: a tunnel that carries nothing for
/// [`TUNNEL_HOLD`] is reset, the pair reads the place running out rather than a pair failure,
/// and its recovery dials again on a fresh tunnel.
///
/// The pair's keep-alives travel through the tunnel as real bytes, but they never reach
/// [`TUNNEL_CREDIT_BYTES`], so they do not pay for the place: that is the whole point of the
/// charge.
pub(crate) fn a_tunnel_that_earns_nothing_loses_its_place() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let pair = tunnelled(&sim, &beacon).await?;
        pair.assert_tunnelled()?;
        // Nothing is carried that could earn a hold: the place runs out after `TUNNEL_HOLD`.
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
        // The loss is the place running out, not a pair failure: the recovery dials again.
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
        // A fresh tunnel carries the pair again.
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
                tokio::task::yield_now().await;
            }
        })
        .await
        .map_err(|spent| format!("the pair did not come back on a fresh tunnel: {spent}"))??;
        Ok(())
    })
}

/// A tunnel that carries bytes keeps its place past [`TUNNEL_HOLD`]: every whole
/// [`TUNNEL_CREDIT_BYTES`] — one transfer chunk — moves the hold on, so a pair that is moving
/// bytes is not charged away, and the credit is one more hold rather than for ever.
pub(crate) fn a_tunnel_that_carries_bytes_keeps_its_place() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let pair = tunnelled(&sim, &beacon).await?;
        pair.assert_tunnelled()?;
        // Carry a whole credit — one transfer chunk — through the pair. The receiving side's
        // inbox owns the streams of this connection, so the bytes are not read here: the beacon
        // copies them into the receiver's own buffer, which is what charges the hold.
        within(&sim, Duration::from_secs(120), async {
            let (mut send, _recv) = pair
                .left_live
                .open_bi()
                .await
                .map_err(|error| format!("the pair opened no stream: {error}"))?;
            let block = vec![0x44u8; usize::try_from(TUNNEL_CREDIT_BYTES).expect("a chunk")];
            send.write_all(&block)
                .await
                .map_err(|error| format!("the credit did not move: {error}"))?;
            Ok::<(), String>(())
        })
        .await??;
        // Let the beacon copy the whole credit and charge the hold: at the tunnel's rate a chunk
        // is a fraction of a second.
        sim.clock().advance(Duration::from_secs(2)).await;
        // Past the first hold the place is still held: the chunk earned another one.
        sim.clock()
            .advance(TUNNEL_HOLD + Duration::from_secs(10))
            .await;
        if pair.left_live.close_reason().is_some() || pair.right_live.close_reason().is_some() {
            return Err(format!(
                "the place was charged away {:?} after it earned a hold",
                TUNNEL_HOLD
            ));
        }
        // And the earned hold is one hold, not for ever: nothing more is carried, so the place
        // runs out on the next hold.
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
        .map_err(|spent| format!("the earned place never ran out: {spent}"))??;
        Ok(())
    })
}

/// The host's floor holds over the tunnel exactly as over a direct connection: a machine whose
/// floor refuses "write to me" is handed nothing, records the refusal at the floor's step in its
/// own words, and the sender records the refusal as a right it did not have — the tunnel is a
/// link, not a way around the receiver's own policy.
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
        pairing::ceremony(
            &scaffold.sim,
            &left_runner,
            &right_runner,
            &scaffold.right,
            Shown::accepting(),
            Shown::accepting(),
        )
        .await?;
        left_runner.run_peer(&scaffold.right)?;
        right_runner.run_peer(&scaffold.left)?;
        within(&scaffold.sim, SEAM_BUDGET, async {
            loop {
                let left = left_runner.peer_state(&scaffold.right);
                let right = right_runner.peer_state(&scaffold.left);
                if left
                    .as_ref()
                    .is_some_and(|state| state.route == Some(Route::Beacon))
                    && right
                        .as_ref()
                        .is_some_and(|state| state.route == Some(Route::Beacon))
                {
                    return Ok::<(), String>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        left_runner
            .machine
            .send(&scaffold.right.fingerprint(), b"will you take this?")
            .map_err(|error| error.to_string())?;
        // The sender's log holds the class of the refusal and never the host's sentence; the
        // receiver's holds the host's own words at the floor's step.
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

/// A tunnelled pair carries everything the seam offers: a message reaches the far side's sink with
/// its author named, an action runs and answers, a whole file arrives and its digest verifies, a
/// tool listing answers, and a screen view delivers a frame.
///
/// The pair is built exactly as a product builds it — two machine runners and one peer runner each
/// — with the direct path blocked both ways so the runners meet at the beacon's tunnel.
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
        pairing::ceremony(
            &scaffold.sim,
            &left_runner,
            &right_runner,
            &scaffold.right,
            Shown::accepting(),
            Shown::accepting(),
        )
        .await?;
        left_runner.run_peer(&scaffold.right)?;
        right_runner.run_peer(&scaffold.left)?;
        within(&scaffold.sim, SEAM_BUDGET, async {
            loop {
                let left = left_runner.peer_state(&scaffold.right);
                let right = right_runner.peer_state(&scaffold.left);
                if left
                    .as_ref()
                    .is_some_and(|state| state.route == Some(Route::Beacon))
                    && right
                        .as_ref()
                        .is_some_and(|state| state.route == Some(Route::Beacon))
                {
                    return Ok::<(), String>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        // The rights the three non-message surfaces need, granted on the receiving machine to the
        // pair the sending machine's binding names.
        let pair = Pair::new(
            scaffold.left.fingerprint(),
            &Label::new(RIGHT_ASSISTANT).map_err(|error| error.to_string())?,
        );
        let person = PersonName::new("egor").map_err(|error| error.to_string())?;
        for capability in [
            Capability::WORK,
            Capability::PUT_FILES,
            Capability::SEE_SCREEN,
        ] {
            right_runner
                .machine
                .rights()
                .grant(&pair, capability, person.clone(), None)
                .map_err(|error| error.to_string())?;
        }
        // A message, delivered with its author named.
        let body = b"carried by the beacon";
        left_runner
            .machine
            .send(&scaffold.right.fingerprint(), body)
            .map_err(|error| error.to_string())?;
        within(&scaffold.sim, SEAM_BUDGET, async {
            loop {
                let held = deliveries.deliveries();
                if let Some(first) = held.first() {
                    if first.sender != scaffold.left.fingerprint() {
                        return Err("the delivered message names another author".to_owned());
                    }
                    if first.body != body {
                        return Err("the delivered body is not the one composed".to_owned());
                    }
                    return Ok::<(), String>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        // An action runs and answers.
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
        .map_err(|error| error.to_string())?;
        match answer {
            ActionAnswer::Ran { result } if result == b"done" => {}
            other => return Err(format!("the action answered {other:?}")),
        }
        // A whole file arrives, and its digest verifies in the sink.
        let offering = source.offering();
        let name = TransferName::new("tunnel-file").map_err(|error| error.to_string())?;
        let transfer = left_runner
            .machine
            .offer(
                &scaffold.right.fingerprint(),
                name.clone(),
                offering.length,
                offering.digest,
            )
            .map_err(|error| error.to_string())?;
        within(&scaffold.sim, SEAM_BUDGET, async {
            loop {
                match transfer.state() {
                    TransferState::Finished { .. } => return Ok::<(), String>(()),
                    TransferState::Failed { failure } => {
                        return Err(format!("the transfer failed: {failure:?}"));
                    }
                    _ => tokio::task::yield_now().await,
                }
            }
        })
        .await??;
        if !sink.finished(&scaffold.left.fingerprint(), &name) {
            return Err("the sink does not hold the whole file".to_owned());
        }
        if sink.held_bytes(&scaffold.left.fingerprint(), &name) != 2 * 1024 * 1024 {
            return Err("the sink holds the wrong number of bytes".to_owned());
        }
        // A tool listing answers with the far side's catalogue.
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
        // A screen view delivers a frame.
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
        within(&scaffold.sim, SEAM_BUDGET, async {
            loop {
                if viewer.count() >= 1 {
                    return Ok::<(), String>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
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
        Ok(())
    })
}

/// The refusal a peer's state names, from its last field or from the recovery that carries one.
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

/// The seam names the beacon while a tunnelled connection is live, stops naming a route when the
/// beacon goes, and names the direct route again once a direct connection is possible — with the
/// recovery retrying rather than stopping throughout.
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
        // No peer runner yet, so no connection and no route.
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
        pairing::ceremony(
            &scaffold.sim,
            &left_runner,
            &right_runner,
            &scaffold.right,
            Shown::accepting(),
            Shown::accepting(),
        )
        .await?;
        left_runner.run_peer(&scaffold.right)?;
        right_runner.run_peer(&scaffold.left)?;
        within(&scaffold.sim, SEAM_BUDGET, async {
            loop {
                let left = left_runner.peer_state(&scaffold.right);
                let right = right_runner.peer_state(&scaffold.left);
                if left.as_ref().is_some_and(|state| {
                    state.route == Some(Route::Beacon) && state.route.is_some()
                }) && right.as_ref().is_some_and(|state| {
                    state.route == Some(Route::Beacon) && state.route.is_some()
                }) {
                    return Ok::<(), String>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        // The beacon goes: the pair's route is gone with it, and the state says why.
        scaffold.beacon.close();
        let state = within(&scaffold.sim, SEAM_BUDGET, async {
            loop {
                if let Some(state) = left_runner.peer_state(&scaffold.right) {
                    if matches!(state.recovery, StateRecovery::Stopped { .. }) {
                        return Ok::<_, String>(state);
                    }
                    let named = named_refusal(&state);
                    if state.route.is_none() && named.contains("beacon") {
                        return Ok::<_, String>(state);
                    }
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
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
        // The direct path comes back: the route a product shows is direct again, and nothing about
        // the tunnel is left in the state. This is the other half of "the tunnel is never used
        // while a direct path works" — the state says so, and the pair that was tunnelled is not.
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
            store
                .record_address(&peer, address, NOW)
                .map_err(|error| error.to_string())?;
        }
        scaffold
            .sim
            .link()
            .unblocks(scaffold.left.addr(), scaffold.right.addr());
        scaffold
            .sim
            .link()
            .unblocks(scaffold.right.addr(), scaffold.left.addr());
        within(&scaffold.sim, SEAM_BUDGET, async {
            loop {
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
                    // A tunnel's refusal is not what is wrong with a pair a direct path carries.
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
                if direct {
                    return Ok::<(), String>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        Ok(())
    })
}

/// A compromised beacon that pairs two machines which never asked for each other cannot make
/// either adopt the other: the tunnel's own handshake is checked against the peer this machine
/// asked for, exactly as a direct address is, so the pairing is refused and named.
///
/// The rogue presents the beacon's key and answers every request as a paired tunnel, joining the
/// first two streams it is asked for whatever ids they named. Both machines trust the other's key
/// — the inner handshake completes — so only the check itself stands between them and a
/// connection to the wrong machine.
pub(crate) fn a_mispaired_tunnel_proves_the_wrong_key() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let identity = crate::root::detached_identity().map_err(io_error)?;
        let rogue = RogueBeacon::start(&sim, &identity, Rogue::MisPair)?;
        let left = sim.machine().map_err(io_error)?;
        // Both machines are chosen with a smaller fingerprint than this one, so exactly one of
        // the two sides of the mispaired tunnel dials: this machine accepts and the other dials.
        // Which of the two dials is the tunnel's own rule, and a case must not depend on which
        // way two random fingerprints happen to fall.
        let mut smaller = Vec::new();
        while smaller.len() < 2 {
            let candidate = sim.machine().map_err(io_error)?;
            if candidate.fingerprint() < left.fingerprint() {
                smaller.push(candidate);
            }
        }
        let other = smaller.pop().ok_or("no second machine")?;
        let asked_for = smaller.pop().ok_or("no first machine")?;
        // This machine trusts the peer it asks for and the machine the rogue will join it to.
        for peer in [&asked_for, &other] {
            left.records()
                .record_pairing(peer.identity.public_key(), NOW)
                .map_err(|error| error.to_string())?;
        }
        other
            .records()
            .record_pairing(left.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        let client =
            |machine: &Machine| -> Result<mahbot_peers::internals::beacon::Beacon, String> {
                Ok(mahbot_peers::internals::beacon::Beacon::new(
                    machine.endpoint().map_err(|error| error.to_string())?,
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
            .map_err(|error| error.to_string())?,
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
            .map_err(|error| error.to_string())?,
        );
        let left_endpoint = left.endpoint().map_err(|error| error.to_string())?;
        let other_endpoint = other.endpoint().map_err(|error| error.to_string())?;
        let left_accept = tokio::spawn(Arc::clone(&left_manager).serve(left_endpoint.clone()));
        let other_accept = tokio::spawn(Arc::clone(&other_manager).serve(other_endpoint.clone()));
        // This machine asks for one peer; the other asks for this machine. The rogue joins the
        // two requests, so each handshake proves a key its own side did not ask for — on one
        // side at least.
        let wanted = asked_for.fingerprint();
        let asking = left.fingerprint();
        let (left_answer, other_answer) = within(&sim, Duration::from_secs(180), async {
            tokio::join!(
                left_manager.connect(&left_endpoint, &wanted),
                other_manager.connect(&other_endpoint, &asking),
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
        // The other side asked for this machine and got it, so its own key check passes: what the
        // tunnel refuses is a key it did not ask for, not tunnels. It is not adopted either,
        // because this side's refusal closed the link before the version exchange could finish.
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
