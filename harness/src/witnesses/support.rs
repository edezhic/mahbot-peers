//! Helpers shared by the cases in this module tree.

use std::fmt::Display;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use mahbot_peers::internals::beacon::{
    Handle, Introduction, Session, Tunnel, handle_of, handles_for,
};
use mahbot_peers::internals::identity::PeerId;
pub(crate) use mahbot_peers::internals::peer::TRANSFER_WAIT;
#[cfg(unix)]
pub(crate) use mahbot_peers::internals::peer::pair::PAIR_RECORD_PAUSE;
use mahbot_peers::internals::peer::presence::open as open_presence;
use mahbot_peers::internals::peer::refusal_step;
pub(crate) use mahbot_peers::internals::peer::rights::right_standing;
use mahbot_peers::internals::peer::{
    ConnectFailure, Connections, MAX_EXCHANGE_BYTES, NoFloor, Presence, RecordStore, Recovery,
    Route, StopCause,
};
use mahbot_peers::peer::Moment;
use mahbot_peers::peer::{
    Account, Act, AuditLog, Binding, Capability, Catalogue, Floor, Instance, Label, Pair, Refusal,
    RefusedReason, Registration, Step,
};
use quinn::Connection;

use crate::beacon::TestBeacon;
use crate::invariants::Source;
use crate::machine::Machine;
use crate::messages::{Messaging, wait_empty};
use crate::sim::{Sim, within};

use super::connection::Managed;
use super::peer::NOW;
use super::rights::{label, paired_machines, wait_claim};

pub(crate) fn io_error(error: io::Error) -> String {
    error.to_string()
}

/// The harness's one conversion from a layer error to the `String` a case reports.
pub(crate) trait StrErr<T> {
    fn str_err(self) -> Result<T, String>;
}

impl<T, E: Display> StrErr<T> for Result<T, E> {
    fn str_err(self) -> Result<T, String> {
        self.map_err(|error| error.to_string())
    }
}

/// The acts an audit log holds, in order.
pub(crate) fn audit_acts(audit: &AuditLog) -> Result<Vec<Act>, String> {
    audit
        .entries()
        .map(|entries| entries.into_iter().map(|entry| entry.act).collect())
        .str_err()
}

/// A fresh simulation and a beacon over its link and clock. The beacon holds clones, not the
/// simulation, so the two may be dropped in either order.
pub(super) fn world() -> Result<(Sim, TestBeacon), String> {
    let sim = Sim::new().map_err(io_error)?;
    let beacon = TestBeacon::start(&sim).map_err(io_error)?;
    Ok((sim, beacon))
}

/// A standalone pair of machines with the messaging layer opened on the laptop.
pub(super) fn messaging_pair() -> Result<(Sim, Machine, Machine, Messaging), String> {
    let sim = Sim::new().map_err(io_error)?;
    let (main, laptop) = paired_machines(&sim)?;
    let messaging = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
    Ok((sim, main, laptop, messaging))
}

/// Record the pairing of `peer` in `store`.
pub(super) fn record_pair(store: &RecordStore, peer: &Machine) -> Result<(), String> {
    store
        .record_pairing(peer.identity.public_key(), NOW)
        .str_err()
}

/// A fresh simulation, two machines, and the first's one-way pairing with the second recorded.
pub(super) fn recorded_pair() -> Result<(Sim, Machine, Machine, RecordStore), String> {
    let sim = Sim::new().map_err(io_error)?;
    let machine = sim.machine().map_err(io_error)?;
    let peer = sim.machine().map_err(io_error)?;
    let store = machine.records();
    record_pair(&store, &peer)?;
    Ok((sim, machine, peer, store))
}

/// Record the pairing on both machines, without an address in either record.
pub(super) fn pair_without_address(left: &Machine, right: &Machine) -> Result<(), String> {
    record_pair(&left.records(), right)?;
    record_pair(&right.records(), left)?;
    Ok(())
}

/// Record the pairing and each machine's address in the other's record.
pub(super) fn pair_both(left: &Machine, right: &Machine) -> Result<(), String> {
    let left_store = left.records();
    let right_store = right.records();
    record_pair(&left_store, right)?;
    left_store
        .record_address(&right.fingerprint(), right.addr(), NOW)
        .str_err()?;
    record_pair(&right_store, left)?;
    right_store
        .record_address(&left.fingerprint(), left.addr(), NOW)
        .str_err()?;
    Ok(())
}

/// The beacon's registrations, ordered by handle.
pub(super) fn snapshot(beacon: &TestBeacon) -> Vec<(Handle, SocketAddr)> {
    beacon
        .registry()
        .lock()
        .expect("the beacon registry is not poisoned")
        .snapshot()
}

/// The beacon's registry rendered at the simulation's current moment.
pub(super) fn rendered(beacon: &TestBeacon, sim: &Sim) -> String {
    beacon
        .registry()
        .lock()
        .expect("the beacon registry is not poisoned")
        .render(sim.clock().elapsed())
}

pub(super) fn field(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(
        &u16::try_from(body.len())
            .expect("a field this case writes is short")
            .to_be_bytes(),
    );
    out.extend_from_slice(body);
    out
}

pub(super) fn holds_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// One `Presence` per machine per case: a second would displace the first's registration, the very
/// thing the presence exists to prevent. A restart builds a new endpoint, so it is rebuilt.
pub(super) async fn keep_findable(
    sim: &Sim,
    beacon: &TestBeacon,
    machine: &Machine,
) -> Result<Presence, String> {
    let moment: Arc<dyn Moment> = crate::messages::layer_moment(machine.clock.clone());
    let presence = open_presence(beacon.client(machine)?, machine.records(), moment);
    let registry = beacon.registry();
    let peer = machine.fingerprint();
    within(sim, Duration::from_secs(120), async {
        loop {
            let now = moment_now(sim);
            let held = registry
                .lock()
                .expect("the beacon registry is not poisoned")
                .snapshot()
                .iter()
                .any(|(id, _)| handles_for(&peer, now).contains(id));
            if held && presence.state() == Registration::Registered {
                return Ok::<(), String>(());
            }
            tokio::task::yield_now().await;
        }
    })
    .await??;
    Ok(presence)
}

/// The machine's moment at this point of the simulation: the harness base plus the clock's walk.
pub(crate) fn moment_now(sim: &Sim) -> u64 {
    crate::messages::NOW.unix_seconds() + sim.clock().elapsed().as_secs()
}

/// Whether the beacon holds any of the handles a fingerprint has around `now`.
pub(crate) fn registered_at(beacon: &TestBeacon, peer: &PeerId, now: u64) -> bool {
    let held = snapshot(beacon);
    handles_for(peer, now)
        .iter()
        .any(|handle| held.iter().any(|(id, _)| id == handle))
}

/// A raw beacon session for a machine's endpoint, bounded by the case budget.
pub(super) async fn open_session(
    sim: &Sim,
    beacon: &TestBeacon,
    machine: &Machine,
) -> Result<Session, String> {
    within(sim, BUDGET, beacon.client(machine)?.connect())
        .await?
        .str_err()
}

/// Both sessions ask for the other's handle and the two paired tunnels are unwrapped.
pub(super) async fn paired_tunnels(
    sim: &Sim,
    first: &Session,
    second: &Session,
    first_handle: Handle,
    second_handle: Handle,
) -> Result<(Tunnel, Tunnel), String> {
    let (first_tunnel, second_tunnel) = within(sim, BUDGET, async {
        tokio::join!(
            first.tunnel_within(first_handle, second_handle, BUDGET),
            second.tunnel_within(second_handle, first_handle, BUDGET),
        )
    })
    .await?;
    Ok((
        first_tunnel
            .str_err()?
            .ok_or("the beacon was silent within the tunnel budget")?,
        second_tunnel
            .str_err()?
            .ok_or("the beacon was silent within the tunnel budget")?,
    ))
}

/// Register the machine's current-epoch handle and answer it with the granted lifetime.
pub(super) async fn register(
    sim: &Sim,
    session: &Session,
    machine: &Machine,
) -> Result<(Handle, Duration), String> {
    let handle = handle_of(&machine.fingerprint(), moment_now(sim));
    let lifetime = within(sim, BUDGET, session.register(handle))
        .await?
        .str_err()?;
    Ok((handle, lifetime))
}

pub(super) async fn counted_dial(
    sim: &Sim,
    connections: &Connections,
    peer: &PeerId,
) -> Result<u32, String> {
    let mut spent = Duration::ZERO;
    loop {
        match connections.recovery(peer) {
            // A dial that reached nothing writes `NoDirectPath`, `BeaconUnreachable`, `TunnelRefused`
            // or `TunnelEnded`, and one that carried nothing `Ended`; each counts.
            Recovery::Waiting {
                dial,
                last:
                    Some(
                        ConnectFailure::NoDirectPath { .. }
                        | ConnectFailure::BeaconUnreachable { .. }
                        | ConnectFailure::TunnelRefused { .. }
                        | ConnectFailure::TunnelEnded { .. }
                        | ConnectFailure::Ended { .. },
                    ),
                ..
            } => return Ok(dial),
            Recovery::Exhausted { dials, .. } => return Ok(dials),
            _ => {}
        }
        if spent >= Duration::from_secs(120) {
            return Err(format!(
                "the pair never counted a dial that met a connection which carried nothing: \
                 it reads `{}` after {spent:?}",
                connections.recovery(peer)
            ));
        }
        sim.clock().advance(Duration::from_millis(100)).await;
        tokio::task::yield_now().await;
        spent += Duration::from_millis(100);
    }
}

pub(super) async fn single_ending(
    sim: &Sim,
    messaging: &Messaging,
    budget: Duration,
) -> Result<Result<(), String>, String> {
    let endings = within(sim, budget, messaging.endings()).await?;
    let [ending] = &endings[..] else {
        return Err(format!(
            "the case started {} services, not one",
            endings.len()
        ));
    };
    Ok(ending.clone())
}

/// The two sides of a case never share one, so a claim that arrived is always the peer's.
pub(super) fn binding(account: &str, instance: &str, assistant: &Label) -> Result<Binding, String> {
    Ok(Binding::new(
        Account::new(account).str_err()?,
        Instance::new(instance).str_err()?,
        assistant.clone(),
    ))
}

pub(super) fn main_binding(assistant: &Label) -> Result<Binding, String> {
    binding("main-account", "main-instance", assistant)
}

pub(super) fn pair(peer: &Machine, assistant: &Label) -> Pair {
    Pair::new(peer.fingerprint(), assistant)
}

pub(super) fn spawn_keeper(
    managed: &Managed,
    peer: &Machine,
) -> tokio::task::JoinHandle<StopCause> {
    let connections = Arc::clone(&managed.connections);
    let endpoint = managed.endpoint.clone();
    let peer = peer.fingerprint();
    tokio::spawn(async move { connections.keep_connected(&endpoint, &peer).await })
}

/// The manager owns the endpoint and the accept loop, so it lives as long as the case does.
pub(super) struct Ready {
    pub(super) main: Machine,
    pub(super) laptop: Machine,
    pub(super) main_managed: Managed,
    pub(super) laptop_managed: Managed,
    pub(super) main_messages: Messaging,
    pub(super) laptop_messages: Messaging,
    pub(super) keeper: tokio::task::JoinHandle<StopCause>,
}

impl Ready {
    pub(super) fn serve_main(&self) {
        self.main_messages
            .serve(&self.main_managed.connections, &self.laptop);
    }

    pub(super) fn serve_laptop(&self) {
        self.laptop_messages
            .serve(&self.laptop_managed.connections, &self.main);
    }

    pub(super) async fn wait_laptop_empty(
        &self,
        sim: &Sim,
        budget: Duration,
    ) -> Result<(), String> {
        wait_empty(
            sim,
            &self.laptop_messages.messages,
            &self.main.fingerprint(),
            budget,
        )
        .await
    }
}

/// Which path a ready pair may use: direct only, any, or only the beacon tunnel.
#[derive(Clone, Copy)]
enum Path {
    DirectOnly,
    Any,
    TunnelOnly,
}

/// As [`ready`], with the tunnel stage never run: its direct answer stands.
pub(super) async fn ready_without_tunnel(
    sim: &Sim,
    beacon: &TestBeacon,
    floor: Arc<dyn Floor>,
) -> Result<Ready, String> {
    ready_bound(
        sim,
        beacon,
        false,
        floor,
        Catalogue::new(Vec::new()),
        Path::DirectOnly,
    )
    .await
}

pub(super) async fn ready(
    sim: &Sim,
    beacon: &TestBeacon,
    bind_laptop: bool,
    floor: Arc<dyn Floor>,
) -> Result<Ready, String> {
    ready_bound(
        sim,
        beacon,
        bind_laptop,
        floor,
        Catalogue::new(Vec::new()),
        Path::Any,
    )
    .await
}

/// As [`ready`], with the main machine's declared tools.
pub(super) async fn ready_with_catalogue(
    sim: &Sim,
    beacon: &TestBeacon,
    floor: Arc<dyn Floor>,
    catalogue: Catalogue,
) -> Result<Ready, String> {
    ready_bound(sim, beacon, false, floor, catalogue, Path::Any).await
}

/// As [`ready`], with direct addresses blocked so the pair comes up through the beacon tunnel.
pub(super) async fn ready_tunnelled(
    sim: &Sim,
    beacon: &TestBeacon,
    floor: Arc<dyn Floor>,
) -> Result<Ready, String> {
    let ready = ready_bound(
        sim,
        beacon,
        false,
        floor,
        Catalogue::new(Vec::new()),
        Path::TunnelOnly,
    )
    .await?;
    for (side, manager, peer) in [
        (
            "main",
            &ready.main_managed.connections,
            ready.laptop.fingerprint(),
        ),
        (
            "laptop",
            &ready.laptop_managed.connections,
            ready.main.fingerprint(),
        ),
    ] {
        if manager.route(&peer) != Some(Route::Beacon) {
            return Err(format!(
                "the {side} side's connection is not carried by the beacon: {:?}",
                manager.route(&peer)
            ));
        }
    }
    Ok(ready)
}

async fn ready_bound(
    sim: &Sim,
    beacon: &TestBeacon,
    bind_laptop: bool,
    floor: Arc<dyn Floor>,
    catalogue: Catalogue,
    path: Path,
) -> Result<Ready, String> {
    let (main, laptop) = paired_machines(sim)?;
    main.rights()?
        .bind(&laptop.fingerprint(), main_binding(&label("admin")?)?)
        .str_err()?;
    if bind_laptop {
        laptop
            .rights()?
            .bind(
                &main.fingerprint(),
                binding(
                    "laptop-account",
                    "laptop-instance",
                    &label("laptop-assistant")?,
                )?,
            )
            .str_err()?;
    }
    let ready = connect(sim, beacon, main, laptop, floor, catalogue, path).await?;
    if !bind_laptop {
        wait_claim(
            sim,
            &ready.laptop.reopen_records()?,
            &ready.main.fingerprint(),
            None,
        )
        .await?;
    }
    Ok(ready)
}

async fn connect(
    sim: &Sim,
    beacon: &TestBeacon,
    main: Machine,
    laptop: Machine,
    floor: Arc<dyn Floor>,
    main_catalogue: Catalogue,
    path: Path,
) -> Result<Ready, String> {
    let main_managed = Managed::start(sim, beacon, &main, &main.records())?;
    let laptop_managed = if matches!(path, Path::DirectOnly) {
        Managed::start_without_beacon(sim, &laptop, &laptop.records())?
    } else {
        Managed::start(sim, beacon, &laptop, &laptop.records())?
    };
    if matches!(path, Path::TunnelOnly) {
        sim.link().blocks(main.addr(), laptop.addr());
        sim.link().blocks(laptop.addr(), main.addr());
    }
    let main_messages =
        Messaging::open_with_catalogue(sim, &main, Arc::clone(&floor), main_catalogue)?;
    let laptop_messages = Messaging::open(sim, &laptop, floor)?;
    let keeper = spawn_keeper(&laptop_managed, &main);
    if matches!(path, Path::TunnelOnly) {
        let main_peer = laptop.fingerprint();
        let laptop_peer = main.fingerprint();
        let (main_answer, laptop_answer) = within(sim, Duration::from_secs(180), async {
            tokio::join!(
                crate::connect::dial(
                    sim.clock(),
                    &main_managed.connections,
                    &main_managed.endpoint,
                    &main_peer,
                ),
                crate::connect::dial(
                    sim.clock(),
                    &laptop_managed.connections,
                    &laptop_managed.endpoint,
                    &laptop_peer,
                ),
            )
        })
        .await?;
        main_answer.map_err(|failure| format!("the main dial answered {failure}"))?;
        laptop_answer.map_err(|failure| format!("the laptop dial answered {failure}"))?;
    }
    // Both sides must hold the connection and have finished the exchange before the case speaks.
    wait_live(sim, &main_managed.connections, &laptop.fingerprint()).await?;
    wait_live(sim, &laptop_managed.connections, &main.fingerprint()).await?;
    Ok(Ready {
        main,
        laptop,
        main_managed,
        laptop_managed,
        main_messages,
        laptop_messages,
        keeper,
    })
}

/// The version exchange runs before adoption, so a connection handed out may carry a case's stream.
pub(super) async fn wait_live(
    sim: &Sim,
    connections: &mahbot_peers::internals::peer::Connections,
    peer: &PeerId,
) -> Result<Connection, String> {
    within(sim, Duration::from_secs(120), async {
        loop {
            if let Some(traffic) = connections.traffic(peer) {
                return Ok::<Connection, String>(traffic.connection().clone());
            }
            tokio::task::yield_now().await;
        }
    })
    .await?
}

/// The write is answered locally the moment quinn buffers it, so the proof is the wait after it:
/// [`quinn::SendStream::stopped`] resolves once every byte is acknowledged.
pub(crate) async fn carries(connection: &quinn::Connection) -> Result<(), String> {
    let (mut send, _recv) = connection
        .open_bi()
        .await
        .map_err(|error| format!("the connection opened no stream: {error}"))?;
    send.write_all(TRAFFIC)
        .await
        .map_err(|error| format!("the stream took no bytes: {error}"))?;
    send.finish()
        .map_err(|error| format!("the stream could not be finished: {error}"))?;
    send.stopped()
        .await
        .map_err(|error| format!("the peer never acknowledged the stream: {error}"))?;
    Ok(())
}

const TRAFFIC: &[u8] = b"traffic";

pub(super) async fn answer_version(connection: &Connection, version: u8) {
    if let Ok((mut send, mut recv)) = connection.accept_bi().await {
        let _ = recv.read_to_end(MAX_EXCHANGE_BYTES).await;
        let _ = send.write_all(&exchange_frame(version)).await;
        let _ = send.finish();
    }
}

/// The exchange frame a raw peer answers with: its version, no binding fact, an empty projection.
pub(crate) fn exchange_frame(version: u8) -> Vec<u8> {
    let mut bytes = vec![version, 0, 0];
    bytes.extend_from_slice(&0u64.to_be_bytes());
    bytes.push(0);
    bytes
}

pub(super) async fn answer_exchange(connection: &Connection) {
    answer_version(connection, mahbot_peers::internals::peer::PROTOCOL_VERSION).await;
}

/// [`carries`] proves a connection takes data; this proves the two halves a case holds are one
/// connection, not two that share an address.
pub(crate) async fn round_trip(client: &Connection, server: &Connection) -> Result<(), String> {
    let (mut send, _recv) = client
        .open_bi()
        .await
        .map_err(|error| format!("the connection opened no stream: {error}"))?;
    send.write_all(TRAFFIC)
        .await
        .map_err(|error| format!("the stream took no bytes: {error}"))?;
    send.finish()
        .map_err(|error| format!("the stream could not be finished: {error}"))?;
    let (_, mut recv) = server
        .accept_bi()
        .await
        .map_err(|error| format!("the other half accepted no stream: {error}"))?;
    let read = recv
        .read_to_end(TRAFFIC.len())
        .await
        .map_err(|error| format!("the other half read nothing: {error}"))?;
    if read != TRAFFIC {
        return Err(format!(
            "the other half read {} bytes that are not the word written on the first",
            read.len()
        ));
    }
    Ok(())
}

pub(super) async fn offer_frame(
    connection: &Connection,
    bytes: &[u8],
    limit: usize,
) -> Result<Vec<u8>, String> {
    let (mut send, mut recv) = connection.open_bi().await.str_err()?;
    send.write_all(bytes).await.str_err()?;
    send.finish().str_err()?;
    recv.read_to_end(limit).await.str_err()
}

pub(crate) const BUDGET: Duration = Duration::from_secs(10);

pub(crate) fn socket(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::new(11, 0, 0, 1), port))
}

pub(crate) fn source(path: &str, text: &str) -> Source {
    Source::new(path, text)
}

pub(crate) fn temp_root() -> Result<tempfile::TempDir, String> {
    crate::root::identity_dir().map_err(io_error)
}

/// The sender's log holds the class of the refusal and never the host's sentence, the receiver's
/// the host's own words at the floor's step.
pub(super) async fn floor_refused(
    sim: &crate::sim::Sim,
    sender: &AuditLog,
    receiver: &AuditLog,
    peer: PeerId,
    capability: Capability,
    words: &str,
) -> Result<(), String> {
    let reason = crate::sim::within(sim, Duration::from_secs(120), async {
        loop {
            let entries = sender.entries().str_err()?;
            if let Some(reason) = entries.iter().find_map(|entry| match &entry.act {
                Act::MessageRefused {
                    peer: refused,
                    reason,
                    ..
                } if *refused == peer => Some(*reason),
                _ => None,
            }) {
                return Ok::<RefusedReason, String>(reason);
            }
            tokio::task::yield_now().await;
        }
    })
    .await??;
    if reason != RefusedReason::Rights {
        return Err(format!(
            "the sender's log holds `{reason}` for a message the host's floor refused"
        ));
    }
    let there = receiver.entries().str_err()?;
    let refusal = there
        .iter()
        .find_map(|entry| match &entry.act {
            Act::Refused {
                capability: refused,
                refusal,
                ..
            } if *refused == capability => Some(refusal.clone()),
            _ => None,
        })
        .ok_or_else(|| "the receiver recorded no refusal of the message".to_owned())?;
    if refusal_step(&refusal) != Step::Floor {
        return Err(format!(
            "the receiver recorded the refusal at the `{}` step, not the floor",
            refusal_step(&refusal)
        ));
    }
    match &refusal {
        Refusal::Floor { reason } if reason == words => Ok(()),
        other => Err(format!(
            "the receiver's floor refused in `{other}`, not in the host's own words"
        )),
    }
}

pub(crate) fn signed_introduction(
    from: &Machine,
    to: &Machine,
    payload: Vec<u8>,
) -> Result<Introduction, String> {
    Introduction::signed(&from.identity, to.fingerprint(), payload).str_err()
}

pub(crate) async fn send_via_beacon(
    sim: &Sim,
    beacon: &TestBeacon,
    from: &Machine,
    to: &Machine,
    payload: &[u8],
) -> Result<(), String> {
    let session = open_session(sim, beacon, from).await?;
    let blob = Introduction::sealed(
        &from.identity,
        to.fingerprint(),
        to.identity.public_key(),
        payload.to_vec(),
    )
    .str_err()?;
    within(
        sim,
        BUDGET,
        session.introduce(handle_of(&to.fingerprint(), moment_now(sim)), &blob),
    )
    .await?
    .str_err()
}
