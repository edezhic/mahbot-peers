//! Helpers shared by the cases in this module tree.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use mahbot_peers::internals::beacon::Introduction;
use mahbot_peers::internals::identity::PeerId;
pub(crate) use mahbot_peers::internals::peer::TRANSFER_WAIT;
#[cfg(unix)]
pub(crate) use mahbot_peers::internals::peer::pair::PAIR_RECORD_PAUSE;
use mahbot_peers::internals::peer::presence::open as open_presence;
use mahbot_peers::internals::peer::refusal_step;
pub(crate) use mahbot_peers::internals::peer::rights::right_standing;
use mahbot_peers::internals::peer::{
    ConnectFailure, Connections, MAX_EXCHANGE_BYTES, Presence, Recovery, StopCause,
};
use mahbot_peers::peer::{
    Account, Act, AuditLog, Binding, Capability, Catalogue, Floor, Instance, Label, Pair, Refusal,
    RefusedReason, Registration, Step,
};
use quinn::Connection;

use crate::beacon::TestBeacon;
use crate::invariants::Source;
use crate::machine::Machine;
use crate::messages::Messaging;
use crate::sim::{Sim, within};

use super::connection::Managed;
use super::rights::{label, paired_machines, wait_claim};

pub(crate) fn io_error(error: io::Error) -> String {
    error.to_string()
}

/// One field as the format writes it: a tag, a two-byte length and the body.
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

/// Whether `haystack` holds `needle` verbatim.
pub(super) fn holds_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// Run a machine's presence and wait until the beacon holds its registration.
///
/// A running machine keeps itself findable: the presence registers by itself and stays
/// registered until it is stopped. A case that needs it registered before the next step asks here
/// rather than guessing how many scheduler turns a handshake and a registration take.
///
/// One `Presence` per machine per case: a second one would displace the first's registration, and
/// that is the very thing the presence exists to prevent. A machine that restarts gets a new
/// endpoint, so its presence is rebuilt after the restart.
pub(super) async fn keep_findable(
    sim: &Sim,
    beacon: &TestBeacon,
    machine: &Machine,
) -> Result<Presence, String> {
    let presence = open_presence(beacon.client(machine)?);
    let registry = beacon.registry();
    let peer = machine.fingerprint();
    within(sim, Duration::from_secs(120), async {
        loop {
            let held = registry
                .lock()
                .expect("the beacon registry is not poisoned")
                .snapshot()
                .iter()
                .any(|(id, _)| *id == peer);
            if held && presence.state() == Registration::Registered {
                return Ok::<(), String>(());
            }
            tokio::task::yield_now().await;
        }
    })
    .await??;
    Ok(presence)
}

/// Await the moment the pair's recovery counts one dial that met the connection which
/// carried nothing, and answer how many dials the episode had made.
///
/// The state shows it for the length of the gap that follows, so a case that samples once a
/// poll finds it; an episode that is used up at once is the same answer.
pub(super) async fn counted_dial(
    sim: &Sim,
    connections: &Connections,
    peer: &PeerId,
) -> Result<u32, String> {
    let mut spent = Duration::ZERO;
    loop {
        match connections.recovery(peer) {
            // A dial that reached nothing writes `NoDirectPath` (no beacon), `BeaconUnreachable`
            // or `TunnelRefused` (a beacon that could not be asked, or would not carry the pair),
            // and a connection it made that carried nothing writes `Ended` — or `TunnelEnded` when
            // the beacon carried it. Each counts the dial, so this pattern cannot match an episode
            // that has dialled nothing.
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
        // The state shows the counted dial for the length of the gap that follows, so a
        // step of a tenth of the first gap finds it without spending the case's poll budget.
        sim.clock().advance(Duration::from_millis(100)).await;
        tokio::task::yield_now().await;
        spent += Duration::from_millis(100);
    }
}

/// The one service a case started, and how it ended, within `budget` of virtual time.
///
/// The budget is the case's: a refusal the service's own round meets arrives within a round
/// or two, so a case that wants to show *which* path met it asks for seconds, and a case that
/// only cares that it ended asks for more.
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

/// The connection level a machine records for `peer`, with its own account, instance and
/// assistant: the two sides of a case never share one, so a claim that arrived is always
/// the peer's.
pub(super) fn binding(account: &str, instance: &str, assistant: &Label) -> Result<Binding, String> {
    Ok(Binding::new(
        Account::new(account).map_err(|error| error.to_string())?,
        Instance::new(instance).map_err(|error| error.to_string())?,
        assistant.clone(),
    ))
}

/// The same, for the machine a case calls the main one: its own account and instance, and
/// the assistant the case names.
pub(super) fn main_binding(assistant: &Label) -> Result<Binding, String> {
    binding("main-account", "main-instance", assistant)
}

/// The pair a machine's binding of `peer` names.
pub(super) fn pair(peer: &Machine, assistant: &Label) -> Pair {
    Pair::new(peer.fingerprint(), assistant)
}

/// Run the manager's keeper for `peer` on its own task, as the peer runner does.
pub(super) fn spawn_keeper(
    managed: &Managed,
    peer: &Machine,
) -> tokio::task::JoinHandle<StopCause> {
    let connections = Arc::clone(&managed.connections);
    let endpoint = managed.endpoint.clone();
    let peer = peer.fingerprint();
    tokio::spawn(async move { connections.keep_connected(&endpoint, &peer).await })
}

/// The pieces one connected case needs, all live.
///
/// The manager owns the endpoint and the accept loop, so it lives as long as the case
/// does; the message layers are the machines' own, and the keeper is the dialling
/// side's, spawned once. The layers' services are the case's to start: a case that has
/// to change a right or queue something first does it before the service runs.
pub(super) struct Ready {
    pub(super) main: Machine,
    pub(super) laptop: Machine,
    pub(super) main_managed: Managed,
    pub(super) laptop_managed: Managed,
    pub(super) main_messages: Messaging,
    pub(super) laptop_messages: Messaging,
    pub(super) keeper: tokio::task::JoinHandle<StopCause>,
}

/// The same as [`ready`], with the dialling machine's manager built so the tunnel stage never
/// runs: its direct answer stands, and a presence carries the punch.
pub(super) async fn ready_without_tunnel(
    sim: &Sim,
    beacon: &TestBeacon,
    floor: Arc<dyn Floor>,
) -> Result<Ready, String> {
    ready_bound(sim, beacon, false, floor, Catalogue::new(Vec::new()), false).await
}

/// Two paired machines, connected, with a message layer on each and the main bound to the
/// laptop.
///
/// `bind_laptop` binds the other way round as well. The laptop dials, so the case has one
/// keeper and one dialling direction to reason about.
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
        true,
    )
    .await
}

/// Two paired machines, connected, with a message layer on each, the main bound to the laptop,
/// and `catalogue` served by the main.
async fn ready_bound(
    sim: &Sim,
    beacon: &TestBeacon,
    bind_laptop: bool,
    floor: Arc<dyn Floor>,
    catalogue: Catalogue,
    tunnel: bool,
) -> Result<Ready, String> {
    let (main, laptop) = paired_machines(sim)?;
    main.rights()?
        .bind(&laptop.fingerprint(), main_binding(&label("admin")?)?)
        .map_err(|error| error.to_string())?;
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
            .map_err(|error| error.to_string())?;
    }
    let ready = connect(sim, beacon, main, laptop, floor, catalogue, tunnel).await?;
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

/// The connection itself: managers, layers, keeper, and both sides' exchange.
///
/// `main_catalogue` is what the main machine's tools layer serves; the laptop serves nothing.
/// `tunnel` is whether the dialling machine's manager carries the beacon's tunnel stage: `false`
/// builds it with no beacon and no presence, so a later dial answers the direct-layer fact.
async fn connect(
    sim: &Sim,
    beacon: &TestBeacon,
    main: Machine,
    laptop: Machine,
    floor: Arc<dyn Floor>,
    main_catalogue: Catalogue,
    tunnel: bool,
) -> Result<Ready, String> {
    let main_managed = Managed::start(sim, beacon, &main, &main.records())?;
    let laptop_managed = if tunnel {
        Managed::start(sim, beacon, &laptop, &laptop.records())?
    } else {
        Managed::start_without_beacon(sim, &laptop, &laptop.records())?
    };
    let main_messages =
        Messaging::open_with_catalogue(sim, &main, Arc::clone(&floor), main_catalogue)?;
    let laptop_messages = Messaging::open(sim, &laptop, floor)?;
    let keeper = spawn_keeper(&laptop_managed, &main);
    // Both sides must hold the connection and have finished the exchange before the
    // case speaks of either: the exchange is what makes the pair's "write to me" reach
    // the side that did not decide it.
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

/// Wait until `peer`'s pair holds a live connection, and hand it back.
///
/// The version exchange runs before adoption, so a connection the manager hands out is one a case
/// may open its own stream on.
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

/// Prove the connection carries application data: open one bidirectional stream, write a
/// few bytes and finish it. The far side need not read it.
///
/// The write is answered locally the moment quinn buffers it, so the proof is the wait
/// after it: [`quinn::SendStream::stopped`] resolves when the peer's transport has
/// acknowledged every byte, which a connection that carries nothing never does. A case
/// bounds that wait with [`within`], like any other await that may never resolve.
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

/// The bytes [`carries`] writes: enough to be a stream frame, few enough to fit any
/// window.
const TRAFFIC: &[u8] = b"traffic";

/// Answer the version exchange, which owns the first stream a connection carries: `version` and no
/// fact, which is a peer that holds none.
pub(super) async fn answer_version(connection: &Connection, version: u8) {
    if let Ok((mut send, mut recv)) = connection.accept_bi().await {
        let _ = recv.read_to_end(MAX_EXCHANGE_BYTES).await;
        let _ = send.write_all(&[version]).await;
        let _ = send.finish();
    }
}

/// Answer the version exchange with this build's number: what a real peer says, and what a case
/// that is not about the version writes.
pub(super) async fn answer_exchange(connection: &Connection) {
    answer_version(connection, mahbot_peers::internals::peer::PROTOCOL_VERSION).await;
}

/// Write a word on `client`'s half of a connection and read it on `server`'s.
///
/// [`carries`] proves a connection takes data; this proves the two halves a case holds are one
/// connection and not two that merely share an address, which is what a case about a dialer
/// receiving the wrong half has to show.
///
/// A manager finishes the binding exchange before it adopts a connection, so the first stream
/// either half of a kept connection carries is the case's own word: nothing has to be drained
/// first.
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

/// Offer one frame's bytes over `connection` and read up to `limit` bytes of the answer,
/// so a case can send a frame the typed layer would not produce.
pub(super) async fn offer_frame(
    connection: &Connection,
    bytes: &[u8],
    limit: usize,
) -> Result<Vec<u8>, String> {
    let (mut send, mut recv) = connection
        .open_bi()
        .await
        .map_err(|error| error.to_string())?;
    send.write_all(bytes)
        .await
        .map_err(|error| error.to_string())?;
    send.finish().map_err(|error| error.to_string())?;
    recv.read_to_end(limit)
        .await
        .map_err(|error| error.to_string())
}

/// How much virtual time one request may take before a case fails instead of
/// hanging: every case's budget for an await that may never resolve.
pub(crate) const BUDGET: Duration = Duration::from_secs(10);

pub(crate) fn socket(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

pub(crate) fn source(path: &str, text: &str) -> Source {
    Source::new(path, text)
}

/// A private temporary directory for a case that needs a storage root of its own
/// without a simulated world around it: the key-file cases.
pub(crate) fn temp_root() -> Result<tempfile::TempDir, String> {
    crate::root::identity_dir().map_err(io_error)
}

/// Wait for the pair's floor to refuse a message, and assert what each side's log holds: the
/// sender's the class of the refusal and never the host's sentence, the receiver's the host's own
/// words at the floor's step.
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
            let entries = sender.entries().map_err(|error| error.to_string())?;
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
    let there = receiver.entries().map_err(|error| error.to_string())?;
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

/// Sign `payload` as `from` for `to`: the one way a case hands a ceremony flight to a relay.
pub(crate) fn signed_introduction(
    from: &Machine,
    to: &Machine,
    payload: Vec<u8>,
) -> Result<Introduction, String> {
    Introduction::signed(&from.identity, to.fingerprint(), payload)
        .map_err(|error| error.to_string())
}
