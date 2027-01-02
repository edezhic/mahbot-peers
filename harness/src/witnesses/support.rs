//! Helpers shared by the cases in this module tree.

use std::fmt::{Display, Write as _};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_lc_rs::digest;
use mahbot_peers::identity::Fingerprint;
use mahbot_peers::internals::beacon::{
    Handle, Introduction, Session, Tunnel, epoch_of, peer_handle, tunnel_handle,
};
use mahbot_peers::internals::identity::{PeerId, PublicKey, blob_key, open_sealed_key, sealed_key};
#[cfg(unix)]
pub(crate) use mahbot_peers::internals::peer::pair::PAIR_RECORD_PAUSE;
use mahbot_peers::internals::peer::presence::open as open_presence;
use mahbot_peers::internals::peer::rendezvous::SECRET_LEN;
use mahbot_peers::internals::peer::{
    ConnectFailure, Connections, MAX_EXCHANGE_BYTES, NoFloor, Presence, RecordStore, Recovery,
    Route, StopCause, Timestamp,
};
use mahbot_peers::peer::Moment;
use mahbot_peers::peer::{Binding, Floor, Label, Pair, PersonName, Registration};
use quinn::Connection;

use crate::beacon::TestBeacon;
use crate::invariants::Source;
use crate::machine::Machine;
use crate::messages::{Messaging, wait_empty};
use crate::sim::{Sim, poll_until, within};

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

/// One event the library emitted: its metadata name and its fields rendered as `name=value`.
#[derive(Clone, Debug)]
pub(crate) struct CapturedEvent {
    pub(crate) name: &'static str,
    pub(crate) fields: String,
}

/// A subscriber that keeps every event emitted on this thread, so a case can assert what the
/// library's events carry without a real destination. Install it with
/// `tracing::subscriber::set_default` and read the events it captured.
#[derive(Clone, Default)]
pub(crate) struct Captured(Arc<Mutex<Vec<CapturedEvent>>>);

impl Captured {
    pub(crate) fn events(&self) -> Vec<CapturedEvent> {
        self.0
            .lock()
            .expect("the captured event list is not poisoned")
            .clone()
    }
}

impl tracing::Subscriber for Captured {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut fields = Rendered(String::new());
        event.record(&mut fields);
        self.0
            .lock()
            .expect("the captured event list is not poisoned")
            .push(CapturedEvent {
                name: event.metadata().name(),
                fields: fields.0,
            });
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

struct Rendered(String);

impl tracing::field::Visit for Rendered {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        let _ = write!(self.0, " {}={value:?}", field.name());
    }
}

/// The fields of every captured event with `name`, as the rig rendered them.
pub(crate) fn named<'a>(events: &'a [CapturedEvent], name: &str) -> Vec<&'a str> {
    events
        .iter()
        .filter(|event| event.name == name)
        .map(|event| event.fields.as_str())
        .collect()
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

/// The secret the rig's raw-session and one-sided pair records use. It is the test's own; the
/// library never derives a handle from a fingerprint alone.
pub(crate) const TEST_SECRET: [u8; SECRET_LEN] = [0x5a; SECRET_LEN];

/// The base secret the rig derives per-pair secrets from.
pub(crate) const PAIR_SECRET: [u8; SECRET_LEN] = [0x6b; SECRET_LEN];

/// Derive a per-pair secret from the base and distinguishing bytes, so two pairs in one store do
/// not share their own handles.
fn derive_secret(parts: &[&[u8]]) -> [u8; SECRET_LEN] {
    let mut input = Vec::new();
    for part in parts {
        input.extend_from_slice(part);
    }
    let hashed = digest::digest(&digest::SHA256, &input);
    hashed
        .as_ref()
        .try_into()
        .expect("SHA-256 is one secret long")
}

/// The secret both sides of a pair record, derived from both fingerprints so each side agrees and
/// every pair has its own.
pub(super) fn pair_secret(left: &Fingerprint, right: &Fingerprint) -> [u8; SECRET_LEN] {
    let (first, second) = if left.as_bytes() <= right.as_bytes() {
        (left, right)
    } else {
        (right, left)
    };
    derive_secret(&[&PAIR_SECRET, first.as_bytes(), second.as_bytes()])
}

fn one_sided_secret(peer: &Fingerprint) -> [u8; SECRET_LEN] {
    derive_secret(&[&PAIR_SECRET, b"one-sided", peer.as_bytes()])
}

/// The blob key a test-secret registration seals its key material under.
pub(crate) fn test_key() -> [u8; SECRET_LEN] {
    blob_key(&TEST_SECRET).expect("HKDF-SHA256 derives a 32-byte key")
}

/// The peer handle a fingerprint has at `unix_seconds` under [`TEST_SECRET`].
pub(crate) fn test_peer_handle(fingerprint: &Fingerprint, unix_seconds: u64) -> Handle {
    peer_handle(&TEST_SECRET, epoch_of(unix_seconds), fingerprint)
}

/// The tunnel handle a fingerprint has at `unix_seconds` under [`TEST_SECRET`].
pub(crate) fn test_tunnel_handle(fingerprint: &Fingerprint, unix_seconds: u64) -> Handle {
    tunnel_handle(&TEST_SECRET, epoch_of(unix_seconds), fingerprint)
}

/// A public key sealed under [`test_key`].
pub(crate) fn test_sealed_key(public: &PublicKey) -> Option<Vec<u8>> {
    sealed_key(&test_key(), public)
}

/// A key blob opened under [`test_key`] and checked against `fingerprint`.
pub(crate) fn test_open_key(fingerprint: &Fingerprint, blob: &[u8]) -> Option<PublicKey> {
    open_sealed_key(&test_key(), blob, fingerprint)
}

/// Record the pairing of `peer` in `store` with a secret derived for that peer.
pub(super) fn record_pair(store: &RecordStore, peer: &Machine) -> Result<(), String> {
    record_pair_with_secret(store, peer, &one_sided_secret(&peer.fingerprint()))
}

/// Record the pairing of `peer` in `store` with a secret of the case's own.
pub(super) fn record_pair_with_secret(
    store: &RecordStore,
    peer: &Machine,
    secret: &[u8; SECRET_LEN],
) -> Result<(), String> {
    store
        .record_pairing(
            peer.identity.public_key(),
            NOW,
            secret,
            &store.epoch(&(peer.identity.public_key()).fingerprint()),
        )
        .str_err()
}

/// Record the pairing on both machines with one secret derived from the pair.
pub(super) fn record_pair_both(left: &Machine, right: &Machine) -> Result<(), String> {
    let secret = pair_secret(&left.fingerprint(), &right.fingerprint());
    record_pair_with_secret(&left.records(), right, &secret)?;
    record_pair_with_secret(&right.records(), left, &secret)
}

/// Record the pairing on one side with the secret the pair's two fingerprints derive.
pub(super) fn record_pair_side(
    store: &RecordStore,
    me: &Machine,
    peer: &Machine,
) -> Result<(), String> {
    record_pair_with_secret(
        store,
        peer,
        &pair_secret(&me.fingerprint(), &peer.fingerprint()),
    )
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
    record_pair_both(left, right)
}

/// Record the pairing and each machine's address in the other's record.
pub(super) fn pair_both(left: &Machine, right: &Machine) -> Result<(), String> {
    let left_store = left.records();
    let right_store = right.records();
    record_pair_both(left, right)?;
    left_store
        .record_address(right.addr(), NOW, &left_store.epoch(&right.fingerprint()))
        .str_err()?;
    right_store
        .record_address(left.addr(), NOW, &right_store.epoch(&left.fingerprint()))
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
    poll_until(sim, Duration::from_secs(120), || {
        Ok((presence.state() == Registration::Registered).then_some(()))
    })
    .await?;
    Ok(presence)
}

/// The machine's moment at this point of the simulation: the harness base plus the clock's walk.
pub(crate) fn moment_now(sim: &Sim) -> u64 {
    crate::messages::NOW.unix_seconds() + sim.clock().elapsed().as_secs()
}

/// Whether the beacon holds a pair handle this machine registered for `peer` around `now`.
pub(crate) fn registered_at(
    beacon: &TestBeacon,
    store: &RecordStore,
    me: &Fingerprint,
    peer: &Fingerprint,
    now: u64,
) -> bool {
    let Ok(Some(rendezvous)) = store.rendezvous(peer, me, Timestamp::from_unix_seconds(now)) else {
        return false;
    };
    let held = snapshot(beacon);
    [rendezvous.own[0], rendezvous.own_tunnel[0]]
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
            first.tunnel_within_open(first_handle, second_handle, BUDGET),
            second.tunnel_within_open(second_handle, first_handle, BUDGET),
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
    let handle = test_peer_handle(&machine.fingerprint(), moment_now(sim));
    let lifetime = within(sim, BUDGET, session.register_open(handle, &test_key()))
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
pub(super) fn binding(label: &Label) -> Result<Binding, String> {
    Ok(Binding::new(label.clone()))
}

pub(super) fn main_binding(label: &Label) -> Result<Binding, String> {
    binding(label)
}

pub(super) fn pair(peer: &Machine, label: &Label) -> Pair {
    Pair::new(peer.fingerprint(), label)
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
    ready_bound(sim, beacon, false, floor, Path::DirectOnly, None, None).await
}

pub(super) async fn ready(
    sim: &Sim,
    beacon: &TestBeacon,
    bind_laptop: bool,
    floor: Arc<dyn Floor>,
) -> Result<Ready, String> {
    ready_bound(sim, beacon, bind_laptop, floor, Path::Any, None, None).await
}

/// As [`ready`], with an attachments folder configured on either side.
pub(super) async fn ready_with_attachments(
    sim: &Sim,
    beacon: &TestBeacon,
    bind_laptop: bool,
    floor: Arc<dyn Floor>,
    main_attachments: Option<PathBuf>,
    laptop_attachments: Option<PathBuf>,
) -> Result<Ready, String> {
    ready_bound(
        sim,
        beacon,
        bind_laptop,
        floor,
        Path::Any,
        main_attachments,
        laptop_attachments,
    )
    .await
}

/// As [`ready`], with direct addresses blocked so the pair comes up through the beacon tunnel.
pub(super) async fn ready_tunnelled(
    sim: &Sim,
    beacon: &TestBeacon,
    floor: Arc<dyn Floor>,
) -> Result<Ready, String> {
    let ready = ready_bound(sim, beacon, false, floor, Path::TunnelOnly, None, None).await?;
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
    path: Path,
    main_attachments: Option<PathBuf>,
    laptop_attachments: Option<PathBuf>,
) -> Result<Ready, String> {
    let admin = label("admin")?;
    let laptop_label = if bind_laptop {
        label("laptop-label")?
    } else {
        admin.clone()
    };
    let (main, laptop) = paired_machines(sim)?;
    main.rights()?
        .bind(&laptop.fingerprint(), main_binding(&admin)?)
        .str_err()?;
    if bind_laptop {
        laptop
            .rights()?
            .bind(&main.fingerprint(), binding(&laptop_label)?)
            .str_err()?;
    }
    let ready = connect(
        sim,
        beacon,
        main,
        laptop,
        floor,
        path,
        main_attachments,
        laptop_attachments,
    )
    .await?;
    if !bind_laptop {
        wait_claim(
            sim,
            &ready.laptop.reopen_records()?,
            &ready.main.fingerprint(),
            None,
        )
        .await?;
    }
    // The product grants the right its default used to carry; the library grants nothing by
    // itself.
    let egor = PersonName::new("egor").str_err()?;
    ready
        .main
        .rights()?
        .grant(
            &pair(&ready.laptop, &admin),
            crate::rights::write(),
            egor.clone(),
            None,
        )
        .str_err()?;
    ready
        .laptop
        .rights()?
        .grant(
            &pair(&ready.main, &laptop_label),
            crate::rights::write(),
            egor,
            None,
        )
        .str_err()?;
    Ok(ready)
}

#[expect(
    clippy::too_many_arguments,
    reason = "one argument per wiring fact a ready pair varies, beside the existing connect supplies"
)]
async fn connect(
    sim: &Sim,
    beacon: &TestBeacon,
    main: Machine,
    laptop: Machine,
    floor: Arc<dyn Floor>,
    path: Path,
    main_attachments: Option<PathBuf>,
    laptop_attachments: Option<PathBuf>,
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
        Messaging::open_with_attachments(sim, &main, Arc::clone(&floor), main_attachments)?;
    let laptop_messages =
        Messaging::open_with_attachments(sim, &laptop, floor, laptop_attachments)?;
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

/// The opening exchange runs before adoption, so a connection handed out may carry a case's stream.
pub(super) async fn wait_live(
    sim: &Sim,
    connections: &mahbot_peers::internals::peer::Connections,
    peer: &PeerId,
) -> Result<Connection, String> {
    poll_until(sim, Duration::from_secs(120), || {
        Ok(connections
            .traffic(peer)
            .map(|traffic| traffic.connection().clone()))
    })
    .await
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

pub(super) async fn answer_placeholder(connection: &Connection, placeholder: u8) {
    answer_exchange_bytes(connection, &exchange_frame(placeholder)).await;
}

/// Answer an exchange with arbitrary bytes, so a case can speak bytes this build cannot parse.
pub(super) async fn answer_exchange_bytes(connection: &Connection, bytes: &[u8]) {
    if let Ok((mut send, mut recv)) = connection.accept_bi().await {
        let _ = recv.read_to_end(MAX_EXCHANGE_BYTES).await;
        let _ = send.write_all(bytes).await;
        let _ = send.finish();
    }
}

/// The exchange frame a raw peer answers with: its placeholder, no binding fact, an empty projection.
pub(crate) fn exchange_frame(placeholder: u8) -> Vec<u8> {
    let mut bytes = vec![placeholder, 0, 0];
    bytes.push(0);
    bytes
}

/// Exchange bytes this build cannot parse: a two-byte fact length past `MAX_FACT_BYTES`.
pub(super) fn unreadable_exchange() -> Vec<u8> {
    vec![mahbot_peers::internals::peer::PROTOCOL_VERSION, 0x04, 0x01]
}

pub(super) async fn answer_exchange(connection: &Connection) {
    answer_placeholder(connection, mahbot_peers::internals::peer::PROTOCOL_VERSION).await;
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
    let now = moment_now(sim);
    let rendezvous = to
        .records()
        .rendezvous(
            &from.fingerprint(),
            &to.fingerprint(),
            Timestamp::from_unix_seconds(now),
        )
        .str_err()?
        .ok_or_else(|| {
            format!(
                "{} holds no pair record for {}",
                to.fingerprint(),
                from.fingerprint()
            )
        })?;
    within(
        sim,
        BUDGET,
        session.introduce_sealed_to_open(
            to.fingerprint(),
            to.identity.public_key(),
            payload,
            &rendezvous.own,
        ),
    )
    .await?
    .str_err()
}
