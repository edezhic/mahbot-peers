//! A raw client and a rogue server: the rig's way to speak bytes the typed messages would not
//! produce, and to play a compromised beacon that holds the real key and passes the pin, yet cannot
//! make a forged introduction pass because the recipient checks the sender's signature. It also
//! opens a raw peer connection with no layer under it, for the transport's own bounds.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mahbot_peers::identity::Identity;
use mahbot_peers::internals::beacon::{
    Frame, Handle, MAX_FRAME_BYTES, Request, Response, SERVER_NAME, client_config,
};
use mahbot_peers::internals::net::SERVER_NAME as PEER_SERVER_NAME;
use quinn::{Connection, Endpoint};

use crate::beacon::TestBeacon;
use crate::machine::Machine;
use crate::sim::{Sim, poll_until, within};

pub struct RawClient {
    connection: Connection,
}

impl RawClient {
    pub async fn connect(machine: &Machine, beacon: &TestBeacon) -> Result<Self, String> {
        let connection = Self::start(machine, beacon)?
            .await
            .map_err(|error| error.to_string())?;
        Ok(Self { connection })
    }

    pub async fn connect_with(
        machine: &Machine,
        address: SocketAddr,
        config: quinn::ClientConfig,
    ) -> Result<Self, String> {
        let connection = Self::start_with(machine, address, config)?
            .await
            .map_err(|error| error.to_string())?;
        Ok(Self { connection })
    }

    /// The Initial goes out and is never taken further: a peer that walked away mid-handshake.
    pub fn start(machine: &Machine, beacon: &TestBeacon) -> Result<quinn::Connecting, String> {
        let config = client_config(beacon.key()).map_err(|error| error.to_string())?;
        Self::start_with(machine, beacon.address(), config)
    }

    fn start_with(
        machine: &Machine,
        address: SocketAddr,
        config: quinn::ClientConfig,
    ) -> Result<quinn::Connecting, String> {
        let endpoint = machine.endpoint().map_err(|error| error.to_string())?;
        endpoint
            .connect_with(config, address, SERVER_NAME)
            .map_err(|error| error.to_string())
    }

    pub async fn send(&self, bytes: &[u8]) -> Result<Frame, String> {
        Frame::parse(&self.send_raw(bytes).await?).map_err(|error| error.to_string())
    }

    /// Sends one request and answers the reply's bytes as they arrived on the wire.
    pub async fn send_raw(&self, bytes: &[u8]) -> Result<Vec<u8>, String> {
        let (mut send, mut recv) = self
            .connection
            .open_bi()
            .await
            .map_err(|error| error.to_string())?;
        send.write_all(bytes)
            .await
            .map_err(|error| error.to_string())?;
        send.finish().map_err(|error| error.to_string())?;
        recv.read_to_end(MAX_FRAME_BYTES)
            .await
            .map_err(|error| error.to_string())
    }
}

type Held = (usize, quinn::SendStream, quinn::RecvStream);

#[derive(Clone)]
pub enum Rogue {
    Push(Vec<u8>),
    Reply(Vec<u8>),
    /// Answer every request on the connection with `bytes`, counting each registration, and keep
    /// it open.
    ReplyCountingRegisters {
        bytes: Vec<u8>,
        requests: Arc<AtomicUsize>,
    },
    /// Answer one request on each connection, count it, and close the connection at once.
    ReplyAndClose {
        bytes: Vec<u8>,
        requests: Arc<AtomicUsize>,
    },
    /// Answer registrations with `reply`, except the first registration of `handle`, which is
    /// answered with `failure` once; every registration is counted.
    RefuseHandleOnce {
        handle: Handle,
        failure: Vec<u8>,
        reply: Vec<u8>,
        refused: Arc<AtomicBool>,
        requests: Arc<AtomicUsize>,
    },
    /// Refuse the first `count` registration requests with `failure`, answering every later one
    /// with `reply`; every registration is counted.
    RefuseFirstRegisters {
        count: usize,
        failure: Vec<u8>,
        reply: Vec<u8>,
        requests: Arc<AtomicUsize>,
    },
    /// Answer every request on the connection with `reply`, counting registrations, and close the
    /// connection once `answers` requests have been answered; keep it open until then.
    ReplyCountThenClose {
        bytes: Vec<u8>,
        answers: usize,
        requests: Arc<AtomicUsize>,
    },
    /// Answer the registration request, then push every introduction without waiting.
    PushAfterRegister {
        reply: Vec<u8>,
        pushes: Vec<Vec<u8>>,
    },
    /// Pair the first two tunnel requests with each other, whatever ids they named.
    MisPair,
}

pub struct RogueBeacon {
    address: SocketAddr,
    endpoint: Endpoint,
    task: tokio::task::JoinHandle<()>,
}

impl RogueBeacon {
    pub fn start(sim: &Sim, identity: &Identity, script: Rogue) -> Result<Self, String> {
        let socket = sim.link().attach_next();
        let address = socket.addr();
        let config =
            mahbot_beacon::config::server_config(identity).map_err(|error| error.to_string())?;
        let endpoint = crate::beacon::endpoint(&socket, config, sim.clock().runtime())
            .map_err(|error| error.to_string())?;
        let accepting = endpoint.clone();
        let forked = Arc::new(Mutex::new(Vec::new()));
        let task = tokio::spawn(async move {
            while let Some(incoming) = accepting.accept().await {
                let Ok(connecting) = incoming.accept() else {
                    continue;
                };
                let Ok(connection) = connecting.await else {
                    continue;
                };
                let script = script.clone();
                let waiting = Arc::clone(&forked);
                tokio::spawn(async move {
                    script.serve(connection, &waiting).await;
                });
            }
        });
        Ok(Self {
            address,
            endpoint,
            task,
        })
    }

    #[must_use]
    pub fn address(&self) -> SocketAddr {
        self.address
    }
}

impl Rogue {
    async fn serve(&self, connection: Connection, waiting: &Arc<Mutex<Vec<Held>>>) {
        match self {
            Self::Push(bytes) => {
                if let Ok(mut send) = connection.open_uni().await {
                    let _ = send.write_all(bytes).await;
                    let _ = send.finish();
                }
                let _ = connection.closed().await;
            }
            Self::Reply(bytes) => {
                while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                    let _ = Frame::read(&mut recv).await;
                    if send.write_all(bytes).await.is_err() || send.finish().is_err() {
                        break;
                    }
                }
            }
            Self::ReplyCountingRegisters { bytes, requests } => {
                while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                    let frame = Frame::read(&mut recv).await;
                    if matches!(frame, Ok(ref frame) if matches!(Request::decode(frame), Ok(Request::Register { .. })))
                    {
                        requests.fetch_add(1, Ordering::SeqCst);
                    }
                    if send.write_all(bytes).await.is_err() || send.finish().is_err() {
                        break;
                    }
                }
            }
            Self::ReplyAndClose { bytes, requests } => {
                if let Ok((mut send, mut recv)) = connection.accept_bi().await {
                    let _ = Frame::read(&mut recv).await;
                    requests.fetch_add(1, Ordering::SeqCst);
                    let _ = send.write_all(bytes).await;
                    let _ = send.finish();
                    connection.close(0u32.into(), b"the rogue closed at once");
                }
                let _ = connection.closed().await;
            }
            Self::RefuseHandleOnce {
                handle,
                failure,
                reply,
                refused,
                requests,
            } => {
                while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                    let frame = Frame::read(&mut recv).await;
                    let mut answer = reply;
                    if let Ok(ref frame) = frame
                        && let Ok(Request::Register {
                            handle: requested, ..
                        }) = Request::decode(frame)
                    {
                        requests.fetch_add(1, Ordering::SeqCst);
                        if requested == *handle && !refused.swap(true, Ordering::SeqCst) {
                            answer = failure;
                        }
                    }
                    if send.write_all(answer).await.is_err() || send.finish().is_err() {
                        break;
                    }
                }
            }
            Self::RefuseFirstRegisters {
                count,
                failure,
                reply,
                requests,
            } => {
                while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                    let frame = Frame::read(&mut recv).await;
                    let mut answer = reply;
                    if let Ok(ref frame) = frame
                        && matches!(Request::decode(frame), Ok(Request::Register { .. }))
                    {
                        let index = requests.fetch_add(1, Ordering::SeqCst);
                        if index < *count {
                            answer = failure;
                        }
                    }
                    if send.write_all(answer).await.is_err() || send.finish().is_err() {
                        break;
                    }
                }
            }
            Self::ReplyCountThenClose {
                bytes,
                answers,
                requests,
            } => {
                while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                    let frame = Frame::read(&mut recv).await;
                    if let Ok(ref frame) = frame
                        && matches!(Request::decode(frame), Ok(Request::Register { .. }))
                    {
                        requests.fetch_add(1, Ordering::SeqCst);
                    }
                    if send.write_all(bytes).await.is_err() || send.finish().is_err() {
                        break;
                    }
                    if requests.load(Ordering::SeqCst) >= *answers {
                        for _ in 0..8 {
                            tokio::task::yield_now().await;
                        }
                        connection.close(0u32.into(), b"the rogue answered and closed");
                        break;
                    }
                }
                let _ = connection.closed().await;
            }
            Self::PushAfterRegister { reply, pushes } => {
                if let Ok((mut send, mut recv)) = connection.accept_bi().await {
                    let _ = Frame::read(&mut recv).await;
                    let _ = send.write_all(reply).await;
                    let _ = send.finish();
                }
                for bytes in pushes {
                    if let Ok(mut send) = connection.open_uni().await {
                        let _ = send.write_all(bytes).await;
                        let _ = send.finish();
                    }
                }
                let _ = connection.closed().await;
            }
            Self::MisPair => {
                while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                    let Ok(frame) = Frame::read(&mut recv).await else {
                        continue;
                    };
                    if !matches!(Request::decode(&frame), Ok(Request::Tunnel { .. })) {
                        let answer = Response::Address(None).encode();
                        let _ = send.write_all(&answer).await;
                        let _ = send.finish();
                        continue;
                    }
                    // Two machines, never one with itself: a retried request would otherwise be
                    // paired with its own first attempt, and the case would prove nothing.
                    let mine = connection.stable_id();
                    let partner = {
                        let mut held = waiting
                            .lock()
                            .expect("the rogue's pair list is not poisoned");
                        held.iter()
                            .position(|(id, ..)| *id != mine)
                            .map(|index| held.remove(index))
                    };
                    let Some((_, mut their_send, their_recv)) = partner else {
                        waiting
                            .lock()
                            .expect("the rogue's pair list is not poisoned")
                            .push((mine, send, recv));
                        continue;
                    };
                    let ready = Response::Tunneled.encode();
                    if send.write_all(&ready).await.is_err()
                        || their_send.write_all(&ready).await.is_err()
                    {
                        continue;
                    }
                    tokio::spawn(async move {
                        let _ = copy(their_recv, send).await;
                    });
                    tokio::spawn(async move {
                        let _ = copy(recv, their_send).await;
                    });
                }
                waiting
                    .lock()
                    .expect("the rogue's pair list is not poisoned")
                    .retain(|(id, ..)| *id != connection.stable_id());
            }
        }
    }
}

async fn copy(mut from: quinn::RecvStream, mut to: quinn::SendStream) -> Result<(), ()> {
    let mut buffer = vec![0u8; 16 * 1024];
    loop {
        match from.read(&mut buffer).await {
            Ok(Some(read)) => {
                to.write_all(&buffer[..read]).await.map_err(|_| ())?;
            }
            _ => return Ok(()),
        }
    }
}

impl Drop for RogueBeacon {
    fn drop(&mut self) {
        self.endpoint.close(0u32.into(), b"rogue dropped");
        self.task.abort();
    }
}

/// The raw peer connection budget.
pub(crate) const BUDGET: Duration = Duration::from_secs(120);

/// How long a stream whose credit is used up is given before the case calls it blocked.
pub(crate) const BLOCKED: Duration = Duration::from_millis(200);

/// A transport with no layer under it; `body` runs for every accepted connection.
pub(crate) fn raw_side<F, Fut>(
    machine: &Machine,
    body: F,
) -> Result<tokio::task::JoinHandle<()>, String>
where
    F: Fn(quinn::Connection) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let endpoint = machine.endpoint().map_err(|error| error.to_string())?;
    Ok(tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let Ok(connecting) = incoming.accept() else {
                continue;
            };
            let Ok(connection) = connecting.await else {
                continue;
            };
            tokio::spawn(body(connection));
        }
    }))
}

pub(crate) type Handoff = Arc<Mutex<Option<quinn::Connection>>>;

pub(crate) fn accept_raw(
    machine: &Machine,
) -> Result<(tokio::task::JoinHandle<()>, Handoff), String> {
    let endpoint = machine.endpoint().map_err(|error| error.to_string())?;
    let first: Handoff = Arc::new(Mutex::new(None));
    let handoff = Arc::clone(&first);
    let task = tokio::spawn(async move {
        // Held for the case's lifetime: a connection dropped here would be closed.
        let mut held = Vec::new();
        while let Some(incoming) = endpoint.accept().await {
            if let Ok(connecting) = incoming.accept()
                && let Ok(connection) = connecting.await
            {
                let mut slot = handoff.lock().expect("the raw handoff is not poisoned");
                if slot.is_none() {
                    *slot = Some(connection.clone());
                }
                drop(slot);
                held.push(connection);
            }
        }
    });
    Ok((task, first))
}

pub(crate) async fn accepted(sim: &Sim, handoff: &Handoff) -> Result<quinn::Connection, String> {
    poll_until(sim, BUDGET, || {
        Ok(handoff
            .lock()
            .expect("the raw handoff is not poisoned")
            .clone())
    })
    .await
}

pub(crate) async fn raw_connection(
    sim: &Sim,
    client: &Machine,
    server: &Machine,
) -> Result<quinn::Connection, String> {
    let endpoint = client.endpoint().map_err(|error| error.to_string())?;
    let connecting = endpoint
        .connect(server.addr(), PEER_SERVER_NAME)
        .map_err(|error| error.to_string())?;
    within(sim, BUDGET, connecting)
        .await?
        .map_err(|error| error.to_string())
}

/// A stream with no credit for one more chunk parks the write.
pub(crate) async fn fill(sim: &Sim, send: &mut quinn::SendStream, chunk: &[u8]) -> u64 {
    let mut accepted = 0u64;
    let _ = within(sim, BLOCKED, async {
        loop {
            if send.write_all(chunk).await.is_err() {
                return;
            }
            accepted += u64::try_from(chunk.len()).expect("a chunk is far below a u64");
        }
    })
    .await;
    accepted
}
