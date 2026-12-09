//! A raw client and a rogue server: the rig's way to speak bytes the typed
//! messages would not produce, and to play a compromised beacon.
//!
//! The raw client connects with the library's own pinned configuration and then
//! writes whatever frame the case builds, so the closed message set, the version
//! check and the authentication of an introduction are all exercised against the
//! real server. The rogue server holds the real beacon's key — it passes the pin
//! — and still cannot make a forged introduction pass, because the recipient
//! checks the sender's signature.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use mahbot_peers::identity::Identity;
use mahbot_peers::internals::beacon::{FULL_CODE, FULL_REASON, Frame};
use quinn::{Connection, Endpoint};

use crate::beacon::TestBeacon;
use crate::machine::Machine;
use crate::sim::Sim;

/// One client connection the case drives frame by frame.
pub struct RawClient {
    connection: Connection,
}

impl RawClient {
    /// Connect with the library's pinned configuration and `machine`'s identity.
    pub async fn connect(machine: &Machine, beacon: &TestBeacon) -> Result<Self, String> {
        let connection = Self::start(machine, beacon)?
            .await
            .map_err(|error| error.to_string())?;
        Ok(Self { connection })
    }

    /// Connect with a configuration the case built, so a case can present no
    /// identity at all.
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

    /// Begin a handshake and hand it back unpolled: the Initial goes out and the
    /// client never takes it further, which is what a peer that walked away
    /// mid-handshake looks like from the server.
    pub fn start(machine: &Machine, beacon: &TestBeacon) -> Result<quinn::Connecting, String> {
        let config =
            mahbot_peers::internals::beacon::client_config(&machine.identity, beacon.key())
                .map_err(|error| error.to_string())?;
        Self::start_with(machine, beacon.address(), config)
    }

    fn start_with(
        machine: &Machine,
        address: SocketAddr,
        config: quinn::ClientConfig,
    ) -> Result<quinn::Connecting, String> {
        let endpoint = machine.endpoint().map_err(|error| error.to_string())?;
        endpoint
            .connect_with(
                config,
                address,
                mahbot_peers::internals::beacon::SERVER_NAME,
            )
            .map_err(|error| error.to_string())
    }

    /// Write one request's bytes, end the stream, and read the one answer frame.
    pub async fn send(&self, bytes: &[u8]) -> Result<Frame, String> {
        self.exchange(bytes, true).await
    }

    /// Write `bytes` on a stream and never finish it: the server must give up on
    /// its own, and the answer it sends is what this returns.
    pub async fn stall(&self, bytes: &[u8]) -> Result<Frame, String> {
        self.exchange(bytes, false).await
    }

    /// The largest QUIC datagram the peer says it will accept, if it says so.
    pub fn max_datagram_size(&self) -> Option<usize> {
        self.connection.max_datagram_size()
    }

    /// Ask the beacon for a stream this client may write to unprompted, which is
    /// what a peer that wants to push would ask for.
    pub async fn open_uni(&self) -> Result<quinn::SendStream, String> {
        self.connection
            .open_uni()
            .await
            .map_err(|error| error.to_string())
    }

    /// One request frame and one answer; `finish` is the whole difference between
    /// a complete request and a stalled one.
    async fn exchange(&self, bytes: &[u8], finish: bool) -> Result<Frame, String> {
        let (mut send, mut recv) = self
            .connection
            .open_bi()
            .await
            .map_err(|error| error.to_string())?;
        send.write_all(bytes)
            .await
            .map_err(|error| error.to_string())?;
        if finish {
            send.finish().map_err(|error| error.to_string())?;
        }
        Frame::read(&mut recv)
            .await
            .map_err(|error| error.to_string())
    }
}

/// One tunnel request a [`Rogue::MisPair`] holds: the connection it came in on, and the two
/// halves of its stream.
type Held = (usize, quinn::SendStream, quinn::RecvStream);

/// What a rogue server does with every connection it accepts.
#[derive(Clone)]
pub enum Rogue {
    /// Push these bytes on a server-initiated stream and keep the connection.
    Push(Vec<u8>),
    /// Answer every request stream with these bytes, whatever the request was.
    Reply(Vec<u8>),
    /// Answer every tunnel request with `Tunneled` and pair the first two of them with each
    /// other, whatever ids they named — the compromised beacon the tunnel's own key check
    /// defends against.
    MisPair,
    /// Complete the handshake, wait for the first request stream and then close the connection as
    /// a beacon with no room does. The close lands after the client's `connect` has returned, so
    /// the request the client makes is what meets it.
    CloseFull,
}

/// A beacon at the real one's address and key that behaves as a case tells it to.
pub struct RogueBeacon {
    address: SocketAddr,
    endpoint: Endpoint,
    task: tokio::task::JoinHandle<()>,
}

impl RogueBeacon {
    /// Start a rogue at the next free address, presenting `identity` — the key
    /// the client pins — so only the protocol, not the handshake, can refuse it.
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
                // Keep the connection until the client closes it, so the push is
                // readable rather than cut short by a dropped server side.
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
            Self::CloseFull => {
                // The client's `connect` resolves on the handshake, so waiting for its first
                // request stream is what proves it holds a session; the close is then what the
                // request meets.
                let _ = connection.accept_bi().await;
                connection.close(FULL_CODE.into(), FULL_REASON);
                let _ = connection.closed().await;
            }
            Self::MisPair => {
                while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                    let Ok(frame) = Frame::read(&mut recv).await else {
                        continue;
                    };
                    // Only a tunnel request is paired. Everything else — a lookup, a
                    // registration — is answered with "no address", so the punch takes its
                    // ordinary path and the tunnel stage is what asks for a stream.
                    if !matches!(
                        mahbot_peers::internals::beacon::Request::decode(&frame),
                        Ok(mahbot_peers::internals::beacon::Request::Tunnel { .. })
                    ) {
                        let answer =
                            mahbot_peers::internals::beacon::Response::Address(None).encode();
                        let _ = send.write_all(&answer).await;
                        let _ = send.finish();
                        continue;
                    }
                    // Two machines, never one machine with itself: a retried request from the
                    // same connection would otherwise be paired with its own first attempt, and
                    // the case would prove nothing. The request is held, unanswered, until its
                    // partner arrives — which is what the real beacon does too.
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
                    let ready = mahbot_peers::internals::beacon::Response::Tunneled.encode();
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
                // A request whose connection has gone is not a partner for anyone: an attempt
                // that gave up leaves its stream here, and pairing a live request with it would
                // hand the live side a tunnel to nothing.
                waiting
                    .lock()
                    .expect("the rogue's pair list is not poisoned")
                    .retain(|(id, ..)| *id != connection.stable_id());
            }
        }
    }
}

/// Copy one direction until either end stops.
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
