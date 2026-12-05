//! The client half: one configured beacon, and one live session with it.
//!
//! The endpoint a [`Beacon`] is built over is the caller's, and it must be the
//! endpoint the caller uses for peers: the address the beacon reports is the one
//! it observes on *this* connection's path, and hole punching depends on that
//! being the peer-facing path rather than some other socket.
//!
//! A session carries no state of its own: there is no mailbox to poll and no
//! pending introduction to recover. If the connection is gone, the next need is
//! a new [`Beacon::connect`] and a new `register`. A machine's one registration
//! lives in the peer layer's presence; a session that registers outside it
//! displaces the machine's registration.
//!
//! A request waits until the transport answers, and never longer than
//! [`BEACON_REQUEST_TIMEOUT`] of the injected runtime's time: a beacon that is
//! gone is a bounded failure, not a session that looks open forever. That covers
//! the handshake and the frame of a pushed introduction too;
//! [`Session::next_introduction`]'s wait for the beacon to speak first is the
//! caller's.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use quinn::{Connection, Endpoint, RecvStream, Runtime};

use crate::identity::{Fingerprint, Identity, PeerId};

use super::time::timeout;
use super::wire::write_open;
use super::{
    BEACON_REQUEST_TIMEOUT, BeaconError, Frame, Introduction, Push, Request, Response, SERVER_NAME,
    client_config,
};

/// A beacon this machine is configured to use: where it is, which key it must
/// present, and which identity this machine presents to it.
#[derive(Clone, Debug)]
pub struct Beacon {
    endpoint: Endpoint,
    runtime: Arc<dyn Runtime>,
    address: SocketAddr,
    key: Fingerprint,
    me: Identity,
}

impl Beacon {
    /// Configure a beacon on the endpoint this machine also uses for peers.
    ///
    /// `runtime` is the runtime the endpoint runs on: it measures the bound on
    /// each request, so the protocol never reads a clock of its own.
    #[must_use]
    pub fn new(
        endpoint: Endpoint,
        runtime: Arc<dyn Runtime>,
        address: SocketAddr,
        key: Fingerprint,
        me: Identity,
    ) -> Self {
        Self {
            endpoint,
            runtime,
            address,
            key,
            me,
        }
    }

    /// The runtime that measures every bound, so a caller can wait on it — the
    /// registration refresh does, and so does any other timer a caller needs to
    /// line up with the beacon's.
    #[must_use]
    pub fn runtime(&self) -> &Arc<dyn Runtime> {
        &self.runtime
    }

    /// The machine the beacon knows, for a caller that has to derive something of its own from
    /// it.
    #[must_use]
    pub(crate) fn me(&self) -> PeerId {
        self.me.fingerprint()
    }

    /// Open a session, pinning the beacon's key.
    ///
    /// # Errors
    ///
    /// [`BeaconError::Transport`] when the connection cannot be made or the
    /// handshake fails — an impostor at the address does not hold the pinned key,
    /// so it cannot complete one — and [`BeaconError::Unavailable`] when the
    /// handshake does not complete within [`BEACON_REQUEST_TIMEOUT`].
    pub async fn connect(&self) -> Result<Session, BeaconError> {
        let config = client_config(&self.me, self.key)?;
        let connecting = self
            .endpoint
            .connect_with(config, self.address, SERVER_NAME)
            .map_err(|error| BeaconError::Transport(error.to_string()))?;
        let connection = match timeout(&*self.runtime, BEACON_REQUEST_TIMEOUT, connecting).await {
            Some(Ok(connection)) => connection,
            Some(Err(error)) => return Err(BeaconError::Transport(error.to_string())),
            None => return Err(BeaconError::Unavailable),
        };
        Ok(Session {
            connection,
            runtime: Arc::clone(&self.runtime),
            me: self.me.clone(),
        })
    }
}

/// One paired tunnel through the beacon: a stream the beacon copies to and from the
/// peer.
///
/// The beacon connection is held for the tunnel's life: the tunnel is a stream on
/// it, so dropping it ends the tunnel. Nothing here is stored by the beacon, and
/// nothing it carries is readable to it.
pub struct Tunnel {
    connection: Connection,
    send: quinn::SendStream,
    recv: RecvStream,
}

impl Tunnel {
    /// The two halves the tunnel is driven through, and the beacon connection it rides
    /// on — held by the caller so the tunnel lives exactly as long as it is used.
    #[must_use]
    pub fn into_parts(self) -> (quinn::SendStream, RecvStream, Connection) {
        (self.send, self.recv, self.connection)
    }
}

impl fmt::Debug for Tunnel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tunnel")
            .field("connection", &self.connection.remote_address())
            .finish_non_exhaustive()
    }
}

/// One live connection to the beacon.
pub struct Session {
    connection: Connection,
    runtime: Arc<dyn Runtime>,
    me: Identity,
}

impl Session {
    /// Another handle to the same session: one connection, one registration.
    pub(crate) fn handle(&self) -> Self {
        Self {
            connection: self.connection.clone(),
            runtime: Arc::clone(&self.runtime),
            me: self.me.clone(),
        }
    }

    /// Whether the connection this session is on has been closed.
    ///
    /// A closed connection answers nothing, so a caller that holds one must dial again rather
    /// than report a dead beacon as a silent one.
    pub(crate) fn is_closed(&self) -> bool {
        self.connection.close_reason().is_some()
    }

    /// Complete when the connection this session is on closes, for whatever reason.
    pub(crate) async fn closed(&self) {
        self.connection.closed().await;
    }

    /// Close the session, telling the beacon why.
    pub fn close(&self, reason: &[u8]) {
        self.connection.close(0u32.into(), reason);
    }

    /// Announce that this machine is reachable, refreshed while it wants to be
    /// findable. The beacon records the caller's key and the address it observes
    /// on this connection; neither is asserted by the frame. The answer is how
    /// long the registration lasts.
    ///
    /// The beacon keeps one registration per machine and the latest wins, so a session a caller
    /// registers itself displaces the one `Presence` keeps: the machine
    /// is then findable through this session until the presence's next refresh takes the
    /// registration back (the presence refreshes at a third of the answered lifetime), or until
    /// this session closes, which removes it at once. A machine reaches the beacon through its
    /// presence; a raw session is kept only where nothing else registers for the same machine.
    ///
    /// # Errors
    ///
    /// [`BeaconError::Unavailable`] when the session is closed, or the beacon's
    /// refusal.
    pub async fn register(&self) -> Result<Duration, BeaconError> {
        match self.request(Request::Register).await? {
            Response::Registered { lifetime } => Ok(lifetime),
            other => Err(unexpected(&other)),
        }
    }

    /// Where `id` currently is, if it is registered at all.
    ///
    /// # Errors
    ///
    /// [`BeaconError::Unavailable`] when the session is closed, or the beacon's
    /// refusal.
    pub async fn lookup(&self, id: &PeerId) -> Result<Option<SocketAddr>, BeaconError> {
        match self.request(Request::Lookup(*id)).await? {
            Response::Address(address) => Ok(address),
            other => Err(unexpected(&other)),
        }
    }

    /// This machine's own address, as the beacon observes it on this connection.
    ///
    /// The answer is only as good as the path it was asked over: a session on a
    /// socket the peers never see reports that socket, and punching would then
    /// aim at the wrong place.
    ///
    /// # Errors
    ///
    /// [`BeaconError::Unavailable`] when the session is closed, or the beacon's
    /// refusal.
    pub async fn observed_address(&self) -> Result<SocketAddr, BeaconError> {
        match self.request(Request::ObservedAddress).await? {
            Response::Observed(address) => Ok(address),
            other => Err(unexpected(&other)),
        }
    }

    /// Hand `payload` to `to` on a live connection, signed by this machine's key.
    ///
    /// The beacon does not act on the payload and does not store it.
    ///
    /// # Errors
    ///
    /// [`BeaconError::PayloadTooLarge`], [`BeaconError::UnknownPeer`],
    /// [`BeaconError::Unavailable`], or the beacon's refusal.
    pub async fn introduce(&self, to: PeerId, payload: &[u8]) -> Result<(), BeaconError> {
        let introduction = Introduction::signed(&self.me, to, payload.to_vec())?;
        match self.request(Request::introduce(introduction)).await? {
            Response::Delivered => Ok(()),
            Response::UnknownPeer(id) => Err(BeaconError::UnknownPeer(id)),
            other => Err(unexpected(&other)),
        }
    }

    /// The next introduction the beacon pushes to this session.
    ///
    /// The wait for the beacon to speak first is the caller's: a machine that has
    /// nothing to introduce to it may wait indefinitely, and this crate has no
    /// opinion on how long that should be. Once a stream is accepted, its frame
    /// must arrive within [`BEACON_REQUEST_TIMEOUT`], so a beacon that opens a
    /// stream and stalls it cannot park the caller.
    ///
    /// An introduction whose signature does not verify under its `from` id is
    /// reported as [`BeaconError::UnauthenticatedIntroduction`] and never handed
    /// back as a message: a relay can deliver bytes, but it cannot make them
    /// speak for a key it does not hold.
    ///
    /// # Errors
    ///
    /// [`BeaconError::Unavailable`] when the session is closed or the frame does
    /// not arrive, or the beacon's refusal.
    pub async fn next_introduction(&self) -> Result<Introduction, BeaconError> {
        let recv = self
            .connection
            .accept_uni()
            .await
            .map_err(|_| BeaconError::Unavailable)?;
        self.read_introduction(recv).await
    }

    /// Ask the beacon to carry this machine's bytes to and from `to`.
    ///
    /// The answer is a paired stream: what is written to it reaches `to`, and what
    /// `to` writes arrives on it, for as long as the stream lives. The beacon pairs
    /// the two only while both machines are asking, and answers
    /// [`BeaconError::Refused`] with [`crate::beacon::Refusal::TunnelNotAsked`] when the window
    /// passed with no request from the peer — the caller retries if it still wants
    /// the tunnel.
    ///
    /// What travels is whatever the caller writes. The peer layer writes one
    /// end-to-end QUIC connection through it, so the beacon forwards bytes it cannot
    /// read and the pair's key check is the one a direct connection makes.
    ///
    /// # Errors
    ///
    /// [`BeaconError::Unavailable`] when the session is closed or the beacon did not
    /// answer, [`BeaconError::Refused`] when it declined, or
    /// [`BeaconError::Unexpected`] for an answer this request does not expect.
    pub async fn tunnel(&self, to: PeerId) -> Result<Tunnel, BeaconError> {
        match self.tunnel_within(to, BEACON_REQUEST_TIMEOUT).await? {
            Some(tunnel) => Ok(tunnel),
            None => Err(BeaconError::Unavailable),
        }
    }

    /// [`Self::tunnel`], with the whole request — writing it and waiting for the answer —
    /// bounded by `after`.
    ///
    /// `Ok(None)` is `after` passing with the beacon silent: the caller's own deadline and not a
    /// dead beacon, so a caller with a stage budget to keep can name the fact it already knows.
    ///
    /// # Errors
    ///
    /// As [`Self::tunnel`], which this is the whole of.
    pub async fn tunnel_within(
        &self,
        to: PeerId,
        after: Duration,
    ) -> Result<Option<Tunnel>, BeaconError> {
        if self.connection.close_reason().is_some() {
            return Err(BeaconError::Unavailable);
        }
        let deadline = self.runtime.now() + after;
        let left = || deadline.saturating_duration_since(self.runtime.now());
        // Opening the stream is inside the bound too: a connection at its stream limit makes this
        // wait for credit, and a bound that starts after it would outlive the caller's budget.
        let (mut send, mut recv) =
            match timeout(&*self.runtime, left(), self.connection.open_bi()).await {
                Some(Ok(streams)) => streams,
                Some(Err(_)) => return Err(BeaconError::Unavailable),
                None => return Ok(None),
            };
        let request = Request::Tunnel {
            to,
            signature: super::tunnel_signature(&self.me, to),
        };
        // The stream stays open after the request: the answer is a frame, and the
        // pair's bytes follow it in both directions.
        match timeout(
            &*self.runtime,
            left(),
            write_open(&mut send, &request.encode()),
        )
        .await
        {
            Some(Ok(())) => {}
            Some(Err(error)) => return Err(error),
            None => return Ok(None),
        }
        if left().is_zero() {
            return Ok(None);
        }
        let frame = match timeout(&*self.runtime, left(), Frame::read_open(&mut recv)).await {
            Some(Ok(frame)) => frame,
            Some(Err(error)) => return Err(error),
            None => return Ok(None),
        };
        frame.require_version()?;
        match Response::decode(&frame)? {
            Response::Tunneled => Ok(Some(Tunnel {
                connection: self.connection.clone(),
                send,
                recv,
            })),
            Response::Refused(refusal) => Err(BeaconError::Refused(refusal)),
            other => Err(unexpected(&other)),
        }
    }

    /// The next introduction, waiting at most `after` for the beacon to speak.
    ///
    /// [`Self::next_introduction`] waits for the caller; this one puts a bound on
    /// the wait for a stream as well, for a caller with its own deadline — a
    /// ceremony whose flight must not wait forever. `Ok(None)` is the bound
    /// passing with nothing to read: the beacon is fine and the peer was silent,
    /// which is not the same failure as a closed session. Both bounds are measured
    /// by the injected runtime.
    ///
    /// # Errors
    ///
    /// [`BeaconError::Unavailable`] when the session is closed, or the beacon's
    /// refusal.
    pub async fn next_introduction_within(
        &self,
        after: Duration,
    ) -> Result<Option<Introduction>, BeaconError> {
        match timeout(&*self.runtime, after, self.connection.accept_uni()).await {
            Some(Ok(recv)) => self.read_introduction(recv).await.map(Some),
            Some(Err(_)) => Err(BeaconError::Unavailable),
            None => Ok(None),
        }
    }

    /// Read and authenticate one pushed introduction from an accepted stream.
    async fn read_introduction(&self, mut recv: RecvStream) -> Result<Introduction, BeaconError> {
        let frame = match timeout(
            &*self.runtime,
            BEACON_REQUEST_TIMEOUT,
            Frame::read(&mut recv),
        )
        .await
        {
            Some(frame) => frame?,
            None => return Err(BeaconError::Unavailable),
        };
        frame.require_version()?;
        let Push::Introduction {
            public,
            to,
            signature,
            payload,
        } = Push::decode(&frame)?;
        let introduction = Introduction::new(public, to, &signature, payload)?;
        if !introduction.is_authentic() {
            return Err(BeaconError::UnauthenticatedIntroduction {
                from: introduction.from(),
            });
        }
        if to != self.me.fingerprint() {
            return Err(BeaconError::NotForThisMachine {
                intended: to,
                me: self.me.fingerprint(),
            });
        }
        Ok(introduction)
    }

    /// One request on its own bidirectional stream, and the one answer to it.
    async fn request(&self, request: Request) -> Result<Response, BeaconError> {
        match timeout(
            &*self.runtime,
            BEACON_REQUEST_TIMEOUT,
            self.exchange(request),
        )
        .await
        {
            Some(result) => result,
            None => Err(BeaconError::Unavailable),
        }
    }

    async fn exchange(&self, request: Request) -> Result<Response, BeaconError> {
        // A connection the transport has already declared dead answers nothing;
        // saying so at once is better than opening a stream on it.
        if self.connection.close_reason().is_some() {
            return Err(BeaconError::Unavailable);
        }
        let (mut send, mut recv) = self
            .connection
            .open_bi()
            .await
            .map_err(|_| BeaconError::Unavailable)?;
        super::wire::write(&mut send, &request.encode()).await?;
        let frame = Frame::read(&mut recv).await?;
        frame.require_version()?;
        match Response::decode(&frame)? {
            Response::Refused(refusal) => Err(BeaconError::Refused(refusal)),
            response => Ok(response),
        }
    }
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("me", &self.me.fingerprint())
            .field("close_reason", &self.connection.close_reason())
            .finish_non_exhaustive()
    }
}

/// An answer whose kind does not belong to the request: a protocol violation, not
/// a refusal the beacon named.
fn unexpected(response: &Response) -> BeaconError {
    BeaconError::Unexpected(response.name())
}
