//! The client half: one configured beacon, and one live session with it. The endpoint is the
//! caller's and must be the one it uses for peers: the address the beacon reports is the one it
//! observes on this connection's path. A session carries no state: there is no mailbox to poll, so
//! a lost connection is a new [`Beacon::connect`] and a new `register`.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use quinn::{Connection, Endpoint, RecvStream, Runtime, SendStream};

use crate::beacon::{Handle, SECRET_LEN};
use crate::identity::{Fingerprint, Identity, PeerId, seal};
use crate::peer::forget::Epoch;

use super::time::timeout;
use super::{
    BEACON_REQUEST_TIMEOUT, BeaconError, FULL_CODE, Found, Frame, Introduction, Push, Request,
    Response, SERVER_NAME, client_config,
};

#[derive(Clone, Debug)]
pub struct Beacon {
    endpoint: Endpoint,
    runtime: Arc<dyn Runtime>,
    address: SocketAddr,
    key: Fingerprint,
    me: Identity,
}

impl Beacon {
    /// `runtime` measures the bound on each request, so the protocol never reads a clock of its
    /// own.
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

    #[must_use]
    pub fn runtime(&self) -> &Arc<dyn Runtime> {
        &self.runtime
    }

    #[must_use]
    pub(crate) fn me(&self) -> PeerId {
        self.me.fingerprint()
    }

    /// A beacon with no room closes the connection it will not serve, so `Full` may arrive with the
    /// first request on the session rather than here.
    pub async fn connect(&self) -> Result<Session, BeaconError> {
        let config = client_config(self.key)?;
        let connecting = self
            .endpoint
            .connect_with(config, self.address, SERVER_NAME)
            .map_err(|error| BeaconError::Transport(error.to_string()))?;
        let connection = match timeout(&*self.runtime, BEACON_REQUEST_TIMEOUT, connecting).await {
            Some(Ok(connection)) => connection,
            // A close that arrives while the handshake completes is the beacon answering.
            Some(Err(error)) => {
                return Err(
                    closed_for_full(&error).unwrap_or(BeaconError::Transport(error.to_string()))
                );
            }
            None => return Err(BeaconError::Unavailable),
        };
        if let Some(refusal) = close_refusal(&connection) {
            return Err(refusal);
        }
        Ok(Session {
            connection,
            runtime: Arc::clone(&self.runtime),
            me: self.me.clone(),
        })
    }
}

/// The beacon connection is held for the tunnel's life: the tunnel is a stream on it.
pub struct Tunnel {
    connection: Connection,
    send: quinn::SendStream,
    recv: RecvStream,
}

impl Tunnel {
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

pub struct Session {
    connection: Connection,
    runtime: Arc<dyn Runtime>,
    me: Identity,
}

/// Whether a session request belongs to a pair's epoch: a peer request stops being sent once a
/// forget overtook the epoch, while an open request for a machine-level handle is always sent.
#[derive(Clone, Copy)]
enum Gate<'a> {
    Open,
    Peer(&'a Epoch),
}

impl Gate<'_> {
    fn stale(self) -> bool {
        matches!(self, Self::Peer(epoch) if epoch.stale())
    }
}

impl Session {
    pub(crate) fn runtime(&self) -> &Arc<dyn Runtime> {
        &self.runtime
    }

    pub(crate) fn handle(&self) -> Self {
        Self {
            connection: self.connection.clone(),
            runtime: Arc::clone(&self.runtime),
            me: self.me.clone(),
        }
    }

    /// A closed connection answers nothing, so a caller that holds one must dial again.
    pub(crate) fn is_closed(&self) -> bool {
        self.connection.close_reason().is_some()
    }

    pub(crate) async fn closed(&self) {
        self.connection.closed().await;
    }

    pub fn close(&self, reason: &[u8]) {
        self.connection.close(0u32.into(), reason);
    }

    /// A guard that closes this session on drop unless disarmed: an abandoned setup must not
    /// leave the beacon holding the connection.
    pub(crate) fn closing(&self, reason: &'static [u8]) -> Closing {
        Closing {
            connection: self.connection.clone(),
            reason,
            armed: true,
        }
    }

    /// The beacon records the handle and the address it observes on this connection, never what
    /// the frame says. The latest registration of a handle wins, so a session that registers
    /// itself displaces the one `Presence` keeps until its next refresh. The key material is
    /// sealed under `key`, derived from the rendezvous secret the handle came from.
    pub async fn register(
        &self,
        handle: Handle,
        key: &[u8; SECRET_LEN],
        epoch: &Epoch,
    ) -> Result<Duration, BeaconError> {
        self.registered(handle, key, Gate::Peer(epoch)).await
    }

    /// Register without a peer's epoch, for a handle that belongs to the machine itself.
    pub async fn register_open(
        &self,
        handle: Handle,
        key: &[u8; SECRET_LEN],
    ) -> Result<Duration, BeaconError> {
        self.registered(handle, key, Gate::Open).await
    }

    async fn registered(
        &self,
        handle: Handle,
        key: &[u8; SECRET_LEN],
        gate: Gate<'_>,
    ) -> Result<Duration, BeaconError> {
        let blob = seal::seal_public(key, self.me.public_key()).ok_or(BeaconError::SealFailed)?;
        match self
            .request(Request::Register { handle, key: blob }, gate)
            .await?
        {
            Response::Registered { lifetime } => Ok(lifetime),
            other => Err(unexpected(&other)),
        }
    }

    pub async fn lookup(
        &self,
        handle: Handle,
        epoch: &Epoch,
    ) -> Result<Option<Found>, BeaconError> {
        self.looking_up(handle, Gate::Peer(epoch)).await
    }

    pub async fn lookup_open(&self, handle: Handle) -> Result<Option<Found>, BeaconError> {
        self.looking_up(handle, Gate::Open).await
    }

    async fn looking_up(
        &self,
        handle: Handle,
        gate: Gate<'_>,
    ) -> Result<Option<Found>, BeaconError> {
        match self.request(Request::Lookup(handle), gate).await? {
            Response::Address(found) => Ok(found),
            other => Err(unexpected(&other)),
        }
    }

    /// The answer is only as good as the path it was asked over: on a socket the peers never see it
    /// reports that socket, and punching would aim at the wrong place.
    pub async fn observed_address(&self) -> Result<SocketAddr, BeaconError> {
        match self.request(Request::ObservedAddress, Gate::Open).await? {
            Response::Observed(address) => Ok(address),
            other => Err(unexpected(&other)),
        }
    }

    /// Seal a payload to `recipient` and hand the beacon only the addressee's handles and the
    /// blob. The handles of the neighbouring steps are tried too, so a small clock difference
    /// across a boundary still meets the one handle the recipient registered.
    pub async fn introduce_sealed_to(
        &self,
        to: PeerId,
        recipient: &crate::identity::PublicKey,
        payload: &[u8],
        handles: &[Handle; 3],
        epoch: &Epoch,
    ) -> Result<(), BeaconError> {
        self.sealed_introduction(to, recipient, payload, handles, Gate::Peer(epoch))
            .await
    }

    pub async fn introduce_sealed_to_open(
        &self,
        to: PeerId,
        recipient: &crate::identity::PublicKey,
        payload: &[u8],
        handles: &[Handle; 3],
    ) -> Result<(), BeaconError> {
        self.sealed_introduction(to, recipient, payload, handles, Gate::Open)
            .await
    }

    async fn sealed_introduction(
        &self,
        to: PeerId,
        recipient: &crate::identity::PublicKey,
        payload: &[u8],
        handles: &[Handle; 3],
        gate: Gate<'_>,
    ) -> Result<(), BeaconError> {
        let blob = Introduction::sealed(&self.me, to, recipient, payload.to_vec())?;
        for handle in handles {
            match self.introduce_at(*handle, &blob, gate).await? {
                Introduced::Delivered => return Ok(()),
                Introduced::UnknownPeer => {}
            }
        }
        Err(BeaconError::NotDelivered(to))
    }

    pub async fn introduce(
        &self,
        to: Handle,
        blob: &[u8],
        epoch: &Epoch,
    ) -> Result<(), BeaconError> {
        self.introducing(to, blob, Gate::Peer(epoch)).await
    }

    pub async fn introduce_open(&self, to: Handle, blob: &[u8]) -> Result<(), BeaconError> {
        self.introducing(to, blob, Gate::Open).await
    }

    async fn introducing(
        &self,
        to: Handle,
        blob: &[u8],
        gate: Gate<'_>,
    ) -> Result<(), BeaconError> {
        match self.introduce_at(to, blob, gate).await? {
            Introduced::Delivered => Ok(()),
            Introduced::UnknownPeer => Err(BeaconError::UnknownPeer(to)),
        }
    }

    async fn introduce_at(
        &self,
        to: Handle,
        blob: &[u8],
        gate: Gate<'_>,
    ) -> Result<Introduced, BeaconError> {
        let response = self
            .request(
                Request::Introduce {
                    to,
                    blob: blob.to_vec(),
                },
                gate,
            )
            .await?;
        introduced(response)
    }

    /// The beacon pairs the two machines only while both are asking, and answers `TunnelNotAsked`
    /// when the window passed with no request from the peer. `Ok(None)` is `after` passing with the
    /// beacon silent: the caller's own deadline, not a dead beacon.
    pub async fn tunnel_within(
        &self,
        from: Handle,
        to: Handle,
        after: Duration,
        epoch: &Epoch,
    ) -> Result<Option<Tunnel>, BeaconError> {
        self.tunnelling(from, to, after, Gate::Peer(epoch)).await
    }

    pub async fn tunnel_within_open(
        &self,
        from: Handle,
        to: Handle,
        after: Duration,
    ) -> Result<Option<Tunnel>, BeaconError> {
        self.tunnelling(from, to, after, Gate::Open).await
    }

    async fn tunnelling(
        &self,
        from: Handle,
        to: Handle,
        after: Duration,
        gate: Gate<'_>,
    ) -> Result<Option<Tunnel>, BeaconError> {
        if let Some(error) = self.unusable() {
            return Err(error);
        }
        let opened = self
            .tunnel_on(from, to, after, gate)
            .await
            .map_err(|error| self.unusable().unwrap_or(error))?;
        self.tunnelled(opened)
    }

    fn tunnelled(
        &self,
        opened: Option<(Frame, SendStream, RecvStream)>,
    ) -> Result<Option<Tunnel>, BeaconError> {
        let Some((frame, send, recv)) = opened else {
            return Ok(None);
        };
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

    async fn tunnel_on(
        &self,
        from: Handle,
        to: Handle,
        after: Duration,
        gate: Gate<'_>,
    ) -> Result<Option<(Frame, SendStream, RecvStream)>, BeaconError> {
        let deadline = self.runtime.now() + after;
        let left = || deadline.saturating_duration_since(self.runtime.now());
        if gate.stale() {
            return Err(BeaconError::Unavailable);
        }
        let (mut send, mut recv) =
            match timeout(&*self.runtime, left(), self.connection.open_bi()).await {
                Some(Ok(streams)) => streams,
                Some(Err(_)) => return Err(BeaconError::Unavailable),
                None => return Ok(None),
            };
        let encoded = Request::Tunnel { from, to }.encode();
        let wrote = timeout(
            &*self.runtime,
            left(),
            write_frame(&mut send, &encoded, gate, false),
        )
        .await;
        match wrote {
            Some(Ok(())) => {}
            Some(Err(error)) => return Err(error),
            None => return Ok(None),
        }
        if left().is_zero() {
            return Ok(None);
        }
        match timeout(&*self.runtime, left(), Frame::read_open(&mut recv)).await {
            Some(Ok(frame)) => Ok(Some((frame, send, recv))),
            Some(Err(error)) => Err(error),
            None => Ok(None),
        }
    }

    /// `Ok(None)` is the bound passing with nothing to read: the peer was silent, not closed.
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
        let Push::Introduction { blob } = Push::decode(&frame)?;
        Introduction::open(&self.me, &blob)
    }

    async fn request(&self, request: Request, gate: Gate<'_>) -> Result<Response, BeaconError> {
        match timeout(
            &*self.runtime,
            BEACON_REQUEST_TIMEOUT,
            self.exchange(request, gate),
        )
        .await
        {
            Some(result) => result,
            None => Err(BeaconError::Unavailable),
        }
    }

    fn unusable(&self) -> Option<BeaconError> {
        self.is_closed()
            .then(|| close_refusal(&self.connection).unwrap_or(BeaconError::Unavailable))
    }

    fn response(&self, result: Result<Frame, BeaconError>) -> Result<Response, BeaconError> {
        // A connection the beacon closed because it had no room answers `Full`, and one the
        // transport has already declared dead answers nothing.
        let frame = result.map_err(|error| self.unusable().unwrap_or(error))?;
        match Response::decode(&frame)? {
            Response::Refused(refusal) => Err(BeaconError::Refused(refusal)),
            response => Ok(response),
        }
    }

    async fn exchange(&self, request: Request, gate: Gate<'_>) -> Result<Response, BeaconError> {
        if let Some(error) = self.unusable() {
            return Err(error);
        }
        let frame = self.exchange_frame(&request, gate).await;
        self.response(frame)
    }

    /// The one stream and its one frame: a gated request is held back before the stream opens and
    /// again before its frame is written, so a forget overtaking the opening sends nothing.
    async fn exchange_frame(
        &self,
        request: &Request,
        gate: Gate<'_>,
    ) -> Result<Frame, BeaconError> {
        if gate.stale() {
            return Err(BeaconError::Unavailable);
        }
        let (mut send, mut recv) = self
            .connection
            .open_bi()
            .await
            .map_err(|_| BeaconError::Unavailable)?;
        let encoded = request.encode();
        write_frame(&mut send, &encoded, gate, true).await?;
        Frame::read(&mut recv).await
    }
}

/// One introduction try's answer.
pub(crate) enum Introduced {
    Delivered,
    UnknownPeer,
}

fn introduced(response: Response) -> Result<Introduced, BeaconError> {
    match response {
        Response::Delivered => Ok(Introduced::Delivered),
        Response::UnknownPeer(_) => Ok(Introduced::UnknownPeer),
        other => Err(unexpected(&other)),
    }
}

/// Write one beacon frame unless a forget overtook the gate; a stale frame is not sent.
async fn write_frame(
    send: &mut SendStream,
    bytes: &[u8],
    gate: Gate<'_>,
    finish: bool,
) -> Result<(), BeaconError> {
    if gate.stale() {
        return Err(BeaconError::Unavailable);
    }
    send.write_all(bytes)
        .await
        .map_err(|_| BeaconError::Unavailable)?;
    if finish {
        send.finish().map_err(|_| BeaconError::Unavailable)?;
    }
    Ok(())
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("me", &self.me.fingerprint())
            .field("close_reason", &self.connection.close_reason())
            .finish_non_exhaustive()
    }
}

/// Closes a session on drop unless disarmed. Holding it beside a setup future makes abandoning
/// the future close the session, as a failed setup does.
pub(crate) struct Closing {
    connection: Connection,
    reason: &'static [u8],
    armed: bool,
}

impl Closing {
    /// The pair adopted the connection; its watcher owns the beacon session from here on.
    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for Closing {
    fn drop(&mut self) {
        if self.armed {
            self.connection.close(0u32.into(), self.reason);
        }
    }
}

/// An answer whose kind does not belong to the request: a protocol violation, not a refusal.
fn unexpected(response: &Response) -> BeaconError {
    BeaconError::Unexpected(response.name())
}

/// A full beacon takes the handshake and closes the connection with [`FULL_CODE`] rather than
/// answering on it, so a failed connection carrying that close is the beacon having no room — not
/// the transport failing. The close arrives either during the handshake or on the first request.
pub fn closed_for_full(error: &quinn::ConnectionError) -> Option<BeaconError> {
    match error {
        quinn::ConnectionError::ApplicationClosed(close)
            if close.error_code == quinn::VarInt::from_u32(FULL_CODE) =>
        {
            Some(BeaconError::Full)
        }
        _ => None,
    }
}

fn close_refusal(connection: &quinn::Connection) -> Option<BeaconError> {
    connection.close_reason().as_ref().and_then(closed_for_full)
}
