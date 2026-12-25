//! Endpoint construction over two injected seams: a datagram socket and a clock.

// The rig builds and pins an endpoint through `internals`; a default build reaches one through the
// machine.
#![cfg_attr(not(feature = "internals"), allow(dead_code))]

use std::fmt;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{AsyncUdpSocket, Endpoint, EndpointConfig, IdleTimeout, Runtime};

use crate::identity::Identity;
use crate::retry::{Retry, io_retry};
use crate::tls::{self, PeerPolicy, Refusal};

pub use rustls::Error as TlsError;

/// The DNS name rustls is given; the pin identifies the peer, so it only has to be valid.
pub const SERVER_NAME: &str = "mahbot-peers";

pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// A third of [`DEFAULT_IDLE_TIMEOUT`], leaving one lost ping before the timeout closes it.
pub const DEFAULT_KEEP_ALIVE: Duration = Duration::from_secs(10);

/// Turn a failed connection's text back into the key refusal it was; diagnostic only, since the
/// text may have been written by the far side.
#[must_use]
pub fn refusal(error: &quinn::ConnectionError) -> Option<Refusal> {
    let reason = match error {
        quinn::ConnectionError::TransportError(error) => Some(error.reason.as_str()),
        quinn::ConnectionError::ConnectionClosed(close) => std::str::from_utf8(&close.reason).ok(),
        quinn::ConnectionError::ApplicationClosed(close) => std::str::from_utf8(&close.reason).ok(),
        _ => None,
    };
    reason.and_then(Refusal::of)
}

/// The connection-level flow-control credit every stream draws on: at least eight stream windows,
/// so one stalled stream holds at most an eighth of it and cannot starve the rest.
pub const MAX_BUFFERED_BYTES: usize = 64 * 1024 * 1024;

/// The per-stream credit a transfer draws on: eight mebibytes is one round trip at 50 MB/s.
pub const MAX_STREAM_BYTES: usize = 8 * 1024 * 1024;

/// Enough for every service ceiling at once: 1024 transfers, 1024 views and 1024 watches together
/// with room for raw streams, folder operations, messages, actions and listings.
pub const MAX_STREAMS: u32 = 8192;

const _: () = assert!(
    MAX_BUFFERED_BYTES >= 8 * MAX_STREAM_BYTES,
    "the connection window must hold at least eight stream windows"
);
const _: () = assert!(
    MAX_BUFFERED_BYTES <= u32::MAX as usize,
    "a flow-control window must fit the transport's integer range"
);
const _: () = assert!(
    MAX_STREAMS as usize
        >= crate::peer::transfer::MAX_RUNNING_TRANSFERS
            + crate::peer::screen::MAX_VIEWS
            + crate::peer::folder::MAX_WATCHES,
    "the stream limit must admit the transfer, view and watch ceilings together"
);

/// The most unauthenticated connection attempts the endpoint queues at once; past it quinn drops a
/// new Initial rather than growing the queue.
pub const MAX_PENDING_INCOMING: usize = 64;

/// The most handshake bytes one queued attempt may hold before it is accepted or refused.
pub const INCOMING_BUFFER_BYTES: u64 = 64 * 1024;

/// The most handshake bytes all queued attempts together may hold.
pub const PENDING_BUFFER_BYTES: u64 = 2 * 1024 * 1024;

const _: () = assert!(
    PENDING_BUFFER_BYTES >= INCOMING_BUFFER_BYTES,
    "the total pending budget must hold at least one attempt"
);

/// Apply the pre-authentication pending-queue bounds to a server configuration, so every endpoint
/// the crate builds queues the same bounded work before authentication.
pub fn bound_pending_queue(server: &mut quinn::ServerConfig) {
    server.max_incoming(MAX_PENDING_INCOMING);
    server.incoming_buffer_size(INCOMING_BUFFER_BYTES);
    server.incoming_buffer_size_total(PENDING_BUFFER_BYTES);
}

/// One handshake's place in an in-flight cap, given back however its task ends.
#[derive(Debug)]
pub struct InFlight(Arc<AtomicUsize>);

impl InFlight {
    /// Take a place from `counter` if fewer than `cap` are already held.
    pub fn take(counter: &Arc<AtomicUsize>, cap: usize) -> Option<Self> {
        if counter.fetch_add(1, Ordering::SeqCst) >= cap {
            counter.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(Self(Arc::clone(counter)))
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Everything about an endpoint that is not a seam; the endpoint builder sets the flow control.
#[derive(Clone, Copy, Debug)]
pub struct Transport {
    idle_timeout: Duration,
    keep_alive: Option<Duration>,
}

impl Default for Transport {
    fn default() -> Self {
        Self {
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            keep_alive: Some(DEFAULT_KEEP_ALIVE),
        }
    }
}

impl Transport {
    /// The timeout that applies is the smaller of the two machines' values.
    #[must_use]
    pub const fn idle_timeout(self) -> Duration {
        self.idle_timeout
    }

    #[must_use]
    pub const fn with_idle_timeout(mut self, idle_timeout: Duration) -> Self {
        self.idle_timeout = idle_timeout;
        self
    }

    /// A value that is not shorter than [`Self::idle_timeout`] would not be effective.
    #[must_use]
    pub const fn keep_alive(self) -> Option<Duration> {
        self.keep_alive
    }

    #[must_use]
    pub const fn with_keep_alive(mut self, keep_alive: Option<Duration>) -> Self {
        self.keep_alive = keep_alive;
        self
    }
}

impl Transport {
    /// Check the parts that need no identity, socket or runtime: the timeout must fit a QUIC
    /// variable integer and exceed `KEEPER_SETTLE`, and the keep-alive, when set, must be a
    /// positive interval shorter than it. Every builder applies it.
    pub(crate) fn validate(&self) -> Result<(), TransportError> {
        IdleTimeout::try_from(self.idle_timeout).map_err(|_| TransportError::IdleTimeout)?;
        if self.idle_timeout <= crate::peer::connect::KEEPER_SETTLE {
            return Err(TransportError::IdleTimeoutTooShort {
                idle_timeout: self.idle_timeout,
            });
        }
        if let Some(keep_alive) = self.keep_alive {
            if keep_alive.is_zero() {
                return Err(TransportError::KeepAliveNotPositive { keep_alive });
            }
            if keep_alive >= self.idle_timeout {
                return Err(TransportError::KeepAliveNotBelowIdle {
                    keep_alive,
                    idle_timeout: self.idle_timeout,
                });
            }
        }
        Ok(())
    }

    /// Build an endpoint that both accepts and initiates connections, pinned to `policy` in both
    /// directions, over the flow control above; the socket's own buffers are the caller's.
    pub(crate) fn endpoint(
        &self,
        socket: Arc<dyn AsyncUdpSocket>,
        runtime: Arc<dyn Runtime>,
        me: &Identity,
        policy: Arc<dyn PeerPolicy>,
    ) -> Result<Endpoint, TransportError> {
        let transport = self.quic_transport()?;
        let server = Self::server_with_transport(me, Arc::clone(&policy), Arc::clone(&transport))?;
        let client_tls =
            QuicClientConfig::try_from(Arc::new(tls::client_config(me, policy, tls::ALPN)?))
                .expect("the crate's TLS 1.3 configuration has an initial cipher suite");
        let mut client = quinn::ClientConfig::new(Arc::new(client_tls));
        client.transport_config(transport);
        let mut endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(server),
            socket,
            runtime,
        )?;
        endpoint.set_default_client_config(client);
        Ok(endpoint)
    }

    fn quic_transport(&self) -> Result<Arc<quinn::TransportConfig>, TransportError> {
        self.validate()?;
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(
            IdleTimeout::try_from(self.idle_timeout).expect("the validated timeout fits"),
        ));
        transport.keep_alive_interval(self.keep_alive);
        // The same numbers bound what this machine sends: `send_window` is the most of its own
        // writes quinn retains for the peer. The connection window must not be smaller than a
        // stream's, or one stream would take credit the connection does not have.
        let stream_window = u32::try_from(MAX_STREAM_BYTES)
            .expect("the stream window fits a QUIC variable integer");
        let connection_window = u32::try_from(MAX_BUFFERED_BYTES)
            .expect("the connection window fits a QUIC variable integer");
        transport.stream_receive_window(quinn::VarInt::from_u32(stream_window));
        transport.receive_window(quinn::VarInt::from_u32(connection_window));
        transport.send_window(connection_window.into());
        transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(MAX_STREAMS));
        // Room for datagrams or unidirectional streams would reserve buffers nothing uses.
        transport.max_concurrent_uni_streams(quinn::VarInt::from_u32(0));
        transport.datagram_receive_buffer_size(None);
        Ok(Arc::new(transport))
    }

    pub(crate) fn server_config(
        &self,
        me: &Identity,
        policy: Arc<dyn PeerPolicy>,
    ) -> Result<quinn::ServerConfig, TransportError> {
        let transport = self.quic_transport()?;
        Self::server_with_transport(me, policy, transport)
    }

    fn server_with_transport(
        me: &Identity,
        policy: Arc<dyn PeerPolicy>,
        transport: Arc<quinn::TransportConfig>,
    ) -> Result<quinn::ServerConfig, TransportError> {
        // TLS 1.3 only, with the aws-lc-rs provider: an initial cipher suite always exists.
        let server_tls = QuicServerConfig::try_from(tls::server_config(me, policy, tls::ALPN)?)
            .expect("the crate's TLS 1.3 configuration has an initial cipher suite");
        let mut server = quinn::ServerConfig::with_crypto(Arc::new(server_tls));
        server.transport_config(transport);
        // Pre-authentication work is bounded before the handshake: how many attempts are queued,
        // and what each and all of them may hold. Quinn exposes no timeout for one sitting in the
        // queue, so the accept loop always drains it rather than leaving it there at its own cap.
        bound_pending_queue(&mut server);
        Ok(server)
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub enum TransportError {
    Io(io::Error),
    Tls(TlsError),
    IdleTimeout,
    IdleTimeoutTooShort {
        idle_timeout: Duration,
    },
    KeepAliveNotPositive {
        keep_alive: Duration,
    },
    KeepAliveNotBelowIdle {
        keep_alive: Duration,
        idle_timeout: Duration,
    },
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "socket: {error}"),
            Self::Tls(error) => write!(f, "tls: {error}"),
            Self::IdleTimeout => f.write_str("idle timeout does not fit a QUIC variable integer"),
            Self::IdleTimeoutTooShort { idle_timeout } => write!(
                f,
                "idle timeout {idle_timeout:?} is not longer than the keeper's settle window"
            ),
            Self::KeepAliveNotPositive { keep_alive } => {
                write!(f, "keep-alive {keep_alive:?} is not a positive interval")
            }
            Self::KeepAliveNotBelowIdle {
                keep_alive,
                idle_timeout,
            } => write!(
                f,
                "keep-alive {keep_alive:?} is not shorter than the idle timeout {idle_timeout:?}"
            ),
        }
    }
}

impl std::error::Error for TransportError {}

impl From<io::Error> for TransportError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<rustls::Error> for TransportError {
    fn from(error: rustls::Error) -> Self {
        Self::Tls(error)
    }
}

impl TransportError {
    /// Whether trying the same operation again later, with nobody changing anything, may succeed,
    /// and the shortest relative wait the library knows.
    #[must_use]
    pub fn retry(&self) -> Retry {
        match self {
            Self::Io(source) => io_retry(source),
            Self::Tls(_)
            | Self::IdleTimeout
            | Self::IdleTimeoutTooShort { .. }
            | Self::KeepAliveNotPositive { .. }
            | Self::KeepAliveNotBelowIdle { .. } => Retry::Never,
        }
    }

    /// A permanent socket failure is a person's to repair; a busy socket, a TLS failure, and a
    /// transport configuration the host passed are not.
    #[must_use]
    pub fn person_can_help(&self) -> bool {
        match self {
            Self::Io(_) => matches!(self.retry(), Retry::Never),
            Self::Tls(_)
            | Self::IdleTimeout
            | Self::IdleTimeoutTooShort { .. }
            | Self::KeepAliveNotPositive { .. }
            | Self::KeepAliveNotBelowIdle { .. } => false,
        }
    }
}
