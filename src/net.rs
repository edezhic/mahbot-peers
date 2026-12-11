//! Endpoint construction over two injected seams: a datagram socket and a clock.

// The rig builds and pins an endpoint through `internals`; a default build reaches one through the
// machine.
#![cfg_attr(not(feature = "internals"), allow(dead_code))]

use std::fmt;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{AsyncUdpSocket, Endpoint, EndpointConfig, IdleTimeout, Runtime};

use crate::identity::Identity;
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

/// The connection-level flow-control credit every stream draws on: two transfers at
/// [`MAX_STREAM_BYTES`] take half, a view in each direction a quarter, the rest stays for messages.
pub const MAX_BUFFERED_BYTES: usize = 32 * 1024 * 1024;

/// The per-stream credit a transfer draws on: eight mebibytes is one round trip at 50 MB/s.
pub const MAX_STREAM_BYTES: usize = 8 * 1024 * 1024;

/// Two transfers, one request per round each way, a view each direction, and the binding's stream.
pub const MAX_STREAMS: u32 = 16;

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
    /// variable integer and exceed `KEEPER_SETTLE`, and the keep-alive be shorter than it.
    pub(crate) fn validate(&self) -> Result<(), TransportError> {
        IdleTimeout::try_from(self.idle_timeout).map_err(|_| TransportError::IdleTimeout)?;
        if self.idle_timeout <= crate::peer::connect::KEEPER_SETTLE {
            return Err(TransportError::IdleTimeoutTooShort {
                idle_timeout: self.idle_timeout,
            });
        }
        if let Some(keep_alive) = self.keep_alive
            && keep_alive >= self.idle_timeout
        {
            return Err(TransportError::KeepAliveNotBelowIdle {
                keep_alive,
                idle_timeout: self.idle_timeout,
            });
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
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(
            IdleTimeout::try_from(self.idle_timeout).map_err(|_| TransportError::IdleTimeout)?,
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
        let transport = Arc::new(transport);
        // TLS 1.3 only, with the aws-lc-rs provider: an initial cipher suite always exists.
        let server_tls =
            QuicServerConfig::try_from(tls::server_config(me, Arc::clone(&policy), tls::ALPN)?)
                .expect("the crate's TLS 1.3 configuration has an initial cipher suite");
        let mut server = quinn::ServerConfig::with_crypto(Arc::new(server_tls));
        server.transport_config(Arc::clone(&transport));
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
    /// The host's to correct: a transport it passed. A socket or TLS failure is the moment's.
    #[must_use]
    pub const fn person_can_help(&self) -> bool {
        false
    }
}
