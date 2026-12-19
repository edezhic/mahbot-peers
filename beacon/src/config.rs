//! The beacon's configuration and its server-side TLS; the key file's format and privacy rule are
//! the library's.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use mahbot_peers::identity::Fingerprint;
use mahbot_peers::internals::beacon::{ALPN, BeaconError, CONNECTION_WINDOW, transport_config};
use mahbot_peers::internals::identity::Identity;
use mahbot_peers::internals::net::bound_pending_queue;
use mahbot_peers::internals::tls::{self, PeerPolicy};

pub const USAGE: &str = "\
usage: mahbot-beacon-server --listen ADDRESS --root DIR [--memory BYTES]

  --listen ADDRESS   the UDP address to bind, e.g. 0.0.0.0:4433
  --root DIR         the directory holding the beacon's key: `identity.key`,
                     created if absent, private to the account the process
                     runs as — mode 0600. The directory must already exist,
                     and no account but its owner may create, remove or
                     rename what is inside it — nor inside the directory that
                     holds it. A root another account can write is refused
                     before the key is read or created, as is a root that
                     belongs to another account
  --memory BYTES     the memory the beacon should size itself to, when the host
                     is held below the machine's total — a container or a
                     service manager's limit, for one. The default is the
                     machine's own total, read from the kernel; a kernel that
                     will not say is answered with a small stated figure,
                     printed at start

The key is the beacon's identity, not its state: clients pin it, so it must
survive a restart. Registrations do not — they live in memory and nowhere else.
The beacon sizes itself to the memory it is given: it prints the figure it used,
the share it took and the number of machines it serves, and it refuses to start
when the share cannot hold one.
Stop the beacon with SIGTERM or Ctrl-C: every connection is told it is going
away before the process exits, so a connected client learns at once instead of
waiting out its own timeout. A second signal exits without waiting.
";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub listen: SocketAddr,
    pub root: PathBuf,
    pub memory: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Invocation {
    Serve(Config),
    Help,
}

impl Invocation {
    /// Fails with a message naming the offending argument, ending with [`USAGE`].
    pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut listen = None;
        let mut root = None;
        let mut memory = None;
        let mut args = args.into_iter();
        while let Some(argument) = args.next() {
            match argument.as_str() {
                "--listen" => {
                    let value = args.next().ok_or("--listen needs an address")?;
                    listen = Some(
                        value
                            .parse()
                            .map_err(|_| format!("`{value}` is not a socket address"))?,
                    );
                }
                "--root" => {
                    let value = args.next().ok_or("--root needs a directory")?;
                    root = Some(PathBuf::from(value));
                }
                "--memory" => {
                    let value = args.next().ok_or("--memory needs a byte count")?;
                    memory = Some(
                        value
                            .parse()
                            .map_err(|_| format!("`{value}` is not a byte count"))?,
                    );
                }
                "--help" | "-h" => return Ok(Self::Help),
                other => return Err(format!("unknown argument `{other}`\n\n{USAGE}")),
            }
        }
        match (listen, root) {
            (Some(listen), Some(root)) => Ok(Self::Serve(Config {
                listen,
                root,
                memory,
            })),
            _ => Err(USAGE.to_owned()),
        }
    }
}

/// Accepting any key is the point: the beacon authenticates a caller but does not authorize it, and
/// trust is the product's. Fails with [`BeaconError::Transport`] when rustls or quinn refuses it.
pub fn server_config(me: &Identity) -> Result<quinn::ServerConfig, BeaconError> {
    let tls = tls::server_config(me, Arc::new(AnyCaller), ALPN)
        .map_err(|error| BeaconError::Transport(error.to_string()))?;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .map_err(|error| BeaconError::Transport(format!("{error:?}")))?;
    let mut transport = transport_config()?;
    // The server never accepts a unidirectional stream: its credit would be pinnable receive
    // window.
    transport.max_concurrent_uni_streams(quinn::VarInt::from_u32(0));
    // The send side is bounded to the receive window, so one connection holds one window each way.
    transport.send_window(CONNECTION_WINDOW);
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    config.transport_config(Arc::new(transport));
    // Pre-authentication work is bounded before the handshake exactly as the machine endpoint is.
    bound_pending_queue(&mut config);
    Ok(config)
}

/// Authentication, not authorization: the handshake proves which key is calling; trust is the
/// product's.
#[derive(Debug)]
struct AnyCaller;

impl PeerPolicy for AnyCaller {
    fn trusts(&self, _peer: &Fingerprint) -> bool {
        true
    }
}
