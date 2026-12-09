//! The beacon's configuration and its server-side TLS.
//!
//! Parsing the command line is a pure function: the process entry point reads the
//! arguments and hands them here, which keeps the exempted surface — the part that
//! really touches the environment — down to the calls themselves. The key file is
//! not here at all: its format, its one create and its privacy rule are the
//! library's, the same ones a machine's identity uses — and so is the rule that
//! judges the root the key lives in, which [`USAGE`] states for the operator.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use mahbot_peers::identity::Fingerprint;
use mahbot_peers::internals::beacon::{ALPN, BeaconError, CONNECTION_WINDOW, transport_config};
use mahbot_peers::internals::identity::Identity;
use mahbot_peers::internals::tls::{self, PeerPolicy};

/// What the binary tells its operator, verbatim.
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

/// Where the beacon listens, where its key lives, and what memory it sizes itself to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub listen: SocketAddr,
    pub root: PathBuf,
    /// The memory to size itself to, when an operator says which; `None` is the machine's own
    /// total, read by the process entry point.
    pub memory: Option<u64>,
}

/// What one command line asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Invocation {
    Serve(Config),
    Help,
}

impl Invocation {
    /// Parse the arguments after the program name.
    ///
    /// # Errors
    ///
    /// A message naming the offending argument, ending with [`USAGE`].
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

/// A server configuration for the beacon: it presents its own key, accepts any
/// caller's, and speaks [`ALPN`].
///
/// Accepting any key is the point: the beacon authenticates a caller (the
/// handshake proves the key) but does not authorize it. Trust is the product's,
/// from the pinned key and the ceremony, never the beacon's.
///
/// # Errors
///
/// [`BeaconError::Transport`] when rustls or quinn refuses the configuration.
pub fn server_config(me: &Identity) -> Result<quinn::ServerConfig, BeaconError> {
    let tls = tls::server_config(me, Arc::new(AnyCaller), ALPN)
        .map_err(|error| BeaconError::Transport(error.to_string()))?;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .map_err(|error| BeaconError::Transport(format!("{error:?}")))?;
    let mut transport = transport_config()?;
    // The server never accepts a unidirectional stream: clients open bidirectional
    // ones and nothing else, so advertising credit for a stream it would not read
    // is receive window a peer could pin on the only internet-facing process.
    transport.max_concurrent_uni_streams(quinn::VarInt::from_u32(0));
    // The send side is bounded to the same window the receive side advertises, instead of the
    // transport's own nine times it: one connection makes the beacon hold one window in each
    // direction, which is what its capacity is derived from. The client keeps its own send bound,
    // because what a peer machine holds is not the beacon's.
    transport.send_window(CONNECTION_WINDOW);
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    config.transport_config(Arc::new(transport));
    Ok(config)
}

/// The beacon accepts every caller. Its policy is authentication, not
/// authorization: the handshake proves which key is calling, and the beacon binds
/// a registration to that key. Whether a machine may talk to another is decided
/// by the machines, from pinned keys and the ceremony.
#[derive(Debug)]
struct AnyCaller;

impl PeerPolicy for AnyCaller {
    fn trusts(&self, _peer: &Fingerprint) -> bool {
        true
    }
}
