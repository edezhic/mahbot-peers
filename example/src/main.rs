//! The minimal host path: open a machine, run it, and run one peer loop.
//!
//! Run it with a storage root that already exists and is private to this account:
//!
//! ```text
//! cargo run -p mahbot-peers-example -- /path/to/root [PEER-FINGERPRINT]
//! ```
//!
//! Without a peer fingerprint the machine runs and is reachable, and the example says that no
//! peer is paired yet rather than pretending to run a loop for one. With one, it runs that
//! peer's keeper and reading service beside the machine.

use std::error::Error;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use mahbot_peers::identity::Fingerprint;
use mahbot_peers::peer::{Machine, MachineConfig, Moment, NoFloor, Timestamp};
use quinn::{Runtime, TokioRuntime};

/// The machine's clock: the host's own, read once per call.
struct Clock;

impl Moment for Clock {
    fn now(&self) -> Timestamp {
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("the system clock is after the unix epoch")
            .as_secs();
        Timestamp::from_unix_seconds(seconds)
    }
}

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let root = args.next().ok_or(
        "usage: mahbot-peers-example <storage-root> [PEER-FINGERPRINT]\n\
         the root must already exist and be private to this account",
    )?;
    let peer = args
        .next()
        .map(|text| Fingerprint::from_hex(&text).ok_or("the peer is not 64 lowercase hex"))
        .transpose()?;

    // The runtime and the socket are the host's: this crate never builds one. The example binds
    // loopback, because it is a demonstration and not a machine a peer should reach.
    let runtime = Arc::new(TokioRuntime) as Arc<dyn Runtime>;
    let socket = runtime.wrap_udp_socket(std::net::UdpSocket::bind("127.0.0.1:0")?)?;
    let config = MachineConfig::new(
        root,
        socket,
        Arc::clone(&runtime),
        Arc::new(Clock),
        Arc::new(NoFloor),
    );
    let machine = Machine::open(config)?;
    println!("this machine is {}", machine.identity());

    let running = Arc::clone(&machine);
    tokio::spawn(async move { running.run().await });

    match peer {
        Some(peer) => match machine.peer(&peer) {
            Ok(runner) => {
                tokio::spawn(async move {
                    if let Some(refusal) = runner.run().await {
                        eprintln!("the peer's loop ended: {refusal}");
                    }
                });
            }
            Err(refusal) => eprintln!(
                "no loop for {peer}: {refusal}\n\
                 this machine has no pair with that peer yet; pair it first"
            ),
        },
        None => {
            eprintln!("no peer is paired yet; pass a paired peer's fingerprint to run its loop");
        }
    }

    tokio::signal::ctrl_c().await?;
    Ok(())
}
