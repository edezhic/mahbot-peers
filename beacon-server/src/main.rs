//! The beacon's process entry point.
//!
//! This file is exempt from three source-scan invariants, and only those: it binds
//! a real UDP socket, reads the environment and the wall clock, and owns the
//! executor. Every other invariant judges it like any other source — what the
//! command line means and how the server is configured are pure functions in
//! `mahbot-beacon`, and its key file is the peer library's `identity.key`, reached
//! only through `keyfile::load_or_create` — so the key claims cover it as they cover
//! a machine's identity: it is never replaced, its name appears in no file here, and
//! nothing here mints a key. The root the command line names is judged by the same
//! call, before the key is read or created: no account but the owner may create,
//! remove or rename what is inside it, and one that can is refused rather than given
//! a key. The scan's summary test proves the exemption list is exactly these three
//! and that each of them is still needed.
//!
//! It also owns the stop: a service manager's `SIGTERM` or `SIGINT` closes every connection
//! before the process exits, so a client learns the beacon is going away at once instead of
//! waiting out its own bound, and the exit status carries whether the transport drained within
//! the beacon's shutdown bound. A second signal exits at once without waiting. That handler is
//! the one part of this file no case can reach — the suite starts no process and sends no
//! signal — so what a client does with the close is pinned by the harness, and the signal
//! itself is left to the operator's check.
//!
//! The beacon is the owner's service on the owner's Unix host: this crate is built for that host
//! and runs there and nowhere else, and the `compile_error!` below is what says so. The library's
//! cross-platform promise is `mahbot-beacon`'s, not this binary's.

#![warn(clippy::pedantic)]
#![allow(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::doc_markdown
)]

#[cfg(not(unix))]
compile_error!(
    "the beacon server is a service for the owner's Unix host; it is built for that host and nowhere else"
);

use std::io::Write;
use std::net::UdpSocket;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mahbot_beacon::clock::Clock;
use mahbot_beacon::config::{self, Invocation, USAGE};
use mahbot_beacon::core::Registry;
use mahbot_beacon::server::{self, BeaconServer};
use mahbot_peers::internals::keyfile;
use quinn::{Endpoint, EndpointConfig};
use tokio::signal::unix::{Signal, SignalKind, signal};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("mahbot-beacon-server: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let config = match Invocation::parse(std::env::args().skip(1))? {
        Invocation::Serve(config) => config,
        Invocation::Help => {
            print!("{USAGE}");
            return Ok(());
        }
    };
    // The key is configuration, not state: the protocol never writes it, and a
    // restart must keep the same identity or every client's pin breaks. The rules
    // are the library's — the root and the directory that holds it judged before
    // anything is read or created, one create, published only if the name is free,
    // and a file the rule does not allow is refused rather than used. The beacon's
    // key is `identity.key` in the directory on the command line, the same name and
    // the same format as a machine's.
    let identity = keyfile::load_or_create(&config.root)?;
    println!("identity {}", identity.fingerprint());
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        // The handlers are installed before the socket is bound, so from here on a stop is
        // answered with a close like any other.
        let mut stop = Stop::new()?;
        let socket = UdpSocket::bind(config.listen)?;
        socket.set_nonblocking(true)?;
        let runtime: Arc<dyn quinn::Runtime> = Arc::new(quinn::TokioRuntime);
        let endpoint = Endpoint::new(
            EndpointConfig::default(),
            Some(config::server_config(&identity)?),
            socket,
            Arc::clone(&runtime),
        )?;
        println!("listening on {}", endpoint.local_addr()?);
        let registry = Arc::new(Mutex::new(Registry::new()));
        // One task owns the stop. The first signal closes every connection before anything is
        // printed — a write to a closed stdout must not be able to keep the close from being sent.
        let closing = endpoint.clone();
        tokio::spawn(async move {
            stop.next().await;
            server::close(&closing);
            // The log must not decide the exit status: a closed stdout is not a failed stop.
            let _ = writeln!(
                std::io::stdout(),
                "stopping: telling every connection the beacon is going away"
            );
            stop.next().await;
            let _ = writeln!(
                std::io::stderr(),
                "mahbot-beacon-server: a second stop signal: exiting without waiting for the transport"
            );
            std::process::exit(1);
        });
        let drained = BeaconServer::new(endpoint, runtime, Arc::new(SystemClock::new()), registry)
            .run()
            .await;
        // Exit rather than return: the stop task is still waiting for a second signal, and the
        // status must be the drain's.
        if drained {
            let _ = writeln!(std::io::stdout(), "stopped");
            std::process::exit(0);
        }
        let _ = writeln!(
            std::io::stderr(),
            "mahbot-beacon-server: stopped with connections still draining"
        );
        std::process::exit(1);
    })
}

/// The signals a service manager stops this process with: `SIGTERM` and `SIGINT`.
struct Stop {
    signals: [Signal; 2],
}

impl Stop {
    /// Install the handlers.
    fn new() -> std::io::Result<Self> {
        Ok(Self {
            signals: [
                signal(SignalKind::terminate())?,
                signal(SignalKind::interrupt())?,
            ],
        })
    }

    /// Resolve at the next one.
    async fn next(&mut self) {
        let [terminate, interrupt] = &mut self.signals;
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
    }
}

struct SystemClock {
    origin: Instant,
}

impl SystemClock {
    fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Clock for SystemClock {
    fn now(&self) -> Duration {
        self.origin.elapsed()
    }
}
