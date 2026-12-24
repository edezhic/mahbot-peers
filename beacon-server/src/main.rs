//! The beacon's process entry point: the one place that binds a real UDP socket, reads the
//! environment and the monotonic clock, so it is exempt from exactly those three source-scan
//! invariants.
//! Unix only; a `SIGTERM` or `SIGINT` closes every connection before exit, and a second exits at
//! once.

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

use mahbot_beacon::capacity::{CONNECTION_CHARGE, Capacity, share_of};
use mahbot_beacon::clock::Clock;
use mahbot_beacon::config::{self, Invocation, USAGE};
use mahbot_beacon::core::Registry;
use mahbot_beacon::server::{self, BeaconServer};
use mahbot_peers::internals::keyfile;
use quinn::{Endpoint, EndpointConfig};
use tokio::signal::unix::{Signal, SignalKind, signal};

/// The small shared host this service is written for; `--memory` supplies a lower limit.
const DEFAULT_MEMORY: u64 = 512 * 1024 * 1024;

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
    // The command line wins: a host held below its machine's total is honest only about its limit.
    let (memory, source) = match config.memory {
        Some(memory) => (memory, "from --memory"),
        None => match machine_memory() {
            Some(memory) => (memory, "from the kernel"),
            None => (DEFAULT_MEMORY, "the default: the kernel did not say"),
        },
    };
    println!("memory {memory} bytes ({source})");
    let share = share_of(memory);
    let Some(capacity) = Capacity::of(memory) else {
        return Err(format!(
            "a quarter of {memory} bytes is {share} bytes, and one connection needs \
             {CONNECTION_CHARGE}: refusing to start a beacon that can serve nobody"
        )
        .into());
    };
    println!("share {share} bytes");
    println!("serving {} connections", capacity.connections());
    // The key is configuration, not state: a restart must keep the same identity or every pin
    // breaks.
    let (identity, sweep_failures) = keyfile::load_or_create_reporting(&config.root)?;
    for failure in &sweep_failures {
        eprintln!("mahbot-beacon-server: {failure}");
    }
    println!("identity {}", identity.fingerprint());
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        // The handlers are installed before the socket is bound, so a stop is answered with a
        // close.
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
        let drained = BeaconServer::new(
            endpoint,
            runtime,
            Arc::new(SystemClock(Instant::now())),
            registry,
            capacity,
        )
        .run()
        .await;
        // Exit rather than return: the stop task still waits for a second signal.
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

#[cfg(target_os = "linux")]
fn machine_memory() -> Option<u64> {
    let meminfo = std::fs::read_to_string("/proc/meminfo").ok()?;
    let total = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))?;
    let kibibytes: u64 = total.split_whitespace().next()?.parse().ok()?;
    kibibytes.checked_mul(1024)
}

#[cfg(target_os = "macos")]
fn machine_memory() -> Option<u64> {
    let mut bytes: u64 = 0;
    let mut size = std::mem::size_of::<u64>();
    // SAFETY: `hw.memsize` is a `u64` and `size` is its length, so the kernel writes exactly the
    // bytes the value has room for.
    let read = unsafe {
        libc::sysctlbyname(
            c"hw.memsize".as_ptr(),
            std::ptr::addr_of_mut!(bytes).cast(),
            &raw mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    (read == 0).then_some(bytes)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn machine_memory() -> Option<u64> {
    None
}

struct Stop {
    signals: [Signal; 2],
}

impl Stop {
    fn new() -> std::io::Result<Self> {
        Ok(Self {
            signals: [
                signal(SignalKind::terminate())?,
                signal(SignalKind::interrupt())?,
            ],
        })
    }

    async fn next(&mut self) {
        let [terminate, interrupt] = &mut self.signals;
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
    }
}

/// Monotonic clock for the beacon's liveness bookkeeping, anchored when the server starts.
struct SystemClock(Instant);

impl Clock for SystemClock {
    fn now(&self) -> Duration {
        self.0.elapsed()
    }
}
