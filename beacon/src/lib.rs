//! The beacon server: the one global service, as the owner runs it.
//!
//! The server is not part of the product and is not published. It holds, in memory, one
//! map of registrations — which id is reachable on which live connection, and where that
//! connection appears from — with a short lifetime; the tunnel requests waiting for their
//! peer; and the tunnels it currently carries. Nothing else: no mailbox, no attempt
//! counter, no disk, no recovery, and never the bytes it forwards. A tunnel is a pair of
//! streams the server copies between, carrying the pair's own end-to-end encrypted
//! connection, which the beacon cannot read. Restarting it loses every registration and
//! every tunnel by construction; [`server::close`] is how a stop announces itself.
//!
//! The crate is split so the testable part is the whole of the behaviour. [`capacity`] is the
//! memory rule — a quarter of the machine's total, in connections — with the figure supplied by the
//! host like every other supply; [`core`] is a plain state machine over the protocol's own types,
//! with time passed in; [`config`] parses the command line and builds the server's TLS; [`server`]
//! binds that state machine to a `quinn` endpoint, a runtime and an injected [`clock::Clock`]; the
//! process entry point, which is the only thing that binds a socket, reads the environment, reads
//! the wall clock and asks the kernel for the machine's memory, lives in the sibling
//! `mahbot-beacon-server` package.
#![warn(clippy::pedantic)]
#![allow(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::doc_markdown,
    clippy::module_name_repetitions
)]

pub mod capacity;
pub mod clock;
pub mod config;
pub mod core;
pub mod server;
