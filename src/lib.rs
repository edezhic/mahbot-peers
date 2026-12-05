//! Peer layer between mahbot instances.
//!
//! What the crate does and what the product supplies is stated once, in the repository README.
#![warn(clippy::pedantic)]
#![allow(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::doc_markdown,
    clippy::module_name_repetitions
)]
// The beacon: its closed message set, the client half the product speaks, and
// the deadline combinator both halves share. The module is the crate's own; the
// workspace's rig reaches it through `internals`.
mod beacon;
// Lowercase hex, shared by the identity's rendering and the record's file name.
mod hex;
// The per-instance post-quantum identity, the digest that names it and its key file.
pub mod identity;
// Endpoint construction over a datagram socket and a clock, both injected.
mod net;

// The transport a machine's endpoint is built from, and its refusal: a product may tune
// the idle timeout and the keep-alive, so the type is part of the seam.
pub use net::{Transport, TransportError};
// The one write and read path the crate's private files share.
mod private;
// The peer layer: the durable peer record and its two levels, the acquaintance
// ceremony, the connection manager, the binding exchange, the rights, the record of
// what happened, the messages one machine composes for another, the actions it asks
// another to run, the tools it offers and lists, the whole file it moves to it, the
// frames of a screen it shows it, and the one reader that tells them apart.
pub mod peer;
// TLS 1.3 with raw public keys, pinned to the peer's fingerprint.
mod tls;

// The one named mechanism the workspace's own rig and the beacon use to reach what
// the published crate closes. Never part of a default build.
#[cfg(feature = "internals")]
pub mod internals;
