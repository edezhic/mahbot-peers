//! Peer layer between mahbot instances.
#![warn(clippy::pedantic)]
#![allow(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::doc_markdown,
    clippy::module_name_repetitions
)]
mod address;
mod beacon;
mod durable;
mod hex;
pub mod identity;
mod net;
pub mod peer;
mod private;
mod retry;
mod tls;
// The one wording of a version disagreement, shared by the peer protocol and the beacon.
mod version;

// The one mechanism the rig and the beacon use to reach what the crate closes; not a default build.
#[cfg(feature = "internals")]
pub mod internals;
