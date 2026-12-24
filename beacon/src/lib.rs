//! The beacon server: the one global service, as the owner runs it.
//! It holds only in-memory registrations and tunnels and keeps nothing about registrations,
//! introductions or tunnels on disk (the identity key is configuration); it cannot read the
//! end-to-end encrypted traffic it forwards, and loses every registration on restart.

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
