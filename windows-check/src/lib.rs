//! Type-check of the Windows access layer — the DACL reader, the private file and directory
//! writer and the directory flush — on a host that is not Windows: `aws-lc-rs` compiles C for its
//! target, so the library cannot be checked for a Windows target here, and this crate compiles the
//! same `src/identity/access/` and `src/durable.rs` sources with only the dependencies they use.
//!
//! A fresh host needs this once: `rustup target add x86_64-pc-windows-msvc x86_64-pc-windows-gnu`.
#![warn(clippy::pedantic)]
#![allow(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::doc_markdown,
    clippy::module_name_repetitions
)]
// A type-check crate: every item here exists to be compiled for Windows, not called.
#![allow(dead_code)]
// The included module's documentation links into `mahbot_peers`, which this crate is not: the links
// are correct where the module lives, and resolving them here would mean a second copy.
#![allow(rustdoc::broken_intra_doc_links)]

#[path = "../../src/identity/access/mod.rs"]
pub mod access;
#[path = "../../src/durable.rs"]
pub mod durable;
#[path = "../../src/retry.rs"]
pub mod retry;
