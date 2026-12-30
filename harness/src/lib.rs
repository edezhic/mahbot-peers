//! The test harness for `mahbot-peers`: two machines in one process, a link that carries datagrams
//! and faults them on script, a clock the test drives, and the real beacon served over that link.

pub mod actions;
pub mod beacon;
pub mod clock;
pub mod connect;
pub mod folders;
pub mod invariants;
pub mod inventory;
pub mod link;
pub mod machine;
pub(crate) mod memory;
pub mod messages;
pub mod pairing;
pub mod raw;
pub mod report;
pub mod rights;
mod root;
pub mod runner;
pub mod sim;
pub mod streams;
pub(crate) mod threaded;
pub mod witnesses;
