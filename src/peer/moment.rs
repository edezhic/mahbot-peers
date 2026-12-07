//! The one clock the peer layer reads, supplied by the caller.
//!
//! The library reads no clock of its own: every moment a record, a queue, an action memory or
//! an audit entry carries is stamped from the clock the host gave the machine. The message,
//! action, tools, transfer and screen layers share this trait so one clock reaches all of them;
//! nothing ties them to one instance, and `Inbox::new` states that obligation.

use crate::peer::record::Timestamp;

/// The host's clock: the one source of every moment the machine stamps.
pub trait Moment: Send + Sync {
    /// The moment now.
    fn now(&self) -> Timestamp;
}
