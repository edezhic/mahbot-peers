//! The one clock the peer layer reads, supplied by the caller: the library reads no clock of its
//! own.
//!
//! Like [`Storage`](crate::peer::Storage), `now` is synchronous and shared (`Send + Sync`): it is
//! called inline on whatever thread is doing the library's work at that moment, may be called
//! concurrently from several threads and while the library holds its own locks, and can be called
//! from a path where the library is dropping its state (for example when a dropped pairing flight
//! records its outcome). A host worker serving it must serialize the calls, outlive the library's
//! teardown and never re-enter the machine; the callback must not block the runtime that drives
//! the machine, though blocking on the host's own worker thread is the documented pattern.
use crate::peer::record::Timestamp;
pub trait Moment: Send + Sync {
    fn now(&self) -> Timestamp;
}
