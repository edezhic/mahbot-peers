//! The per-peer token window every peer service throttles with.
//!
//! A service that answers a peer's requests — a message, an action, a listing of this machine's
//! tools, a transfer or a view of this machine's screen — keeps one window per peer for each rate
//! it enforces, and the transfer layer enforces two: the transfers a peer may start and the ones
//! it may resume, since a resume is the same transfer and would otherwise be the one way to make
//! this machine work without a limit. A request beyond the limit is answered with the delay until
//! the window turns, and each service holds its own windows, so a flood of one service's requests
//! cannot throttle the others.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Duration;

use crate::identity::PeerId;
use crate::peer::Timestamp;

/// One peer's window: when it started and how many requests it admitted.
#[derive(Clone, Copy, Debug)]
struct Window {
    start: Timestamp,
    count: u32,
}

/// The windows one service keeps, one per peer, in memory only.
pub(crate) struct Windows(Mutex<BTreeMap<PeerId, Window>>);

impl Windows {
    /// An empty set of windows.
    pub(crate) const fn new() -> Self {
        Self(Mutex::new(BTreeMap::new()))
    }

    /// Count one request against `peer`'s window, answering the delay when it is over `limit`.
    ///
    /// The window turns `span` after it started. A request over the limit is not counted, so the
    /// delay it is given does not grow. The delay is a whole-second remainder of the window, so it
    /// is never past `span` and never below
    /// [`MIN_THROTTLE_WAIT`](crate::peer::MIN_THROTTLE_WAIT) while the window has not turned. Each
    /// service counts a request at the point its own frame is read: for a message, an action, a
    /// listing of this machine's tools and a view of this machine's screen the first bytes, which
    /// is the earliest a stream is visible, so a peer that opens a stream and stalls spends one;
    /// for a transfer the whole offer, because a transfer's name and length are what the limits are
    /// about — and it is counted against the start window for a new transfer and the resume window
    /// for one this machine is already running.
    pub(crate) fn admit(
        &self,
        peer: &PeerId,
        now: Timestamp,
        span: Duration,
        limit: u32,
    ) -> Option<Duration> {
        let mut windows = self.0.lock().expect("the windows are not poisoned");
        let window = windows.entry(*peer).or_insert(Window {
            start: now,
            count: 0,
        });
        if now >= window.start.plus(span) {
            *window = Window {
                start: now,
                count: 0,
            };
        }
        if window.count >= limit {
            return Some(window.start.plus(span).remaining(now));
        }
        window.count += 1;
        None
    }
}
