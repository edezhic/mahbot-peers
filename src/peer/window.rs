//! The per-peer token window every peer service throttles with. Each service holds its own, so a
//! flood of one service's requests cannot throttle the others; the transfer layer keeps two, the
//! transfers a peer may start and the ones it may resume, because a resume is the same transfer.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Duration;

use crate::identity::PeerId;
use crate::peer::Timestamp;

#[derive(Clone, Copy, Debug)]
struct Window {
    start: Timestamp,
    count: u32,
}

pub(crate) struct Windows(Mutex<BTreeMap<PeerId, Window>>);

impl Windows {
    pub(crate) const fn new() -> Self {
        Self(Mutex::new(BTreeMap::new()))
    }

    /// Count one request against `peer`'s window, answering the delay when it is over `limit`.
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
