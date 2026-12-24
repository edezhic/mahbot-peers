//! The per-peer token window every peer service throttles with. Each service holds its own, so a
//! flood of one service's requests cannot throttle the others; the transfer layer keeps two, the
//! transfers a peer may start and the ones it may resume, because a resume is the same transfer.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Duration;

use crate::identity::PeerId;
use crate::peer::{MIN_THROTTLE_WAIT, Timestamp};

#[derive(Clone, Copy, Debug)]
struct Window {
    start: Timestamp,
    count: u32,
}

pub(crate) struct Windows(Mutex<BTreeMap<PeerId, Window>>);

impl Windows {
    #[must_use]
    pub(crate) const fn new() -> Self {
        Self(Mutex::new(BTreeMap::new()))
    }

    /// Count one request against `peer`'s window, answering the delay when it is over `limit`.
    ///
    /// The delay in the `Some` branch is in `MIN_THROTTLE_WAIT..=span`; `span` must be at least
    /// `MIN_THROTTLE_WAIT`, or `Duration::clamp` panics.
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
            return Some(
                window
                    .start
                    .plus(span)
                    .remaining(now)
                    .clamp(MIN_THROTTLE_WAIT, span),
            );
        }
        window.count += 1;
        None
    }

    /// Fill `peer`'s window to `count`, so a witness can reach a ceiling without spending it over
    /// the wire.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn fill(&self, peer: &PeerId, now: Timestamp, count: u32) {
        self.0
            .lock()
            .expect("the windows are not poisoned")
            .insert(*peer, Window { start: now, count });
    }
}
