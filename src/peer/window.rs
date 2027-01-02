//! The per-peer token window every peer service throttles with. Each service holds its own, so a
//! flood of one service's requests cannot throttle the others.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Duration;

use crate::identity::PeerId;
use crate::peer::forget::{Epoch, Stale};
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

    /// Count one request against `peer`'s window, answering the delay when it is over `limit`, or
    /// `Err(Stale)` when a forget overtook the caller's captured epoch. The check and the charge
    /// share the window lock, so a forget that cleared the window cannot be recreated by stale
    /// work.
    ///
    /// The delay in the `Ok(Some)` branch is in `MIN_THROTTLE_WAIT..=span`; `span` must be at
    /// least `MIN_THROTTLE_WAIT`, or `Duration::clamp` panics.
    pub(crate) fn admit(
        &self,
        now: Timestamp,
        span: Duration,
        limit: u32,
        epoch: &Epoch,
    ) -> Result<Option<Duration>, Stale> {
        let mut windows = self.0.lock().expect("the windows are not poisoned");
        epoch.apply(|| {
            let window = windows.entry(*epoch.peer()).or_insert(Window {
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
        })
    }

    /// Drop `peer`'s window entry, answering whether one existed.
    #[must_use]
    pub(crate) fn forget(&self, peer: &PeerId) -> bool {
        self.0
            .lock()
            .expect("the windows are not poisoned")
            .remove(peer)
            .is_some()
    }
}
