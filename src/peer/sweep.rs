//! The sweep cadence the two per-peer service loops share: the first round sweeps, then every
//! `SWEEP_EVERY`.

use super::{SWEEP_EVERY, Timestamp};

#[derive(Default)]
pub(crate) struct Due(Option<Timestamp>);

impl Due {
    pub(crate) fn due(&mut self, now: Timestamp) -> bool {
        if self.0.is_none_or(|last| now >= last.plus(SWEEP_EVERY)) {
            self.0 = Some(now);
            true
        } else {
            false
        }
    }
}
