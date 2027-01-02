//! The per-peer, per-direction ceiling on bytes and operations a machine holds in flight. Every
//! service shares one budget: a peer that fills it with one service is answered with that
//! service's slow-down by the next operation until the bytes and places it holds are released.
//! Bytes are charged by their actual size when they are held, never as a worst-case reservation
//! before they exist. Durable queues and memories have their own ceilings and are not charged
//! here. Time is never read: a charge is released when the operation holding it ends, however it
//! ends.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use crate::identity::PeerId;
use crate::peer::MIN_THROTTLE_WAIT;
use crate::peer::forget::{Epoch, Stale};

/// The most bytes one peer may have held in flight in one direction across every service before
/// new operations are refused with the service's slow-down answer.
pub const MAX_IN_FLIGHT_BYTES: usize = 32 * 1024 * 1024;

/// The most operations one peer may have in flight in one direction at once, so the same ceiling
/// also bounds concurrent work whatever its size.
pub(crate) const MAX_IN_FLIGHT_OPERATIONS: usize = 1024;

// Every single frame or answer the services admit must fit inside one peer's budget.
const _: () = assert!(MAX_IN_FLIGHT_BYTES >= crate::peer::messages::MAX_MESSAGE_BYTES);
const _: () = assert!(MAX_IN_FLIGHT_BYTES >= crate::peer::actions::MAX_ACTION_FRAME_BYTES);
const _: () = assert!(MAX_IN_FLIGHT_BYTES >= crate::peer::actions::MAX_RESULT_BYTES);
const _: () = assert!(MAX_IN_FLIGHT_BYTES >= crate::peer::actions::ACTION_ANSWER_BYTES);
const _: () = assert!(MAX_IN_FLIGHT_BYTES >= crate::peer::folder::MAX_FOLDER_LISTING_BYTES);

/// The wait a budget refusal names: budget is released when an operation finishes, not on a
/// clock, so a service names its shortest retry wait.
pub(crate) const BUDGET_RETRY: Duration = MIN_THROTTLE_WAIT;

/// Which way an operation travels: one the peer started on this machine, or one this machine
/// started on the peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Direction {
    Inbound,
    Outbound,
}

#[derive(Clone, Copy, Debug)]
struct Held {
    bytes: usize,
    operations: usize,
    /// Identifies this entry's lifetime: a charge from before a forget cannot release or resize
    /// the entry a fresh pair creates later.
    token: u64,
}

/// The bytes and operations one peer holds in flight in each direction, in memory only.
#[derive(Debug, Default)]
pub(crate) struct Budget {
    held: Mutex<BTreeMap<(PeerId, Direction), Held>>,
    next: AtomicU64,
}

impl Budget {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<(PeerId, Direction), Held>> {
        self.held
            .lock()
            .expect("the in-flight budget is not poisoned")
    }

    /// Charge `bytes` actually held and one operation place, answering `Ok(None)` when the peer's
    /// ceiling in `direction` would be crossed, or `Err(Stale)` when a forget overtook `epoch`. A
    /// charge taken before any bytes exist starts at zero and grows with [`Charge::resize`] as the
    /// bytes are held.
    pub(crate) fn charge(
        self: &Arc<Self>,
        direction: Direction,
        bytes: usize,
        epoch: &Epoch,
    ) -> Result<Option<Charge>, Stale> {
        let peer = *epoch.peer();
        let mut held = self.lock();
        let token = match epoch.apply(|| self.reserve(&mut held, &peer, direction, bytes)) {
            Ok(Some(token)) => token,
            Ok(None) => return Ok(None),
            Err(stale) => return Err(stale),
        };
        drop(held);
        Ok(Some(Charge {
            budget: Arc::clone(self),
            peer,
            direction,
            bytes,
            token,
        }))
    }

    /// Hold `bytes` and one operation place in `direction` without a charge; the rig fills the
    /// shared budget with it. Released only by [`Budget::clear`].
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn seed(&self, peer: &PeerId, direction: Direction, bytes: usize) -> bool {
        let mut held = self.lock();
        self.reserve(&mut held, peer, direction, bytes).is_some()
    }

    /// Forget every in-flight charge in every direction.
    #[cfg_attr(not(feature = "internals"), allow(dead_code))]
    pub(crate) fn clear(&self) {
        self.lock().clear();
    }

    /// Drop `peer`'s in-flight entries in both directions, answering whether any existed.
    #[must_use]
    pub(crate) fn forget(&self, peer: &PeerId) -> bool {
        let mut held = self.lock();
        let before = held.len();
        held.retain(|(each, _), _| each != peer);
        held.len() != before
    }

    fn reserve(
        &self,
        held: &mut BTreeMap<(PeerId, Direction), Held>,
        peer: &PeerId,
        direction: Direction,
        bytes: usize,
    ) -> Option<u64> {
        let key = (*peer, direction);
        let current = match held.get(&key) {
            Some(entry) => *entry,
            None => Held {
                bytes: 0,
                operations: 0,
                token: self.next.fetch_add(1, Ordering::Relaxed),
            },
        };
        let token = current.token;
        if current.operations >= MAX_IN_FLIGHT_OPERATIONS {
            return None;
        }
        let next = current.bytes.checked_add(bytes)?;
        if next > MAX_IN_FLIGHT_BYTES {
            return None;
        }
        held.insert(
            key,
            Held {
                bytes: next,
                operations: current.operations + 1,
                token,
            },
        );
        Some(token)
    }
}

/// A charge held until dropped: dropping releases the bytes and the operation place, however the
/// operation ended.
pub(crate) struct Charge {
    budget: Arc<Budget>,
    peer: PeerId,
    direction: Direction,
    bytes: usize,
    token: u64,
}

impl Charge {
    /// Adjust the bytes charged to `bytes`, answering `false` without changing it when growing
    /// past the ceiling; shrinking always succeeds.
    pub(crate) fn resize(&mut self, bytes: usize) -> bool {
        if bytes == self.bytes {
            return true;
        }
        if bytes > self.bytes {
            let extra = bytes - self.bytes;
            let mut held = self.budget.lock();
            let key = (self.peer, self.direction);
            match held.get_mut(&key) {
                Some(entry) if entry.token == self.token => {
                    let Some(next) = entry.bytes.checked_add(extra) else {
                        return false;
                    };
                    if next > MAX_IN_FLIGHT_BYTES {
                        return false;
                    }
                    entry.bytes = next;
                }
                _ => {
                    self.bytes = bytes;
                    return true;
                }
            }
        } else {
            self.release_bytes(self.bytes - bytes);
        }
        self.bytes = bytes;
        true
    }

    fn release_bytes(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let mut held = self.budget.lock();
        let key = (self.peer, self.direction);
        if let Some(entry) = held.get_mut(&key)
            && entry.token == self.token
        {
            entry.bytes = entry.bytes.saturating_sub(bytes);
        }
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        let mut held = self.budget.lock();
        let key = (self.peer, self.direction);
        if let Some(entry) = held.get_mut(&key)
            && entry.token == self.token
        {
            entry.bytes = entry.bytes.saturating_sub(self.bytes);
            entry.operations = entry.operations.saturating_sub(1);
            if entry.bytes == 0 && entry.operations == 0 {
                held.remove(&key);
            }
        }
    }
}
