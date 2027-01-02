//! Forgetting one pair: the per-peer epoch that stops later steps from landing after a delete, and
//! the generation a fresh pair starts under.
//!
//! The epoch is internal protection for work already in flight, not pair state: work captures the
//! peer's current epoch when it starts and is refused when the epoch moved before its next step,
//! while work that starts after the forget captures the new epoch and is allowed. A gate exists
//! only while a captured [`Epoch`] or a running forget holds it, so no marker outlives the work it
//! guards.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, Weak};

use crate::identity::{Fingerprint, PeerId};
use crate::peer::rights::RightsError;

/// The machine a rights handle asks to erase one pair across every layer.
pub(crate) trait Forgetting: Send + Sync {
    fn forget_pair(&self, peer: &Fingerprint) -> Result<(), RightsError>;
}

/// One peer's epoch and whether a forget is running for it.
struct GateState {
    epoch: u64,
    forgetting: u32,
}

/// Per-peer protection against work that races a forget: an epoch that advances on every forget
/// and a count that makes work starting while a forget runs stale.
struct Gate {
    state: Mutex<GateState>,
}

/// The per-peer gates, held weakly: a gate lives while a captured [`Epoch`] or a running forget
/// holds it, which is exactly as long as its epoch can still matter.
pub(crate) struct Forgotten {
    gates: Mutex<BTreeMap<PeerId, Weak<Gate>>>,
}

impl Forgotten {
    #[must_use]
    pub(crate) const fn new() -> Self {
        Self {
            gates: Mutex::new(BTreeMap::new()),
        }
    }

    fn gate(&self, peer: &PeerId) -> Arc<Gate> {
        let mut gates = self
            .gates
            .lock()
            .expect("the forget gates are not poisoned");
        if let Some(gate) = gates.get(peer).and_then(Weak::upgrade) {
            return gate;
        }
        if gates.len() > 64 {
            gates.retain(|_, gate| gate.strong_count() > 0);
        }
        let gate = Arc::new(Gate {
            state: Mutex::new(GateState {
                epoch: 0,
                forgetting: 0,
            }),
        });
        gates.insert(*peer, Arc::downgrade(&gate));
        gate
    }

    /// Capture `peer`'s current epoch before work that may race a forget. A capture made while a
    /// forget is running is stale from the start.
    #[must_use]
    pub(crate) fn capture(&self, peer: &PeerId) -> Epoch {
        let gate = self.gate(peer);
        let state = gate.state.lock().expect("the forget gate is not poisoned");
        let epoch = (state.forgetting == 0).then_some(state.epoch);
        Epoch {
            gate: Arc::clone(&gate),
            peer: *peer,
            generation: epoch,
        }
    }

    /// Begin one forget of `peer`: its epoch advances and stays forgetting until the returned
    /// token drops. Captures made before or during the forget are stale; work started after the
    /// token drops captures the new epoch.
    pub(crate) fn begin(&self, peer: &PeerId) -> ForgetToken {
        let gate = self.gate(peer);
        {
            let mut state = gate.state.lock().expect("the forget gate is not poisoned");
            state.epoch = state.epoch.wrapping_add(1);
            state.forgetting = state.forgetting.saturating_add(1);
        }
        ForgetToken { gate }
    }
}

/// Keeps one forget's gate marked as running until the token drops, even by an unwind.
pub(crate) struct ForgetToken {
    gate: Arc<Gate>,
}

impl Drop for ForgetToken {
    fn drop(&mut self) {
        let mut state = self
            .gate
            .state
            .lock()
            .expect("the forget gate is not poisoned");
        state.forgetting = state.forgetting.saturating_sub(1);
    }
}

/// One peer's captured epoch: the operation handle for work that may race a forget. It names the
/// peer it guards, so a layer passes it instead of the peer and a separate generation.
#[derive(Clone)]
pub struct Epoch {
    gate: Arc<Gate>,
    peer: PeerId,
    generation: Option<u64>,
}

impl fmt::Debug for Epoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Epoch").field(&self.generation).finish()
    }
}

impl Epoch {
    /// The peer this operation belongs to.
    #[must_use]
    pub(crate) fn peer(&self) -> &PeerId {
        &self.peer
    }

    /// Whether a forget for the peer moved its epoch after this capture, or is running now.
    #[must_use]
    pub(crate) fn stale(&self) -> bool {
        let state = self
            .gate
            .state
            .lock()
            .expect("the forget gate is not poisoned");
        state.forgetting != 0 || self.generation != Some(state.epoch)
    }

    /// Whether `other` is this same captured epoch: same gate and same step.
    #[must_use]
    pub(crate) fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.gate, &other.gate) && self.generation == other.generation
    }

    /// Apply a state change under the lock the caller already holds, answering [`Stale`] when a
    /// forget overtook this epoch so the caller writes nothing. This is the one fence for state
    /// changes: the check and the change happen together under the caller's lock.
    pub(crate) fn apply<R>(&self, change: impl FnOnce() -> R) -> Result<R, Stale> {
        if self.stale() {
            Err(Stale)
        } else {
            Ok(change())
        }
    }

    /// Call a product callback or start a frame only when no forget overtook this epoch; a stale
    /// operation answers `None` and does neither.
    pub(crate) fn call<R>(&self, callback: impl FnOnce() -> R) -> Option<R> {
        if self.stale() { None } else { Some(callback()) }
    }
}

/// A forget overtook the work's captured epoch, so the work must neither write nor answer.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Stale;
