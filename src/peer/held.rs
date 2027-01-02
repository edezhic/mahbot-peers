//! The rights projection: what one machine grants the other, as the granting machine last said.
//!
//! It is held in memory on the live connection that carried it and is informational only: the
//! granting machine still decides every request against its own record, so a stale, missing or
//! raced projection grants nothing. The projection is the granting machine's current pair, one
//! entry per declared right that was granted and that a supplied operation needs, never the rights
//! it never granted, a stored name it no longer declares, a right no supplied operation needs, or a
//! row left under an earlier label. A live right with a term carries the remaining wait the
//! granting machine measured, counted down here on this machine's own clock.

mod wire;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::identity::PeerId;
use crate::peer::access::{
    Label, MAX_LABEL_BYTES, MAX_RIGHT_NAME_BYTES, MAX_RIGHTS, RightName, Standing,
};
use crate::peer::record::{Limits, PeerRecord, Timestamp};
use crate::peer::rights::{RightsConfig, Supplies};
use crate::peer::wake::Signal;

pub(crate) use wire::{PUSH_FRAME_BYTES, PUSH_MAGIC, decode_push, encode_push};

/// The widest projection body: the count and one full entry per declared right.
pub(crate) const MAX_PROJECTION_BYTES: usize =
    1 + MAX_RIGHTS * (2 + MAX_RIGHT_NAME_BYTES + 1 + 8 + 2 + MAX_LABEL_BYTES);

/// How a right granted to this machine stands, as the granting machine reported it.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeldStatus {
    Live,
    Withdrawn,
    Ended,
}

impl HeldStatus {
    const fn as_byte(self) -> u8 {
        match self {
            Self::Live => 1,
            Self::Withdrawn => 2,
            Self::Ended => 3,
        }
    }

    const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::Live),
            2 => Some(Self::Withdrawn),
            3 => Some(Self::Ended),
            _ => None,
        }
    }
}

/// One right the peer granted to this machine, as the peer last reported it.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldRight {
    /// The label of the granting machine's pair.
    pub label: Label,
    pub right: RightName,
    pub status: HeldStatus,
    /// For a live right with a term, the wait the granting machine measured, counted down on this
    /// machine's clock; `None` when the right has no term or is gone.
    pub remaining: Option<Duration>,
}

/// One complete projection as it travels: the entries themselves. `at` is when the record was
/// read for a local snapshot, never on the wire.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Projection {
    pub entries: Vec<HeldRight>,
    pub at: Option<Timestamp>,
}

/// The part of a projection that is a real change: a live term is compared by the absolute second
/// it ends, so its countdown alone is not one.
#[derive(PartialEq, Eq)]
struct Grant {
    label: Label,
    right: RightName,
    status: HeldStatus,
    end: Option<u64>,
}

impl Projection {
    pub(crate) const fn empty() -> Self {
        Self {
            entries: Vec::new(),
            at: None,
        }
    }

    /// The record's current pair and the declared rights granted under it that a supplied
    /// operation needs. Rows left under an earlier label, stored names the product no longer
    /// declares, and rights no supplied operation needs are not this pair's and never appear.
    pub(crate) fn of_record(
        record: &PeerRecord,
        now: Timestamp,
        config: &RightsConfig,
        supplies: Supplies,
    ) -> Self {
        let Some(pair) = record.pair() else {
            return Self::empty();
        };
        let mut entries: Vec<HeldRight> = record
            .rights_of(&pair)
            .filter(|right| config.declares(right.name()))
            .filter(|right| config.supplied(supplies, right.name()))
            .map(|right| {
                let right = right.clone().bounded(now);
                let (status, remaining) = match right.standing(now) {
                    Standing::Live => (
                        HeldStatus::Live,
                        right.expires_at().map(|end| end.remaining(now)),
                    ),
                    Standing::Withdrawn(_) => (HeldStatus::Withdrawn, None),
                    Standing::Ended(_) => (HeldStatus::Ended, None),
                };
                HeldRight {
                    label: right.label().clone(),
                    right: right.name().clone(),
                    status,
                    remaining,
                }
            })
            .collect();
        entries.sort_by(|a, b| a.right.cmp(&b.right));
        Self {
            entries,
            at: Some(now),
        }
    }

    /// `None` when the record does not vouch for the pair; a withdrawn record grants nothing and
    /// projects as empty, as does a paired record with no rights under its pair.
    pub(crate) fn of(
        record: &PeerRecord,
        limits: &Limits,
        now: Timestamp,
        config: &RightsConfig,
        supplies: Supplies,
    ) -> Option<Self> {
        if record.is_withdrawn() {
            return Some(Self::empty());
        }
        if record.untrusted(limits).is_some() {
            return None;
        }
        Some(Self::of_record(record, now, config, supplies))
    }

    /// The wait until the earliest live term ends.
    pub(crate) fn next_ending(&self) -> Option<Duration> {
        self.entries
            .iter()
            .filter(|entry| entry.status == HeldStatus::Live)
            .filter_map(|entry| entry.remaining)
            .min()
    }

    /// Whether two snapshots describe the same granted set. A live term is compared by the
    /// absolute second it ends, so a countdown ticked between snapshots is not a change while a
    /// renewed, widened or shortened term is; the right's name, standing and label are compared as
    /// they stand. A snapshot without a local read time (an empty or wire-decoded
    /// projection) has no absolute end to compare, so such a pair falls back to exact entry
    /// equality.
    pub(crate) fn same_grants_as(&self, other: &Self) -> bool {
        if self.at.is_none() || other.at.is_none() {
            return self.entries == other.entries;
        }
        self.grants() == other.grants()
    }

    fn grants(&self) -> Vec<Grant> {
        let at = self.at.map(Timestamp::unix_seconds);
        let mut grants: Vec<Grant> = self
            .entries
            .iter()
            .map(|entry| Grant {
                label: entry.label.clone(),
                right: entry.right.clone(),
                status: entry.status,
                end: match (entry.status, entry.remaining, at) {
                    (HeldStatus::Live, Some(remaining), Some(at)) => {
                        Some(at.saturating_add(remaining.as_secs()))
                    }
                    _ => None,
                },
            })
            .collect();
        grants.sort_by(|a, b| a.right.cmp(&b.right));
        grants
    }
}

/// One change signal per peer, shared by every `Rights` over the same record store: a right that
/// changes the granted set through any layer wakes the peer runner that pushes the projection.
#[derive(Default)]
pub(crate) struct Changes {
    peers: Mutex<BTreeMap<PeerId, Arc<Signal>>>,
}

impl Changes {
    /// Wake the peer's push loop when the change happened before any forget overtook `epoch`. The
    /// epoch check and the entry share the map lock, so a racing forget either sees the entry (and
    /// removes it) or the change sees the raised epoch (and writes nothing).
    pub(crate) fn mark(&self, epoch: &crate::peer::forget::Epoch) {
        let signal = {
            let mut peers = self
                .peers
                .lock()
                .expect("the change signals are not poisoned");
            let Ok(signal) = epoch.apply(|| Arc::clone(peers.entry(*epoch.peer()).or_default()))
            else {
                return;
            };
            signal
        };
        signal.raise();
    }

    pub(crate) fn forget(&self, peer: &PeerId) -> bool {
        self.peers
            .lock()
            .expect("the change signals are not poisoned")
            .remove(peer)
            .is_some()
    }

    /// The peer's signal, or `None` when a forget overtook `epoch`; the epoch check and the entry
    /// share the map lock.
    pub(crate) fn signal(&self, epoch: &crate::peer::forget::Epoch) -> Option<Arc<Signal>> {
        let mut peers = self
            .peers
            .lock()
            .expect("the change signals are not poisoned");
        epoch
            .apply(|| Arc::clone(peers.entry(*epoch.peer()).or_default()))
            .ok()
    }
}
