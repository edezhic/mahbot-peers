//! The rights projection: what one machine grants the other, as the granting machine last said.
//!
//! It is held in memory on the live connection that carried it and is informational only: the
//! granting machine still decides every request against its own record, so a stale, missing or
//! raced projection grants nothing. The projection is the granting machine's current pair, one
//! entry per capability that was granted, never the capabilities it never granted and never a row
//! left by an earlier assistant. A live right with a term carries the remaining wait the granting
//! machine measured, counted down here on this machine's own clock.

mod wire;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::identity::PeerId;
use crate::peer::access::{Capability, Label, Standing};
use crate::peer::record::{PeerRecord, RecordStore, Timestamp};
use crate::peer::wake::Signal;

pub(crate) use wire::{PUSH_FRAME_BYTES, PUSH_MAGIC, decode_push, encode_push};

/// The widest projection body: the sequence, the count, and one full entry per capability.
pub(crate) const MAX_PROJECTION_BYTES: usize =
    8 + 1 + Capability::ALL.len() * (1 + 1 + 8 + 2 + crate::peer::access::MAX_LABEL_BYTES);

/// How a capability granted to this machine stands, as the granting machine reported it.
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

/// One capability the peer granted to this machine, as the peer last reported it.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldRight {
    /// The assistant label of the granting machine's pair.
    pub assistant: Label,
    pub capability: Capability,
    pub status: HeldStatus,
    /// For a live right with a term, the wait the granting machine measured, counted down on this
    /// machine's clock; `None` when the right has no term or is gone.
    pub remaining: Option<Duration>,
}

/// One complete projection as it travels: a sequence that orders pushes on one connection, and
/// the entries themselves. `at` is when the record was read for a local snapshot, never on the
/// wire.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Projection {
    pub seq: u64,
    pub entries: Vec<HeldRight>,
    pub at: Option<Timestamp>,
}

/// The part of a projection that is a real change: a live term is compared by the absolute second
/// it ends, so its countdown alone is not one.
#[derive(PartialEq, Eq)]
struct Grant {
    assistant: Label,
    capability: Capability,
    status: HeldStatus,
    end: Option<u64>,
}

impl Projection {
    pub(crate) const fn empty() -> Self {
        Self {
            seq: 0,
            entries: Vec::new(),
            at: None,
        }
    }

    /// The record's current pair and the rights granted under it. Rows left by an earlier
    /// assistant are not this pair's and never appear.
    pub(crate) fn of_record(record: &PeerRecord, now: Timestamp) -> Self {
        let Some(pair) = record.pair() else {
            return Self::empty();
        };
        let mut entries: Vec<HeldRight> = record
            .rights_of(&pair)
            .map(|right| {
                let (status, remaining) = match right.standing(now) {
                    Standing::Live => (
                        HeldStatus::Live,
                        right.expires_at().map(|end| end.remaining(now)),
                    ),
                    Standing::Withdrawn(_) => (HeldStatus::Withdrawn, None),
                    Standing::Ended(_) => (HeldStatus::Ended, None),
                };
                HeldRight {
                    assistant: right.assistant().clone(),
                    capability: right.capability(),
                    status,
                    remaining,
                }
            })
            .collect();
        entries.sort_by_key(|entry| entry.capability.as_byte());
        Self {
            seq: 0,
            entries,
            at: Some(now),
        }
    }

    /// `None` when there is no trusted, paired record to project; a withdrawn record grants
    /// nothing and projects as empty, as does a paired record with no rights under its pair.
    pub(crate) fn of_store(store: &RecordStore, peer: &PeerId, now: Timestamp) -> Option<Self> {
        let Ok(Some(record)) = store.reread(peer) else {
            return None;
        };
        if record.is_withdrawn() {
            return Some(Self::empty());
        }
        if record.untrusted(&store.limits()).is_some() {
            return None;
        }
        Some(Self::of_record(&record, now))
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
    /// renewed, widened or shortened term is; the capability, standing and assistant label are
    /// compared as they stand. A snapshot without a local read time (an empty or wire-decoded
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
                assistant: entry.assistant.clone(),
                capability: entry.capability,
                status: entry.status,
                end: match (entry.status, entry.remaining, at) {
                    (HeldStatus::Live, Some(remaining), Some(at)) => {
                        Some(at.saturating_add(remaining.as_secs()))
                    }
                    _ => None,
                },
            })
            .collect();
        grants.sort_by_key(|grant| grant.capability.as_byte());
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
    pub(crate) fn mark(&self, peer: &PeerId) {
        self.signal(peer).raise();
    }

    pub(crate) fn signal(&self, peer: &PeerId) -> Arc<Signal> {
        let mut peers = self
            .peers
            .lock()
            .expect("the change signals are not poisoned");
        Arc::clone(peers.entry(*peer).or_default())
    }
}
