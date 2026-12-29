//! The rendezvous state: a pair's secret ratchet and the invitation handles. The fingerprint stays
//! the machine's identity; a beacon handle is derived from a secret and a step, so a leaked
//! fingerprint yields no handle, no lookup answer and no registration overwrite. The pair's secret
//! is a one-way chain: advancing overwrites the old state, so past handles cannot be recomputed
//! from the record, while the previous step's handles and key blob key stay for the ±1 window.

use std::fmt;

use aws_lc_rs::digest;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use zeroize::{Zeroize, Zeroizing};

use crate::beacon::{
    HANDLE_EPOCH_SECS, HANDLE_LEN, Handle, epoch_of, invitation_handle, invitation_reply_handle,
    peer_handle, tunnel_handle,
};
use crate::identity::seal;
use crate::identity::{Fingerprint, PeerId};

/// The length of the secret state and of a blob key.
pub use crate::beacon::SECRET_LEN;

/// The one-way chain that advances a pair's secret one epoch at a time.
const CHAIN_DOMAIN: &[u8] = b"mahbot-peers ratchet v1";

/// A rendezvous secret that wipes itself on drop.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Secret([u8; SECRET_LEN]);

impl Secret {
    #[must_use]
    pub(crate) const fn new(bytes: [u8; SECRET_LEN]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub(crate) fn from_slice(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != SECRET_LEN {
            return None;
        }
        let mut secret = Self([0u8; SECRET_LEN]);
        secret.0.copy_from_slice(bytes);
        Some(secret)
    }

    pub(crate) fn random() -> Option<Self> {
        let mut secret = Self([0u8; SECRET_LEN]);
        SecureRandom::fill(&SystemRandom::new(), &mut secret.0).ok()?;
        Some(secret)
    }

    #[must_use]
    pub(crate) const fn as_bytes(&self) -> &[u8; SECRET_LEN] {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Secret").finish_non_exhaustive()
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// The next link of a pair's secret chain: one hash forward, and the previous state cannot be
/// recovered from it.
#[must_use]
#[cfg_attr(not(feature = "internals"), allow(dead_code))]
pub fn next_secret(secret: &[u8; SECRET_LEN]) -> Zeroizing<[u8; SECRET_LEN]> {
    next_state(secret)
}

fn next_state(secret: &[u8; SECRET_LEN]) -> Zeroizing<[u8; SECRET_LEN]> {
    let mut input = Zeroizing::new([0u8; CHAIN_DOMAIN.len() + SECRET_LEN]);
    input[..CHAIN_DOMAIN.len()].copy_from_slice(CHAIN_DOMAIN);
    input[CHAIN_DOMAIN.len()..].copy_from_slice(secret);
    let mut next = Zeroizing::new([0u8; SECRET_LEN]);
    next.copy_from_slice(digest::digest(&digest::SHA256, &input[..]).as_ref());
    next
}

/// The encoded length of a [`Ratchet`]: state, step, four previous handles and the previous key.
pub const RATCHET_BYTES: usize = SECRET_LEN + 8 + 4 * HANDLE_LEN + SECRET_LEN;

/// How many handles around a step every rendezvous walk tries: the current step first, then the
/// one before and the one after.
pub const HANDLE_WINDOW: usize = 3;

/// The most epochs one advance hashes: ten years of five-minute steps, so any plausible long
/// offline is caught up in one call while a wildly future clock cannot make a call run
/// unboundedly. A longer gap catches up on later calls.
const MAX_CATCH_UP_STEPS: u64 = 10 * 365 * 24 * 60 * 60 / HANDLE_EPOCH_SECS;

/// A pair's chain state at its high-water step, beside what the previous step left behind.
#[derive(Clone, PartialEq, Eq)]
pub struct Ratchet {
    state: [u8; SECRET_LEN],
    step: u64,
    /// The previous step's handles: own peer, peer peer, own tunnel, peer tunnel. At step zero
    /// they equal the current step's.
    prev_handles: [Handle; 4],
    /// The blob key of the previous step.
    prev_key: [u8; SECRET_LEN],
}

impl std::fmt::Debug for Ratchet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ratchet")
            .field("step", &self.step)
            .finish_non_exhaustive()
    }
}

impl Drop for Ratchet {
    fn drop(&mut self) {
        self.state.zeroize();
        self.prev_key.zeroize();
    }
}

/// The handles and key blob keys a pair has around its current step. `own` and `own_tunnel` are
/// this machine's; `peer` and `peer_tunnel` the other side's. Every array is ordered current
/// step, previous step, next step; `keys` carries the blob key each handle's registration was
/// sealed under in the same order.
#[derive(Clone)]
pub struct PairRendezvous {
    pub own: [Handle; HANDLE_WINDOW],
    pub peer: [Handle; HANDLE_WINDOW],
    pub own_tunnel: [Handle; HANDLE_WINDOW],
    pub peer_tunnel: [Handle; HANDLE_WINDOW],
    pub keys: [[u8; SECRET_LEN]; HANDLE_WINDOW],
}

impl Drop for PairRendezvous {
    fn drop(&mut self) {
        for key in &mut self.keys {
            key.zeroize();
        }
    }
}

impl std::fmt::Debug for PairRendezvous {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairRendezvous")
            .field("own", &self.own)
            .field("peer", &self.peer)
            .field("own_tunnel", &self.own_tunnel)
            .field("peer_tunnel", &self.peer_tunnel)
            .finish_non_exhaustive()
    }
}

impl Ratchet {
    /// A fresh chain at step zero: the pairing secret is its first state.
    #[must_use]
    pub fn new(secret: &[u8; SECRET_LEN]) -> Self {
        Self {
            state: *secret,
            step: 0,
            prev_handles: [Handle::from_digest([0u8; HANDLE_LEN]); 4],
            prev_key: *key_for(secret),
        }
    }

    #[must_use]
    pub const fn step(&self) -> u64 {
        self.step
    }

    /// Advances the chain to `target`, one hash per skipped epoch, by at most
    /// [`MAX_CATCH_UP_STEPS`] in one call. The old state is overwritten; the previous step's
    /// handles and blob key are kept for the neighbouring-step window. A target at or below the
    /// stored step does not rewind the chain. The step stops at `u64::MAX - 1` because `decode`
    /// rejects a stored step of `u64::MAX`, which would have no next step.
    pub(crate) fn advance(&mut self, target: u64, me: &Fingerprint, peer: &PeerId) {
        let ceiling = self
            .step
            .saturating_add(MAX_CATCH_UP_STEPS)
            .min(u64::MAX - 1);
        let target = target.min(ceiling);
        if target <= self.step {
            return;
        }
        while self.step + 1 < target {
            let next = next_state(&self.state);
            self.state.zeroize();
            self.state = *next;
            self.step += 1;
        }
        self.prev_handles = Self::handles_at(&self.state, self.step, me, peer);
        self.prev_key.zeroize();
        self.prev_key = *key_for(&self.state);
        let next = next_state(&self.state);
        self.state.zeroize();
        self.state = *next;
        self.step = target;
    }

    /// The pair's handles and blob keys around its high-water step.
    #[must_use]
    pub fn rendezvous(&self, me: &Fingerprint, peer: &PeerId) -> PairRendezvous {
        let current = Self::handles_at(&self.state, self.step, me, peer);
        let prev = if self.step == 0 {
            current
        } else {
            self.prev_handles
        };
        let next = next_state(&self.state);
        let handles = Self::handles_at(&next, self.step + 1, me, peer);
        let current_key = key_for(&self.state);
        let prev_key = if self.step == 0 {
            key_for(&self.state)
        } else {
            Zeroizing::new(self.prev_key)
        };
        let next_key = key_for(&next);
        PairRendezvous {
            own: [current[0], prev[0], handles[0]],
            peer: [current[1], prev[1], handles[1]],
            own_tunnel: [current[2], prev[2], handles[2]],
            peer_tunnel: [current[3], prev[3], handles[3]],
            keys: [*current_key, *prev_key, *next_key],
        }
    }

    fn handles_at(
        state: &[u8; SECRET_LEN],
        step: u64,
        me: &Fingerprint,
        peer: &PeerId,
    ) -> [Handle; 4] {
        [
            peer_handle(state, step, me),
            peer_handle(state, step, peer),
            tunnel_handle(state, step, me),
            tunnel_handle(state, step, peer),
        ]
    }

    #[must_use]
    pub fn encode_body(&self) -> Zeroizing<[u8; RATCHET_BYTES]> {
        let mut body = Zeroizing::new([0u8; RATCHET_BYTES]);
        let mut at = 0;
        body[at..at + SECRET_LEN].copy_from_slice(&self.state);
        at += SECRET_LEN;
        body[at..at + 8].copy_from_slice(&self.step.to_be_bytes());
        at += 8;
        for handle in &self.prev_handles {
            body[at..at + HANDLE_LEN].copy_from_slice(handle.as_bytes());
            at += HANDLE_LEN;
        }
        body[at..at + SECRET_LEN].copy_from_slice(&self.prev_key);
        body
    }

    pub(crate) fn decode_body(body: &[u8]) -> Result<Self, &'static str> {
        if body.len() != RATCHET_BYTES {
            return Err("is not one rendezvous state");
        }
        let mut at = 0;
        let mut state = Zeroizing::new([0u8; SECRET_LEN]);
        state.copy_from_slice(&body[at..at + SECRET_LEN]);
        at += SECRET_LEN;
        let step = u64::from_be_bytes(
            body[at..at + 8]
                .try_into()
                .expect("the step field is eight bytes"),
        );
        if step == u64::MAX {
            return Err("has no step after its own");
        }
        at += 8;
        let mut prev_handles = [Handle::from_digest([0u8; HANDLE_LEN]); 4];
        for handle in &mut prev_handles {
            *handle = Handle::from_bytes(&body[at..at + HANDLE_LEN])
                .expect("a handle is one handle long");
            at += HANDLE_LEN;
        }
        let mut prev_key = Zeroizing::new([0u8; SECRET_LEN]);
        prev_key.copy_from_slice(&body[at..at + SECRET_LEN]);
        Ok(Self {
            state: *state,
            step,
            prev_handles,
            prev_key: *prev_key,
        })
    }
}

/// The blob key an invitation's secret seals its registration key material under.
#[must_use]
pub fn invitation_key(secret: &[u8; SECRET_LEN]) -> Zeroizing<[u8; SECRET_LEN]> {
    key_for(secret)
}

/// The waiting machine's invitation handles around `now`, in whole Unix seconds.
#[must_use]
pub fn invitation_handles(secret: &[u8; SECRET_LEN], now: u64) -> [Handle; HANDLE_WINDOW] {
    around(epoch_of(now), |step| invitation_handle(secret, step))
}

/// The joining machine's reply handles around `now`, in whole Unix seconds.
#[must_use]
pub fn invitation_reply_handles(
    secret: &[u8; SECRET_LEN],
    joiner: &Fingerprint,
    now: u64,
) -> [Handle; HANDLE_WINDOW] {
    around(epoch_of(now), |step| {
        invitation_reply_handle(secret, step, joiner)
    })
}

fn around(epoch: u64, at: impl Fn(u64) -> Handle) -> [Handle; HANDLE_WINDOW] {
    [
        at(epoch),
        at(epoch.saturating_sub(1)),
        at(epoch.saturating_add(1)),
    ]
}

fn key_for(state: &[u8; SECRET_LEN]) -> Zeroizing<[u8; SECRET_LEN]> {
    Zeroizing::new(seal::blob_key(state).expect("HKDF-SHA256 derives a 32-byte key"))
}
