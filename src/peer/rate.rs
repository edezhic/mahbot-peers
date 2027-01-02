//! Coarse in-memory token buckets for the bounds that keep unauthenticated or replayed traffic from
//! driving work faster than a stated rate. Time is always passed in from the caller's clock.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// A monotonic reading: the peer layer passes `Instant`, the beacon's registry a `Duration`.
pub trait Time: Copy + Ord {
    fn elapsed(now: Self, earlier: Self) -> Duration;
}

impl Time for Instant {
    fn elapsed(now: Self, earlier: Self) -> Duration {
        now.saturating_duration_since(earlier)
    }
}

impl Time for Duration {
    fn elapsed(now: Self, earlier: Self) -> Duration {
        now.saturating_sub(earlier)
    }
}

/// A burst of `capacity` tokens refilled at `per_second`, held in thousandths of a token so a slow
/// refill is not lost between calls. Elapsed time is read from a monotonic reading, so both the
/// library's `Instant` buckets and the beacon's `Duration` clock share the same arithmetic.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Bucket<T: Time = Instant> {
    credits: u64,
    capacity: u64,
    per_second: u64,
    last: T,
    /// Fractional credits below one credit, kept between refills so a sub-millisecond cadence
    /// does not lose time to truncation.
    remainder: u128,
}

impl<T: Time> Bucket<T> {
    pub(crate) fn new(capacity: u32, per_second: u32, now: T) -> Self {
        let capacity = u64::from(capacity).saturating_mul(1000);
        Self {
            credits: capacity,
            capacity,
            per_second: u64::from(per_second),
            last: now,
            remainder: 0,
        }
    }

    pub(crate) fn refill(&mut self, now: T) {
        let elapsed = T::elapsed(now, self.last);
        if !elapsed.is_zero() {
            self.last = now;
            let scaled = elapsed
                .as_nanos()
                .saturating_mul(u128::from(self.per_second))
                .saturating_add(self.remainder);
            let gain = u64::try_from(scaled / 1_000_000).unwrap_or(u64::MAX);
            self.remainder = scaled % 1_000_000;
            self.credits = self.credits.saturating_add(gain).min(self.capacity);
        }
    }

    pub(crate) fn ready(&self) -> bool {
        self.credits >= 1000
    }

    pub(crate) fn spend(&mut self) {
        debug_assert!(self.ready(), "a token is spent only when one is ready");
        self.credits -= 1000;
    }

    pub(crate) fn take(&mut self, now: T) -> bool {
        self.refill(now);
        if !self.ready() {
            return false;
        }
        self.spend();
        true
    }

    /// How long until one credit is available: zero when one is ready, otherwise the time to earn
    /// the missing thousandths at `per_second`.
    pub(crate) fn wait(&self) -> Duration {
        if self.ready() {
            return Duration::ZERO;
        }
        let missing = 1000 - self.credits;
        let per_second = u128::from(self.per_second.max(1));
        let nanos = u128::from(missing) * 1_000_000 / per_second;
        Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
    }
}

/// A bounded table of per-key buckets: the oldest entry goes when a new key arrives at the cap, so
/// bookkeeping cannot grow with the keys an attacker invents.
#[derive(Debug)]
pub struct Bounded<K, T: Time = Instant> {
    buckets: BTreeMap<K, (Bucket<T>, T)>,
    capacity: usize,
    burst: u32,
    per_second: u32,
}

impl<K: Ord + Copy, T: Time> Bounded<K, T> {
    #[must_use]
    pub fn new(capacity: usize, burst: u32, per_second: u32) -> Self {
        Self {
            buckets: BTreeMap::new(),
            capacity,
            burst,
            per_second,
        }
    }

    fn entry(&mut self, key: K, now: T) -> &mut (Bucket<T>, T) {
        if !self.buckets.contains_key(&key) && self.buckets.len() >= self.capacity {
            let oldest = self
                .buckets
                .iter()
                .min_by_key(|(_, (_, at))| *at)
                .map(|(key, _)| *key);
            if let Some(oldest) = oldest {
                self.buckets.remove(&oldest);
            }
        }
        let (burst, per_second) = (self.burst, self.per_second);
        self.buckets
            .entry(key)
            .or_insert_with(|| (Bucket::new(burst, per_second, now), now))
    }

    pub(crate) fn ready(&mut self, key: K, now: T) -> bool {
        let entry = self.entry(key, now);
        entry.0.refill(now);
        entry.0.ready()
    }

    pub(crate) fn spend(&mut self, key: K, now: T) {
        let entry = self.entry(key, now);
        entry.1 = now;
        entry.0.spend();
    }

    pub fn take(&mut self, key: K, now: T) -> bool {
        self.take_or_wait(key, now).is_ok()
    }

    /// Takes one credit or reports how long the caller would wait for one. A refused attempt does
    /// not refresh the entry, so a sender that keeps being refused stays old and is evicted first.
    pub fn take_or_wait(&mut self, key: K, now: T) -> Result<(), Duration> {
        let entry = self.entry(key, now);
        if entry.0.take(now) {
            entry.1 = now;
            Ok(())
        } else {
            Err(entry.0.wait())
        }
    }

    /// Drop `key`'s bucket, answering whether one existed.
    #[must_use]
    pub(crate) fn remove(&mut self, key: K) -> bool {
        self.buckets.remove(&key).is_some()
    }
}

/// A global bucket paired with a bounded per-key table: one coarse limit with a per-key share.
/// Both are checked before either is spent, so a refusal never consumes the other's allowance.
#[derive(Debug)]
pub struct Rate<K, T: Time = Instant> {
    global: Bucket<T>,
    keys: Bounded<K, T>,
}

impl<K: Ord + Copy, T: Time> Rate<K, T> {
    #[must_use]
    pub fn new(
        global_burst: u32,
        global_per_second: u32,
        keys_capacity: usize,
        key_burst: u32,
        key_per_second: u32,
        now: T,
    ) -> Self {
        Self {
            global: Bucket::new(global_burst, global_per_second, now),
            keys: Bounded::new(keys_capacity, key_burst, key_per_second),
        }
    }

    pub(crate) fn ready(&mut self, key: K, now: T) -> bool {
        self.global.refill(now);
        self.global.ready() && self.keys.ready(key, now)
    }

    /// Drop `key`'s per-key bucket, answering whether one existed.
    #[must_use]
    pub(crate) fn remove(&mut self, key: K) -> bool {
        self.keys.remove(key)
    }

    pub fn admit(&mut self, key: K, now: T) -> bool {
        if !self.ready(key, now) {
            return false;
        }
        self.global.spend();
        self.keys.spend(key, now);
        true
    }
}
