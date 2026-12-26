//! The pieces every whole-file move shares: the digest a file is checked against, the chunk size,
//! the one-gibibyte ceiling, the stall and wait bounds, and the outcome a product's folder or fetch
//! sink reports.

use std::fmt;
use std::time::Duration;

use crate::hex;

/// One gibibyte, inclusive, enforced before a byte moves.
/// A larger file is refused locally, and answered `TooLarge`.
pub const MAX_FILE_BYTES: u64 = 1024 * 1024 * 1024;

/// One chunk is also the most of a file this machine holds while it moves one.
pub const FILE_CHUNK: usize = 64 * 1024;

/// A bound on *no progress*: while a product's folder or fetch sink answers [`Read::NotNow`] or
/// [`Stored::NotNow`], while a stream write stalls, and while a write or fetch waits on the
/// peer's bytes.
pub const FILE_STALL: Duration = Duration::from_secs(60);

/// A budget a write or fetch spends over every wait and never restarts: a pair that keeps coming
/// back and moving nothing exhausts it rather than parking the operation.
pub const FILE_WAIT: Duration = Duration::from_secs(600);

/// Paces every wait measured in looks, and is the longest one stream write may wait.
pub(crate) const FILE_POLL: Duration = Duration::from_secs(1);

/// A SHA-256 digest, as a product supplies it and as a folder operation carries it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest([u8; 32]);

impl Digest {
    #[must_use]
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        bytes.try_into().ok().map(Self)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        hex::write(f, &self.0)
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Read {
    /// This many bytes were written into the caller's buffer, at least one.
    Bytes(usize),
    NotNow,
    Ended,
    /// The folder or source holds no file under this name.
    Missing,
    /// The product refuses this read; the caller sees a product refusal, not a store failure.
    Refused,
    /// The crate carries the class; the product's own reason stays its own.
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Held {
    pub bytes: u64,
    /// `None` only when [`Self::bytes`] is zero; a name holding bytes must name one, or `conflict`.
    pub toward: Option<Digest>,
    /// Answered `conflict` before a byte moves: the product's folder or sink will not publish over
    /// a file it cannot vouch for — another peer's file, or what a restart cost.
    pub taken: bool,
    /// This machine's own state, answered as a retrying limit; a product sets it when it cannot
    /// take more.
    pub full: bool,
}

impl Held {
    /// Bytes held toward another digest, or bytes held toward no digest at all; the caller adds
    /// its own verdict for a name [`Self::taken`] or holding more than it offered.
    #[must_use]
    pub(crate) fn conflicts_with(&self, digest: &Digest) -> bool {
        self.toward.is_some_and(|toward| toward != *digest)
            || (self.toward.is_none() && self.bytes > 0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Stored {
    Accepted,
    /// A product that answers this stops this machine reading, which stops the sender through
    /// QUIC's flow control instead of growing memory or stalling the pair's other services.
    NotNow,
    /// The product refused this write; the far side sees a typed product refusal.
    Refused,
    /// The store could not keep the bytes; the far side sees a store failure. The product's answer
    /// carries no cause, so the library reports it as a person's to repair and not retryable.
    Failed,
}

/// A stop, a failure and a pair that went away are all [`Self::Unfinished`] to a folder or sink.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FileOutcome {
    Matched,
    Mismatched,
    Unfinished,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Settled {
    Done,
    /// A [`FileOutcome::Matched`] that could not be published is a failed move: the far side is
    /// told `store failed`, never `complete`.
    Failed,
}
