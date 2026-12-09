//! What the beacon may hold: a quarter of the machine's memory, in connections.
//!
//! The figure is the host's, not the library's: the beacon reads no machine of its own, so the
//! program that runs it hands the total memory here the way it hands the endpoint and the runtime.
//! What comes out is a count of connections, and every charge behind it is what the transport
//! really holds — one window in each direction per connection, and the buffer each direction is
//! copied through ([`TUNNEL_COPY_BYTES`]) — so the books and the transport agree rather than the
//! books being a second story about it.
//!
//! The fixed ceiling survives as a ceiling: a machine with enough memory still serves
//! [`MAX_CONNECTIONS`], and the smaller of the two figures wins. A share too small for one
//! connection is no capacity at all: the program that hosts the beacon refuses to start rather
//! than serve nobody.

use mahbot_peers::internals::beacon::CONNECTION_WINDOW;

/// The most connections the beacon serves at once, handshakes in flight included, however much
/// memory the machine has. The beacon is the only internet-facing piece of the design, so what it
/// keeps is capped rather than left to whatever arrives; a machine with less memory serves fewer,
/// and one with enough serves this many.
pub const MAX_CONNECTIONS: usize = 1024;

/// The share of the machine's memory the beacon keeps itself inside: one part in this. The rest
/// is the operating system's and whatever else runs on the host.
pub const SHARE: u64 = 4;

/// What one carried tunnel adds beyond the two connections it holds: the buffer each direction is
/// copied through. The server allocates exactly this per direction.
pub const TUNNEL_COPY_BYTES: u64 = 16 * 1024;

/// What one connection is charged to derive the served count: one window in each direction — the
/// receive window it advertises and the send window its server bounds itself to — plus one
/// direction's copy buffer. A carried tunnel holds two connections and one copy buffer each way, so
/// at most half as many carried tunnels as connections fit — the worst case, where every connection
/// is a half of a carried tunnel, is exactly this per connection.
pub const CONNECTION_CHARGE: u64 = 2 * CONNECTION_WINDOW + TUNNEL_COPY_BYTES;

/// The share of `memory` the beacon keeps itself inside: one part in [`SHARE`] of the machine's
/// total.
#[must_use]
pub const fn share_of(memory: u64) -> u64 {
    memory / SHARE
}

/// What a beacon on a machine with `memory` bytes of memory can serve.
#[derive(Clone, Copy, Debug)]
pub struct Capacity {
    connections: usize,
}

impl Capacity {
    /// The capacity of a beacon on a machine with `memory` bytes: [`share_of`] it, at
    /// [`CONNECTION_CHARGE`] per connection, never more than [`MAX_CONNECTIONS`] and never fewer
    /// than one when the share holds one connection's charge.
    ///
    /// [`CONNECTION_CHARGE`] is the unit both the floor and the count use, so a share that holds
    /// one connection is one that pays for it. `None` when the share cannot: a beacon that could
    /// serve nobody does not start, and the program that hosts it says which figure it found and
    /// which one it needs.
    #[must_use]
    pub fn of(memory: u64) -> Option<Self> {
        let share = share_of(memory);
        if share < CONNECTION_CHARGE {
            return None;
        }
        let fit = usize::try_from(share / CONNECTION_CHARGE).unwrap_or(usize::MAX);
        Some(Self {
            connections: fit.min(MAX_CONNECTIONS),
        })
    }

    /// The same capacity with at most `connections` served: an explicit limit means what it says,
    /// zero included, and the derived figure caps it rather than replacing it.
    #[must_use]
    pub fn capped(self, connections: usize) -> Self {
        Self {
            connections: self.connections.min(connections),
        }
    }

    /// How many connections it serves at once.
    #[must_use]
    pub fn connections(self) -> usize {
        self.connections
    }
}
