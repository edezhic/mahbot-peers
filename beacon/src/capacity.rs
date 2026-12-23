//! What the beacon may hold: a quarter of the machine's memory, in connections, from a figure the
//! host supplies — the library reads no machine of its own. Every charge behind the count is what
//! the transport really holds. The fixed ceiling survives: the smaller figure wins.

use mahbot_peers::internals::beacon::CONNECTION_WINDOW;

pub const MAX_CONNECTIONS: usize = 1024;

/// The rest of the machine's memory is the operating system's and whatever else runs on the host.
pub const SHARE: u64 = 4;

pub const TUNNEL_COPY_BYTES: u64 = 16 * 1024;

/// One connection's two windows plus one copy buffer: a carried tunnel allocates two copy buffers,
/// one each way, and is charged to its two connections, so at most half as many carried tunnels as
/// connections.
pub const CONNECTION_CHARGE: u64 = 2 * CONNECTION_WINDOW + TUNNEL_COPY_BYTES;

#[must_use]
pub const fn share_of(memory: u64) -> u64 {
    memory / SHARE
}

#[derive(Clone, Copy, Debug)]
pub struct Capacity {
    connections: usize,
}

impl Capacity {
    /// `None` when the share cannot hold one connection: a beacon that could serve nobody does not
    /// start.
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

    /// An explicit limit means what it says, zero included, and the derived figure caps it.
    #[must_use]
    pub fn capped(self, connections: usize) -> Self {
        Self {
            connections: self.connections.min(connections),
        }
    }

    #[must_use]
    pub fn connections(self) -> usize {
        self.connections
    }
}
