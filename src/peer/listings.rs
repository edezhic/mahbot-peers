//! The product's refusal of the two listings that name no folder or tool supply of their own: a
//! tool catalogue listing and this machine's folder-name listing. Both are asked per peer, after
//! the right and the floor, and a refusal is this machine's product deciding, never the floor's.

use std::sync::Arc;

use crate::identity::Fingerprint;
use crate::peer::stream;

/// Asked once per listing request; `false` accepts. A panic in an answer is caught and treated as
/// a refusal, because an untrusted supply must not be allowed to grant by failing.
pub trait Listings: Send + Sync {
    /// Refuse a request for this machine's tool catalogue from `peer`.
    fn refuses_tools(&self, _peer: &Fingerprint) -> bool {
        false
    }

    /// Refuse a request for this machine's exposed folder names from `peer`.
    fn refuses_folders(&self, _peer: &Fingerprint) -> bool {
        false
    }
}

/// Ask one optional listing supply; a panic is caught and refuses.
pub(crate) fn refuses(
    listings: Option<&Arc<dyn Listings>>,
    ask: impl FnOnce(&dyn Listings) -> bool,
) -> bool {
    let Some(listings) = listings else {
        return false;
    };
    stream::caught(|| ask(listings.as_ref()), true)
}
