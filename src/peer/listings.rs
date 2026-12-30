//! The product's refusal of this machine's folder-name listing, which names no folder supply of
//! its own. It is asked per peer, after the right and the floor, and a refusal is this machine's
//! product deciding, never the floor's.

use std::sync::Arc;

use crate::identity::Fingerprint;
use crate::peer::stream;

/// Asked inline per listing request, on whatever thread is serving it and with no library lock
/// held; `false` accepts. It may be called concurrently from several threads and must synchronize
/// its own state, and must not block the runtime driving the machine (blocking on the host's own
/// worker thread is fine). A panic in an answer is caught and treated as a refusal, because an
/// untrusted supply must not be allowed to grant by failing.
pub trait Listings: Send + Sync {
    /// Refuse a request for this machine's exposed folder names from `peer`.
    fn refuses_folders(&self, _peer: &Fingerprint) -> bool {
        false
    }
}

/// Ask the optional listing supply whether it refuses `peer`; a panic is caught and refuses.
pub(crate) fn refuses(listings: Option<&Arc<dyn Listings>>, peer: &Fingerprint) -> bool {
    let Some(listings) = listings else {
        return false;
    };
    stream::caught(|| listings.refuses_folders(peer), true)
}
