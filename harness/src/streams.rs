//! Stream fixture: a product handler that keeps the streams peers opened on it.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use mahbot_peers::identity::Fingerprint;
use mahbot_peers::peer::{Capability, Stream, StreamHandler};

#[derive(Default)]
pub struct Accepted {
    streams: Mutex<Vec<Stream>>,
    seen: Mutex<Vec<(Fingerprint, Capability)>>,
    refuse_peer: Mutex<Option<Fingerprint>>,
    panic_refuses: AtomicBool,
}

impl Accepted {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn take(&self) -> Option<Stream> {
        self.streams
            .lock()
            .expect("the fixture handler is not poisoned")
            .pop()
    }

    pub fn count(&self) -> usize {
        self.streams
            .lock()
            .expect("the fixture handler is not poisoned")
            .len()
    }

    pub fn refuse(&self, peer: Fingerprint) {
        *self
            .refuse_peer
            .lock()
            .expect("the fixture handler is not poisoned") = Some(peer);
    }

    pub fn accept(&self) {
        *self
            .refuse_peer
            .lock()
            .expect("the fixture handler is not poisoned") = None;
    }

    pub fn panic_refuses(&self, panic: bool) {
        self.panic_refuses.store(panic, Ordering::SeqCst);
    }

    pub fn seen(&self) -> Vec<(Fingerprint, Capability)> {
        self.seen
            .lock()
            .expect("the fixture handler is not poisoned")
            .clone()
    }
}

impl StreamHandler for Accepted {
    fn refuses(&self, peer: &Fingerprint, capability: Capability) -> bool {
        if self.panic_refuses.load(Ordering::SeqCst) {
            panic!("the fixture handler was told to panic in refuses");
        }
        self.seen
            .lock()
            .expect("the fixture handler is not poisoned")
            .push((*peer, capability));
        *self
            .refuse_peer
            .lock()
            .expect("the fixture handler is not poisoned")
            == Some(*peer)
    }

    fn opened(&self, stream: Stream) {
        self.streams
            .lock()
            .expect("the fixture handler is not poisoned")
            .push(stream);
    }
}
