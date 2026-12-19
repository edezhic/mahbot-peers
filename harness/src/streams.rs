//! Stream fixture: a product handler that keeps the streams peers opened on it.

use std::sync::Mutex;

use mahbot_peers::peer::{Stream, StreamHandler};

#[derive(Default)]
pub struct Accepted {
    streams: Mutex<Vec<Stream>>,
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
}

impl StreamHandler for Accepted {
    fn opened(&self, stream: Stream) {
        self.streams
            .lock()
            .expect("the fixture handler is not poisoned")
            .push(stream);
    }
}
