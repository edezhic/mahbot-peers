//! The screen rig: a capture supply and a frames sink for the cases that need one.
//!
//! A view has a product surface at both ends — the watched machine's [`Capture`] and the viewer's
//! [`Frames`] — so a case that proves the gate or the clamp controls both from here.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use mahbot_peers::identity::Fingerprint;
use mahbot_peers::peer::{Available, Capture, Captured, Frames, Taken, Want};

/// A bound so a view left running cannot grow the rig's memory without limit.
const RECORDED: usize = 4096;

/// The script is answered in order and its last answer repeats.
pub struct Reel {
    script: Vec<Captured>,
    captures: AtomicUsize,
}

impl Reel {
    #[must_use]
    pub fn scripted(script: Vec<Captured>) -> Arc<Self> {
        assert!(
            !script.is_empty(),
            "a capture supply answers something: an empty script is a rig mistake"
        );
        Arc::new(Self {
            script,
            captures: AtomicUsize::new(0),
        })
    }

    #[must_use]
    pub fn frames(count: usize, bytes: usize) -> Arc<Self> {
        let mut script: Vec<Captured> = (0..count)
            .map(|index| {
                let byte = u8::try_from(index).expect("a rig's frame count fits a byte");
                Captured::Frame(vec![byte; bytes])
            })
            .collect();
        script.push(Captured::NotNow);
        Self::scripted(script)
    }
}

impl Capture for Reel {
    fn available(&self) -> Available {
        Available::Ready
    }

    fn capture(&self, _peer: &Fingerprint, _want: Want) -> Captured {
        let index = self.captures.fetch_add(1, Ordering::SeqCst);
        self.script
            .get(index)
            .or_else(|| self.script.last())
            .cloned()
            .unwrap_or(Captured::NotNow)
    }
}

pub struct Viewer {
    frames: Mutex<Vec<Vec<u8>>>,
}

impl Viewer {
    #[must_use]
    pub fn taking() -> Arc<Self> {
        Arc::new(Self {
            frames: Mutex::new(Vec::new()),
        })
    }

    #[must_use]
    pub fn frames(&self) -> Vec<Vec<u8>> {
        self.frames
            .lock()
            .expect("the viewer is not poisoned")
            .clone()
    }

    #[must_use]
    pub fn count(&self) -> usize {
        self.frames
            .lock()
            .expect("the viewer is not poisoned")
            .len()
    }
}

impl Frames for Viewer {
    fn take(&self, _peer: &Fingerprint, frame: &[u8]) -> Taken {
        let mut frames = self.frames.lock().expect("the viewer is not poisoned");
        if frames.len() < RECORDED {
            frames.push(frame.to_vec());
        }
        Taken::Accepted
    }
}
