//! The screen rig: a capture supply and a frames sink for the cases that need one.
//!
//! A view has a product surface at both ends — the watched machine's [`Capture`] and the
//! viewer's [`Frames`] — so a case that has to prove the gate or the clamp controls both from
//! here and reads what each was asked. [`Reel`] is the supply: it answers a script of captures.
//! [`Viewer`] is the sink: it records the frames it takes.
//!
//! Nothing here reads a wall clock: the machines are the seam's own, built by
//! [`crate::runner::Runner`] exactly as a product builds them.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use mahbot_peers::identity::Fingerprint;
use mahbot_peers::peer::{Available, Capture, Captured, Frames, Taken, Want};

/// The most a [`Viewer`] will ever record: enough for a case that watches a view for a while, and
/// a bound so a view left running cannot grow the rig's memory without limit.
const RECORDED: usize = 4096;

/// The capture supply the watched machine is built with: a script of answers.
///
/// The script is answered in order and its last answer repeats, so `[Frame, Frame, NotNow]` is
/// two frames and then a machine with nothing to show, and `[NotNow]` is one that never shows
/// anything.
pub struct Reel {
    /// What each capture answers, in order.
    script: Vec<Captured>,
    /// How many captures the layer asked for.
    captures: AtomicUsize,
}

impl Reel {
    /// A supply that answers `script` in order, the last answer repeating.
    ///
    /// # Panics
    ///
    /// When `script` is empty: a supply with no answer at all is one that never produces, which
    /// a one-answer script says more plainly.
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

    /// A supply of `count` frames of `bytes` bytes each, and then nothing to show.
    ///
    /// Every byte of frame `index` is the frame's own number, so a case can tell the frames
    /// apart and check that what the sink took is what the capture produced.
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

/// The viewer's sink: the frames it took.
pub struct Viewer {
    /// The frames this sink took, in order.
    frames: Mutex<Vec<Vec<u8>>>,
}

impl Viewer {
    /// A sink that takes everything.
    #[must_use]
    pub fn taking() -> Arc<Self> {
        Arc::new(Self {
            frames: Mutex::new(Vec::new()),
        })
    }

    /// The frames this sink took, in order.
    #[must_use]
    pub fn frames(&self) -> Vec<Vec<u8>> {
        self.frames
            .lock()
            .expect("the viewer is not poisoned")
            .clone()
    }

    /// How many frames this sink took.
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
