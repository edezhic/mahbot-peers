//! The screen rig: a capture supply and a frames sink for the cases that need one.
//!
//! A view has a product surface at both ends — the watched machine's [`Capture`] and the viewer's
//! [`Frames`] — so a case that proves the gate or the clamp controls both from here.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use mahbot_peers::identity::Fingerprint;
use mahbot_peers::peer::{
    Available, Capture, Captured, Frames, Running, Taken, ViewId, Want, Watcher,
};

/// A bound so a view left running cannot grow the rig's memory without limit.
const RECORDED: usize = 4096;

/// The script is answered in order and its last answer repeats.
pub struct Reel {
    script: Vec<Captured>,
    captures: AtomicUsize,
    views: Mutex<Vec<ViewId>>,
    refusals: Mutex<Vec<(Fingerprint, ViewId)>>,
    refuse_peer: Mutex<Option<Fingerprint>>,
    panic_refuses: AtomicBool,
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
            views: Mutex::new(Vec::new()),
            refusals: Mutex::new(Vec::new()),
            refuse_peer: Mutex::new(None),
            panic_refuses: AtomicBool::new(false),
        })
    }

    #[must_use]
    pub fn refusing(peer: Fingerprint) -> Arc<Self> {
        let reel = Self::scripted(vec![Captured::NotNow]);
        *reel.refuse_peer.lock().expect("the reel is not poisoned") = Some(peer);
        reel
    }

    pub fn allow(&self) {
        *self.refuse_peer.lock().expect("the reel is not poisoned") = None;
    }

    pub fn panic_refuses(&self, panic: bool) {
        self.panic_refuses.store(panic, Ordering::SeqCst);
    }

    #[must_use]
    pub fn refusals(&self) -> Vec<(Fingerprint, ViewId)> {
        self.refusals
            .lock()
            .expect("the reel is not poisoned")
            .clone()
    }

    #[must_use]
    pub fn views(&self) -> Vec<ViewId> {
        self.views.lock().expect("the reel is not poisoned").clone()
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

    fn refuses(&self, peer: &Fingerprint, view: ViewId) -> bool {
        if self.panic_refuses.load(Ordering::SeqCst) {
            panic!("the capture supply was told to panic in refuses");
        }
        self.refusals
            .lock()
            .expect("the reel is not poisoned")
            .push((*peer, view));
        *self.refuse_peer.lock().expect("the reel is not poisoned") == Some(*peer)
    }

    fn capture(&self, _peer: &Fingerprint, view: ViewId, _want: Want) -> Captured {
        {
            let mut views = self.views.lock().expect("the reel is not poisoned");
            if views.len() < RECORDED && !views.contains(&view) {
                views.push(view);
            }
        }
        let index = self.captures.fetch_add(1, Ordering::SeqCst);
        self.script
            .get(index)
            .or_else(|| self.script.last())
            .cloned()
            .unwrap_or(Captured::NotNow)
    }
}

pub struct Viewer {
    frames: Mutex<Vec<(ViewId, Vec<u8>)>>,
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
            .iter()
            .map(|(_, frame)| frame.clone())
            .collect()
    }

    #[must_use]
    pub fn views(&self) -> Vec<ViewId> {
        let mut views: Vec<ViewId> = self
            .frames
            .lock()
            .expect("the viewer is not poisoned")
            .iter()
            .map(|(view, _)| *view)
            .collect();
        views.sort_unstable();
        views.dedup();
        views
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
    fn take(&self, _peer: &Fingerprint, view: ViewId, frame: &[u8]) -> Taken {
        let mut frames = self.frames.lock().expect("the viewer is not poisoned");
        if frames.len() < RECORDED {
            frames.push((view, frame.to_vec()));
        }
        Taken::Accepted
    }
}

#[derive(Default)]
pub struct WatchLog {
    started: Mutex<Vec<Running>>,
    ended: Mutex<Vec<(Fingerprint, ViewId)>>,
}

impl WatchLog {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    #[must_use]
    pub fn started(&self) -> Vec<Running> {
        self.started
            .lock()
            .expect("the watch log is not poisoned")
            .clone()
    }

    #[must_use]
    pub fn ended(&self) -> Vec<(Fingerprint, ViewId)> {
        self.ended
            .lock()
            .expect("the watch log is not poisoned")
            .clone()
    }
}

impl Watcher for WatchLog {
    fn started(&self, view: &Running) {
        self.started
            .lock()
            .expect("the watch log is not poisoned")
            .push(*view);
    }

    fn ended(&self, peer: &Fingerprint, view: ViewId) {
        self.ended
            .lock()
            .expect("the watch log is not poisoned")
            .push((*peer, view));
    }
}
