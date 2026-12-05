//! The screen rig: a capture supply that answers on script, a sink that takes or holds, the
//! watched machine's notices, the pair a view runs between, and a third machine a case adds when
//! two peers watch one screen.
//!
//! A view has a product surface at both ends — the watched machine's [`Capture`] and the
//! viewer's [`Frames`] — so a case that has to prove the gate, the clamp or the audit entry
//! controls both from here and reads what each was asked. [`Reel`] is the supply: it answers a
//! script, records every [`Want`] the layer asked it at, and can be asked a question at each
//! capture, which is how a case shows what was written before the first frame was taken.
//!
//! Nothing here reads a wall clock: the machines are the seam's own, built by [`Runner`] exactly as
//! a product builds them, and time moves only through [`Duo::advance`] or the case's own waits.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mahbot_peers::identity::Fingerprint;
use mahbot_peers::peer::{
    Act, Authority, Available, Capability, Capture, Captured, Comparison, Frames, Label, Pair,
    PersonName, Running, Taken, Want, Watcher,
};

use crate::actions::Executions;
use crate::beacon::TestBeacon;
use crate::machine::Machine;
use crate::messages::NOW;
use crate::pairing::{self, LEFT_ASSISTANT, RIGHT_ASSISTANT};
use crate::runner::{Runner, Supplies};
use crate::sim::Sim;

/// The assistant the third machine a [`Duo::add_third`] adds declares.
const THIRD_ASSISTANT: &str = "third-assistant";

/// The name of the person whose acts this rig performs, so a case that asserts on an entry's
/// `by` has one to name.
const PERSON: &str = "egor";

/// The most a [`Reel`] will ever record: enough for a case that watches a view for a while, and
/// a bound so a view left running cannot grow the rig's memory without limit.
const RECORDED: usize = 4096;

/// The person who grants and withdraws a right in this rig.
fn person() -> Result<PersonName, String> {
    PersonName::new(PERSON).map_err(|error| error.to_string())
}

/// The capture supply the watched machine is built with: a script of answers, the ask it was
/// given at each capture, and an optional question asked at each capture.
///
/// The script is answered in order and its last answer repeats, so `[Frame, Frame, NotNow]` is
/// two frames and then a machine with nothing to show, and `[NotNow]` is one that never shows
/// anything. A capture is counted and its [`Want`] recorded whether or not the script had
/// anything left: the count is how many times the layer asked, which is what the gate's claim is
/// about.
pub struct Reel {
    /// What each capture answers, in order.
    script: Vec<Captured>,
    /// What this machine says it can do, before a request is made.
    available: Available,
    /// Every ask the layer made, in order.
    asked: Mutex<Vec<Want>>,
    /// How many captures the layer asked for.
    captures: AtomicUsize,
    /// A question asked at each capture, and its answers in order.
    probe: Mutex<Option<Arc<dyn Fn() -> bool + Send + Sync>>>,
    /// Whether the probe held, one answer per capture that had a probe.
    held: Mutex<Vec<bool>>,
    /// Where this supply panics instead of answering, as a product's own bug does.
    panics: Panics,
}

/// Where a [`Reel`] panics, as a product's own bug does.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Panics {
    /// It answers every call.
    Never,
    /// It panics in its pre-flight, so it never says whether it can capture.
    Preflight,
    /// It panics at every capture, so a view that was allowed never gets a frame.
    Capture,
}

impl Reel {
    /// A supply that answers `script` in order, the last answer repeating.
    ///
    /// # Panics
    ///
    /// When `script` is empty: a supply with no answer at all is one that never produces, which
    /// [`Reel::unavailable`] and a one-answer script both say more plainly.
    #[must_use]
    pub fn scripted(script: Vec<Captured>) -> Arc<Self> {
        assert!(
            !script.is_empty(),
            "a capture supply answers something: an empty script is a rig mistake"
        );
        Arc::new(Self {
            script,
            available: Available::Ready,
            asked: Mutex::new(Vec::new()),
            captures: AtomicUsize::new(0),
            probe: Mutex::new(None),
            held: Mutex::new(Vec::new()),
            panics: Panics::Never,
        })
    }

    /// A supply whose capture panics, as a product's own bug does.
    #[must_use]
    pub fn panicking() -> Arc<Self> {
        let mut reel = Self::scripted(vec![Captured::NotNow]);
        Arc::get_mut(&mut reel)
            .expect("the reel is not shared yet")
            .panics = Panics::Capture;
        reel
    }

    /// A supply that panics when it is asked whether it can capture, so it never answers at all.
    #[must_use]
    pub fn panicking_at_the_preflight() -> Arc<Self> {
        let mut reel = Self::scripted(vec![Captured::NotNow]);
        Arc::get_mut(&mut reel)
            .expect("the reel is not shared yet")
            .panics = Panics::Preflight;
        reel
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

    /// A machine that cannot capture now, as its own pre-flight says.
    #[must_use]
    pub fn unavailable(available: Available) -> Arc<Self> {
        let mut reel = Self::scripted(vec![Captured::NotNow]);
        Arc::get_mut(&mut reel)
            .expect("the reel is not shared yet")
            .available = available;
        reel
    }

    /// Ask `probe` at each capture, and record whether it held.
    ///
    /// This is installed on the live reel after the machine exists, because what a case asks
    /// about — the machine's own audit log — only exists once the machine does.
    pub fn probing(&self, probe: Arc<dyn Fn() -> bool + Send + Sync>) {
        *self.probe.lock().expect("the reel is not poisoned") = Some(probe);
    }

    /// Every ask the layer made, in order.
    #[must_use]
    pub fn asked(&self) -> Vec<Want> {
        self.asked.lock().expect("the reel is not poisoned").clone()
    }

    /// How many captures the layer asked for.
    #[must_use]
    pub fn captures(&self) -> usize {
        self.captures.load(Ordering::SeqCst)
    }

    /// Whether the probe held, one answer per capture that had one.
    #[must_use]
    pub fn held(&self) -> Vec<bool> {
        self.held.lock().expect("the reel is not poisoned").clone()
    }
}

impl Capture for Reel {
    fn available(&self) -> Available {
        assert!(
            self.panics != Panics::Preflight,
            "the case's capture supply was told to panic when asked whether it can capture"
        );
        self.available
    }

    fn capture(&self, _peer: &Fingerprint, want: Want) -> Captured {
        assert!(
            self.panics != Panics::Capture,
            "the case's capture supply was told to panic"
        );
        let index = self.captures.fetch_add(1, Ordering::SeqCst);
        {
            let mut asked = self.asked.lock().expect("the reel is not poisoned");
            if asked.len() < RECORDED {
                asked.push(want);
            }
        }
        let probe = self.probe.lock().expect("the reel is not poisoned").clone();
        if let Some(probe) = probe {
            let held = probe();
            let mut answers = self.held.lock().expect("the reel is not poisoned");
            if answers.len() < RECORDED {
                answers.push(held);
            }
        }
        self.script
            .get(index)
            .or_else(|| self.script.last())
            .cloned()
            .unwrap_or(Captured::NotNow)
    }
}

/// The viewer's sink: what it answers, the frames it took, and how often it was offered one.
pub struct Viewer {
    /// What each offer is answered with, in order.
    script: Vec<Taken>,
    /// Whether the script starts again after its last answer, or only that answer repeats.
    cycle: bool,
    /// Whether this sink panics instead of answering, as a product's own bug does.
    panics: bool,
    /// How many frames the layer offered this sink.
    offered: AtomicUsize,
    /// The frames this sink took, in order.
    frames: Mutex<Vec<Vec<u8>>>,
}

impl Viewer {
    /// A sink that takes everything.
    #[must_use]
    pub fn taking() -> Arc<Self> {
        Self::scripted(vec![Taken::Accepted])
    }

    /// A sink that answers `script` in order, the last answer repeating.
    ///
    /// # Panics
    ///
    /// When `script` is empty: a sink with no answer is one that takes nothing, which a
    /// one-answer script says plainly.
    #[must_use]
    pub fn scripted(script: Vec<Taken>) -> Arc<Self> {
        assert!(
            !script.is_empty(),
            "a sink answers something: an empty script is a rig mistake"
        );
        Arc::new(Self {
            script,
            cycle: false,
            panics: false,
            offered: AtomicUsize::new(0),
            frames: Mutex::new(Vec::new()),
        })
    }

    /// A sink that answers `script` and starts it again after its last answer, so a script of
    /// `NotNow`s followed by `Accepted` holds every frame for as long as the holds add up to.
    ///
    /// # Panics
    ///
    /// When `script` is empty.
    #[must_use]
    pub fn cycled(script: Vec<Taken>) -> Arc<Self> {
        assert!(
            !script.is_empty(),
            "a sink answers something: an empty script is a rig mistake"
        );
        Arc::new(Self {
            script,
            cycle: true,
            panics: false,
            offered: AtomicUsize::new(0),
            frames: Mutex::new(Vec::new()),
        })
    }

    /// A sink that panics on every offer, as a product's own bug does.
    #[must_use]
    pub fn panicking() -> Arc<Self> {
        let mut viewer = Self::scripted(vec![Taken::Accepted]);
        Arc::get_mut(&mut viewer)
            .expect("the viewer is not shared yet")
            .panics = true;
        viewer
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

    /// How many times the layer offered this sink a frame, taken or not.
    #[must_use]
    pub fn offered(&self) -> usize {
        self.offered.load(Ordering::SeqCst)
    }
}

impl Frames for Viewer {
    fn take(&self, _peer: &Fingerprint, frame: &[u8]) -> Taken {
        assert!(!self.panics, "the case's sink was told to panic");
        let index = self.offered.fetch_add(1, Ordering::SeqCst);
        let answer = if self.cycle {
            self.script[index % self.script.len()]
        } else {
            self.script
                .get(index)
                .or_else(|| self.script.last())
                .copied()
                .unwrap_or(Taken::NotNow)
        };
        if answer == Taken::Accepted {
            let mut frames = self.frames.lock().expect("the viewer is not poisoned");
            if frames.len() < RECORDED {
                frames.push(frame.to_vec());
            }
        }
        answer
    }
}

/// The watched machine's notices: the views of its screen that started and ended.
pub struct Notices {
    started: Mutex<Vec<Running>>,
    ended: Mutex<Vec<Fingerprint>>,
}

impl Notices {
    /// A machine that records what it is told.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            started: Mutex::new(Vec::new()),
            ended: Mutex::new(Vec::new()),
        })
    }

    /// Every view of this machine's screen that started, in order.
    #[must_use]
    pub fn started(&self) -> Vec<Running> {
        self.started
            .lock()
            .expect("the notices are not poisoned")
            .clone()
    }

    /// Every view that ended, in order.
    #[must_use]
    pub fn ended(&self) -> Vec<Fingerprint> {
        self.ended
            .lock()
            .expect("the notices are not poisoned")
            .clone()
    }
}

impl Watcher for Notices {
    fn started(&self, view: &Running) {
        self.started
            .lock()
            .expect("the notices are not poisoned")
            .push(*view);
    }

    fn ended(&self, peer: &Fingerprint) {
        self.ended
            .lock()
            .expect("the notices are not poisoned")
            .push(*peer);
    }
}

/// A watched machine's notices that panic on every call, as a product's own bug does.
pub struct Shouting;

impl Watcher for Shouting {
    fn started(&self, _view: &Running) {
        panic!("the case's watcher was told to panic");
    }

    fn ended(&self, _peer: &Fingerprint) {
        panic!("the case's watcher was told to panic");
    }
}

/// Two machines a person paired through the real ceremony, each with its machine runner and —
/// unless the pair was built apart — its peer runner, connected.
///
/// Each side's [`Supplies`] is the rig's own (`Supplies::default()`) with the product surfaces a
/// case varies set on it; the executor and the binding are [`Duo`]'s, filled in when each runner
/// is built.
pub struct Duo {
    sim: Sim,
    _beacon: TestBeacon,
    left: Machine,
    right: Machine,
    left_runner: Arc<Runner>,
    /// `None` only while [`Duo::restart_right`] has the old runner dropped and the new one not
    /// yet built: the machine's one socket cannot carry two endpoints.
    right_runner: Option<Arc<Runner>>,
    /// The executor both runners were built with, kept so a restarted runner has the same one.
    executions: Arc<Executions>,
}

impl Duo {
    /// Two machines a person paired, both runners live, the pair connected, with `left` and
    /// `right` as each machine's supplies.
    pub async fn start(left: Supplies, right: Supplies) -> Result<Self, String> {
        let this = Self::paired(left, right).await?;
        this.left_runner.run_peer(&this.right)?;
        this.right_runner().run_peer(&this.left)?;
        this.connected().await?;
        Ok(this)
    }

    /// The same pair with no peer runner on either side: the ceremony is the whole of it, so
    /// nothing dials and the pair a person made has no live connection.
    pub async fn start_apart(left: Supplies, right: Supplies) -> Result<Self, String> {
        Self::paired(left, right).await
    }

    /// Two machines with their runners, registered with the beacon, and the ceremony run.
    async fn paired(left: Supplies, right: Supplies) -> Result<Self, String> {
        let scaffold = pairing::scaffold()?;
        let (left_runner, right_runner) = pairing::runners(
            &scaffold,
            left,
            right,
            Some(pairing::binding(LEFT_ASSISTANT)?),
            Some(pairing::binding(RIGHT_ASSISTANT)?),
        )?;
        pairing::registered(&scaffold.sim, &left_runner, &right_runner).await?;
        pairing::ceremony(
            &scaffold.sim,
            &left_runner,
            &right_runner,
            &scaffold.right,
            |_: Comparison| true,
            |_: Comparison| true,
        )
        .await?;
        Ok(Self {
            sim: scaffold.sim,
            _beacon: scaffold.beacon,
            left: scaffold.left,
            right: scaffold.right,
            left_runner,
            right_runner: Some(right_runner),
            executions: scaffold.executions,
        })
    }

    /// Drop the right machine's runner and start it again over the same root and the supplies
    /// the pair was given, as a product restarting its process does.
    ///
    /// The runner is dropped before the new one is built: its endpoint holds the machine's one
    /// socket, and a second endpoint over that socket would be a second transport on one
    /// address. The new runner is started and its peer runner dials the left machine, so what a
    /// case reads afterwards is a machine that has fully come back — and what it finds missing
    /// is what only memory held.
    ///
    /// # Errors
    ///
    /// The seam's refusal, as text.
    pub fn restart_right(&mut self, supplies: Supplies) -> Result<(), String> {
        // The old runner is dropped before the new endpoint is built over the same socket, so
        // the field is empty for as long as that takes.
        drop(self.right_runner.take());
        let restarted = pairing::runner(
            &self.sim,
            &self._beacon,
            &self.right,
            supplies,
            Some(pairing::binding(RIGHT_ASSISTANT)?),
            &self.executions,
        )?;
        restarted.run();
        restarted.run_peer(&self.left)?;
        self.right_runner = Some(restarted);
        Ok(())
    }

    /// Wait until both sides call the pair's link up.
    pub async fn connected(&self) -> Result<(), String> {
        pairing::connected(
            &self.sim,
            &self.left_runner,
            self.right_runner(),
            &self.left,
            &self.right,
        )
        .await
    }

    /// The simulation both machines run in.
    #[must_use]
    pub fn sim(&self) -> &Sim {
        &self.sim
    }

    /// A third machine on this pair's simulation and beacon, paired with the left machine through
    /// the real ceremony and connected to it, over `supplies`.
    ///
    /// Two viewers of one screen are two pairs, so the third machine is a peer of the left one in
    /// everything a view asks: it registers with the same beacon, the ceremony runs between the two
    /// machines, and both sides' peer runners dial. The pair this [`Duo`] was built as is left as
    /// it was.
    ///
    /// # Errors
    ///
    /// The seam's refusal, as text: a machine that never registered, or a ceremony that did not
    /// pair.
    pub async fn add_third(&self, supplies: Supplies) -> Result<Third, String> {
        let machine = self.sim.machine().map_err(|error| error.to_string())?;
        let third = pairing::runner(
            &self.sim,
            &self._beacon,
            &machine,
            supplies,
            Some(pairing::binding(THIRD_ASSISTANT)?),
            &self.executions,
        )?;
        third.run();
        pairing::registered(&self.sim, &self.left_runner, &third).await?;
        pairing::ceremony(
            &self.sim,
            &self.left_runner,
            &third,
            &machine,
            |_: Comparison| true,
            |_: Comparison| true,
        )
        .await?;
        self.left_runner.run_peer(&machine)?;
        third.run_peer(&self.left)?;
        pairing::connected(&self.sim, &self.left_runner, &third, &self.left, &machine).await?;
        Ok(Third {
            machine,
            runner: third,
        })
    }

    /// The machine a case calls the left one.
    #[must_use]
    pub fn left(&self) -> &Machine {
        &self.left
    }

    /// The machine a case calls the right one.
    #[must_use]
    pub fn right(&self) -> &Machine {
        &self.right
    }

    /// The left machine's runner, whose handle a case starts a view through.
    #[must_use]
    pub fn left_runner(&self) -> &Arc<Runner> {
        &self.left_runner
    }

    /// The right machine's runner.
    #[must_use]
    pub fn right_runner(&self) -> &Arc<Runner> {
        self.right_runner
            .as_ref()
            .expect("the right runner is live outside a restart")
    }

    /// The executor both runners were built with, so a case can say what an action answers.
    #[must_use]
    pub fn executions(&self) -> &Arc<Executions> {
        &self.executions
    }

    /// A person on `on` grants `to` the right to see its screen, for `term` or with none.
    ///
    /// # Errors
    ///
    /// The rights layer's refusal, as text: a pair this machine has no record of.
    pub fn grant_screen(
        &self,
        on: &Machine,
        to: &Machine,
        term: Option<Duration>,
    ) -> Result<(), String> {
        let pair = self.pair(on, to)?;
        on.rights()?
            .grant(
                &pair,
                Capability::SEE_SCREEN,
                Authority::Person(person()?),
                term,
                NOW,
            )
            .map_err(|error| error.to_string())?;
        Ok(())
    }

    /// The same person takes the right back.
    ///
    /// # Errors
    ///
    /// The rights layer's refusal, as text: a pair with no such right on file.
    pub fn withdraw_screen(&self, on: &Machine, to: &Machine) -> Result<(), String> {
        let pair = self.pair(on, to)?;
        on.rights()?
            .withdraw(&pair, Capability::SEE_SCREEN, person()?, NOW)
            .map_err(|error| error.to_string())?;
        Ok(())
    }

    /// Everything `on`'s audit log holds, as the acts it recorded, in order.
    ///
    /// # Errors
    ///
    /// The log's own refusal, as text.
    pub fn entries(&self, on: &Machine) -> Result<Vec<Act>, String> {
        Ok(on
            .audit()?
            .entries()
            .map_err(|error| error.to_string())?
            .into_iter()
            .map(|entry| entry.act)
            .collect())
    }

    /// Move the simulation's clock forward by `by`, as crossing a long bound does.
    pub async fn advance(&self, by: Duration) {
        self.sim.clock().advance(by).await;
    }

    /// The pair `on`'s rights are for: `to` as the peer, and the assistant `on` is bound to.
    ///
    /// # Errors
    ///
    /// When `on` is neither machine of this pair.
    pub fn pair(&self, on: &Machine, to: &Machine) -> Result<Pair, String> {
        let assistant = if on.fingerprint() == self.left.fingerprint() {
            LEFT_ASSISTANT
        } else if on.fingerprint() == self.right.fingerprint() {
            RIGHT_ASSISTANT
        } else {
            return Err("the machine is not one of this pair's".to_owned());
        };
        Ok(Pair::new(
            to.fingerprint(),
            &Label::new(assistant).map_err(|error| error.to_string())?,
        ))
    }
}

/// A third machine on a [`Duo`]'s simulation, paired with its left machine and connected to it.
///
/// Held for the length of a case: dropping it drops the runner, and the machine it stands for goes
/// with it.
pub struct Third {
    machine: Machine,
    runner: Arc<Runner>,
}

impl Third {
    /// The machine itself, as a case names it in a grant or a start.
    #[must_use]
    pub fn machine(&self) -> &Machine {
        &self.machine
    }

    /// Its runner, whose handle a case starts a view through.
    #[must_use]
    pub fn runner(&self) -> &Arc<Runner> {
        &self.runner
    }
}
