//! Screen cases: a viewer asks for a peer's screen, the watched machine clamps and captures, and
//! whole frames travel until one side ends the view.
//!
//! Every case builds the pair through the real ceremony with [`Duo`], grants the right the way a
//! person does, and then asks the way a product asks — `Machine::view` on the viewer, `Views` on
//! the watched machine — so what a case proves is what a product can rely on. The capture supply
//! is [`Reel`] and the sink is [`Viewer`]: between them a case controls what the picture is and
//! when it is taken, which is what makes the gate, the clamp and the record checkable.
//!
//! The cases are grouped by what they prove: the picture, the record, the refusals a start answers,
//! the start limits, the outcomes a view ends with, a person's stop, the watched side's surface,
//! two viewers of one screen, what a view never costs the pair, and the states only a restart or a
//! hand-built peer can arrange.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use mahbot_peers::internals::peer::TRUST_POLL;
use mahbot_peers::internals::peer::audit::MAX_FILE_BYTES;
use mahbot_peers::peer::{
    Account, Act, ActionAnswer, ActionId, ActionKind, Authority, Available, Binding, Capability,
    Capture, Captured, Deliveries, Direction, Frames, Instance, Label, MAX_FRAME_BYTES,
    MAX_INTERVAL, MAX_SCREEN_STARTS, MIN_INTERVAL, MIN_THROTTLE_WAIT, NoFloor, Pair, Refusal,
    SCREEN_SILENCE, SCREEN_STALL, SCREEN_START_BUDGET, SCREEN_START_WINDOW, Sink, Source, Standing,
    Step, Taken, TransferName, TransferState, View, ViewOutcome, ViewRefusal, ViewState, Views,
    Want, Watcher,
};
use quinn::{Connection, RecvStream, SendStream, VarInt};

use crate::actions::Executions;
use crate::beacon::TestBeacon;
use crate::clock::block_on;
use crate::machine::Machine;
use crate::messages::{Collected, NOW, SimMoment};
use crate::pairing::{self, RIGHT_ASSISTANT};
use crate::root::files;
use crate::runner::{Runner, Supplies};
use crate::screen::{Duo, Notices, Reel, Shouting, Viewer};
use crate::sim::{Sim, within};
use crate::transfers::{Generated, Store};

use super::connection::Managed;
use super::rights::{
    AUDIT_HEADER, LEAST_PART, SMALL_LOG_BYTES, empty_log, fill_log, person, small_log,
};
use super::support::{binding, field, io_error, wait_live};

/// How long a case waits for the fact it expects, in virtual time: a view's own pace is seconds,
/// and a bound a case has to cross is crossed with [`Duo::advance`] rather than by waiting here.
const BUDGET: Duration = Duration::from_secs(60);

/// The starts one peer may spend in one window, as a count.
const STARTS: usize = MAX_SCREEN_STARTS as usize;

/// The ask most cases make: a small frame at the fastest pace a view may run at.
const ASK: Want = Want {
    bytes: 1024,
    every: MIN_INTERVAL,
};

/// Wait until `done` holds, driving the clock, and fail naming the fact that never happened.
async fn until(sim: &Sim, what: &str, mut done: impl FnMut() -> bool) -> Result<(), String> {
    within(sim, BUDGET, async {
        loop {
            if done() {
                return Ok::<(), String>(());
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .map_err(|spent| format!("{what}: {spent}"))?
}

/// Start a view of the right machine's screen from the left, driving the clock, and answer what
/// the start was answered with.
///
/// Every start is driven: a view that waits for its answer parks on the simulated clock's timers,
/// and a case that awaited it bare would park with it.
async fn start_view(duo: &Duo, want: Want) -> Result<Result<View, ViewRefusal>, String> {
    within(
        duo.sim(),
        BUDGET,
        duo.left_runner()
            .machine
            .view(&duo.right().fingerprint(), want),
    )
    .await
    .map_err(|spent| format!("the start was not answered: {spent}"))
}

/// Every act the screen layer wrote, which is what a refusal must leave none of.
fn screen_acts(acts: &[Act]) -> Vec<Act> {
    acts.iter()
        .filter(|act| matches!(act, Act::ScreenAllowed { .. } | Act::ScreenStopped { .. }))
        .cloned()
        .collect()
}

/// Acts as one line a failure can quote.
fn described(acts: &[Act]) -> String {
    acts.iter()
        .map(|act| format!("{act:?}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// A screen that always has a frame.
///
/// A view is a live picture, so the cases here are built over a supply that always has one: a
/// supply that went quiet would end the view at `SCREEN_STALL` for a reason the case did not ask
/// about.
fn showing() -> Arc<Reel> {
    Reel::scripted(vec![Captured::Frame(vec![7u8; 8])])
}

/// A supply that shows one frame and then answers `answer` at every capture after it: the state a
/// case needs to show what one capture answer does to a view that is already running.
fn after_one_frame(answer: Captured) -> Arc<Reel> {
    Reel::scripted(vec![Captured::Frame(vec![1u8; 8]), answer])
}

/// The one machine a case watches with: the sink its frames land in.
fn watching(viewer: &Arc<Viewer>) -> Supplies {
    Supplies {
        frames: Some(Arc::clone(viewer) as Arc<dyn Frames + Send + Sync>),
        ..Supplies::default()
    }
}

/// The one machine a case watches: its capture supply, and who it tells.
fn serving(reel: &Arc<Reel>, notices: Option<&Arc<Notices>>) -> Supplies {
    Supplies {
        capture: Some(Arc::clone(reel) as Arc<dyn Capture + Send + Sync>),
        watcher: notices.map(|notices| Arc::clone(notices) as Arc<dyn Watcher + Send + Sync>),
        ..Supplies::default()
    }
}

// ---------------------------------------------------------------------------
// The picture
// ---------------------------------------------------------------------------

/// A view carries whole frames, in the order the watched machine captured them, and both ends
/// count them: the sink takes the three frames the supply produced, and the watched machine's own
/// surface says a `Watched` view runs at the size and pace it applied.
pub(crate) fn a_view_shows_whole_frames() -> Result<(), String> {
    block_on(async {
        let first = b"the first whole frame".to_vec();
        let second = b"the second whole frame".to_vec();
        let third = b"the third whole frame".to_vec();
        let reel = Reel::scripted(vec![
            Captured::Frame(first.clone()),
            Captured::Frame(second.clone()),
            Captured::Frame(third.clone()),
            Captured::NotNow,
        ]);
        let viewer = Viewer::taking();
        let notices = Notices::new();
        let duo = Duo::start(watching(&viewer), serving(&reel, Some(&notices))).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let view = start_view(&duo, ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        if view.applied() != ASK {
            return Err(format!(
                "the watched machine applied {:?}, not the ask",
                view.applied()
            ));
        }
        until(duo.sim(), "three frames never reached the sink", || {
            viewer.count() >= 3
        })
        .await?;
        if viewer.frames() != vec![first, second, third] {
            return Err(format!(
                "the sink took {} frames that are not the three the supply produced",
                viewer.frames().len()
            ));
        }
        until(
            duo.sim(),
            "the watched machine never counted its three frames",
            || {
                duo.right_runner()
                    .machine
                    .views()
                    .running()
                    .first()
                    .is_some_and(|running| running.frames == 3)
            },
        )
        .await?;
        let running = duo.right_runner().machine.views().running();
        let [watched] = &running[..] else {
            return Err(format!(
                "the watched machine runs {} views, not one",
                running.len()
            ));
        };
        if watched.peer != duo.left().fingerprint() || watched.direction != Direction::Watched {
            return Err(format!(
                "the view is named {:?} {:?}, not the viewer's watched view",
                watched.peer, watched.direction
            ));
        }
        if watched.want != ASK {
            return Err(format!(
                "the running view says it applies {:?}",
                watched.want
            ));
        }
        if view.state() != (ViewState::Running { frames: 3 }) {
            return Err(format!("the viewer's handle says {:?}", view.state()));
        }
        let started = notices.started();
        if started.len() != 1 {
            return Err(format!(
                "the watched person was told of {} views",
                started.len()
            ));
        }
        if started[0].frames != 0
            || started[0].want != ASK
            || started[0].peer != duo.left().fingerprint()
        {
            return Err(format!("the start was announced as {:?}", started[0]));
        }
        Ok(())
    })
}

/// The two sizes a frame may be at the edge of the clamp: exactly the size the view applied, and
/// empty. Both are whole frames this build takes, so both reach the sink and both are counted — an
/// exact fit is not a frame over the clamp, and an empty body is not a frame that never arrived.
pub(crate) fn frames_at_the_edges_of_the_clamp_are_taken() -> Result<(), String> {
    block_on(async {
        let exact = vec![3u8; ASK.bytes];
        let reel = Reel::scripted(vec![
            Captured::Frame(exact),
            Captured::Frame(Vec::new()),
            Captured::NotNow,
        ]);
        let viewer = Viewer::taking();
        let duo = Duo::start(watching(&viewer), serving(&reel, None)).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let view = start_view(&duo, ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        until(
            duo.sim(),
            "the two edge frames never reached the sink",
            || viewer.count() >= 2,
        )
        .await?;
        let frames = viewer.frames();
        if frames.first().map(Vec::len) != Some(ASK.bytes) {
            return Err(format!(
                "a frame of exactly the size the view applied arrived as {} bytes",
                frames.first().map_or(0, Vec::len)
            ));
        }
        if frames.get(1).map(Vec::len) != Some(0) {
            return Err(format!(
                "a frame with an empty body arrived as {} bytes",
                frames.get(1).map_or(0, Vec::len)
            ));
        }
        let counted = ViewState::Running { frames: 2 };
        if view.state() != counted {
            return Err(format!(
                "the viewer's handle says {:?} after two whole frames, not {counted:?}",
                view.state()
            ));
        }
        Ok(())
    })
}

/// The ask is lowered to the machine's own ceiling and never raised: a huge frame and a
/// millisecond arrive as [`MAX_FRAME_BYTES`] at [`MIN_INTERVAL`], an hour as [`MAX_INTERVAL`], and
/// what the watched machine applies is what it asks its own capture supply for.
pub(crate) fn the_watched_machine_clamps_the_ask() -> Result<(), String> {
    block_on(async {
        let reel = showing();
        let viewer = Viewer::taking();
        let duo = Duo::start(watching(&viewer), serving(&reel, None)).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let huge = Want {
            bytes: MAX_FRAME_BYTES * 4,
            every: Duration::from_millis(1),
        };
        let clamped = Want {
            bytes: MAX_FRAME_BYTES,
            every: MIN_INTERVAL,
        };
        let view = start_view(&duo, huge)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        if view.applied() != clamped {
            return Err(format!(
                "a huge ask was applied as {:?}, not the machine's ceiling",
                view.applied()
            ));
        }
        until(
            duo.sim(),
            "the watched machine never asked for a frame",
            || reel.captures() >= 1,
        )
        .await?;
        if reel.asked().first() != Some(&clamped) {
            return Err(format!(
                "the supply was asked for {:?}, and the view says it applied {:?}",
                reel.asked().first(),
                view.applied()
            ));
        }
        view.stop();
        until(duo.sim(), "the first view never ended", || {
            duo.left_runner().machine.views().running().is_empty()
                && duo.right_runner().machine.views().running().is_empty()
        })
        .await?;
        let before = reel.captures();
        let slow = Want {
            bytes: 1,
            every: Duration::from_secs(3600),
        };
        let clamped = Want {
            bytes: 1,
            every: MAX_INTERVAL,
        };
        let view = start_view(&duo, slow)
            .await?
            .map_err(|refusal| format!("the slow view was refused: {refusal}"))?;
        if view.applied() != clamped {
            return Err(format!(
                "an hourly ask was applied as {:?}, not the slowest pace",
                view.applied()
            ));
        }
        until(
            duo.sim(),
            "the watched machine never asked for the second view's frame",
            || reel.captures() > before,
        )
        .await?;
        if reel.asked().last() != Some(&clamped) {
            return Err(format!(
                "the supply was asked for {:?}, and the slow view says it applied {:?}",
                reel.asked().last(),
                view.applied()
            ));
        }
        Ok(())
    })
}

/// One frame is in flight until the sink takes it: a sink that answers `NotNow` thirty times is
/// offered the same frame thirty times, the watched machine captures nothing more meanwhile, and
/// its acceptance is what lets the next capture happen.
pub(crate) fn a_frame_is_in_flight_until_the_sink_takes_it() -> Result<(), String> {
    block_on(async {
        let reel = Reel::frames(4, 32);
        let mut script = vec![Taken::NotNow; 30];
        script.push(Taken::Accepted);
        let viewer = Viewer::scripted(script);
        let duo = Duo::start(watching(&viewer), serving(&reel, None)).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let view = start_view(&duo, ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        until(
            duo.sim(),
            "the watched machine never captured a frame",
            || reel.captures() >= 1,
        )
        .await?;
        until(
            duo.sim(),
            "the sink was never offered the frame thirty times",
            || viewer.offered() >= 30,
        )
        .await?;
        if reel.captures() != 1 {
            return Err(format!(
                "the watched machine captured {} frames while one was still in flight",
                reel.captures()
            ));
        }
        if viewer.count() != 0 {
            return Err(format!(
                "a sink that took nothing took {} frames",
                viewer.count()
            ));
        }
        if view.state() != (ViewState::Running { frames: 0 }) {
            return Err(format!(
                "the viewer's handle counted a frame nobody took: {:?}",
                view.state()
            ));
        }
        until(
            duo.sim(),
            "the sink's acceptance never let the watched machine capture again",
            || reel.captures() >= 2,
        )
        .await?;
        until(
            duo.sim(),
            "the frame the sink took never reached the view's count",
            || viewer.count() >= 1,
        )
        .await?;
        if viewer.frames()[0] != vec![0u8; 32] {
            return Err("the frame the sink took is not the frame the supply produced".to_owned());
        }
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// The record
// ---------------------------------------------------------------------------

/// A view writes nothing under either root but the watched machine's audit log: every other file
/// is byte for byte what it was, no file appears, and the log that grew is the one holding the
/// allowed view and the person's stop.
pub(crate) fn a_view_writes_nothing_under_the_root() -> Result<(), String> {
    block_on(async {
        let reel = Reel::frames(3, 8);
        let viewer = Viewer::taking();
        let duo = Duo::start(watching(&viewer), serving(&reel, None)).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        // The pair's own bookkeeping lands on the connection, so the roots are read once it has:
        // a record rewritten by the claim is the connection's, not a view's.
        duo.advance(Duration::from_secs(10)).await;
        let before_left = files(duo.left())?;
        let before_right = files(duo.right())?;
        let view = start_view(&duo, ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        until(duo.sim(), "three frames never reached the sink", || {
            viewer.count() >= 3
        })
        .await?;
        let stopped = duo
            .right_runner()
            .machine
            .views()
            .stop(&duo.left().fingerprint(), person("egor")?);
        if !stopped {
            return Err("the watched machine had no view for its person to stop".to_owned());
        }
        until(duo.sim(), "the stopped view never ended", || {
            view.state().is_over()
                && duo.left_runner().machine.views().running().is_empty()
                && duo.right_runner().machine.views().running().is_empty()
        })
        .await?;
        let after_left = files(duo.left())?;
        let after_right = files(duo.right())?;
        let watched_log = duo.right().root.audit_name().map_err(io_error)?;
        let viewer_log = duo.left().root.audit_name().map_err(io_error)?;
        for (side, log, before, after) in [
            ("viewer", &viewer_log, &before_left, &after_left),
            ("watched", &watched_log, &before_right, &after_right),
        ] {
            let names = |tree: &BTreeMap<String, Vec<u8>>| tree.keys().cloned().collect::<Vec<_>>();
            if names(before) != names(after) {
                return Err(format!(
                    "a view changed what the {side}'s root holds: {:?} became {:?}",
                    names(before),
                    names(after)
                ));
            }
            for (name, bytes) in before {
                // The log is the one file a view may grow, and each side's own is named here: a
                // view writes the act on the machine that served it and nothing on the viewer's.
                if name == log {
                    continue;
                }
                if after.get(name) != Some(bytes) {
                    return Err(format!("a view wrote the {side}'s `{name}`"));
                }
            }
        }
        let grew = |tree: &BTreeMap<String, Vec<u8>>, log: &str| tree.get(log).map_or(0, Vec::len);
        if grew(&after_right, &watched_log) <= grew(&before_right, &watched_log) {
            return Err("the watched machine's log did not record the view".to_owned());
        }
        if grew(&after_left, &viewer_log) != grew(&before_left, &viewer_log) {
            return Err(format!(
                "the viewer's own `{viewer_log}` grew from {} to {} bytes for a view it did not \
                 serve",
                grew(&before_left, &viewer_log),
                grew(&after_left, &viewer_log)
            ));
        }
        Ok(())
    })
}

/// The allowed view is written before the first capture: the entry names the pair, the
/// capability and the clamp, there is none before the view starts, and every capture the supply
/// made saw it there.
pub(crate) fn an_allowed_view_is_recorded_before_the_first_capture() -> Result<(), String> {
    block_on(async {
        let reel = Reel::frames(2, 8);
        let viewer = Viewer::taking();
        let duo = Duo::start(watching(&viewer), serving(&reel, None)).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        if !screen_acts(&duo.entries(duo.right())?).is_empty() {
            return Err(
                "the watched machine's log holds a screen act before one was asked for".to_owned(),
            );
        }
        let audit = duo.right().audit()?;
        reel.probing(Arc::new(move || {
            audit.entries().is_ok_and(|entries| {
                entries
                    .iter()
                    .any(|entry| matches!(entry.act, Act::ScreenAllowed { .. }))
            })
        }));
        let view = start_view(&duo, ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        until(
            duo.sim(),
            "the watched machine never captured a frame",
            || reel.captures() >= 2,
        )
        .await?;
        let held = reel.held();
        if held.len() < 2 {
            return Err(format!(
                "{} captures were made, too few to show the entry came before the first",
                held.len()
            ));
        }
        if held.iter().any(|held| !held) {
            return Err(format!(
                "{} of {} captures happened before the allowed view was written",
                held.iter().filter(|held| !**held).count(),
                held.len()
            ));
        }
        let acts = duo.entries(duo.right())?;
        let allowed: Vec<&Act> = acts
            .iter()
            .filter(|act| matches!(act, Act::ScreenAllowed { .. }))
            .collect();
        let [entry] = &allowed[..] else {
            return Err(format!(
                "the log holds {} allowed views, not one: {}",
                allowed.len(),
                described(&acts)
            ));
        };
        let Act::ScreenAllowed {
            pair,
            capability,
            bytes,
            every,
            ..
        } = entry
        else {
            return Err("the one screen act is not an allowed view".to_owned());
        };
        if *capability != Capability::SEE_SCREEN {
            return Err(format!("the allowed view is recorded for `{capability}`"));
        }
        if *pair != duo.pair(duo.right(), duo.left())? {
            return Err(format!("the allowed view names the pair {pair:?}"));
        }
        if *bytes != u32::try_from(view.applied().bytes).expect("a frame's cap is bounded")
            || *every != view.applied().every
        {
            return Err(format!(
                "the allowed view records {bytes} bytes every {every:?}, not the applied {:?}",
                view.applied()
            ));
        }
        Ok(())
    })
}

/// A refusal at the right writes no screen act at all: the watched machine's log holds the rights
/// layer's own refusal and nothing the screen layer would have written, and no frame was captured.
pub(crate) fn a_refused_view_leaves_no_screen_entry() -> Result<(), String> {
    block_on(async {
        let reel = Reel::frames(2, 8);
        let viewer = Viewer::taking();
        let duo = Duo::start(watching(&viewer), serving(&reel, None)).await?;
        let refusal = start_view(&duo, ASK).await?.err();
        if refusal != Some(ViewRefusal::Refused { step: Step::Right }) {
            return Err(format!("a pair with no right was answered {refusal:?}"));
        }
        let acts = duo.entries(duo.right())?;
        if !screen_acts(&acts).is_empty() {
            return Err(format!(
                "a refused view wrote {}",
                described(&screen_acts(&acts))
            ));
        }
        if !acts.iter().any(|act| {
            matches!(
                act,
                Act::Refused {
                    refusal: Refusal::NoRight { .. },
                    ..
                }
            )
        }) {
            return Err(format!(
                "the rights layer's own refusal is not in the log: {}",
                described(&acts)
            ));
        }
        if reel.captures() != 0 {
            return Err(format!(
                "a refused view captured {} frames",
                reel.captures()
            ));
        }
        if viewer.offered() != 0 {
            return Err(format!(
                "a refused view offered its sink {} frames",
                viewer.offered()
            ));
        }
        Ok(())
    })
}

/// The pre-flight answers for the machine itself, after the right: a locked screen, no screen and
/// a platform that refuses capture are three answers of their own, and none of them leaves an
/// allowed view in the log.
pub(crate) fn a_machine_with_no_screen_leaves_no_entry() -> Result<(), String> {
    block_on(async {
        for (available, expected) in [
            (Available::Locked, ViewRefusal::Locked),
            (Available::NoScreen, ViewRefusal::NoScreen),
            (Available::NotPermitted, ViewRefusal::NotPermitted),
        ] {
            let reel = Reel::unavailable(available);
            let viewer = Viewer::taking();
            let duo = Duo::start(watching(&viewer), serving(&reel, None)).await?;
            duo.grant_screen(duo.right(), duo.left(), None)?;
            let refusal = start_view(&duo, ASK).await?.err();
            if refusal != Some(expected) {
                return Err(format!(
                    "a machine answering {available:?} was answered {refusal:?}, not {expected:?}"
                ));
            }
            let acts = duo.entries(duo.right())?;
            if !screen_acts(&acts).is_empty() {
                return Err(format!(
                    "a machine answering {available:?} recorded {}",
                    described(&screen_acts(&acts))
                ));
            }
            if reel.captures() != 0 {
                return Err(format!(
                    "a machine answering {available:?} captured {} frames",
                    reel.captures()
                ));
            }
        }
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// The refusals a start answers
// ---------------------------------------------------------------------------

/// A machine that never had a capture is refused by its own rights decision: the recorded
/// `not supplied` reaches the viewer as a refusal at the floor step, and nothing of the screen is
/// recorded.
pub(crate) fn a_machine_with_no_capture_is_refused_at_the_floor() -> Result<(), String> {
    block_on(async {
        let viewer = Viewer::taking();
        let duo = Duo::start(watching(&viewer), Supplies::default()).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let refusal = start_view(&duo, ASK).await?.err();
        if refusal != Some(ViewRefusal::Refused { step: Step::Floor }) {
            return Err(format!(
                "a machine with no capture supply was answered {refusal:?}, not a refusal at the \
                 floor"
            ));
        }
        let acts = duo.entries(duo.right())?;
        if !screen_acts(&acts).is_empty() {
            return Err(format!(
                "a machine with no capture supply recorded {}",
                described(&screen_acts(&acts))
            ));
        }
        Ok(())
    })
}

/// A pair a person made but never connected answers at once: the start returns
/// [`ViewRefusal::NotConnected`] without spending a millisecond of the simulation's time, because a
/// live picture is not a queue.
pub(crate) fn a_start_with_no_connection_fails_at_once() -> Result<(), String> {
    block_on(async {
        let reel = Reel::frames(2, 8);
        let viewer = Viewer::taking();
        let duo = Duo::start_apart(watching(&viewer), serving(&reel, None)).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let answer = within(
            duo.sim(),
            Duration::from_millis(1),
            duo.left_runner()
                .machine
                .view(&duo.right().fingerprint(), ASK),
        )
        .await
        .map_err(|spent| {
            format!("the start waited for a connection instead of answering: {spent}")
        })?;
        let refusal = answer.as_ref().err().copied();
        if refusal != Some(ViewRefusal::NotConnected) {
            return Err(format!(
                "a pair with no connection was answered {refusal:?}"
            ));
        }
        if reel.captures() != 0 {
            return Err(format!(
                "a start with no connection captured {} frames",
                reel.captures()
            ));
        }
        Ok(())
    })
}

/// A machine built with nowhere to put a frame refuses its own start before it asks anyone:
/// [`ViewRefusal::NoSink`], and the far machine never sees a request.
pub(crate) fn a_machine_with_no_sink_refuses_its_own_start() -> Result<(), String> {
    block_on(async {
        let reel = Reel::frames(2, 8);
        let duo = Duo::start(Supplies::default(), serving(&reel, None)).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let refusal = start_view(&duo, ASK).await?.err();
        if refusal != Some(ViewRefusal::NoSink) {
            return Err(format!(
                "a machine with no sink was answered {refusal:?}, not that it has nowhere to put a frame"
            ));
        }
        if reel.captures() != 0 {
            return Err(format!(
                "a machine with no sink still made the far machine capture {} frames",
                reel.captures()
            ));
        }
        let acts = duo.entries(duo.right())?;
        if !screen_acts(&acts).is_empty() {
            return Err(format!(
                "a start with no sink recorded {}",
                described(&screen_acts(&acts))
            ));
        }
        Ok(())
    })
}

/// A pair whose record the watched machine no longer holds is refused at the authenticate step,
/// on a connection that was live when the request was made — so the answer is the decision and not
/// a pair that was never connected.
pub(crate) fn an_untrusted_pair_is_refused_at_the_authenticate_step() -> Result<(), String> {
    block_on(async {
        let reel = Reel::frames(2, 8);
        let viewer = Viewer::taking();
        let duo = Duo::start(watching(&viewer), serving(&reel, None)).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        duo.right()
            .storage()
            .remove_record(&duo.left().fingerprint())
            .map_err(|error| error.to_string())?;
        // The watched machine's keeper closes a pair it no longer holds within one round of
        // `TRUST_POLL`, so the start is asked inside that window: the answer is then the
        // authenticate step's and not a connection that has already gone.
        let answer = within(
            duo.sim(),
            Duration::from_secs(2),
            duo.left_runner()
                .machine
                .view(&duo.right().fingerprint(), ASK),
        )
        .await
        .map_err(|spent| {
            format!("the start was not answered while the pair was still live: {spent}")
        })?;
        let refusal = answer.as_ref().err().copied();
        if refusal
            != Some(ViewRefusal::Refused {
                step: Step::Authenticate,
            })
        {
            return Err(format!(
                "a pair the watched machine no longer holds was answered {refusal:?}"
            ));
        }
        let acts = duo.entries(duo.right())?;
        if !screen_acts(&acts).is_empty() {
            return Err(format!(
                "an untrusted pair's request recorded {}",
                described(&screen_acts(&acts))
            ));
        }
        if reel.captures() != 0 {
            return Err(format!(
                "an untrusted pair's request captured {} frames",
                reel.captures()
            ));
        }
        Ok(())
    })
}

/// A pair that holds no such right is refused at the right step, which is the rights layer's
/// answer and not the screen layer's, and the machine never captures.
pub(crate) fn a_pair_without_the_right_is_refused_at_the_right_step() -> Result<(), String> {
    block_on(async {
        let reel = Reel::frames(2, 8);
        let viewer = Viewer::taking();
        let duo = Duo::start(watching(&viewer), serving(&reel, None)).await?;
        let refusal = start_view(&duo, ASK).await?.err();
        if refusal != Some(ViewRefusal::Refused { step: Step::Right }) {
            return Err(format!(
                "a pair with no right was answered {refusal:?}, not the right step"
            ));
        }
        if reel.captures() != 0 {
            return Err(format!(
                "a pair with no right captured {} frames",
                reel.captures()
            ));
        }
        Ok(())
    })
}

/// The host's own floor refuses the view after the right is there: the answer is the floor step,
/// nothing is captured, no allowed view is written, and the grant the person made is left live.
pub(crate) fn the_hosts_floor_refuses_a_view_after_the_right() -> Result<(), String> {
    block_on(async {
        let reel = Reel::frames(2, 8);
        let viewer = Viewer::taking();
        let floor = |_: &Pair, capability: Capability| {
            (capability == Capability::SEE_SCREEN).then(|| "not on this host".to_owned())
        };
        let watched = Supplies {
            floor: Arc::new(floor),
            ..serving(&reel, None)
        };
        let duo = Duo::start(watching(&viewer), watched).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let refusal = start_view(&duo, ASK).await?.err();
        if refusal != Some(ViewRefusal::Refused { step: Step::Floor }) {
            return Err(format!(
                "a host that refuses the screen answered {refusal:?}, not the floor step"
            ));
        }
        if reel.captures() != 0 {
            return Err(format!(
                "a host that refuses the screen captured {} frames",
                reel.captures()
            ));
        }
        let acts = duo.entries(duo.right())?;
        if !screen_acts(&acts).is_empty() {
            return Err(format!(
                "the floor's refusal recorded {}",
                described(&screen_acts(&acts))
            ));
        }
        let pair = duo.pair(duo.right(), duo.left())?;
        let rights = duo.right().rights()?;
        let live = rights
            .rights(&pair)
            .map_err(|error| error.to_string())?
            .into_iter()
            .any(|right| {
                right.capability() == Capability::SEE_SCREEN
                    && right.standing(NOW) == Standing::Live
            });
        if !live {
            return Err("the floor's refusal took the person's grant with it".to_owned());
        }
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// The start limits
// ---------------------------------------------------------------------------

/// One view per pair in this direction: while a view runs, a second start is answered
/// [`ViewRefusal::AlreadyRunning`] and the first view is left running.
pub(crate) fn a_second_start_is_answered_already_running() -> Result<(), String> {
    block_on(async {
        let reel = showing();
        let viewer = Viewer::taking();
        let duo = Duo::start(watching(&viewer), serving(&reel, None)).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let first = start_view(&duo, ASK)
            .await?
            .map_err(|refusal| format!("the first view was refused: {refusal}"))?;
        until(duo.sim(), "the first view never registered", || {
            duo.left_runner().machine.views().running().len() == 1
        })
        .await?;
        let second = start_view(&duo, ASK).await?.err();
        if second != Some(ViewRefusal::AlreadyRunning) {
            return Err(format!(
                "a second start while one ran was answered {second:?}"
            ));
        }
        if first.state().is_over() {
            return Err("the refused second start ended the first view".to_owned());
        }
        Ok(())
    })
}

/// A peer's starts are counted in one window: the six the limit allows are all answered with a
/// running view, and the seventh is refused with the delay the watched machine names, inside the
/// window it is measured in.
pub(crate) fn view_starts_are_bounded_per_peer() -> Result<(), String> {
    block_on(async {
        let reel = showing();
        let viewer = Viewer::taking();
        let duo = Duo::start(watching(&viewer), serving(&reel, None)).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        for start in 1..=STARTS {
            let view = start_view(&duo, ASK)
                .await?
                .map_err(|refusal| format!("start {start} of {STARTS} was refused: {refusal}"))?;
            view.stop();
            until(duo.sim(), "a stopped view never left the map", || {
                duo.left_runner().machine.views().running().is_empty()
                    && duo.right_runner().machine.views().running().is_empty()
            })
            .await?;
        }
        let refusal = start_view(&duo, ASK).await?.err();
        let Some(ViewRefusal::TooManyStarts { .. }) = refusal else {
            return Err(format!(
                "a start past the limit of {MAX_SCREEN_STARTS} was answered {refusal:?}"
            ));
        };
        Ok(())
    })
}

/// A too-many-starts answer a peer names is read as between [`MIN_THROTTLE_WAIT`] and one
/// [`SCREEN_START_WINDOW`]: a peer that names nothing still waits a second, and one that names a
/// month waits the window.
pub(crate) fn a_too_many_starts_delay_from_the_wire_is_bounded() -> Result<(), String> {
    block_on(async {
        for (named, want) in [(0u32, MIN_THROTTLE_WAIT), (u32::MAX, SCREEN_START_WINDOW)] {
            let bare = Bare::start(Viewer::taking(), move |connection| {
                tokio::spawn(async move {
                    answer_exchange(&connection).await;
                    let Ok((mut send, mut recv)) = connection.accept_bi().await else {
                        return;
                    };
                    read_request(&mut recv).await;
                    let answer = screen_frame(
                        b"mahbot-peer-screen-answer",
                        &[field(0x01, &[8]), field(0x04, &named.to_be_bytes())].concat(),
                    );
                    let _ = send.write_all(&answer).await;
                    std::future::pending::<()>().await;
                })
            })
            .await?;
            let refusal = bare.view(ASK).await?.err();
            let Some(ViewRefusal::TooManyStarts { retry_after }) = refusal else {
                return Err(format!(
                    "a too-many-starts answer naming {named} milliseconds was answered \
                     `{refusal:?}`, not that class"
                ));
            };
            if retry_after != want {
                return Err(format!(
                    "a peer's delay of {named} milliseconds was handed over as {retry_after:?}, \
                     not {want:?}"
                ));
            }
        }
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// The outcomes a view ends with
// ---------------------------------------------------------------------------

/// A capture supply that answers `Failed` ends the view as `CaptureFailed`, and both machines'
/// surfaces are emptied: a view's fault is an outcome of that view and never a state the pair
/// stays in.
pub(crate) fn a_failing_capture_ends_the_view() -> Result<(), String> {
    block_on(async {
        let reel = Reel::scripted(vec![Captured::Failed]);
        let viewer = Viewer::taking();
        let duo = Duo::start(watching(&viewer), serving(&reel, None)).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let view = start_view(&duo, ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        until(duo.sim(), "the view never ended", || view.state().is_over()).await?;
        let ended = ViewState::Ended {
            outcome: ViewOutcome::CaptureFailed,
        };
        if view.state() != ended {
            return Err(format!(
                "a capture that failed ended the view as {:?}, not {ended:?}",
                view.state()
            ));
        }
        until(
            duo.sim(),
            "a view whose capture failed still runs on a machine",
            || {
                duo.left_runner().machine.views().running().is_empty()
                    && duo.right_runner().machine.views().running().is_empty()
            },
        )
        .await
    })
}

/// A supply that answers `NotNow` for ever ends the view as `NoPicture` once `SCREEN_STALL`
/// has passed with nothing captured.
pub(crate) fn a_quiet_capture_ends_the_view() -> Result<(), String> {
    block_on(async {
        let reel = Reel::scripted(vec![Captured::NotNow]);
        let viewer = Viewer::taking();
        let duo = Duo::start(watching(&viewer), serving(&reel, None)).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let view = start_view(&duo, ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        until(duo.sim(), "the supply was never asked for a frame", || {
            reel.captures() >= 1
        })
        .await?;
        duo.advance(SCREEN_STALL + Duration::from_secs(1)).await;
        until(duo.sim(), "a quiet capture never ended the view", || {
            view.state().is_over()
        })
        .await?;
        let ended = ViewState::Ended {
            outcome: ViewOutcome::NoPicture,
        };
        if view.state() != ended {
            return Err(format!(
                "a supply that produced nothing for {SCREEN_STALL:?} ended the view as {:?}, not \
                 {ended:?}",
                view.state()
            ));
        }
        Ok(())
    })
}

/// A supply that answers `Waiting` — a person is being asked — for longer than `SCREEN_STALL`
/// keeps the view running through the whole wait and carries the frame the prompt finally
/// allows: a consent prompt is never cut off by the stall bound.
pub(crate) fn a_capture_waiting_for_a_person_keeps_the_view() -> Result<(), String> {
    block_on(async {
        // One ask a second, so these are three stall bounds of a person being asked and more,
        // and then the frame the answer produced.
        let mut script = vec![Captured::Waiting; 200];
        script.push(Captured::Frame(vec![3u8; 16]));
        let reel = Reel::scripted(script);
        let viewer = Viewer::taking();
        let duo = Duo::start(watching(&viewer), serving(&reel, None)).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let view = start_view(&duo, ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        until(duo.sim(), "the supply was never asked for a frame", || {
            reel.captures() >= 1
        })
        .await?;
        duo.advance(SCREEN_STALL * 3).await;
        if view.state().is_over() {
            return Err(format!(
                "a consent prompt cut the view off after {SCREEN_STALL:?}: {:?}",
                view.state()
            ));
        }
        if viewer.count() != 0 {
            return Err(format!(
                "a sink took {} frames while the person was still being asked",
                viewer.count()
            ));
        }
        if duo.right_runner().machine.views().running().len() != 1 {
            return Err("the watched machine stopped naming the view it was asked for".to_owned());
        }
        until(
            duo.sim(),
            "the frame the prompt finally allowed never arrived",
            || viewer.count() >= 1,
        )
        .await?;
        if viewer.frames() != vec![vec![3u8; 16]] {
            return Err("the frame the sink took is not the frame the supply produced".to_owned());
        }
        Ok(())
    })
}

/// A capture larger than the size the viewer will take is dropped before a byte of it is written
/// and counts for nothing: the sink is never offered it, the viewer's own count stays at zero, and
/// a supply that produces nothing else ends the view as `NoPicture` at `SCREEN_STALL`.
pub(crate) fn an_oversized_capture_is_neither_shown_nor_counted() -> Result<(), String> {
    block_on(async {
        // Eight bytes is the size the watched machine applies, and every capture is eight times
        // that: nothing this supply produces can be written at all.
        let ask = Want {
            bytes: 8,
            every: MIN_INTERVAL,
        };
        let reel = Reel::scripted(vec![Captured::Frame(vec![0u8; 64])]);
        let viewer = Viewer::taking();
        let duo = Duo::start(watching(&viewer), serving(&reel, None)).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let view = start_view(&duo, ask)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        if view.applied() != ask {
            return Err(format!(
                "the watched machine applied {:?}, not the ask, so the frame is not oversized",
                view.applied()
            ));
        }
        until(duo.sim(), "the supply was never asked for a frame", || {
            reel.captures() >= 1
        })
        .await?;
        if view.state() != (ViewState::Running { frames: 0 }) {
            return Err(format!(
                "a frame that was never written was counted: the viewer's handle says {:?}",
                view.state()
            ));
        }
        if viewer.offered() != 0 {
            return Err(format!(
                "the layer offered the sink {} frames it could not carry",
                viewer.offered()
            ));
        }
        duo.advance(SCREEN_STALL + Duration::from_secs(1)).await;
        until(
            duo.sim(),
            "a supply that only produced oversized frames never ended the view",
            || view.state().is_over(),
        )
        .await?;
        let ended = ViewState::Ended {
            outcome: ViewOutcome::NoPicture,
        };
        if view.state() != ended {
            return Err(format!(
                "a supply that showed nothing for {SCREEN_STALL:?} ended the view as {:?}, not \
                 {ended:?}",
                view.state()
            ));
        }
        if viewer.count() != 0 {
            return Err(format!(
                "the sink took {} frames of a supply whose every frame was too large",
                viewer.count()
            ));
        }
        Ok(())
    })
}

/// A screen that locks after the view's first frame ends it as `ScreenLocked`, and the frame the
/// screen still had is carried: the state is the watched machine's own, and it travels as a class.
pub(crate) fn a_locked_screen_ends_the_view() -> Result<(), String> {
    block_on(async {
        let reel = after_one_frame(Captured::Locked);
        let viewer = Viewer::taking();
        let duo = Duo::start(watching(&viewer), serving(&reel, None)).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let view = start_view(&duo, ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        until(duo.sim(), "the screen locking never ended the view", || {
            view.state().is_over()
        })
        .await?;
        let ended = ViewState::Ended {
            outcome: ViewOutcome::ScreenLocked,
        };
        if view.state() != ended {
            return Err(format!(
                "a screen that locked ended the view as {:?}, not {ended:?}",
                view.state()
            ));
        }
        if viewer.count() != 1 {
            return Err(format!(
                "the sink took {} frames, not the one the screen showed before it locked",
                viewer.count()
            ));
        }
        until(
            duo.sim(),
            "a view of a locked screen still runs on the watched machine",
            || duo.right_runner().machine.views().running().is_empty(),
        )
        .await
    })
}

/// A screen that goes away after the view's first frame ends it as `ScreenGone`.
pub(crate) fn a_screen_that_goes_away_ends_the_view() -> Result<(), String> {
    block_on(async {
        let reel = after_one_frame(Captured::NoScreen);
        let viewer = Viewer::taking();
        let duo = Duo::start(watching(&viewer), serving(&reel, None)).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let view = start_view(&duo, ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        until(
            duo.sim(),
            "a screen that went away never ended the view",
            || view.state().is_over(),
        )
        .await?;
        let ended = ViewState::Ended {
            outcome: ViewOutcome::ScreenGone,
        };
        if view.state() != ended {
            return Err(format!(
                "a screen that went away ended the view as {:?}, not {ended:?}",
                view.state()
            ));
        }
        until(
            duo.sim(),
            "a view of a screen that is gone still runs on the watched machine",
            || duo.right_runner().machine.views().running().is_empty(),
        )
        .await
    })
}

/// A permission the platform takes back after the view's first frame ends it as `NotPermitted`.
pub(crate) fn a_permission_withdrawn_ends_the_view() -> Result<(), String> {
    block_on(async {
        let reel = after_one_frame(Captured::NotPermitted);
        let viewer = Viewer::taking();
        let duo = Duo::start(watching(&viewer), serving(&reel, None)).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let view = start_view(&duo, ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        until(
            duo.sim(),
            "a withdrawn permission never ended the view",
            || view.state().is_over(),
        )
        .await?;
        let ended = ViewState::Ended {
            outcome: ViewOutcome::NotPermitted,
        };
        if view.state() != ended {
            return Err(format!(
                "a withdrawn permission ended the view as {:?}, not {ended:?}",
                view.state()
            ));
        }
        until(
            duo.sim(),
            "a view the platform no longer permits still runs on the watched machine",
            || duo.right_runner().machine.views().running().is_empty(),
        )
        .await
    })
}

/// A record removed under a running view ends it as `PairGone` within `TRUST_POLL`: the watched
/// machine re-reads its own record while it serves, so the pair going away is a decision the view
/// reports rather than a connection that dropped.
pub(crate) fn a_removed_record_ends_the_view() -> Result<(), String> {
    block_on(async {
        let reel = showing();
        let viewer = Viewer::taking();
        let duo = Duo::start(watching(&viewer), serving(&reel, None)).await?;
        // The pair has been up a while before anyone watches it, so the connection's own keeper
        // and the view's re-reads are not in step.
        duo.advance(Duration::from_secs(3)).await;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let view = start_view(&duo, ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        until(
            duo.sim(),
            "the watched machine never showed the view",
            || duo.right_runner().machine.views().running().len() == 1,
        )
        .await?;
        // The record is changed a second before the view's own first re-read and after the
        // keeper's last round, so the reader that finds it gone is the view's: a change the keeper
        // sees first closes the connection, and the view then reports the drop.
        duo.advance(TRUST_POLL - Duration::from_secs(1)).await;
        // The watched machine's record is the one that names the viewer: the view's own authority
        // is the file this removes.
        std::fs::remove_file(mahbot_peers::peer::paths::record(
            duo.right().root.path(),
            &duo.left().fingerprint(),
        ))
        .map_err(|error| error.to_string())?;
        duo.advance(TRUST_POLL + Duration::from_secs(1)).await;
        until(duo.sim(), "a removed record never ended the view", || {
            view.state().is_over()
        })
        .await?;
        let ended = ViewState::Ended {
            outcome: ViewOutcome::PairGone,
        };
        if view.state() != ended {
            return Err(format!(
                "a record removed under the view ended it as {:?}, not {ended:?}",
                view.state()
            ));
        }
        Ok(())
    })
}

/// A record that is no longer a record under a running view ends it as `Unauthorised` within
/// `TRUST_POLL`: the watched machine cannot read the file that authorises the view, so it can no
/// longer decide and says so rather than guessing either way.
pub(crate) fn an_unreadable_record_ends_the_view() -> Result<(), String> {
    block_on(async {
        let reel = showing();
        let viewer = Viewer::taking();
        let duo = Duo::start(watching(&viewer), serving(&reel, None)).await?;
        // The pair has been up a while before anyone watches it, so the connection's own keeper
        // and the view's re-reads are not in step.
        duo.advance(Duration::from_secs(3)).await;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let view = start_view(&duo, ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        until(
            duo.sim(),
            "the watched machine never showed the view",
            || duo.right_runner().machine.views().running().len() == 1,
        )
        .await?;
        // The record is changed a second before the view's own first re-read and after the
        // keeper's last round, so the reader that finds it unreadable is the view's: a change the
        // keeper sees first closes the connection, and the view then reports the drop.
        duo.advance(TRUST_POLL - Duration::from_secs(1)).await;
        std::fs::write(
            mahbot_peers::peer::paths::record(duo.right().root.path(), &duo.left().fingerprint()),
            b"not a record",
        )
        .map_err(|error| error.to_string())?;
        duo.advance(TRUST_POLL + Duration::from_secs(1)).await;
        until(
            duo.sim(),
            "an unreadable record never ended the view",
            || view.state().is_over(),
        )
        .await?;
        let ended = ViewState::Ended {
            outcome: ViewOutcome::Unauthorised,
        };
        if view.state() != ended {
            return Err(format!(
                "a record the watched machine could not read ended the view as {:?}, not \
                 {ended:?}",
                view.state()
            ));
        }
        Ok(())
    })
}

/// A sink that refuses a frame ends the view as `SinkRefused`, and the watched machine stops
/// serving it: the class travels and the product's own reason stays where it is known.
pub(crate) fn a_sink_that_refuses_ends_the_view() -> Result<(), String> {
    block_on(async {
        let reel = showing();
        let viewer = Viewer::scripted(vec![Taken::Refused]);
        let duo = Duo::start(watching(&viewer), serving(&reel, None)).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let view = start_view(&duo, ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        until(duo.sim(), "a refused frame never ended the view", || {
            view.state().is_over()
        })
        .await?;
        let ended = ViewState::Ended {
            outcome: ViewOutcome::SinkRefused,
        };
        if view.state() != ended {
            return Err(format!(
                "a sink that refused a frame ended the view as {:?}, not {ended:?}",
                view.state()
            ));
        }
        if viewer.count() != 0 {
            return Err(format!("a refusing sink took {} frames", viewer.count()));
        }
        until(
            duo.sim(),
            "the watched machine still serves a refused view",
            || duo.right_runner().machine.views().running().is_empty(),
        )
        .await
    })
}

/// A sink that takes nothing for `SCREEN_STALL` ends the view as `SinkQuiet`, and the watched
/// machine captured nothing more meanwhile: the one frame in flight is the only one it made.
pub(crate) fn a_sink_that_takes_nothing_ends_the_view() -> Result<(), String> {
    block_on(async {
        let reel = Reel::frames(2, 8);
        let viewer = Viewer::scripted(vec![Taken::NotNow]);
        let duo = Duo::start(watching(&viewer), serving(&reel, None)).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let view = start_view(&duo, ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        until(
            duo.sim(),
            "the watched machine never captured a frame",
            || reel.captures() >= 1,
        )
        .await?;
        duo.advance(SCREEN_STALL + Duration::from_secs(1)).await;
        until(
            duo.sim(),
            "a sink that took nothing never ended the view",
            || view.state().is_over(),
        )
        .await?;
        let ended = ViewState::Ended {
            outcome: ViewOutcome::SinkQuiet,
        };
        if view.state() != ended {
            return Err(format!(
                "a sink that took nothing for {SCREEN_STALL:?} ended the view as {:?}, not {ended:?}",
                view.state()
            ));
        }
        if viewer.count() != 0 {
            return Err(format!(
                "a sink that took nothing took {} frames",
                viewer.count()
            ));
        }
        if reel.captures() != 1 {
            return Err(format!(
                "the watched machine captured {} frames while the first was untaken",
                reel.captures()
            ));
        }
        Ok(())
    })
}

/// A frame that begins arriving and stops ends the view as `FrameIncomplete` once `SCREEN_STALL`
/// has passed: a half picture is not left in front of every later frame.
pub(crate) fn a_frame_that_does_not_finish_ends_the_view() -> Result<(), String> {
    block_on(async {
        let bare = Bare::start(Viewer::taking(), |connection| {
            tokio::spawn(async move {
                answer_exchange(&connection).await;
                let Ok((mut send, mut recv)) = connection.accept_bi().await else {
                    return;
                };
                read_request(&mut recv).await;
                if send.write_all(&allowed(ASK)).await.is_err() {
                    return;
                }
                if send.write_all(&picture_header(1024)).await.is_err() {
                    return;
                }
                // Sixteen of the bytes the header stated, and then nothing: the picture began
                // and did not finish.
                let _ = send.write_all(&[9u8; 16]).await;
                std::future::pending::<()>().await;
            })
        })
        .await?;
        let view = bare
            .view(ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        bare.sim
            .clock()
            .advance(SCREEN_STALL + Duration::from_secs(1))
            .await;
        until(&bare.sim, "a half frame never ended the view", || {
            view.state().is_over()
        })
        .await?;
        let ended = ViewState::Ended {
            outcome: ViewOutcome::FrameIncomplete,
        };
        if view.state() != ended {
            return Err(format!(
                "a frame that stopped arriving ended the view as {:?}, not {ended:?}",
                view.state()
            ));
        }
        Ok(())
    })
}

/// The watched machine may lower a size and slow a pace, and may raise neither: a peer that answers
/// the largest frame this build allows at its fastest pace is held to the ask, so `View::applied`
/// reports what this machine asked for rather than what the peer claimed.
pub(crate) fn a_claimed_clamp_is_held_to_the_ask() -> Result<(), String> {
    block_on(async {
        let bare = Bare::start(Viewer::taking(), |connection| {
            tokio::spawn(async move {
                answer_exchange(&connection).await;
                let Ok((mut send, mut recv)) = connection.accept_bi().await else {
                    return;
                };
                read_request(&mut recv).await;
                let claimed = Want {
                    bytes: MAX_FRAME_BYTES,
                    every: MIN_INTERVAL,
                };
                let _ = send.write_all(&allowed(claimed)).await;
                std::future::pending::<()>().await;
            })
        })
        .await?;
        let asked = Want {
            bytes: 1024,
            every: Duration::from_millis(400),
        };
        let view = bare
            .view(asked)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        if view.applied() != asked {
            return Err(format!(
                "a peer that claimed the largest frame at the fastest pace was taken at {:?}, not \
                 the ask {asked:?}",
                view.applied()
            ));
        }
        Ok(())
    })
}

/// A watched machine is held to the clamp it published: a frame body larger than the size this
/// view applied is a stream this build does not take, so the view ends as `Unreadable` and the sink
/// is offered nothing, although the wire's own cap would have allowed the body.
pub(crate) fn a_frame_over_the_applied_size_ends_the_view() -> Result<(), String> {
    block_on(async {
        let sink = Viewer::taking();
        let bare = Bare::start(Arc::clone(&sink), |connection| {
            tokio::spawn(async move {
                answer_exchange(&connection).await;
                let Ok((mut send, mut recv)) = connection.accept_bi().await else {
                    return;
                };
                read_request(&mut recv).await;
                // A clamp smaller than the ask, and then a frame larger than the clamp: a peer can
                // write both, and only the second is the viewer's to refuse.
                let applied = Want {
                    bytes: 64,
                    every: ASK.every,
                };
                if send.write_all(&allowed(applied)).await.is_err() {
                    return;
                }
                if send.write_all(&picture_header(1024)).await.is_err() {
                    return;
                }
                let _ = send.write_all(&[9u8; 1024]).await;
                std::future::pending::<()>().await;
            })
        })
        .await?;
        let view = bare
            .view(ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        if view.applied().bytes != 64 {
            return Err(format!(
                "the viewer took the far side's clamp as {:?}, not the 64 bytes it named",
                view.applied()
            ));
        }
        until(
            &bare.sim,
            "a frame over the applied size never ended the view",
            || view.state().is_over(),
        )
        .await?;
        let ended = ViewState::Ended {
            outcome: ViewOutcome::Unreadable,
        };
        if view.state() != ended {
            return Err(format!(
                "a frame over the applied size ended the view as {:?}, not {ended:?}",
                view.state()
            ));
        }
        if sink.offered() != 0 || sink.count() != 0 {
            return Err(format!(
                "the sink was offered {} frames of a body this view does not take",
                sink.offered()
            ));
        }
        Ok(())
    })
}

/// A watched machine that answers the request and then says nothing — the connection live all
/// the while — ends the view as `Unanswered` at `SCREEN_SILENCE`, the viewer's own backstop: what
/// the machine was doing in that time is not something the viewer observed.
pub(crate) fn a_watched_machine_that_stops_answering_is_unanswered() -> Result<(), String> {
    block_on(async {
        let bare = Bare::start(Viewer::taking(), |connection| {
            tokio::spawn(async move {
                answer_exchange(&connection).await;
                let Ok((mut send, mut recv)) = connection.accept_bi().await else {
                    return;
                };
                read_request(&mut recv).await;
                if send.write_all(&allowed(ASK)).await.is_err() {
                    return;
                }
                // The answer stands and no frame follows it, while the connection is left open.
                std::future::pending::<()>().await;
            })
        })
        .await?;
        let view = bare
            .view(ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        bare.sim
            .clock()
            .advance(SCREEN_SILENCE + Duration::from_secs(1))
            .await;
        until(&bare.sim, "a silent view never ended", || {
            view.state().is_over()
        })
        .await?;
        let ended = ViewState::Ended {
            outcome: ViewOutcome::Unanswered,
        };
        if view.state() != ended {
            return Err(format!(
                "a watched machine that carried nothing ended the view as {:?}, not {ended:?}",
                view.state()
            ));
        }
        Ok(())
    })
}

/// The watched machine's half of the stream ends without a word, while the pair's connection stays
/// live: the view ends as `PeerGone`, which is the fact the viewer observed — its half went, and
/// the pair did not.
pub(crate) fn a_half_that_ends_without_a_word_is_peer_gone() -> Result<(), String> {
    block_on(async {
        let bare = Bare::start(Viewer::taking(), |connection| {
            tokio::spawn(async move {
                answer_exchange(&connection).await;
                let Ok((mut send, mut recv)) = connection.accept_bi().await else {
                    return;
                };
                read_request(&mut recv).await;
                if send.write_all(&allowed(ASK)).await.is_err() {
                    return;
                }
                // The half is finished with no end word on it, and the connection is left open: a
                // stream that went, on a pair that is still there.
                let _ = send.finish();
                std::future::pending::<()>().await;
            })
        })
        .await?;
        let view = bare
            .view(ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        until(
            &bare.sim,
            "a half that ended without a word never ended the view",
            || view.state().is_over(),
        )
        .await?;
        let ended = ViewState::Ended {
            outcome: ViewOutcome::PeerGone,
        };
        if view.state() != ended {
            return Err(format!(
                "a half that ended without a word ended the view as {:?}, not {ended:?}",
                view.state()
            ));
        }
        Ok(())
    })
}

/// A dropped connection ends the view as `Dropped`, and it does not resume: the pair reconnects
/// and nothing on either machine is running a view afterwards.
pub(crate) fn a_dropped_connection_ends_the_view() -> Result<(), String> {
    block_on(async {
        let reel = showing();
        let viewer = Viewer::taking();
        let duo = Duo::start(watching(&viewer), serving(&reel, None)).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let view = start_view(&duo, ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        until(duo.sim(), "the view never ran on both machines", || {
            duo.left_runner().machine.views().running().len() == 1
                && duo.right_runner().machine.views().running().len() == 1
        })
        .await?;
        // The watched machine's peer runner is dropped, as a product stopping it does: the
        // pair's connection goes with it.
        duo.right_runner().cancel_peer();
        until(duo.sim(), "the view outlived its connection", || {
            view.state().is_over()
        })
        .await?;
        let ended = ViewState::Ended {
            outcome: ViewOutcome::Dropped,
        };
        if view.state() != ended {
            return Err(format!(
                "a dropped connection ended the view as {:?}, not {ended:?}",
                view.state()
            ));
        }
        // The pair comes back; the view does not come back with it.
        duo.connected().await?;
        duo.advance(TRUST_POLL * 2).await;
        if !duo.left_runner().machine.views().running().is_empty()
            || !duo.right_runner().machine.views().running().is_empty()
        {
            return Err("a view was running again after the pair reconnected".to_owned());
        }
        if view.state() != ended {
            return Err(format!(
                "a reconnected pair moved the ended view to {:?}",
                view.state()
            ));
        }
        Ok(())
    })
}

/// A right granted with a term ends the view as `RightEnded { at }` within the round the watched
/// machine re-reads its own right in, naming the moment the term passed.
pub(crate) fn an_expiring_term_ends_the_view_within_the_round() -> Result<(), String> {
    block_on(async {
        let term = Duration::from_secs(10);
        let reel = showing();
        let viewer = Viewer::taking();
        let duo = Duo::start(watching(&viewer), serving(&reel, None)).await?;
        duo.grant_screen(duo.right(), duo.left(), Some(term))?;
        let view = start_view(&duo, ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        duo.advance(term + TRUST_POLL + Duration::from_secs(1))
            .await;
        until(duo.sim(), "an expiring term never ended the view", || {
            view.state().is_over()
        })
        .await?;
        let ended = ViewState::Ended {
            outcome: ViewOutcome::RightEnded { at: NOW.plus(term) },
        };
        if view.state() != ended {
            return Err(format!(
                "a term of {term:?} ended the view as {:?}, not {ended:?}",
                view.state()
            ));
        }
        Ok(())
    })
}

/// A pair the watched machine rebinds to another assistant ends the view as `Rebound` within
/// `TRUST_POLL`: the right the view runs under belongs to the pair the machine has left.
pub(crate) fn a_rebound_pair_ends_the_view() -> Result<(), String> {
    block_on(async {
        let reel = showing();
        let viewer = Viewer::taking();
        let duo = Duo::start(watching(&viewer), serving(&reel, None)).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let view = start_view(&duo, ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        let elsewhere = Binding::new(
            Account::new("another-account").map_err(|error| error.to_string())?,
            Instance::new("another-instance").map_err(|error| error.to_string())?,
            Label::new("another-assistant").map_err(|error| error.to_string())?,
            NOW,
        );
        duo.right()
            .rights()?
            .bind(&duo.left().fingerprint(), elsewhere, NOW)
            .map_err(|error| error.to_string())?;
        duo.advance(TRUST_POLL + Duration::from_secs(1)).await;
        until(duo.sim(), "a rebound pair never ended the view", || {
            view.state().is_over()
        })
        .await?;
        let ended = ViewState::Ended {
            outcome: ViewOutcome::Rebound,
        };
        if view.state() != ended {
            return Err(format!(
                "a rebound pair ended the view as {:?}, not {ended:?}",
                view.state()
            ));
        }
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// The watched side's surface
// ---------------------------------------------------------------------------

/// A pair that watches and is watched at once names two views on each machine, one per
/// `Direction`, each at the size and pace the machine on the other side applied; each person is
/// told of their own `Watched` view starting and ending, and a stop naming one direction ends
/// that view and nothing else.
pub(crate) fn a_pair_watching_and_watched_names_both() -> Result<(), String> {
    block_on(async {
        let left_reel = showing();
        let right_reel = showing();
        let left_sink = Viewer::taking();
        let right_sink = Viewer::taking();
        let left_notices = Notices::new();
        let right_notices = Notices::new();
        let left = Supplies {
            capture: Some(Arc::clone(&left_reel) as Arc<dyn Capture + Send + Sync>),
            frames: Some(Arc::clone(&left_sink) as Arc<dyn Frames + Send + Sync>),
            watcher: Some(Arc::clone(&left_notices) as Arc<dyn Watcher + Send + Sync>),
            ..Supplies::default()
        };
        let right = Supplies {
            capture: Some(Arc::clone(&right_reel) as Arc<dyn Capture + Send + Sync>),
            frames: Some(Arc::clone(&right_sink) as Arc<dyn Frames + Send + Sync>),
            watcher: Some(Arc::clone(&right_notices) as Arc<dyn Watcher + Send + Sync>),
            ..Supplies::default()
        };
        let duo = Duo::start(left, right).await?;
        duo.grant_screen(duo.left(), duo.right(), None)?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let left_view = start_between(&duo, true, ASK)
            .await?
            .map_err(|refusal| format!("the left machine's view was refused: {refusal}"))?;
        let right_view = start_between(&duo, false, OTHER_ASK)
            .await?
            .map_err(|refusal| format!("the right machine's view was refused: {refusal}"))?;
        until(
            duo.sim(),
            "the pair never ran two views on each machine",
            || {
                duo.left_runner().machine.views().running().len() == 2
                    && duo.right_runner().machine.views().running().len() == 2
            },
        )
        .await?;
        // The left machine watches at its own ask and is watched at the right machine's.
        named(
            &duo,
            true,
            &[(Direction::Watching, ASK), (Direction::Watched, OTHER_ASK)],
        )?;
        named(
            &duo,
            false,
            &[(Direction::Watching, OTHER_ASK), (Direction::Watched, ASK)],
        )?;
        let started = left_notices.started();
        let [left_start] = &started[..] else {
            return Err(format!(
                "the left person was told of {} views of their screen, not one",
                started.len()
            ));
        };
        if left_start.direction != Direction::Watched
            || left_start.peer != duo.right().fingerprint()
            || left_start.want != OTHER_ASK
        {
            return Err(format!(
                "the left machine announced its watched view as {left_start:?}"
            ));
        }
        let started = right_notices.started();
        let [right_start] = &started[..] else {
            return Err(format!(
                "the right person was told of {} views of their screen, not one",
                started.len()
            ));
        };
        if right_start.direction != Direction::Watched
            || right_start.peer != duo.left().fingerprint()
            || right_start.want != ASK
        {
            return Err(format!(
                "the right machine announced its watched view as {right_start:?}"
            ));
        }
        // A viewer's own stop ends the watching view alone.
        left_view.stop();
        until(
            duo.sim(),
            "the stop ended more than the one view it named",
            || {
                duo.left_runner().machine.views().running().len() == 1
                    && duo.right_runner().machine.views().running().len() == 1
                    && right_notices.ended().len() == 1
            },
        )
        .await?;
        if left_view.state()
            != (ViewState::Ended {
                outcome: ViewOutcome::Stopped,
            })
        {
            return Err(format!(
                "the stopped watching view says {:?}",
                left_view.state()
            ));
        }
        if right_notices.ended() != vec![duo.left().fingerprint()] {
            return Err(format!(
                "the right person was told {:?} ended",
                right_notices.ended()
            ));
        }
        named(&duo, true, &[(Direction::Watched, OTHER_ASK)])?;
        named(&duo, false, &[(Direction::Watching, OTHER_ASK)])?;
        // The person on the left stops being watched: the right machine's watching view ends
        // with it, and the left person is told their own view is over.
        if !duo
            .left_runner()
            .machine
            .views()
            .stop(&duo.right().fingerprint(), person("egor")?)
        {
            return Err("the left machine had no watched view to stop".to_owned());
        }
        until(duo.sim(), "the left person's own view never ended", || {
            duo.left_runner().machine.views().running().is_empty()
                && duo.right_runner().machine.views().running().is_empty()
                && left_notices.ended().len() == 1
                && right_view.state().is_over()
        })
        .await?;
        if left_notices.ended() != vec![duo.right().fingerprint()] {
            return Err(format!(
                "the left person was told {:?} ended",
                left_notices.ended()
            ));
        }
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// Two viewers of one screen
// ---------------------------------------------------------------------------

/// Two peers watch one machine at once: the watched machine names two `Watched` views, one per
/// peer, both sinks carry a frame, and its supply captured at least as many frames as the two sinks
/// took together — two viewers cost two views, not one shared picture.
pub(crate) fn two_peers_watch_one_screen() -> Result<(), String> {
    block_on(async {
        let reel = showing();
        let right_sink = Viewer::taking();
        let third_sink = Viewer::taking();
        let duo = Duo::start(serving(&reel, None), watching(&right_sink)).await?;
        let third = duo.add_third(watching(&third_sink)).await?;
        duo.grant_screen(duo.left(), duo.right(), None)?;
        duo.grant_screen(duo.left(), third.machine(), None)?;
        let right_view = within(
            duo.sim(),
            BUDGET,
            duo.right_runner()
                .machine
                .view(&duo.left().fingerprint(), ASK),
        )
        .await
        .map_err(|spent| format!("the right machine's start was not answered: {spent}"))?
        .map_err(|refusal| format!("the right machine's view was refused: {refusal}"))?;
        let third_view = within(
            duo.sim(),
            BUDGET,
            third
                .runner()
                .machine
                .view(&duo.left().fingerprint(), OTHER_ASK),
        )
        .await
        .map_err(|spent| format!("the third machine's start was not answered: {spent}"))?
        .map_err(|refusal| format!("the third machine's view was refused: {refusal}"))?;
        until(
            duo.sim(),
            "the watched machine never ran both views",
            || duo.left_runner().machine.views().running().len() == 2,
        )
        .await?;
        let running = duo.left_runner().machine.views().running();
        if running
            .iter()
            .any(|view| view.direction != Direction::Watched)
        {
            return Err(format!(
                "the watched machine names a view that is not of its own screen: {running:?}"
            ));
        }
        for peer in [duo.right().fingerprint(), third.machine().fingerprint()] {
            if !running.iter().any(|view| view.peer == peer) {
                return Err(format!(
                    "the watched machine names no view for {peer}: {running:?}"
                ));
            }
        }
        until(duo.sim(), "the two sinks never both took a frame", || {
            right_sink.count() >= 1 && third_sink.count() >= 1
        })
        .await?;
        if reel.captures() < right_sink.count() + third_sink.count() {
            return Err(format!(
                "the watched machine captured {} frames while its two sinks took {} and {}",
                reel.captures(),
                right_sink.count(),
                third_sink.count()
            ));
        }
        if right_view.state().is_over() || third_view.state().is_over() {
            return Err(format!(
                "a view ended while both were running: {:?} and {:?}",
                right_view.state(),
                third_view.state()
            ));
        }
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// What a view never costs the pair
// ---------------------------------------------------------------------------

/// While the viewer's sink holds a frame — the watched machine has captured one and is waiting
/// for its acknowledgement — a message still goes between the machines and is delivered, an
/// action asked of the watched machine runs and answers, a file offered to it arrives whole, and
/// the view is still running: the gate costs a stale picture, never the pair's traffic.
pub(crate) fn a_slow_viewer_never_starves_the_pair() -> Result<(), String> {
    block_on(async {
        let reel = showing();
        // A minute of refusals: the frame is held for as long as the case needs, well past the
        // message's, the action's and the file's own trips.
        let viewer = Viewer::scripted(vec![Taken::NotNow; 600]);
        let mail = Collected::new();
        let source = Generated::new("screen-file", 4096);
        let stored = Store::holding();
        let watched = Supplies {
            deliveries: Some(Arc::clone(&mail) as Arc<dyn Deliveries + Send + Sync>),
            sink: Some(Arc::clone(&stored) as Arc<dyn Sink + Send + Sync>),
            ..serving(&reel, None)
        };
        let watching_machine = Supplies {
            source: Some(Arc::clone(&source) as Arc<dyn Source + Send + Sync>),
            ..watching(&viewer)
        };
        let duo = Duo::start(watching_machine, watched).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        for capability in [Capability::WORK, Capability::PUT_FILES] {
            duo.right()
                .rights()?
                .grant(
                    &duo.pair(duo.right(), duo.left())?,
                    capability,
                    Authority::Person(person("egor")?),
                    None,
                    NOW,
                )
                .map_err(|error| error.to_string())?;
        }
        let view = start_view(&duo, ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        until(duo.sim(), "the sink was never offered a frame", || {
            viewer.offered() >= 1
        })
        .await?;
        if reel.captures() != 1 {
            return Err(format!(
                "the watched machine captured {} frames with none taken",
                reel.captures()
            ));
        }
        let body = b"a message while the picture waits".to_vec();
        duo.left_runner()
            .machine
            .send(&duo.right().fingerprint(), NOW, &body)
            .map_err(|error| error.to_string())?;
        until(
            duo.sim(),
            "the message never arrived while a frame was in flight",
            || {
                mail.deliveries()
                    .iter()
                    .any(|delivery| delivery.body == body)
            },
        )
        .await?;
        // An action asked while the frame is held is remembered, run and answered.
        duo.executions().run("ran while a frame waited");
        let answer = within(
            duo.sim(),
            BUDGET,
            duo.left_runner().machine.request(
                &duo.right().fingerprint(),
                ActionId::from_bytes([0x11; 16]),
                ActionKind::COMMAND,
                b"do the thing",
            ),
        )
        .await
        .map_err(|spent| format!("the action was not answered: {spent}"))?
        .map_err(|error| error.to_string())?;
        match answer {
            ActionAnswer::Ran { result } if result == b"ran while a frame waited" => {}
            other => {
                return Err(format!(
                    "an action asked while a frame was held answered {other:?}"
                ));
            }
        }
        // A file offered while the frame is held moves and arrives whole.
        let name = TransferName::new("screen-file").map_err(|error| error.to_string())?;
        let offering = source.offering();
        let transfer = duo
            .left_runner()
            .machine
            .offer(
                &duo.right().fingerprint(),
                name.clone(),
                offering.length,
                offering.digest,
            )
            .map_err(|error| error.to_string())?;
        within(duo.sim(), BUDGET, async {
            loop {
                match transfer.state() {
                    TransferState::Finished { .. } => return Ok::<(), String>(()),
                    TransferState::Failed { failure } => {
                        return Err(format!("the transfer failed: {failure:?}"));
                    }
                    _ => tokio::task::yield_now().await,
                }
            }
        })
        .await??;
        if stored.bytes(&duo.left().fingerprint(), &name).len() != 4096 {
            return Err("the receiver does not hold the whole file".to_owned());
        }
        if view.state().is_over() {
            return Err(format!(
                "the view ended while the pair's own traffic was carried: {:?}",
                view.state()
            ));
        }
        if reel.captures() != 1 {
            return Err(format!(
                "the watched machine captured {} frames while the first was untaken",
                reel.captures()
            ));
        }
        Ok(())
    })
}

/// A view that ends by its watched machine's capture failing, and one that ends by its own sink
/// refusing a frame, each leave both peer runners running and the pair carrying messages both
/// ways: a view's fault is an outcome of the view and never ends the runner or the pair.
pub(crate) fn a_view_that_ends_leaves_the_runner_and_the_pair() -> Result<(), String> {
    block_on(async {
        for (fault, reel, sink, expected) in [
            (
                "a capture that failed",
                Reel::scripted(vec![Captured::Failed]),
                Viewer::taking(),
                ViewOutcome::CaptureFailed,
            ),
            (
                "a sink that refused a frame",
                showing(),
                Viewer::scripted(vec![Taken::Refused]),
                ViewOutcome::SinkRefused,
            ),
        ] {
            let viewer_mail = Collected::new();
            let watched_mail = Collected::new();
            let watching = Supplies {
                deliveries: Some(Arc::clone(&viewer_mail) as Arc<dyn Deliveries + Send + Sync>),
                ..watching(&sink)
            };
            let watched = Supplies {
                deliveries: Some(Arc::clone(&watched_mail) as Arc<dyn Deliveries + Send + Sync>),
                ..serving(&reel, None)
            };
            let duo = Duo::start(watching, watched).await?;
            duo.grant_screen(duo.right(), duo.left(), None)?;
            let view = start_view(&duo, ASK)
                .await?
                .map_err(|refusal| format!("the view was refused: {refusal}"))?;
            until(duo.sim(), "the view never ended", || view.state().is_over()).await?;
            if view.state() != (ViewState::Ended { outcome: expected }) {
                return Err(format!(
                    "{fault} ended the view as {:?}, not {expected:?}",
                    view.state()
                ));
            }
            if duo.left_runner().any_ended() || duo.right_runner().any_ended() {
                return Err(format!("{fault} ended a peer runner"));
            }
            duo.connected().await?;
            let from_viewer = b"the viewer still speaks".to_vec();
            let from_watched = b"the watched machine still speaks".to_vec();
            duo.left_runner()
                .machine
                .send(&duo.right().fingerprint(), NOW, &from_viewer)
                .map_err(|error| error.to_string())?;
            duo.right_runner()
                .machine
                .send(&duo.left().fingerprint(), NOW, &from_watched)
                .map_err(|error| error.to_string())?;
            until(
                duo.sim(),
                "a message did not cross the pair after the view ended",
                || {
                    watched_mail
                        .deliveries()
                        .iter()
                        .any(|delivery| delivery.body == from_viewer)
                        && viewer_mail
                            .deliveries()
                            .iter()
                            .any(|delivery| delivery.body == from_watched)
                },
            )
            .await?;
        }
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// What a restart keeps
// ---------------------------------------------------------------------------

/// A machine restarted over its own root comes back running no view, and nothing dials one: the
/// view a restart ends is not resumed, and the pair reconnecting does not bring it back.
pub(crate) fn a_restart_leaves_no_view_running() -> Result<(), String> {
    block_on(async {
        let reel = showing();
        let viewer = Viewer::taking();
        let mut duo = Duo::start(watching(&viewer), serving(&reel, None)).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let view = start_view(&duo, ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        until(duo.sim(), "the view never ran on both machines", || {
            duo.left_runner().machine.views().running().len() == 1
                && duo.right_runner().machine.views().running().len() == 1
        })
        .await?;
        duo.restart_right(serving(&reel, None))?;
        if !duo.right_runner().machine.views().running().is_empty() {
            return Err("the restarted machine came back running a view".to_owned());
        }
        duo.connected().await?;
        duo.advance(TRUST_POLL * 2).await;
        if !duo.right_runner().machine.views().running().is_empty() {
            return Err("something dialled a view on the restarted machine".to_owned());
        }
        if !duo.left_runner().machine.views().running().is_empty() {
            return Err("the viewer kept a view across the watched machine's restart".to_owned());
        }
        if !view.state().is_over() {
            return Err(format!(
                "the viewer's handle still says {:?} after the restart",
                view.state()
            ));
        }
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// The answers a start cannot get
// ---------------------------------------------------------------------------

/// With the watched machine's log unwritable, the entry an allowed view writes cannot be made:
/// the start answers `Unauthorised`, no frame is captured and no `ScreenAllowed` entry is
/// written; with the log back, the same start runs a view.
pub(crate) fn a_view_whose_entry_cannot_be_written_is_refused() -> Result<(), String> {
    block_on(async {
        let reel = showing();
        let viewer = Viewer::taking();
        let duo = Duo::start(watching(&viewer), serving(&reel, None)).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        // The log's path is a directory, so the act that would authorise the view cannot be
        // written at all.
        duo.right()
            .storage()
            .replace_audit_with_a_directory()
            .map_err(io_error)?;
        let refusal = start_view(&duo, ASK).await?.err();
        if refusal != Some(ViewRefusal::Unauthorised) {
            return Err(format!(
                "a view whose entry cannot be written was answered {refusal:?}, not that it is \
                 unauthorised"
            ));
        }
        if reel.captures() != 0 {
            return Err(format!(
                "a view that was never authorised captured {} frames",
                reel.captures()
            ));
        }
        // The log is a directory while the refusal is answered, so what it would have held is
        // read once it is back: an entry the refused start wrote would be there beside the one
        // the authorised start writes.
        duo.right()
            .storage()
            .restore_audit(&empty_log())
            .map_err(io_error)?;
        let view = start_view(&duo, ASK)
            .await?
            .map_err(|refusal| format!("the start with the log back was refused: {refusal}"))?;
        until(
            duo.sim(),
            "the watched machine never showed the view the log was restored for",
            || duo.right_runner().machine.views().running().len() == 1,
        )
        .await?;
        let allowed = duo
            .entries(duo.right())?
            .into_iter()
            .filter(|act| matches!(act, Act::ScreenAllowed { .. }))
            .count();
        if allowed != 1 {
            return Err(format!(
                "the log holds {allowed} allowed views after one start it could not record and \
                 one it could"
            ));
        }
        drop(view);
        Ok(())
    })
}

/// A live connection whose reader is gone answers `Silent` after `SCREEN_START_BUDGET`: the
/// watched machine's machine runner still accepts, so the pair is connected, and nothing answers
/// the viewer's request.
pub(crate) fn a_watched_machine_that_never_answers_is_silent() -> Result<(), String> {
    block_on(async {
        let reel = showing();
        let viewer = Viewer::taking();
        let duo = Duo::start(watching(&viewer), serving(&reel, None)).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        // The watched machine's reader is dropped; its machine runner keeps accepting, so the
        // connection the viewer holds stays live and nothing reads the streams on it.
        duo.right_runner().cancel_peer();
        duo.advance(Duration::from_secs(2)).await;
        duo.connected().await?;
        let started = duo.sim().clock().elapsed();
        let refusal = start_view(&duo, ASK).await?.err();
        let spent = duo.sim().clock().elapsed() - started;
        if refusal != Some(ViewRefusal::Silent) {
            return Err(format!(
                "a start nothing answered was answered {refusal:?}, not that the machine was \
                 silent"
            ));
        }
        if spent < SCREEN_START_BUDGET {
            return Err(format!(
                "the start gave up after {spent:?}, before the {SCREEN_START_BUDGET:?} it is \
                 allowed"
            ));
        }
        if reel.captures() != 0 {
            return Err(format!(
                "a start nothing answered captured {} frames",
                reel.captures()
            ));
        }
        Ok(())
    })
}

/// An answer this build cannot read is `Unreadable`, not a guess: a hand-built peer that answers a
/// well-formed answer frame with a status no build writes, one whose magic no build writes, or one
/// saying it could not read the request, is answered with the class the viewer words itself.
pub(crate) fn an_answer_this_build_cannot_read_is_unreadable() -> Result<(), String> {
    block_on(async {
        let bare = Bare::start(Viewer::taking(), |connection| {
            tokio::spawn(async move {
                answer_exchange(&connection).await;
                let Ok((mut send, mut recv)) = connection.accept_bi().await else {
                    return;
                };
                read_request(&mut recv).await;
                // A frame of the right shape whose status byte this build does not know.
                let _ = send
                    .write_all(&screen_frame(
                        b"mahbot-peer-screen-answer",
                        &field(0x01, &[99]),
                    ))
                    .await;
                let _ = send.finish();
            })
        })
        .await?;
        let refusal = bare.view(ASK).await?.err();
        if refusal != Some(ViewRefusal::Unreadable) {
            return Err(format!(
                "an answer with a status no build writes was answered {refusal:?}, not that it \
                 is unreadable"
            ));
        }
        // A frame whose magic this build does not know is the same class, and not silence: a peer
        // that answered something is not a peer that said nothing.
        let bare = Bare::start(Viewer::taking(), |connection| {
            tokio::spawn(async move {
                answer_exchange(&connection).await;
                let Ok((mut send, mut recv)) = connection.accept_bi().await else {
                    return;
                };
                read_request(&mut recv).await;
                let _ = send
                    .write_all(&screen_frame(
                        b"mahbot-peer-screen-nope",
                        &field(0x01, &[1]),
                    ))
                    .await;
                let _ = send.finish();
            })
        })
        .await?;
        let refusal = bare.view(ASK).await?.err();
        if refusal != Some(ViewRefusal::Unreadable) {
            return Err(format!(
                "an answer with a magic no build writes was answered {refusal:?}, not that it is \
                 unreadable"
            ));
        }
        // A watched machine that answers "I could not read your request" is the same class: the
        // machine answered, so the viewer must not report a machine that stayed silent.
        let bare = Bare::start(Viewer::taking(), |connection| {
            tokio::spawn(async move {
                answer_exchange(&connection).await;
                let Ok((mut send, mut recv)) = connection.accept_bi().await else {
                    return;
                };
                read_request(&mut recv).await;
                let _ = send
                    .write_all(&screen_frame(
                        b"mahbot-peer-screen-answer",
                        &field(0x01, &[10]),
                    ))
                    .await;
                let _ = send.finish();
            })
        })
        .await?;
        let refusal = bare.view(ASK).await?.err();
        if refusal != Some(ViewRefusal::Unreadable) {
            return Err(format!(
                "an answer saying the request was unreadable was answered {refusal:?}, not that \
                 the exchange was unreadable"
            ));
        }
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// The hand-built watched machine
// ---------------------------------------------------------------------------

/// The ask a second machine makes when both directions of one pair are being watched at once, so
/// each machine's two views carry different sizes and paces.
const OTHER_ASK: Want = Want {
    bytes: 2048,
    every: Duration::from_millis(400),
};

/// Start a view from either machine of `duo` of the other's screen, driving the clock.
async fn start_between(
    duo: &Duo,
    from_left: bool,
    want: Want,
) -> Result<Result<View, ViewRefusal>, String> {
    let (machine, peer) = if from_left {
        (&duo.left_runner().machine, duo.right().fingerprint())
    } else {
        (&duo.right_runner().machine, duo.left().fingerprint())
    };
    within(duo.sim(), BUDGET, machine.view(&peer, want))
        .await
        .map_err(|spent| format!("the start was not answered: {spent}"))
}

/// Check the views one machine names: one per direction, for the other peer, at the pace the
/// machine on the other side applied.
fn named(duo: &Duo, left: bool, expected: &[(Direction, Want)]) -> Result<(), String> {
    let (machine, peer, side) = if left {
        (duo.left_runner().machine.clone(), duo.right(), "left")
    } else {
        (duo.right_runner().machine.clone(), duo.left(), "right")
    };
    let running = machine.views().running();
    if running.len() != expected.len() {
        return Err(format!(
            "the {side} machine runs {} views, not {}",
            running.len(),
            expected.len()
        ));
    }
    for (direction, want) in expected {
        let Some(found) = running.iter().find(|view| view.direction == *direction) else {
            return Err(format!("the {side} machine names no {direction:?} view"));
        };
        if found.peer != peer.fingerprint() {
            return Err(format!(
                "the {side} machine's {direction:?} view names {:?}",
                found.peer
            ));
        }
        if found.want != *want {
            return Err(format!(
                "the {side} machine's {direction:?} view applies {:?}, not {want:?}",
                found.want
            ));
        }
    }
    Ok(())
}

/// Where the viewer's own task is spawned, which is what a case about a task that never finishes
/// has to choose.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Spawning {
    /// The simulation's runtime, as every other case uses.
    Normally,
    /// A runtime that drops the task after one poll: a machine that came down while the view ran.
    Dropped,
}

/// A viewer whose watched machine is a hand-built peer: the live connection, the screen layer
/// over it, and the task that answers for the far side.
///
/// The seam builds the watched machine's side of a view from a capture supply; a case that has to
/// control the far side's own words — a status no build writes, a picture that stops half way, a
/// silence where the next frame belongs — needs the peer to be a transport and nothing more, and
/// this is that state. The pair is recorded on both sides, the viewer's manager is started, and
/// the far side answers the binding exchange and then runs what the case scripted.
struct Bare {
    /// The world both machines run in.
    sim: Sim,
    /// The beacon the viewer's manager registers with, held for the case's lifetime.
    _beacon: TestBeacon,
    /// The machine that watches, held so its root outlives the connection.
    _viewer: Machine,
    /// The machine the hand-built peer stands for.
    watched: Machine,
    /// The viewer's manager, its endpoint and the accept loop.
    managed: Managed,
    /// The screen layer the case drives, exactly as the machine runner builds one.
    views: Arc<Views>,
}

impl Bare {
    /// A viewer over a live connection to a peer that answers the binding exchange and then runs
    /// `answer` on the connection it was offered.
    async fn start(
        sink: Arc<Viewer>,
        answer: impl FnOnce(Connection) -> tokio::task::JoinHandle<()> + Send + 'static,
    ) -> Result<Self, String> {
        Self::start_over(sink, Spawning::Normally, answer).await
    }

    /// The same, with the runtime the view's own task is spawned on.
    async fn start_over(
        sink: Arc<Viewer>,
        spawning: Spawning,
        answer: impl FnOnce(Connection) -> tokio::task::JoinHandle<()> + Send + 'static,
    ) -> Result<Self, String> {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (viewer, watched) = sim.trusting_pair().map_err(io_error)?;
        let runtime = match spawning {
            Spawning::Normally => sim.clock().runtime(),
            Spawning::Dropped => sim.clock().dropping_runtime(),
        };
        for (machine, peer) in [(&viewer, &watched), (&watched, &viewer)] {
            machine
                .records()
                .record_pairing(peer.identity.public_key(), NOW)
                .map_err(|error| error.to_string())?;
            machine
                .records()
                .record_address(&peer.fingerprint(), peer.addr(), NOW)
                .map_err(|error| error.to_string())?;
        }
        let managed = Managed::start(&sim, &beacon, &viewer, &viewer.records())?;
        // The far side holds its endpoint for the case's lifetime: dropping it would close the
        // connection under the view, and the endpoint is the only thing that answers the
        // transport's own pings.
        let endpoint = watched.endpoint().map_err(|error| error.to_string())?;
        let _peer = tokio::spawn(async move {
            let mut answer = Some(answer);
            let mut held = Vec::new();
            while let Some(incoming) = endpoint.accept().await {
                let Ok(connecting) = incoming.accept() else {
                    continue;
                };
                let Ok(connection) = connecting.await else {
                    continue;
                };
                held.push(connection.clone());
                if let Some(answer) = answer.take() {
                    drop(answer(connection));
                }
            }
            drop(held);
        });
        let views = Arc::new(mahbot_peers::internals::peer::screen::open(
            viewer.records(),
            viewer.audit()?,
            Arc::new(NoFloor),
            Arc::new(SimMoment::new(sim.clock().clone(), NOW)),
            None,
            Some(Arc::clone(&sink) as Arc<dyn Frames + Send + Sync>),
            None,
            runtime,
        ));
        within(
            &sim,
            BUDGET,
            managed
                .connections
                .connect(&managed.endpoint, &watched.fingerprint()),
        )
        .await?
        .map_err(|error| error.to_string())?;
        wait_live(&sim, &managed.connections, &watched.fingerprint()).await?;
        Ok(Self {
            sim,
            _beacon: beacon,
            _viewer: viewer,
            watched,
            managed,
            views,
        })
    }

    /// Start one view of the hand-built peer's screen, driving the clock.
    async fn view(&self, want: Want) -> Result<Result<View, ViewRefusal>, String> {
        within(
            &self.sim,
            BUDGET,
            mahbot_peers::internals::peer::screen::start(
                &self.views,
                &self.managed.connections,
                &self.watched.fingerprint(),
                want,
            ),
        )
        .await
        .map_err(|spent| format!("the start was not answered: {spent}"))
    }
}

/// Answer the binding exchange, which owns the first stream a kept connection carries.
async fn answer_exchange(connection: &Connection) {
    if let Ok((mut send, mut recv)) = connection.accept_bi().await {
        let _ = recv.read_to_end(1024).await;
        let _ = send.finish();
    }
}

/// Read a request's opening bytes: what it asks is the viewer's business and this side has none.
async fn read_request(recv: &mut RecvStream) {
    let mut request = [0u8; 256];
    let _ = recv.read(&mut request).await;
}

/// One screen frame: its magic, the version this build writes, the body's length and the body.
fn screen_frame(magic: &[u8], body: &[u8]) -> Vec<u8> {
    let mut bytes = magic.to_vec();
    bytes.push(1);
    bytes.extend_from_slice(
        &u32::try_from(body.len())
            .expect("a screen frame's body is far below four gibibytes")
            .to_be_bytes(),
    );
    bytes.extend_from_slice(body);
    bytes
}

/// The allowed answer a hand-built watched machine writes for `want`.
fn allowed(want: Want) -> Vec<u8> {
    screen_frame(
        b"mahbot-peer-screen-answer",
        &[
            field(0x01, &[1]),
            field(
                0x02,
                &u32::try_from(want.bytes)
                    .expect("a view's frame cap is bounded")
                    .to_be_bytes(),
            ),
            field(
                0x03,
                &u32::try_from(want.every.as_millis())
                    .expect("a view's interval is bounded")
                    .to_be_bytes(),
            ),
        ]
        .concat(),
    )
}

/// The header of one frame of picture, stating that `length` body bytes follow it.
fn picture_header(length: usize) -> Vec<u8> {
    let mut bytes = b"mahbot-peer-frame".to_vec();
    bytes.push(1);
    bytes.extend_from_slice(
        &u32::try_from(length)
            .expect("a frame's body is far below four gibibytes")
            .to_be_bytes(),
    );
    bytes
}

// ---------------------------------------------------------------------------
// A person's stop
// ---------------------------------------------------------------------------

/// The viewer's own product stopping a view ends it as `Stopped`, the watched machine's surface is
/// emptied of it, and its person is told the view ended.
pub(crate) fn the_viewers_stop_ends_the_view() -> Result<(), String> {
    block_on(async {
        let reel = showing();
        let viewer = Viewer::taking();
        let notices = Notices::new();
        let duo = Duo::start(watching(&viewer), serving(&reel, Some(&notices))).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let view = start_view(&duo, ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        until(
            duo.sim(),
            "the watched machine never showed the view",
            || duo.right_runner().machine.views().running().len() == 1,
        )
        .await?;
        view.stop();
        until(duo.sim(), "the viewer's stop never ended the view", || {
            view.state().is_over()
        })
        .await?;
        let ended = ViewState::Ended {
            outcome: ViewOutcome::Stopped,
        };
        if view.state() != ended {
            return Err(format!(
                "the viewer's stop ended the view as {:?}, not {ended:?}",
                view.state()
            ));
        }
        until(
            duo.sim(),
            "a stopped view still runs on the watched machine",
            || duo.right_runner().machine.views().running().is_empty(),
        )
        .await?;
        let told = vec![duo.left().fingerprint()];
        if notices.ended() != told {
            return Err(format!(
                "the watched person was told {:?} ended, not {told:?}",
                notices.ended()
            ));
        }
        Ok(())
    })
}

/// A viewer's own stop reaches the watched machine while its capture supply is answering
/// `Waiting` — a person is being asked — rather than only when the next frame arrives: the view
/// ends as `Stopped`, the watched machine stops naming it, and its person is told once, all within
/// a second of the stop and long before the stall bound.
pub(crate) fn a_viewers_stop_reaches_a_waiting_capture() -> Result<(), String> {
    block_on(async {
        let reel = Reel::scripted(vec![Captured::Waiting]);
        let viewer = Viewer::taking();
        let notices = Notices::new();
        let duo = Duo::start(watching(&viewer), serving(&reel, Some(&notices))).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let view = start_view(&duo, ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        until(
            duo.sim(),
            "the watched machine never showed the view",
            || duo.right_runner().machine.views().running().len() == 1,
        )
        .await?;
        until(duo.sim(), "the supply was never asked for a frame", || {
            reel.captures() >= 1
        })
        .await?;
        view.stop();
        // Two seconds: the viewer's loop looks at the stop every tenth of one, and the watched
        // machine's prompt is given up when the viewer's stream ends.
        duo.advance(Duration::from_secs(1)).await;
        duo.advance(Duration::from_secs(1)).await;
        let ended = ViewState::Ended {
            outcome: ViewOutcome::Stopped,
        };
        if view.state() != ended {
            return Err(format!(
                "the viewer's stop ended the view as {:?}, not {ended:?}",
                view.state()
            ));
        }
        until(
            duo.sim(),
            "a stopped view still runs on the watched machine",
            || duo.right_runner().machine.views().running().is_empty(),
        )
        .await?;
        let told = vec![duo.left().fingerprint()];
        if notices.ended() != told {
            return Err(format!(
                "the watched person was told {:?} ended, not {told:?}",
                notices.ended()
            ));
        }
        Ok(())
    })
}

/// A viewer's own stop taken while its sink holds a frame ends the view at once rather than
/// waiting out the sink's stall bound: the stop is this machine's own and outranks a picture its
/// product is still chewing on. The watched machine stops naming the view and its person is told
/// once, long before the stall bound would have ended it as a sink that took nothing.
pub(crate) fn a_viewers_stop_ends_a_held_frame() -> Result<(), String> {
    block_on(async {
        let reel = showing();
        let viewer = Viewer::scripted(vec![Taken::NotNow]);
        let notices = Notices::new();
        let duo = Duo::start(watching(&viewer), serving(&reel, Some(&notices))).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let view = start_view(&duo, ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        until(duo.sim(), "the sink was never offered a frame", || {
            viewer.offered() >= 1
        })
        .await?;
        view.stop();
        let ended = ViewState::Ended {
            outcome: ViewOutcome::Stopped,
        };
        if view.state() != ended {
            return Err(format!(
                "the viewer's stop left the held view as {:?}, not {ended:?}",
                view.state()
            ));
        }
        // A second, where the stall bound is a minute: the stop must not wait for the sink.
        duo.advance(Duration::from_secs(1)).await;
        until(duo.sim(), "a held frame outlived the viewer's stop", || {
            duo.right_runner().machine.views().running().is_empty()
        })
        .await?;
        let told = vec![duo.left().fingerprint()];
        if notices.ended() != told {
            return Err(format!(
                "the watched person was told {:?} ended, not {told:?}",
                notices.ended()
            ));
        }
        Ok(())
    })
}

/// The watched machine's person stopping a view ends it as `StoppedByWatch`, records the act, and
/// leaves the right where it was: the pair still holds it and a fresh start runs.
pub(crate) fn the_watched_persons_stop_ends_the_view() -> Result<(), String> {
    block_on(async {
        let reel = showing();
        let viewer = Viewer::taking();
        let notices = Notices::new();
        let duo = Duo::start(watching(&viewer), serving(&reel, Some(&notices))).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let view = start_view(&duo, ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        until(
            duo.sim(),
            "the watched machine never showed the view",
            || duo.right_runner().machine.views().running().len() == 1,
        )
        .await?;
        if !duo
            .right_runner()
            .machine
            .views()
            .stop(&duo.left().fingerprint(), person("egor")?)
        {
            return Err("the watched person's stop found no view".to_owned());
        }
        // A person's stop needs no round: the view is gone from the surface the moment the stop
        // answers, so the product can start a fresh one without waiting for a cadence.
        if !duo.right_runner().machine.views().running().is_empty() {
            return Err("a stopped view still runs on the watched machine".to_owned());
        }
        // The end is announced where the stop happens, not where the served task unwinds: a fresh
        // start that follows at once must not report the old view's end after the new view's start.
        if notices.ended().len() != 1 {
            return Err(format!(
                "the watched person was told of {} ends the moment the stop answered",
                notices.ended().len()
            ));
        }
        until(
            duo.sim(),
            "the watched person's stop never ended the view",
            || view.state().is_over(),
        )
        .await?;
        let ended = ViewState::Ended {
            outcome: ViewOutcome::StoppedByWatch,
        };
        if view.state() != ended {
            return Err(format!(
                "the watched person's stop ended the view as {:?}, not {ended:?}",
                view.state()
            ));
        }
        let stops = duo
            .entries(duo.right())?
            .iter()
            .filter(|act| matches!(act, Act::ScreenStopped { .. }))
            .count();
        if stops != 1 {
            return Err(format!("the log holds {stops} stops, not one"));
        }
        // The stop ended the view and nothing else: the pair keeps the right, so a fresh start is
        // answered with a running view rather than a refusal.
        let again = start_view(&duo, ASK)
            .await?
            .map_err(|refusal| format!("the start after a stop was refused: {refusal}"))?;
        until(duo.sim(), "a fresh view never ran after a stop", || {
            duo.right_runner().machine.views().running().len() == 1 && notices.started().len() == 2
        })
        .await?;
        // Two starts and one end: the new view's start was announced after the old view's end, so
        // a product tracking being-watched cannot read the end as the new view's.
        if notices.ended().len() != 1 {
            return Err(format!(
                "a stop followed by a fresh start left {} ends",
                notices.ended().len()
            ));
        }
        again.stop();
        Ok(())
    })
}

/// A person's stop is written whatever the peer-driven part of the log holds: the entry lands in
/// the person's own part, the view ends as `StoppedByWatch`, and neither part gives anything away.
pub(crate) fn a_stop_is_recorded_when_the_log_is_full() -> Result<(), String> {
    block_on(async {
        let reel = showing();
        let viewer = Viewer::taking();
        let duo = Duo::start(watching(&viewer), serving(&reel, None)).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        // A log whose parts are small enough to fill here rather than with sixteen mebibytes.
        small_log(duo.right())?;
        let view = start_view(&duo, ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        until(
            duo.sim(),
            "the watched machine never showed the view",
            || duo.right_runner().machine.views().running().len() == 1,
        )
        .await?;
        // The view's own entry is the last one, and it is peer-driven: the fill repeats it until
        // that part has no room left.
        fill_log(duo.right(), SMALL_LOG_BYTES)?;
        let held = duo
            .right()
            .audit()?
            .removed()
            .map_err(|error| error.to_string())?;
        let before = duo.right().storage().read_audit().map_err(io_error)?.len() as u64;
        if before <= AUDIT_HEADER as u64 + LEAST_PART {
            return Err(format!(
                "the fill left {before} bytes, less than the header and the part a peer may \
                 fill, so nothing was proved"
            ));
        }
        if !duo
            .right_runner()
            .machine
            .views()
            .stop(&duo.left().fingerprint(), person("egor")?)
        {
            return Err("the watched person's stop found no view".to_owned());
        }
        until(
            duo.sim(),
            "the watched person's stop never ended the view",
            || view.state().is_over(),
        )
        .await?;
        let ended = ViewState::Ended {
            outcome: ViewOutcome::StoppedByWatch,
        };
        if view.state() != ended {
            return Err(format!(
                "a stop with the peer's part full ended the view as {:?}, not {ended:?}",
                view.state()
            ));
        }
        let stops = duo
            .entries(duo.right())?
            .iter()
            .filter(|act| matches!(act, Act::ScreenStopped { .. }))
            .count();
        if stops != 1 {
            return Err(format!(
                "a stop with the peer's part full was recorded {stops} times, not once"
            ));
        }
        let after = duo
            .right()
            .audit()?
            .removed()
            .map_err(|error| error.to_string())?;
        if after != held {
            return Err(format!(
                "the stop made the log give up entries: {held:?} before it, {after:?} after"
            ));
        }
        let size = duo.right().storage().read_audit().map_err(io_error)?.len() as u64;
        if size <= before {
            return Err("the stop wrote no entry of its own".to_owned());
        }
        if size > MAX_FILE_BYTES {
            return Err("the person's stop took the log past its cap".to_owned());
        }
        Ok(())
    })
}

/// A sink holding a frame does not keep a view alive past the watched person's stop: with a frame
/// genuinely in flight and the sink answering `NotNow`, the stop ends the view as
/// `StoppedByWatch` within `TRUST_POLL`, both machines' surfaces are emptied of it, and the
/// watched person is told once.
pub(crate) fn a_held_frame_ends_on_the_watched_persons_stop() -> Result<(), String> {
    block_on(async {
        let reel = showing();
        let viewer = Viewer::scripted(vec![Taken::NotNow]);
        let notices = Notices::new();
        let duo = Duo::start(watching(&viewer), serving(&reel, Some(&notices))).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let view = start_view(&duo, ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        // A frame is in flight when the watched machine has captured one and the sink has been
        // offered it and held it.
        until(
            duo.sim(),
            "the watched machine never captured a frame",
            || reel.captures() >= 1,
        )
        .await?;
        until(duo.sim(), "the sink was never offered a frame", || {
            viewer.offered() >= 1
        })
        .await?;
        if !duo
            .right_runner()
            .machine
            .views()
            .stop(&duo.left().fingerprint(), person("egor")?)
        {
            return Err("the watched person's stop found no view".to_owned());
        }
        duo.advance(TRUST_POLL + Duration::from_secs(1)).await;
        until(
            duo.sim(),
            "the watched person's stop never ended the held view",
            || view.state().is_over(),
        )
        .await?;
        let ended = ViewState::Ended {
            outcome: ViewOutcome::StoppedByWatch,
        };
        if view.state() != ended {
            return Err(format!(
                "a stop taken while a frame was held ended the view as {:?}, not {ended:?}",
                view.state()
            ));
        }
        until(duo.sim(), "a stopped view still runs on a machine", || {
            duo.left_runner().machine.views().running().is_empty()
                && duo.right_runner().machine.views().running().is_empty()
        })
        .await?;
        let told = vec![duo.left().fingerprint()];
        if notices.ended() != told {
            return Err(format!(
                "the watched person was told {:?} ended, not {told:?}",
                notices.ended()
            ));
        }
        Ok(())
    })
}

/// A stop for a pair with no view of this machine's screen running is answered as nothing to stop,
/// on either machine, rather than as a fault.
pub(crate) fn a_stop_with_nothing_running_answers_nothing() -> Result<(), String> {
    block_on(async {
        let reel = showing();
        let viewer = Viewer::taking();
        let duo = Duo::start(watching(&viewer), serving(&reel, None)).await?;
        for (views, peer) in [
            (duo.right_runner().machine.views(), duo.left()),
            (duo.left_runner().machine.views(), duo.right()),
        ] {
            if views.stop(&peer.fingerprint(), person("egor")?) {
                return Err(format!(
                    "a stop for {} with no view answered as one",
                    peer.fingerprint()
                ));
            }
        }
        Ok(())
    })
}

/// A person withdrawing the right under a running view ends it as `RightWithdrawn` within the round
/// the keeper already runs, without the viewer asking anything.
pub(crate) fn a_withdrawn_right_ends_the_view() -> Result<(), String> {
    block_on(async {
        let reel = showing();
        let viewer = Viewer::taking();
        let duo = Duo::start(watching(&viewer), serving(&reel, None)).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let view = start_view(&duo, ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        until(
            duo.sim(),
            "the watched machine never showed the view",
            || duo.right_runner().machine.views().running().len() == 1,
        )
        .await?;
        duo.withdraw_screen(duo.right(), duo.left())?;
        duo.advance(TRUST_POLL + Duration::from_secs(1)).await;
        until(duo.sim(), "the withdrawal never ended the view", || {
            view.state().is_over()
        })
        .await?;
        if !matches!(
            view.state(),
            ViewState::Ended {
                outcome: ViewOutcome::RightWithdrawn { .. }
            }
        ) {
            return Err(format!(
                "the withdrawal ended the view as {:?}, not a withdrawn right",
                view.state()
            ));
        }
        Ok(())
    })
}

/// A right withdrawn while the viewer's sink holds a frame ends the view as
/// `RightWithdrawn { at }` within `TRUST_POLL` of the withdrawal: the acknowledgement wait re-reads
/// the right, so a viewer that never takes a frame is not left holding a picture nobody may see.
pub(crate) fn a_held_frame_ends_on_a_withdrawal() -> Result<(), String> {
    block_on(async {
        let reel = showing();
        let viewer = Viewer::scripted(vec![Taken::NotNow]);
        let duo = Duo::start(watching(&viewer), serving(&reel, None)).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let view = start_view(&duo, ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        until(
            duo.sim(),
            "the watched machine never captured a frame",
            || reel.captures() >= 1,
        )
        .await?;
        until(duo.sim(), "the sink was never offered a frame", || {
            viewer.offered() >= 1
        })
        .await?;
        duo.withdraw_screen(duo.right(), duo.left())?;
        duo.advance(TRUST_POLL + Duration::from_secs(1)).await;
        until(
            duo.sim(),
            "the withdrawal never ended the held view",
            || view.state().is_over(),
        )
        .await?;
        let ended = ViewState::Ended {
            outcome: ViewOutcome::RightWithdrawn { at: NOW },
        };
        if view.state() != ended {
            return Err(format!(
                "a withdrawal under a held frame ended the view as {:?}, not {ended:?}",
                view.state()
            ));
        }
        Ok(())
    })
}

/// A viewer whose sink holds each frame just under the round cannot stretch the watched machine's
/// re-read of the right: a withdrawal taken while a frame is held ends the view within one round
/// of the last re-check, not after two.
pub(crate) fn a_slow_sink_cannot_stretch_the_round() -> Result<(), String> {
    block_on(async {
        let reel = showing();
        // Each frame is held for 4.8 seconds — just under the five-second round — and then taken,
        // which is the pace that stretched two independent check clocks to almost ten seconds.
        let mut script = vec![Taken::NotNow; 48];
        script.push(Taken::Accepted);
        let viewer = Viewer::cycled(script);
        let notices = Notices::new();
        let duo = Duo::start(watching(&viewer), serving(&reel, Some(&notices))).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let view = start_view(&duo, ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        until(duo.sim(), "the sink was never offered a frame", || {
            viewer.offered() >= 1
        })
        .await?;
        let withdrew_at = duo.sim().clock().elapsed();
        duo.withdraw_screen(duo.right(), duo.left())?;
        until(
            duo.sim(),
            "the withdrawal never ended the held view",
            || view.state().is_over(),
        )
        .await?;
        let spent = duo.sim().clock().elapsed().saturating_sub(withdrew_at);
        let ended = ViewState::Ended {
            outcome: ViewOutcome::RightWithdrawn { at: NOW },
        };
        if view.state() != ended {
            return Err(format!(
                "a withdrawal under a slow sink ended the view as {:?}, not {ended:?}",
                view.state()
            ));
        }
        if spent > TRUST_POLL + Duration::from_secs(1) {
            return Err(format!(
                "a withdrawal under a slow sink ended the view after {spent:?}, past the \
                 {TRUST_POLL:?} round"
            ));
        }
        until(
            duo.sim(),
            "the watched machine still listed the ended view",
            || duo.right_runner().machine.views().running().is_empty(),
        )
        .await?;
        let told = vec![duo.left().fingerprint()];
        if notices.ended() != told {
            return Err(format!(
                "the watched person was told {:?} ended, not {told:?}",
                notices.ended()
            ));
        }
        Ok(())
    })
}

/// A product callback that panics — the viewer's sink or the watched machine's capture supply — is
/// an outcome, not a decision: the view ends with its own class, neither machine keeps a phantom
/// view in `running()`, a later start for the same pair runs, and the pair's runner lives on.
pub(crate) fn a_panicking_callback_leaves_no_phantom_view() -> Result<(), String> {
    block_on(async {
        // The viewer's sink panics: the view ends as the sink refusing, and the pair is free.
        let reel = showing();
        let duo = Duo::start(watching(&Viewer::panicking()), serving(&reel, None)).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let view = start_view(&duo, ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        until(duo.sim(), "a panicking sink never ended the view", || {
            view.state().is_over()
        })
        .await?;
        let ended = ViewState::Ended {
            outcome: ViewOutcome::SinkRefused,
        };
        if view.state() != ended {
            return Err(format!(
                "a panicking sink ended the view as {:?}, not {ended:?}",
                view.state()
            ));
        }
        until(duo.sim(), "a panicking sink left a phantom view", || {
            duo.left_runner().machine.views().running().is_empty()
                && duo.right_runner().machine.views().running().is_empty()
        })
        .await?;
        if matches!(
            start_view(&duo, ASK).await?,
            Err(ViewRefusal::AlreadyRunning)
        ) {
            return Err(
                "a panicked view left a phantom entry: the next start was refused".to_owned(),
            );
        }

        // The watched machine's capture panics: the view ends as a failed capture, and a restarted
        // machine with a working supply serves the pair again.
        let duo = Duo::start(
            watching(&Viewer::taking()),
            serving(&Reel::panicking(), None),
        )
        .await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let view = start_view(&duo, ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        until(
            duo.sim(),
            "a panicking capture never ended the view",
            || view.state().is_over(),
        )
        .await?;
        let ended = ViewState::Ended {
            outcome: ViewOutcome::CaptureFailed,
        };
        if view.state() != ended {
            return Err(format!(
                "a panicking capture ended the view as {:?}, not {ended:?}",
                view.state()
            ));
        }
        until(duo.sim(), "a panicking capture left a phantom view", || {
            duo.right_runner().machine.views().running().is_empty()
        })
        .await?;
        // The panic was the supply's, not the pair's: the runner that serves the pair is still
        // there, which is what makes a view's faults outcomes rather than decisions.
        if duo.right_runner().any_ended() {
            return Err("a panicking capture ended the watched machine's runner".to_owned());
        }
        Ok(())
    })
}

/// A product's notice is not a decision either: a watcher that panics on every call leaves the view
/// running and its frames arriving, a person's stop still ends the view through the panicking
/// notice, and the pair's runner is still there to serve.
pub(crate) fn a_panicking_watcher_leaves_the_view_running() -> Result<(), String> {
    block_on(async {
        let reel = showing();
        let viewer = Viewer::taking();
        let watched = Supplies {
            capture: Some(Arc::clone(&reel) as Arc<dyn Capture + Send + Sync>),
            watcher: Some(Arc::new(Shouting) as Arc<dyn Watcher + Send + Sync>),
            ..Supplies::default()
        };
        let duo = Duo::start(watching(&viewer), watched).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let view = start_view(&duo, ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        until(duo.sim(), "a panicking watcher stopped the frames", || {
            viewer.count() >= 3
        })
        .await?;
        if view.state().is_over() {
            return Err(format!(
                "a panicking watcher ended the view as {:?}",
                view.state()
            ));
        }
        if !duo
            .right_runner()
            .machine
            .views()
            .stop(&duo.left().fingerprint(), person("egor")?)
        {
            return Err("a panicking watcher lost the view the stop names".to_owned());
        }
        until(duo.sim(), "a panicking watcher kept a stopped view", || {
            view.state().is_over()
        })
        .await?;
        if duo.right_runner().any_ended() {
            return Err("a panicking watcher ended the watched machine's runner".to_owned());
        }
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// Where a start is counted, and what a product's panic is called
// ---------------------------------------------------------------------------

/// A watched machine running the real layer, with a viewer that is a connection manager and nothing
/// else: [`Bare`]'s mirror, where it is the near side that is a transport.
///
/// The product's own verb always writes a whole request, so a case that has to write part of one —
/// to show where a start is counted — needs the viewer to be a transport. This is that state for the
/// watched side: the machine the peer watches runs its own runner and answers as a product's does,
/// and the viewer opens whatever streams it likes on the pair's connection.
struct BareViewer {
    /// The world both machines run in.
    sim: Sim,
    /// The beacon the watched machine registers with, held for the case's lifetime.
    _beacon: TestBeacon,
    /// The machine that watches, whose fingerprint a grant names.
    viewer: Machine,
    /// The machine being watched, whose root a case reads.
    watched: Machine,
    /// The watched machine's runner: its accept loop, its presence and its peer runner.
    runner: Arc<Runner>,
    /// The viewer's connection manager, which is all the viewer is.
    managed: Managed,
}

impl BareViewer {
    /// Two machines paired through their records, the watched one running its own runner over
    /// `supplies`, the viewer holding the pair's connection.
    async fn start(supplies: Supplies) -> Result<Self, String> {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (viewer, watched) = sim.trusting_pair().map_err(io_error)?;
        for (machine, peer) in [(&viewer, &watched), (&watched, &viewer)] {
            machine
                .records()
                .record_pairing(peer.identity.public_key(), NOW)
                .map_err(|error| error.to_string())?;
            machine
                .records()
                .record_address(&peer.fingerprint(), peer.addr(), NOW)
                .map_err(|error| error.to_string())?;
        }
        let executions = Executions::new(sim.clock().runtime());
        let runner = pairing::runner(
            &sim,
            &beacon,
            &watched,
            supplies,
            Some(pairing::binding(RIGHT_ASSISTANT)?),
            &executions,
        )?;
        runner.run();
        runner.run_peer(&viewer)?;
        let managed = Managed::start(&sim, &beacon, &viewer, &viewer.records())?;
        let this = Self {
            sim,
            _beacon: beacon,
            viewer,
            watched,
            runner,
            managed,
        };
        this.connection().await?;
        Ok(this)
    }

    /// The pair's live connection, once the watched machine has dialled and the exchange is done.
    async fn connection(&self) -> Result<Connection, String> {
        wait_live(
            &self.sim,
            &self.managed.connections,
            &self.watched.fingerprint(),
        )
        .await
    }

    /// The machine that watches, as a case names it in a grant.
    fn viewer(&self) -> &Machine {
        &self.viewer
    }

    /// The watched machine's own screen layer, as its runner built it.
    fn views(&self) -> &Arc<Views> {
        self.runner.machine.views()
    }

    /// A person on the watched machine binds the pair to its own assistant, as the ceremony does,
    /// and grants the viewer the right to see its screen.
    fn grant_screen(&self) -> Result<(), String> {
        let viewer = self.viewer().fingerprint();
        let assistant = Label::new(RIGHT_ASSISTANT).map_err(|error| error.to_string())?;
        let rights = self.watched.rights()?;
        rights
            .bind(&viewer, binding("egor", "laptop", &assistant)?, NOW)
            .map_err(|error| error.to_string())?;
        rights
            .grant(
                &Pair::new(viewer, &assistant),
                Capability::SEE_SCREEN,
                Authority::Person(person("egor")?),
                None,
                NOW,
            )
            .map_err(|error| error.to_string())?;
        Ok(())
    }

    /// Open one stream on the pair's connection, driving the clock.
    async fn stream(&self, connection: &Connection) -> Result<(SendStream, RecvStream), String> {
        within(&self.sim, BUDGET, connection.open_bi())
            .await
            .map_err(|spent| format!("the stream was never opened: {spent}"))?
            .map_err(|error| format!("the stream was never opened: {error}"))
    }
}

/// One whole request for `want`, as the library's own viewer writes it.
fn request(want: Want) -> Vec<u8> {
    let body = [
        field(
            0x01,
            &u32::try_from(want.bytes)
                .expect("a view's frame cap is bounded")
                .to_be_bytes(),
        ),
        field(
            0x02,
            &u32::try_from(want.every.as_millis())
                .expect("a view's interval is bounded")
                .to_be_bytes(),
        ),
    ]
    .concat();
    let mut bytes = request_header(body.len());
    bytes.extend_from_slice(&body);
    bytes
}

/// The header of one screen request, stating that `length` body bytes follow it.
fn request_header(length: usize) -> Vec<u8> {
    let mut bytes = b"mahbot-peer-screen".to_vec();
    bytes.push(1);
    bytes.extend_from_slice(
        &u32::try_from(length)
            .expect("a request's body is far below four gibibytes")
            .to_be_bytes(),
    );
    bytes
}

/// One field of an answer frame's body, by tag.
fn answer_field(answer: &[u8], tag: u8) -> Option<&[u8]> {
    // The answer's magic, then its version byte and its stated body length.
    let mut rest = answer.get(b"mahbot-peer-screen-answer".len() + 1 + 4..)?;
    while let Some((&found, tail)) = rest.split_first() {
        let (length, tail) = tail.split_at_checked(2)?;
        let (body, tail) =
            tail.split_at_checked(usize::from(u16::from_be_bytes([length[0], length[1]])))?;
        if found == tag {
            return Some(body);
        }
        rest = tail;
    }
    None
}

/// Read one answer frame, driving the clock, and answer its status byte.
async fn answer_status(sim: &Sim, recv: &mut RecvStream) -> Result<u8, String> {
    let bytes = within(sim, BUDGET, recv.read_to_end(256))
        .await
        .map_err(|spent| format!("the answer never arrived: {spent}"))?
        .map_err(|error| format!("the answer could not be read: {error}"))?;
    match answer_field(&bytes, 0x01) {
        Some([status]) => Ok(*status),
        _ => Err(format!("the answer carries no status: {bytes:?}")),
    }
}

/// A start is counted when the request's first bytes arrive, not after the whole request is read: a
/// peer spends one start per request this build cannot decode, and its seventh request is answered
/// `TooManyStarts` while the rest of that request is still missing. The answer arriving at all is
/// the proof — a machine that counted after the read would wait for a body that never comes — and
/// nothing is captured or recorded for any of the seven.
pub(crate) fn a_start_is_counted_at_the_requests_first_bytes() -> Result<(), String> {
    block_on(async {
        const UNREADABLE: u8 = 10;
        const TOO_MANY_STARTS: u8 = 8;
        let reel = showing();
        let bare = BareViewer::start(serving(&reel, None)).await?;
        let connection = bare.connection().await?;
        // A whole request with an empty body: this build cannot decode it, so each of the six is
        // answered as much, which is how the case knows each one was counted.
        for spent in 1..=STARTS {
            let (mut send, mut recv) = bare.stream(&connection).await?;
            send.write_all(&request_header(0))
                .await
                .map_err(|error| format!("the stream took no request: {error}"))?;
            let _ = send.finish();
            let status = answer_status(&bare.sim, &mut recv).await?;
            if status != UNREADABLE {
                return Err(format!(
                    "request {spent} of {STARTS} was answered with status {status}, not an \
                     unreadable request"
                ));
            }
        }
        // The seventh claims a body it never sends, and is answered before the body arrives.
        let (mut send, mut recv) = bare.stream(&connection).await?;
        let mut partial = request_header(64);
        partial.extend_from_slice(&[0u8; 20]);
        send.write_all(&partial)
            .await
            .map_err(|error| format!("the stream took no request: {error}"))?;
        let status = answer_status(&bare.sim, &mut recv).await?;
        if status != TOO_MANY_STARTS {
            return Err(format!(
                "a request still arriving was answered with status {status}, not that the pair \
                 started too many views"
            ));
        }
        if reel.captures() != 0 {
            return Err(format!(
                "a machine that allowed no view captured {} frames",
                reel.captures()
            ));
        }
        let log = bare.watched.audit().map_err(|error| error.to_string())?;
        if log
            .entries()
            .map_err(|error| error.to_string())?
            .iter()
            .any(|entry| matches!(entry.act, Act::ScreenAllowed { .. }))
        {
            return Err("a machine that allowed no view wrote one".to_owned());
        }
        Ok(())
    })
}

/// A supply that panics when it is asked whether it can capture is reported as `Failed`: the viewer
/// is told that machine's screen supply failed, not that the machine has no screen and not that its
/// person refused, and nothing is captured or recorded.
pub(crate) fn a_supply_that_panics_before_a_view_is_failed() -> Result<(), String> {
    block_on(async {
        let reel = Reel::panicking_at_the_preflight();
        let viewer = Viewer::taking();
        let duo = Duo::start(watching(&viewer), serving(&reel, None)).await?;
        duo.grant_screen(duo.right(), duo.left(), None)?;
        let refusal = start_view(&duo, ASK).await?.err();
        if refusal != Some(ViewRefusal::Failed) {
            return Err(format!(
                "a supply that panicked at its pre-flight was answered {refusal:?}, not that it \
                 failed"
            ));
        }
        if reel.captures() != 0 {
            return Err(format!(
                "a machine whose supply panicked captured {} frames",
                reel.captures()
            ));
        }
        if let Some(act) = screen_acts(&duo.entries(duo.right())?).first() {
            return Err(format!("a view that was refused wrote {act:?}"));
        }
        // The panic is the product's, and the pair carries on without it.
        if duo.left_runner().peer_state(duo.right()).is_none() {
            return Err("a panicking supply took the pair's runner with it".to_owned());
        }
        Ok(())
    })
}

/// A view whose task is dropped with the machine ends as `Unknown` and leaves nothing behind: the
/// class says the layer cannot name why, which is what it observed, and this machine's own
/// `Views::running` no longer lists it. The watched side here is a hand-built peer with no surface,
/// so the viewer's listing is the one there is to check.
pub(crate) fn a_task_that_ends_without_a_cause_is_unknown() -> Result<(), String> {
    block_on(async {
        let sink = Viewer::taking();
        let bare = Bare::start_over(sink, Spawning::Dropped, |connection| {
            tokio::spawn(async move {
                answer_exchange(&connection).await;
                let Ok((mut send, mut recv)) = connection.accept_bi().await else {
                    return;
                };
                read_request(&mut recv).await;
                let _ = send.write_all(&allowed(ASK)).await;
                // The viewer's task is dropped where it stands, so nothing more is read.
                let _ = send.stopped().await;
            })
        })
        .await?;
        let view = bare
            .view(ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        let ended = ViewState::Ended {
            outcome: ViewOutcome::Unknown,
        };
        if view.state() != ended {
            return Err(format!(
                "a view whose task was dropped ended as {:?}, not {ended:?}",
                view.state()
            ));
        }
        if !bare.views.running().is_empty() {
            return Err(format!(
                "a dropped task left {} views running",
                bare.views.running().len()
            ));
        }
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// A viewer that cannot acknowledge, and the bytes it hears instead
// ---------------------------------------------------------------------------

/// A viewer whose acknowledgement the stream will not take ends the view as `Unsent`: the
/// connection and the watched machine are both still there, and the class names this machine's own
/// failure rather than the far side going away.
///
/// The far side closes the half the acknowledgement travels on before it writes the picture, so the
/// write is one this machine cannot make; everything else about the pair stays healthy. A viewer
/// that could write it would go on reading and end only at `SCREEN_SILENCE`, which this case never
/// reaches, so the outcome itself is the proof that the acknowledgement failed.
pub(crate) fn a_viewer_that_cannot_acknowledge_says_so() -> Result<(), String> {
    block_on(async {
        let sink = Viewer::taking();
        let bare = Bare::start(Arc::clone(&sink), |connection| {
            tokio::spawn(async move {
                answer_exchange(&connection).await;
                let Ok((mut send, mut recv)) = connection.accept_bi().await else {
                    return;
                };
                read_request(&mut recv).await;
                // The acknowledgement's half, gone before the picture: the connection and this
                // machine are untouched.
                let _ = recv.stop(VarInt::from_u32(0));
                if send.write_all(&allowed(ASK)).await.is_err() {
                    return;
                }
                if send.write_all(&picture_header(4)).await.is_err() {
                    return;
                }
                let _ = send.write_all(&[7u8; 4]).await;
                std::future::pending::<()>().await;
            })
        })
        .await?;
        let view = bare
            .view(ASK)
            .await?
            .map_err(|refusal| format!("the view was refused: {refusal}"))?;
        until(
            &bare.sim,
            "a viewer that could not acknowledge never ended the view",
            || view.state().is_over(),
        )
        .await?;
        let ended = ViewState::Ended {
            outcome: ViewOutcome::Unsent,
        };
        if view.state() != ended {
            return Err(format!(
                "a viewer whose acknowledgement could not be written ended the view as {:?}, not \
                 {ended:?}",
                view.state()
            ));
        }
        if sink.count() != 1 {
            return Err(format!(
                "a frame the sink took before the acknowledgement failed was counted {} times",
                sink.count()
            ));
        }
        Ok(())
    })
}

/// A word this build cannot read is `Unreadable` wherever it arrives: at the top of the loop, and
/// while the viewer is listening past an acknowledgement it could not write. One fact, one class —
/// the same bytes never become "the watched machine went away" on the second path.
///
/// The stop before the picture is what makes the acknowledgement a write this machine cannot make,
/// which the case above shows ending a view as `Unsent`; the word follows the picture, so the viewer
/// meets it while listening past that failed write rather than at the top of the loop.
pub(crate) fn a_word_this_build_cannot_read_is_unreadable_wherever_it_arrives() -> Result<(), String>
{
    block_on(async {
        // At the top of the loop: the word follows the answer with no picture in front of it, so
        // the viewer reads it in `next_frame`.
        let bare = Bare::start(Viewer::taking(), |connection| {
            tokio::spawn(async move {
                answer_exchange(&connection).await;
                let Ok((mut send, mut recv)) = connection.accept_bi().await else {
                    return;
                };
                read_request(&mut recv).await;
                if send.write_all(&allowed(ASK)).await.is_err() {
                    return;
                }
                let _ = send.write_all(&unreadable_word()).await;
                std::future::pending::<()>().await;
            })
        })
        .await?;
        ends_unreadable(&bare).await?;
        // Past an acknowledgement this machine cannot write: the same word, behind a picture the
        // sink took.
        let bare = Bare::start(Viewer::taking(), |connection| {
            tokio::spawn(async move {
                answer_exchange(&connection).await;
                let Ok((mut send, mut recv)) = connection.accept_bi().await else {
                    return;
                };
                read_request(&mut recv).await;
                // The half the acknowledgement travels on, gone before the picture.
                let _ = recv.stop(VarInt::from_u32(0));
                if send.write_all(&allowed(ASK)).await.is_err() {
                    return;
                }
                if send.write_all(&picture_header(4)).await.is_err() {
                    return;
                }
                if send.write_all(&[7u8; 4]).await.is_err() {
                    return;
                }
                let _ = send.write_all(&unreadable_word()).await;
                std::future::pending::<()>().await;
            })
        })
        .await?;
        ends_unreadable(&bare).await
    })
}

/// An end word whose reason byte no build writes.
fn unreadable_word() -> Vec<u8> {
    screen_frame(b"mahbot-peer-screen-end", &field(0x01, &[0xff]))
}

/// Start one view of `bare`'s hand-built peer and check that the word it sends ends it as
/// `Unreadable`.
async fn ends_unreadable(bare: &Bare) -> Result<(), String> {
    let view = bare
        .view(ASK)
        .await?
        .map_err(|refusal| format!("the view was refused: {refusal}"))?;
    until(
        &bare.sim,
        "a word this build cannot read never ended the view",
        || view.state().is_over(),
    )
    .await?;
    let ended = ViewState::Ended {
        outcome: ViewOutcome::Unreadable,
    };
    if view.state() != ended {
        return Err(format!(
            "a word this build cannot read ended the view as {:?}, not {ended:?}",
            view.state()
        ));
    }
    Ok(())
}

/// A start whose answer began arriving and stopped because the connection went is `Unreadable`,
/// not `NotConnected`: the start path applies the precedence the running path does, and what
/// arrived outranks what closed behind it.
pub(crate) fn a_start_whose_answer_stops_is_unreadable_though_the_connection_went()
-> Result<(), String> {
    block_on(async {
        let bare = Bare::start(Viewer::taking(), |connection| {
            tokio::spawn(async move {
                answer_exchange(&connection).await;
                let Ok((mut send, mut recv)) = connection.accept_bi().await else {
                    return;
                };
                read_request(&mut recv).await;
                // Four bytes of the answer's magic and no more: enough that the frame began, too
                // little to be a frame this build could read. They are on the wire before the
                // connection goes — the endpoint's own task needs its turns to transmit them, and
                // the rig's scheduler is deterministic, so a fixed number of them is a fixed
                // interleaving — and the connection going is the only ending this half has.
                let _ = send.write_all(&b"mahb"[..]).await;
                for _ in 0..16 {
                    tokio::task::yield_now().await;
                }
                connection.close(VarInt::from_u32(0), b"gone");
                std::future::pending::<()>().await;
            })
        })
        .await?;
        let refusal = bare.view(ASK).await?.err();
        if refusal != Some(ViewRefusal::Unreadable) {
            return Err(format!(
                "a start whose answer began and stopped was answered {refusal:?}, not that the \
                 answer could not be read"
            ));
        }
        Ok(())
    })
}

/// A viewer that ends a view by resetting its half — what the library's own viewer does when its
/// acknowledgement cannot be written — ends the watched machine's view at once: its person is told
/// once and its surface stops naming it, without waiting out the stall bound.
pub(crate) fn a_reset_half_ends_the_watched_view() -> Result<(), String> {
    block_on(async {
        let reel = showing();
        let notices = Notices::new();
        let bare = BareViewer::start(serving(&reel, Some(&notices))).await?;
        bare.grant_screen()?;
        let connection = bare.connection().await?;
        let (mut send, _recv) = bare.stream(&connection).await?;
        send.write_all(&request(ASK))
            .await
            .map_err(|error| format!("the stream took no request: {error}"))?;
        until(
            &bare.sim,
            "the watched machine never listed the view",
            || !bare.views().running().is_empty(),
        )
        .await?;
        // The answer is written and the first frame captured, so the acknowledgement is the write
        // the viewer is about to fail.
        until(
            &bare.sim,
            "the watched machine never captured a frame",
            || reel.captures() >= 1,
        )
        .await?;
        let _ = send.reset(VarInt::from_u32(1));
        // Not `until`: the watched machine's own stall bound is a minute away, and the point of the
        // case is that the reset ends the view long before that.
        within(&bare.sim, Duration::from_secs(2), async {
            while !bare.views().running().is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .map_err(|spent| format!("a reset half left the watched view running for {spent}"))?;
        if notices.started().len() != 1 || notices.ended() != vec![bare.viewer().fingerprint()] {
            return Err(format!(
                "a reset half left the watched person told {:?} after {:?}, not one view started \
                 and one ended",
                notices.ended(),
                notices.started()
            ));
        }
        Ok(())
    })
}

/// A word that begins arriving and stops is `FrameIncomplete`, not `PeerGone`: the class covers a
/// half that went in the middle of a word, and `PeerGone` is left for a half that went with no word
/// on it at all.
///
/// The word arrives both ways one can: at the top of the loop, and behind a picture the sink took
/// whose acknowledgement this machine could not write.
///
/// The stop before the picture is the arrangement [`a_viewer_that_cannot_acknowledge_says_so`] shows
/// makes the acknowledgement a write this machine cannot make; the word follows the picture, so the
/// viewer meets it in `heard` rather than at the top of the loop.
pub(crate) fn a_word_that_does_not_finish_is_frame_incomplete() -> Result<(), String> {
    block_on(async {
        // At the top of the loop: the word follows the answer with no picture in front of it, so the
        // viewer reads it in `next_frame`.
        let bare = Bare::start(Viewer::taking(), |connection| {
            tokio::spawn(async move {
                answer_exchange(&connection).await;
                let Ok((mut send, mut recv)) = connection.accept_bi().await else {
                    return;
                };
                read_request(&mut recv).await;
                if send.write_all(&allowed(ASK)).await.is_err() {
                    return;
                }
                let _ = send.write_all(&incomplete_word()).await;
                let _ = send.finish();
                std::future::pending::<()>().await;
            })
        })
        .await?;
        ends_incomplete(&bare).await?;
        // Past an acknowledgement this machine cannot write: the same word, behind a picture the
        // sink took, so the viewer meets it in `heard` rather than in `next_frame`.
        let bare = Bare::start(Viewer::taking(), |connection| {
            tokio::spawn(async move {
                answer_exchange(&connection).await;
                let Ok((mut send, mut recv)) = connection.accept_bi().await else {
                    return;
                };
                read_request(&mut recv).await;
                // The half the acknowledgement travels on, gone before the picture.
                let _ = recv.stop(VarInt::from_u32(0));
                if send.write_all(&allowed(ASK)).await.is_err() {
                    return;
                }
                if send.write_all(&picture_header(4)).await.is_err() {
                    return;
                }
                if send.write_all(&[7u8; 4]).await.is_err() {
                    return;
                }
                let _ = send.write_all(&incomplete_word()).await;
                let _ = send.finish();
                std::future::pending::<()>().await;
            })
        })
        .await?;
        ends_incomplete(&bare).await
    })
}

/// An end word that states an eight-byte body, carries two of them, and stops.
fn incomplete_word() -> Vec<u8> {
    let mut word = b"mahbot-peer-screen-end".to_vec();
    word.push(1);
    word.extend_from_slice(&8u32.to_be_bytes());
    word.extend_from_slice(&[1u8, 0]);
    word
}

/// Start one view of `bare`'s hand-built peer and check that its half stopping in the middle of a
/// word ends the view as `FrameIncomplete`.
async fn ends_incomplete(bare: &Bare) -> Result<(), String> {
    let view = bare
        .view(ASK)
        .await?
        .map_err(|refusal| format!("the view was refused: {refusal}"))?;
    until(
        &bare.sim,
        "a word that stopped half way never ended the view",
        || view.state().is_over(),
    )
    .await?;
    let ended = ViewState::Ended {
        outcome: ViewOutcome::FrameIncomplete,
    };
    if view.state() != ended {
        return Err(format!(
            "a word that began arriving and stopped ended the view as {:?}, not {ended:?}",
            view.state()
        ));
    }
    Ok(())
}

/// A start whose connection goes before any of the answer arrived is `NotConnected`, not `Silent`:
/// the pair's own fact outranks the silence the start would otherwise name.
///
/// The far side reads the request and closes the connection instead of answering, so the stream the
/// viewer waits on ends while the connection does. What this machine observed is that the pair has
/// no live connection, and that is the class it names.
pub(crate) fn a_connection_that_goes_before_its_answer_is_not_connected() -> Result<(), String> {
    block_on(async {
        let bare = Bare::start(Viewer::taking(), |connection| {
            tokio::spawn(async move {
                answer_exchange(&connection).await;
                let Ok((_send, mut recv)) = connection.accept_bi().await else {
                    return;
                };
                read_request(&mut recv).await;
                // The request is read and no answer is written: the connection goes instead.
                connection.close(VarInt::from_u32(0), b"gone");
                std::future::pending::<()>().await;
            })
        })
        .await?;
        let refusal = bare.view(ASK).await?.err();
        if refusal != Some(ViewRefusal::NotConnected) {
            return Err(format!(
                "a start whose connection went before any of the answer arrived answered \
                 {refusal:?}, not that the pair has no live connection"
            ));
        }
        Ok(())
    })
}
