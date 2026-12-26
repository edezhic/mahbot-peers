//! Screen view cases: per-view identity and independent handles.

use std::time::Duration;

use mahbot_peers::internals::peer::screen::{clear_live_views, seed_live_view};
use mahbot_peers::peer::{
    Act, Capability, Direction, Label, MAX_FRAME_BYTES, MAX_IN_FLIGHT_BYTES, MAX_VIEWS,
    MIN_INTERVAL, MIN_THROTTLE_WAIT, Pair, PersonName, Refusal, Retry, View, ViewOutcome,
    ViewRefusal, ViewState, Want,
};

use crate::clock::block_on;
use crate::pairing::{self, RIGHT_ASSISTANT};
use crate::runner::{Runner, Supplies};
use crate::screen::{Reel, Viewer, WatchLog};
use crate::sim::within;

use super::support::{StrErr, audit_acts};

/// Crosses the fill loop's 16 KiB chunk boundary without carrying a 4 MiB frame in the standard run.
const FRAME_BYTES: usize = 128 * 1024;

/// The frame cap the ceiling witness seeds so every one of `MAX_VIEWS` views fits inside the
/// shared in-flight budget.
const SEED_BYTES: usize = MAX_IN_FLIGHT_BYTES / MAX_VIEWS;

fn person(name: &str) -> Result<PersonName, String> {
    PersonName::new(name).str_err()
}

/// Starts a view from the left machine watching the right machine.
async fn start_view(
    scaffold: &pairing::Scaffold,
    runner: &Runner,
) -> Result<Result<View, ViewRefusal>, String> {
    within(
        &scaffold.sim,
        Duration::from_secs(20),
        runner.machine.view(
            &scaffold.right.fingerprint(),
            Want::new(FRAME_BYTES, MIN_INTERVAL),
        ),
    )
    .await
}

pub(crate) fn multiple_views_have_ids_and_stop_individually() -> Result<(), String> {
    block_on(async {
        let scaffold = pairing::scaffold()?;
        let reel = Reel::frames(4, FRAME_BYTES);
        let viewer = Viewer::taking();
        let watch = WatchLog::new();
        let left = Supplies {
            frames: Some(viewer.clone()),
            ..Supplies::default()
        };
        let right = Supplies {
            capture: Some(reel.clone()),
            watcher: Some(watch.clone()),
            ..Supplies::default()
        };
        let (left_runner, right_runner) = pairing::paired(&scaffold, left, right).await?;
        let bound = Pair::new(
            scaffold.left.fingerprint(),
            &Label::new(RIGHT_ASSISTANT).str_err()?,
        );
        right_runner
            .machine
            .rights()
            .grant(&bound, Capability::SEE_SCREEN, person("operator")?, None)
            .str_err()?;
        let one = start_view(&scaffold, &left_runner)
            .await?
            .map_err(|refusal| format!("the first view was refused: {refusal}"))?;
        let two = start_view(&scaffold, &left_runner)
            .await?
            .map_err(|refusal| format!("the second view was refused: {refusal}"))?;
        if one.id() == two.id() {
            return Err("two views share one view id".to_owned());
        }
        let left_running = left_runner.machine.views().running();
        if left_running.len() != 2 {
            return Err(format!(
                "the viewer holds {} running views, not two",
                left_running.len()
            ));
        }
        let right_running = right_runner.machine.views().running();
        if right_running.len() != 2
            || right_running
                .iter()
                .any(|view| view.direction != Direction::Watched)
        {
            return Err(format!(
                "the watched machine holds {:?}, not two watched views",
                right_running
            ));
        }
        if right_running[0].id == right_running[1].id {
            return Err("two watched views share one view id".to_owned());
        }
        let mut expected = [one.id(), two.id()];
        expected.sort_unstable();
        let mut left_ids: Vec<_> = left_running.iter().map(|view| view.id).collect();
        left_ids.sort_unstable();
        if left_ids != expected {
            return Err("the viewer's handles do not hold the admitted view ids".to_owned());
        }
        let mut right_ids: Vec<_> = right_running.iter().map(|view| view.id).collect();
        right_ids.sort_unstable();
        if right_ids != expected {
            return Err("the watched machine did not mint the viewer's view ids".to_owned());
        }
        let mut started_ids: Vec<_> = watch.started().iter().map(|view| view.id).collect();
        started_ids.sort_unstable();
        if started_ids != expected {
            return Err("the watcher was not told of both admitted view ids".to_owned());
        }
        let mut waited = Duration::ZERO;
        while viewer.count() < 2 {
            if waited >= Duration::from_secs(20) {
                return Err("the viewer took no frame from the two views".to_owned());
            }
            scaffold
                .sim
                .clock()
                .advance(Duration::from_millis(100))
                .await;
            waited += Duration::from_millis(100);
        }
        if viewer.views().len() != 2 {
            return Err("the frame sink did not see two view ids".to_owned());
        }
        for view in [one.id(), two.id()] {
            if !viewer.views().contains(&view) {
                return Err("the frame sink did not see a view's own id".to_owned());
            }
        }
        let watched_ids: Vec<_> = right_running.iter().map(|view| view.id).collect();
        if reel.views().len() != 2 || watched_ids.iter().any(|id| !reel.views().contains(id)) {
            return Err("the capture supply did not see both watched view ids".to_owned());
        }
        let stopped = watched_ids[0];
        if !right_runner.machine.views().stop(
            &scaffold.left.fingerprint(),
            stopped,
            person("operator")?,
        ) {
            return Err("the watched machine did not stop the view by its id".to_owned());
        }
        if !watch
            .ended()
            .iter()
            .any(|(peer, view)| *peer == scaffold.left.fingerprint() && *view == stopped)
        {
            return Err("the watcher's ended notice did not name the stopped view".to_owned());
        }
        let mut waited = Duration::ZERO;
        while left_runner.machine.views().running().len() != 1 {
            if waited >= Duration::from_secs(20) {
                return Err("the stopped view did not end on the viewer".to_owned());
            }
            scaffold
                .sim
                .clock()
                .advance(Duration::from_millis(100))
                .await;
            waited += Duration::from_millis(100);
        }
        let (remaining, remaining_handle) = if stopped == one.id() {
            (watched_ids[1], &two)
        } else {
            (watched_ids[0], &one)
        };
        if !matches!(remaining_handle.state(), ViewState::Running { .. }) {
            return Err("the remaining view handle was not running before its stop".to_owned());
        }
        remaining_handle.stop();
        if !matches!(
            remaining_handle.state(),
            ViewState::Ended {
                outcome: ViewOutcome::Stopped
            }
        ) {
            return Err("stopping a live view handle did not end it as stopped".to_owned());
        }
        let mut woken = false;
        for _ in 0..1000 {
            if right_runner.machine.views().running().is_empty()
                && watch
                    .ended()
                    .iter()
                    .any(|(peer, view)| *peer == scaffold.left.fingerprint() && *view == remaining)
            {
                woken = true;
                break;
            }
            tokio::task::yield_now().await;
        }
        if !woken {
            return Err(
                "stopping a live view did not wake its task without the clock moving".to_owned(),
            );
        }
        let three = start_view(&scaffold, &left_runner)
            .await?
            .map_err(|refusal| format!("the third view was refused: {refusal}"))?;
        let mut waited = Duration::ZERO;
        while !right_runner
            .machine
            .views()
            .running()
            .iter()
            .any(|view| view.id == three.id())
        {
            if waited >= Duration::from_secs(20) {
                return Err("the third view did not reach the watched machine".to_owned());
            }
            scaffold
                .sim
                .clock()
                .advance(Duration::from_millis(100))
                .await;
            waited += Duration::from_millis(100);
        }
        right_runner
            .machine
            .rights()
            .withdraw(&bound, Capability::SEE_SCREEN, person("operator")?)
            .str_err()?;
        let mut waited = Duration::ZERO;
        while !left_runner.machine.views().running().is_empty()
            || !right_runner.machine.views().running().is_empty()
        {
            if waited >= Duration::from_secs(20) {
                return Err("withdrawing the right did not end the remaining view".to_owned());
            }
            scaffold
                .sim
                .clock()
                .advance(Duration::from_millis(100))
                .await;
            waited += Duration::from_millis(100);
        }
        if !watch
            .ended()
            .iter()
            .any(|(peer, view)| *peer == scaffold.left.fingerprint() && *view == three.id())
        {
            return Err("the watcher's ended notice did not name the withdrawn view".to_owned());
        }
        for view in [&one, &two, &three] {
            if !matches!(view.state(), ViewState::Ended { .. }) {
                view.stop();
            }
        }
        if !matches!(one.state(), ViewState::Ended { .. })
            || !matches!(two.state(), ViewState::Ended { .. })
            || !matches!(three.state(), ViewState::Ended { .. })
        {
            return Err("a view handle did not end after a stop".to_owned());
        }
        right_runner
            .machine
            .rights()
            .grant(&bound, Capability::SEE_SCREEN, person("operator")?, None)
            .str_err()?;
        for index in 0..MAX_VIEWS {
            if seed_live_view(
                left_runner.machine.views(),
                scaffold.right.fingerprint(),
                Direction::Watching,
                None,
                Want::new(SEED_BYTES, MIN_INTERVAL),
            )
            .is_none()
            {
                return Err(format!(
                    "seeding viewer view {} of {MAX_VIEWS} was refused",
                    index + 1
                ));
            }
        }
        let refused = start_view(&scaffold, &left_runner).await?;
        if !matches!(refused, Err(ViewRefusal::TooManyViews { limit }) if limit == MAX_VIEWS) {
            return Err(format!(
                "a view past the viewer ceiling answered {refused:?}"
            ));
        }
        if left_runner.machine.views().running().len() != MAX_VIEWS
            || !right_runner.machine.views().running().is_empty()
        {
            return Err("a view refused by the viewer ceiling changed the live views".to_owned());
        }
        clear_live_views(left_runner.machine.views());
        for index in 0..MAX_VIEWS {
            if seed_live_view(
                right_runner.machine.views(),
                scaffold.left.fingerprint(),
                Direction::Watched,
                Some(&bound),
                Want::new(SEED_BYTES, MIN_INTERVAL),
            )
            .is_none()
            {
                return Err(format!(
                    "seeding watched view {} of {MAX_VIEWS} was refused",
                    index + 1
                ));
            }
        }
        let refused = start_view(&scaffold, &left_runner).await?;
        if !matches!(refused, Err(ViewRefusal::TooManyViews { limit }) if limit == MAX_VIEWS) {
            return Err(format!(
                "a view past the watched ceiling answered {refused:?}"
            ));
        }
        if !left_runner.machine.views().running().is_empty()
            || right_runner.machine.views().running().len() != MAX_VIEWS
        {
            return Err("a view refused by the watched ceiling changed the live views".to_owned());
        }
        for refusal in [
            ViewRefusal::TooManyViews { limit: MAX_VIEWS },
            ViewRefusal::DuplicateId,
        ] {
            if refusal.person_can_help() {
                return Err(format!("a view refusal said a person can help: {refusal}"));
            }
        }
        // Views at the frame cap fill the shared budget; one past it is refused with the service's
        // slow-down, and stopping one releases its reservation.
        clear_live_views(right_runner.machine.views());
        let big = MAX_FRAME_BYTES;
        let views = MAX_IN_FLIGHT_BYTES / big;
        for index in 0..views {
            if seed_live_view(
                right_runner.machine.views(),
                scaffold.left.fingerprint(),
                Direction::Watched,
                Some(&bound),
                Want::new(big, MIN_INTERVAL),
            )
            .is_none()
            {
                return Err(format!(
                    "seeding watched view {} of {views} was refused",
                    index + 1
                ));
            }
        }
        let refused = start_view(&scaffold, &left_runner).await?;
        if !matches!(
            refused,
            Err(ViewRefusal::TooManyStarts { retry_after }) if retry_after >= MIN_THROTTLE_WAIT
        ) {
            return Err(format!(
                "a watched view past the in-flight budget answered {refused:?}, not a slow-down"
            ));
        }
        if !left_runner.machine.views().running().is_empty()
            || right_runner.machine.views().running().len() != views
        {
            return Err(
                "a watched view refused by the in-flight budget changed the live views".to_owned(),
            );
        }
        clear_live_views(right_runner.machine.views());
        let mut big_views = Vec::new();
        for index in 0..views {
            let view = within(
                &scaffold.sim,
                Duration::from_secs(20),
                left_runner
                    .machine
                    .view(&scaffold.right.fingerprint(), Want::new(big, MIN_INTERVAL)),
            )
            .await?
            .map_err(|refusal| format!("big view {index} was refused: {refusal}"))?;
            big_views.push(view);
        }
        let refused = within(
            &scaffold.sim,
            Duration::from_secs(20),
            left_runner
                .machine
                .view(&scaffold.right.fingerprint(), Want::new(big, MIN_INTERVAL)),
        )
        .await?;
        if !matches!(
            refused,
            Err(ViewRefusal::TooManyStarts { retry_after }) if retry_after >= MIN_THROTTLE_WAIT
        ) {
            return Err(format!(
                "a view past the in-flight budget answered {refused:?}, not a slow-down"
            ));
        }
        big_views[0].stop();
        let mut waited = Duration::ZERO;
        while right_runner.machine.views().running().len() != views - 1 {
            if waited >= Duration::from_secs(20) {
                return Err("stopping a view did not release its watched reservation".to_owned());
            }
            scaffold
                .sim
                .clock()
                .advance(Duration::from_millis(100))
                .await;
            waited += Duration::from_millis(100);
        }
        let next = within(
            &scaffold.sim,
            Duration::from_secs(20),
            left_runner
                .machine
                .view(&scaffold.right.fingerprint(), Want::new(big, MIN_INTERVAL)),
        )
        .await?
        .map_err(|refusal| format!("a view after a release was refused: {refusal}"))?;
        big_views.push(next);
        for view in &big_views {
            view.stop();
        }
        Ok(())
    })
}

pub(crate) fn capture_refuses_per_peer_and_view() -> Result<(), String> {
    block_on(async {
        let scaffold = pairing::scaffold()?;
        let reel = Reel::refusing(scaffold.left.fingerprint());
        let viewer = Viewer::taking();
        let watch = WatchLog::new();
        let left = Supplies {
            frames: Some(viewer.clone()),
            ..Supplies::default()
        };
        let right = Supplies {
            capture: Some(reel.clone()),
            watcher: Some(watch.clone()),
            ..Supplies::default()
        };
        let (left_runner, right_runner) = pairing::paired(&scaffold, left, right).await?;
        let bound = Pair::new(
            scaffold.left.fingerprint(),
            &Label::new(RIGHT_ASSISTANT).str_err()?,
        );
        right_runner
            .machine
            .rights()
            .grant(&bound, Capability::SEE_SCREEN, person("operator")?, None)
            .str_err()?;
        let refused = start_view(&scaffold, &left_runner).await?;
        if !matches!(refused, Err(ViewRefusal::RefusedByProduct)) {
            return Err(format!(
                "a capture supply that refuses answered {refused:?}, not the product refusal"
            ));
        }
        if ViewRefusal::RefusedByProduct.person_can_help() {
            return Err("a capture product refusal claims a person can mend it".to_owned());
        }
        let seen = reel.refusals();
        if seen.len() != 1 || seen[0].0 != scaffold.left.fingerprint() {
            return Err(format!(
                "the capture supply's decision saw {seen:?}, not the asking peer and one view"
            ));
        }
        if !right_runner.machine.views().running().is_empty() || !watch.started().is_empty() {
            return Err("a refused view was admitted or announced".to_owned());
        }
        let acts = audit_acts(right_runner.machine.audit())?;
        if !acts.iter().any(|act| {
            matches!(
                act,
                Act::Refused {
                    refusal: Refusal::Product,
                    capability: Capability::SEE_SCREEN,
                    ..
                }
            )
        }) {
            return Err("the capture product refusal left no refusal row".to_owned());
        }
        reel.allow();
        reel.panic_refuses(true);
        let panicked = start_view(&scaffold, &left_runner).await?;
        if !matches!(panicked, Err(ViewRefusal::RefusedByProduct)) {
            return Err(format!(
                "a panicking capture refusal answered {panicked:?}, not the product refusal"
            ));
        }
        reel.panic_refuses(false);
        let _ = start_view(&scaffold, &left_runner)
            .await?
            .map_err(|refusal| {
                format!("the same peer was refused after the product allowed: {refusal}")
            })?;
        // A read-only log makes the next append an I/O fault, which is the moment's and leaves
        // the request unanswered; a malformed one is a decision and answers unauthorised.
        #[cfg(unix)]
        {
            scaffold.right.storage().set_audit_mode(0o400).str_err()?;
            let unanswered = start_view(&scaffold, &left_runner).await?;
            if !matches!(unanswered, Err(ViewRefusal::Silent)) {
                return Err(format!(
                    "a view whose audit entry met a deferrable fault answered {unanswered:?}, not silent"
                ));
            }
            if ViewRefusal::Silent.person_can_help() {
                return Err("a silent view refusal claims a person can mend it".to_owned());
            }
            if right_runner.machine.views().running().len() != 1 {
                return Err(
                    "a view whose audit entry met a deferrable fault was admitted".to_owned(),
                );
            }
            scaffold.right.storage().set_audit_mode(0o600).str_err()?;
        }
        let _ = start_view(&scaffold, &left_runner)
            .await?
            .map_err(|refusal| format!("the restored audit log refused a view: {refusal}"))?;
        scaffold
            .right
            .storage()
            .write_audit(b"not an audit")
            .str_err()?;
        let unauthorised = start_view(&scaffold, &left_runner).await?;
        if !matches!(unauthorised, Err(ViewRefusal::Unauthorised { .. })) {
            return Err(format!(
                "a view whose audit log is malformed answered {unauthorised:?}, not unauthorised"
            ));
        }
        if !(ViewRefusal::Unauthorised {
            retry: Retry::Never,
        })
        .person_can_help()
        {
            return Err("an unauthorised view refusal claims a person cannot mend it".to_owned());
        }
        // One view from before the audit faults, one from the restored log.
        if right_runner.machine.views().running().len() != 2 {
            return Err("a view whose audit log is malformed was admitted".to_owned());
        }
        Ok(())
    })
}
