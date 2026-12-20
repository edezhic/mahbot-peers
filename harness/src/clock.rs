//! The injected clock.
//!
//! Time is a value the test moves: `quinn` reads it and creates its timers through this clock, so a
//! transport timeout fires exactly when the test says so. The runtime built by [`block_on`] has no
//! timer and no I/O driver, and the harness's `tokio` has no `time` feature at all.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use quinn::{AsyncTimer, AsyncUdpSocket, Runtime};

#[derive(Clone)]
pub struct MockClock {
    inner: Arc<ClockInner>,
}

struct ClockInner {
    origin: Instant,
    state: Mutex<ClockState>,
}

struct ClockState {
    now: Instant,
    timers: Vec<Weak<TimerInner>>,
    scheduled: BTreeMap<(Instant, u64), Box<dyn FnOnce() + Send>>,
    next_scheduled: u64,
}

impl fmt::Debug for MockClock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockClock")
            .field("elapsed", &self.elapsed())
            .finish_non_exhaustive()
    }
}

impl MockClock {
    #[must_use]
    pub fn new() -> Self {
        let origin = Instant::now();
        Self {
            inner: Arc::new(ClockInner {
                origin,
                state: Mutex::new(ClockState {
                    now: origin,
                    timers: Vec::new(),
                    scheduled: BTreeMap::new(),
                    next_scheduled: 0,
                }),
            }),
        }
    }

    #[must_use]
    pub fn now(&self) -> Instant {
        self.lock().now
    }

    #[must_use]
    pub fn elapsed(&self) -> Duration {
        let now = self.now();
        now.saturating_duration_since(self.inner.origin)
    }

    pub fn schedule<F>(&self, after: Duration, f: F)
    where
        F: FnOnce() + Send + 'static,
    {
        let mut state = self.lock();
        let at = state.now + after;
        let id = state.next_scheduled;
        state.next_scheduled += 1;
        state.scheduled.insert((at, id), Box::new(f));
    }

    #[must_use]
    pub fn runtime(&self) -> Arc<dyn Runtime> {
        Arc::new(MockRuntime {
            clock: Arc::clone(&self.inner),
        })
    }

    /// Fire everything due in deadline order, each instant once, so a delayed datagram lands when
    /// it was scheduled for.
    pub async fn advance(&self, by: Duration) {
        let target = self.now() + by;
        let mut cursor: Option<Instant> = None;
        let mut steps = 0;
        while let Some(next) = self.next_deadline(cursor) {
            if next > target {
                break;
            }
            steps += 1;
            assert_walk_is_bounded(steps);
            cursor = Some(next);
            self.advance_to(next);
            self.fire();
            tokio::task::yield_now().await;
        }
        self.advance_to(target);
        self.settle().await;
    }

    /// A timer re-armed for the instant it just fired at is left to the next `advance`, or a clock
    /// that cannot move would spin forever.
    pub(crate) async fn settle(&self) {
        let now = self.now();
        let mut cursor: Option<Instant> = None;
        let mut steps = 0;
        while let Some(next) = self.next_deadline(cursor) {
            if next > now {
                break;
            }
            steps += 1;
            assert_walk_is_bounded(steps);
            cursor = Some(next);
            if !self.fire() {
                break;
            }
            tokio::task::yield_now().await;
        }
    }

    fn lock(&self) -> MutexGuard<'_, ClockState> {
        self.inner.state()
    }

    /// Never back: a timer armed for an instant already behind must not drag time with it.
    pub fn advance_to(&self, now: Instant) {
        let mut state = self.lock();
        if now > state.now {
            state.now = now;
        }
    }

    /// This is how an await that may park forever is bounded.
    pub async fn drive<F: Future>(&self, budget: Duration, future: F) -> Option<F::Output> {
        self.drive_in(budget, DRIVE_STEP, future).await
    }

    /// As [`Self::drive`], with a coarser step for a long virtual budget: an advance still walks
    /// every deadline inside its target, so no timer is skipped.
    pub async fn drive_by<F: Future>(
        &self,
        budget: Duration,
        step: Duration,
        future: F,
    ) -> Option<F::Output> {
        self.drive_in(budget, step, future).await
    }

    async fn drive_in<F: Future>(
        &self,
        budget: Duration,
        step: Duration,
        future: F,
    ) -> Option<F::Output> {
        tokio::pin!(future);
        let mut spent = Duration::ZERO;
        loop {
            for _ in 0..DRIVE_YIELDS {
                tokio::select! {
                    biased;
                    output = &mut future => return Some(output),
                    () = tokio::task::yield_now() => {}
                }
            }
            if spent >= budget {
                return None;
            }
            let step = step.min(budget - spent);
            self.advance(step).await;
            spent += step;
        }
    }

    pub async fn advance_until(
        &self,
        budget: Duration,
        step: Duration,
        mut done: impl FnMut() -> bool,
    ) -> bool {
        let reached = std::future::poll_fn(|_| {
            if done() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        });
        self.drive_in(budget, step, reached).await.is_some()
    }

    /// A cursor, not a "not this instant again" guard, or a timer armed for a visited instant would
    /// stop the walk.
    fn next_deadline(&self, cursor: Option<Instant>) -> Option<Instant> {
        let (timers, scheduled) = {
            let mut state = self.lock();
            state.timers.retain(|timer| timer.strong_count() > 0);
            let timers: Vec<Arc<TimerInner>> =
                state.timers.iter().filter_map(Weak::upgrade).collect();
            let scheduled: Vec<Instant> = state.scheduled.keys().map(|(at, _)| *at).collect();
            (timers, scheduled)
        };
        let from_timers = timers.iter().map(|timer| timer.deadline().0);
        from_timers
            .chain(scheduled)
            .filter(|at| cursor.is_none_or(|cursor| *at > cursor))
            .min()
    }

    fn fire(&self) -> bool {
        let now = self.now();
        let due: Vec<Box<dyn FnOnce() + Send>> = {
            let mut state = self.lock();
            let keys: Vec<(Instant, u64)> = state
                .scheduled
                .range(..=(now, u64::MAX))
                .map(|(key, _)| *key)
                .collect();
            keys.into_iter()
                .filter_map(|key| state.scheduled.remove(&key))
                .collect()
        };
        let fired_callback = !due.is_empty();
        for callback in due {
            callback();
        }
        let wakers: Vec<Waker> = {
            let mut state = self.lock();
            state.timers.retain(|timer| timer.strong_count() > 0);
            let timers: Vec<Arc<TimerInner>> =
                state.timers.iter().filter_map(Weak::upgrade).collect();
            drop(state);
            timers
                .into_iter()
                .filter_map(|timer| {
                    let deadline = timer.deadline();
                    if deadline.0 <= now {
                        deadline.1.clone()
                    } else {
                        None
                    }
                })
                .collect()
        };
        let fired_waker = !wakers.is_empty();
        for waker in wakers {
            waker.wake();
        }
        fired_callback || fired_waker
    }
}

impl Default for MockClock {
    fn default() -> Self {
        Self::new()
    }
}

/// The same reading the beacon server reads, so a registration expires only when the test moves it.
impl mahbot_beacon::clock::Clock for MockClock {
    fn now(&self) -> Duration {
        self.elapsed()
    }
}

pub(crate) const DRIVE_YIELDS: usize = 4;

pub(crate) const DRIVE_STEP: Duration = Duration::from_millis(10);

/// A callback that re-arms inside the same advance terminates, but one step per instant.
pub const MAX_WALK_STEPS: usize = 10_000;

fn assert_walk_is_bounded(steps: usize) {
    assert!(
        steps < MAX_WALK_STEPS,
        "the clock walk processed {MAX_WALK_STEPS} instants inside one advance: a callback keeps scheduling another deadline"
    );
}

impl ClockInner {
    fn state(&self) -> MutexGuard<'_, ClockState> {
        self.state.lock().expect("clock state is not poisoned")
    }
}

struct TimerInner {
    clock: Weak<ClockInner>,
    deadline: Mutex<(Instant, Option<Waker>)>,
}

impl TimerInner {
    fn deadline(&self) -> MutexGuard<'_, (Instant, Option<Waker>)> {
        self.deadline.lock().expect("timer is not poisoned")
    }
}

struct MockTimer {
    inner: Arc<TimerInner>,
}

impl fmt::Debug for MockTimer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MockTimer")
    }
}

impl AsyncTimer for MockTimer {
    fn reset(self: Pin<&mut Self>, instant: Instant) {
        self.inner.deadline().0 = instant;
    }

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let now = {
            let clock = self
                .inner
                .clock
                .upgrade()
                .expect("the clock outlives its timers");
            clock.state().now
        };
        let mut deadline = self.inner.deadline();
        if now >= deadline.0 {
            // Clearing the waker matters: a fired timer that kept it would look due forever.
            deadline.1 = None;
            Poll::Ready(())
        } else {
            deadline.1 = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

struct MockRuntime {
    clock: Arc<ClockInner>,
}

impl fmt::Debug for MockRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MockRuntime")
    }
}

fn timer(clock: &Arc<ClockInner>, instant: Instant) -> Pin<Box<dyn AsyncTimer>> {
    let inner = Arc::new(TimerInner {
        clock: Arc::downgrade(clock),
        deadline: Mutex::new((instant, None)),
    });
    clock.state().timers.push(Arc::downgrade(&inner));
    Box::pin(MockTimer { inner })
}

fn no_udp_socket(_socket: std::net::UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
    Err(io::Error::other(
        "the harness delivers datagrams through its link: build endpoints with an abstract socket",
    ))
}

impl Runtime for MockRuntime {
    fn new_timer(&self, instant: Instant) -> Pin<Box<dyn AsyncTimer>> {
        timer(&self.clock, instant)
    }

    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        tokio::spawn(future);
    }

    fn wrap_udp_socket(&self, socket: std::net::UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        no_udp_socket(socket)
    }

    fn now(&self) -> Instant {
        self.clock.state().now
    }
}

/// A case that spins never reaches the runtime's park, so a poll count is the one watchdog left.
const POLL_BUDGET: u64 = 100_000;

const SLOW_POLL_BUDGET: u64 = 2_000_000;

struct Watchdog<F: Future> {
    inner: Pin<Box<F>>,
    polls: u64,
    budget: u64,
}

impl<F: Future> Future for Watchdog<F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        let this = self.get_mut();
        this.polls += 1;
        assert!(
            this.polls < this.budget,
            "the case was polled {} times without parking: it cannot make progress",
            this.budget
        );
        this.inner.as_mut().poll(cx)
    }
}

/// Every case goes through here, so a `tokio::time` sleep panics instead of slowing the suite.
pub fn block_on<F: Future>(future: F) -> F::Output {
    block_on_budget(future, POLL_BUDGET)
}

pub fn block_on_slow<F: Future>(future: F) -> F::Output {
    block_on_budget(future, SLOW_POLL_BUDGET)
}

fn block_on_budget<F: Future>(future: F, budget: u64) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a current-thread runtime builds")
        .block_on(Watchdog {
            inner: Box::pin(future),
            polls: 0,
            budget,
        })
}

pub(crate) enum Bounded<T> {
    Answered { answer: T, took: Duration },
    TimedOut,
    Lost,
}

/// A case holds a whole simulation in one future and polls every spawned task on one thread; the
/// poll path costs a dozen times a future's size, so seven mebibytes were measured to be enough.
pub(crate) const CASE_STACK_BYTES: usize = 8 * 1024 * 1024;

/// The harness's one real-time wait: a future parked on a waker nobody holds cannot be stopped from
/// the inside, so the runner watches it from outside and a stuck case becomes a named failure.
///
/// A case abandoned here keeps its thread until the process ends, holding nothing another case
/// reads.
pub(crate) fn bounded<T: Send + 'static>(
    name: &str,
    bound: Duration,
    work: impl FnOnce() -> T + Send + 'static,
) -> Bounded<T> {
    let (sender, receiver) = std::sync::mpsc::channel();
    let started = Instant::now();
    std::thread::Builder::new()
        .name(name.to_owned())
        .stack_size(CASE_STACK_BYTES)
        .spawn(move || {
            let _ = sender.send(work());
        })
        .expect("a case's own thread starts");
    match receiver.recv_timeout(bound) {
        Ok(answer) => Bounded::Answered {
            answer,
            took: started.elapsed(),
        },
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Bounded::TimedOut,
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Bounded::Lost,
    }
}
