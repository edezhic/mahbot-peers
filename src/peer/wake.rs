//! The two wake primitives a task waiting on another task uses: an event that remembers it was
//! raised, and a condition whose state is checked and registered in one critical section.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Poll, Waker};
use std::time::Duration;

use quinn::Runtime;

use crate::beacon::sleep;

/// `raise` sets the flag before it wakes and `wait` consumes it, so a raise that lands before the
/// waiter registers is not lost; it carries one waiter.
#[derive(Default)]
pub(crate) struct Signal {
    raised: AtomicBool,
    waiter: Waiter,
}

impl Signal {
    pub(crate) fn raise(&self) {
        self.raised.store(true, Ordering::Release);
        self.waiter.wake();
    }

    pub(crate) async fn wait(&self) {
        std::future::poll_fn(|cx| {
            if self.raised.swap(false, Ordering::AcqRel) {
                return Poll::Ready(());
            }
            self.waiter.register(cx.waker());
            if self.raised.swap(false, Ordering::AcqRel) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }
}

/// A count rather than a flag, so one change releases every waiter that saw it.
#[derive(Default)]
pub(crate) struct Gate {
    state: Mutex<GateState>,
}

#[derive(Default)]
struct GateState {
    generation: u64,
    wakers: Vec<Waker>,
}

impl Gate {
    pub(crate) fn open(&self) {
        let wakers = {
            let mut state = self.state.lock().expect("the gate is not poisoned");
            state.generation = state.generation.wrapping_add(1);
            std::mem::take(&mut state.wakers)
        };
        for waker in wakers {
            waker.wake();
        }
    }

    /// Reads the generation before checking, so a change between the two moves the gate past what
    /// was read and the wait does not miss it.
    pub(crate) async fn wait_for<T>(&self, mut ready: impl FnMut() -> Option<T>) -> T {
        loop {
            let seen = self.generation();
            if let Some(value) = ready() {
                return value;
            }
            self.wait_past(seen).await;
        }
    }

    pub(crate) fn generation(&self) -> u64 {
        self.state
            .lock()
            .expect("the gate is not poisoned")
            .generation
    }

    pub(crate) async fn wait_past(&self, seen: u64) {
        std::future::poll_fn(|context| {
            let mut state = self.state.lock().expect("the gate is not poisoned");
            if state.generation != seen {
                return Poll::Ready(());
            }
            record_waker(&mut state.wakers, context.waker());
            Poll::Pending
        })
        .await;
    }
}

pub(crate) fn record_waker(wakers: &mut Vec<Waker>, waker: &Waker) {
    if !wakers.iter().any(|known| known.will_wake(waker)) {
        wakers.push(waker.clone());
    }
}

/// This is the shape a condition needs rather than an event: the waiter checks the state and
/// registers in one critical section, and the producer changes the state and wakes in one, so a
/// wake cannot land between. Nothing is remembered between waits, which is why it is not a
/// [`Signal`].
#[derive(Default)]
pub(crate) struct Waiter {
    waker: Mutex<Option<Waker>>,
}

impl Waiter {
    pub(crate) fn register(&self, waker: &Waker) {
        *self.waker.lock().expect("the waker is not poisoned") = Some(waker.clone());
    }

    pub(crate) fn wake(&self) {
        if let Some(waker) = self.waker.lock().expect("the waker is not poisoned").take() {
            waker.wake();
        }
    }
}

/// Run `step` once per `interval` while `collect` has work; `collect` answers `None` to stop.
pub(crate) async fn cadence<T>(
    runtime: &dyn Runtime,
    interval: Duration,
    mut collect: impl FnMut() -> Option<Vec<T>>,
    mut step: impl FnMut(Vec<T>),
) {
    loop {
        sleep(runtime, interval).await;
        let Some(items) = collect() else {
            return;
        };
        step(items);
    }
}
