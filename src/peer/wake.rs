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
