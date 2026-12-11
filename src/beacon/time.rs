//! Deadlines measured by the runtime the caller injected, never a clock of this crate's own.

use std::future::Future;
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

use quinn::Runtime;

/// `None` means the deadline passed first.
pub async fn timeout<F: Future>(
    runtime: &dyn Runtime,
    after: Duration,
    future: F,
) -> Option<F::Output> {
    let mut timer = runtime.new_timer(runtime.now() + after);
    let mut future = pin!(future);
    std::future::poll_fn(|context| {
        if let Poll::Ready(output) = future.as_mut().poll(context) {
            return Poll::Ready(Some(output));
        }
        timer.as_mut().poll(context).map(|()| None)
    })
    .await
}

pub async fn sleep(runtime: &dyn Runtime, after: Duration) {
    let mut timer = runtime.new_timer(runtime.now() + after);
    std::future::poll_fn(|context| timer.as_mut().poll(context)).await;
}
