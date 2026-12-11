//! Time the server needs: a monotonic reading passed in, so only differences matter.

use std::time::Duration;

pub trait Clock: Send + Sync + 'static {
    fn now(&self) -> Duration;
}
