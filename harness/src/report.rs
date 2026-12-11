//! What a check found: the counts it walked and the violations it reported.

use std::fmt;

#[derive(Debug)]
pub struct Report<V> {
    pub walked: (&'static str, usize),
    pub matched: (&'static str, usize),
    pub violations: Vec<V>,
}

impl<V> Report<V> {
    #[must_use]
    pub fn new(walked: (&'static str, usize), matched: (&'static str, usize)) -> Self {
        Self {
            walked,
            matched,
            violations: Vec::new(),
        }
    }

    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.violations.is_empty()
    }
}

impl<V: fmt::Display> Report<V> {
    #[must_use]
    pub fn describe(&self) -> String {
        use std::fmt::Write as _;
        let (walked, walked_count) = self.walked;
        let (matched, matched_count) = self.matched;
        let mut out = format!(
            "{walked_count} {walked}, {matched_count} {matched}, {} violations",
            self.violations.len()
        );
        for violation in &self.violations {
            let _ = write!(out, "\n  - {violation}");
        }
        out
    }
}

#[must_use]
pub fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|message| (*message).to_owned())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "a panic with no message".to_owned())
}
