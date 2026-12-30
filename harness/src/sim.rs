//! The simulated world: one clock, one link, and the machines on it.
//!
//! A simulation belongs to the one `block_on` call that created it.

use std::future::Future;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use aws_lc_rs::rand::SecureRandom;
use tempfile::TempDir;

use crate::clock::MockClock;
use crate::link::Link;
use crate::machine::{Machine, RootId};
use crate::root::Root;

pub struct Sim {
    clock: MockClock,
    link: Link,
    dir: TempDir,
    nonce: u64,
    next: AtomicU64,
}

impl Sim {
    pub fn new() -> io::Result<Self> {
        let dir = tempfile::Builder::new().prefix("mahbot-peers-").tempdir()?;
        let clock = MockClock::new();
        let link = Link::new(clock.clone());
        let mut nonce = [0u8; 8];
        aws_lc_rs::rand::SystemRandom::new()
            .fill(&mut nonce)
            .expect("system randomness is available");
        Ok(Self {
            clock,
            link,
            dir,
            nonce: u64::from_le_bytes(nonce),
            next: AtomicU64::new(0),
        })
    }

    #[must_use]
    pub fn clock(&self) -> &MockClock {
        &self.clock
    }

    #[must_use]
    pub fn link(&self) -> &Link {
        &self.link
    }

    #[must_use]
    pub fn place(&self, name: &str) -> std::path::PathBuf {
        self.dir.path().join(name)
    }

    pub fn machine(&self) -> io::Result<Machine> {
        self.machine_on(self.root()?)
    }

    /// A machine whose durable records live in memory, with its temporary directory still for
    /// attachments and path-shaped test inputs.
    pub fn memory_machine(&self) -> io::Result<Machine> {
        let index = self.next.fetch_add(1, Ordering::Relaxed);
        let root = Root::create_memory(RootId::new(self.nonce, index), self.dir.path())?;
        self.machine_on(root)
    }

    /// A memory-backed machine whose every storage call runs on one dedicated OS thread.
    pub fn threaded_memory_machine(&self) -> io::Result<Machine> {
        let index = self.next.fetch_add(1, Ordering::Relaxed);
        let root = Root::create_threaded_memory(RootId::new(self.nonce, index), self.dir.path())?;
        self.machine_on(root)
    }

    /// Two roots are two peers; this is the only way they share a key, and the pair never connects.
    pub fn clone_of(&self, original: &Machine) -> io::Result<Machine> {
        let root = self.root()?;
        original.root.copy_key_into(&root)?;
        self.machine_on(root)
    }

    fn root(&self) -> io::Result<Root> {
        let index = self.next.fetch_add(1, Ordering::Relaxed);
        Root::create(RootId::new(self.nonce, index), self.dir.path())
    }

    fn machine_on(&self, root: Root) -> io::Result<Machine> {
        let identity = root.load_identity()?;
        let records = root
            .records()
            .map_err(|error| io::Error::other(error.to_owned()))?;
        let socket = self.link.attach_next();
        Ok(Machine::new(
            identity,
            root,
            records,
            socket,
            self.link.clone(),
            self.clock.clone(),
        ))
    }

    pub fn trusting_pair(&self) -> io::Result<(Machine, Machine)> {
        let first = self.machine()?;
        let second = self.machine()?;
        first.trust(&second);
        second.trust(&first);
        Ok((first, second))
    }
}

/// The bound a case keeps on an await that may never resolve; it drives this simulation's clock.
pub(crate) async fn within<F: Future>(
    sim: &Sim,
    budget: Duration,
    future: F,
) -> Result<F::Output, String> {
    within_by(sim, budget, crate::clock::DRIVE_STEP, future).await
}

/// Poll `read` until it answers `Some`, yielding between polls without advancing the clock.
pub(crate) async fn poll_until<T>(
    sim: &Sim,
    budget: Duration,
    mut read: impl FnMut() -> Result<Option<T>, String>,
) -> Result<T, String> {
    within(sim, budget, async {
        loop {
            if let Some(value) = read()? {
                return Ok::<_, String>(value);
            }
            tokio::task::yield_now().await;
        }
    })
    .await?
}

/// As [`within`], with the clock moved in `step` increments: a long virtual budget stays fast.
pub(crate) async fn within_by<F: Future>(
    sim: &Sim,
    budget: Duration,
    step: Duration,
    future: F,
) -> Result<F::Output, String> {
    sim.clock()
        .drive_by(budget, step, future)
        .await
        .ok_or_else(|| format!("no answer within {budget:?} of virtual time"))
}
