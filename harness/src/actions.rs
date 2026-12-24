//! The action layer's rig: an executor that records what it was handed and can run, decline or take
//! its time. Both the clock and the executor are injected, so an execution moves only when the case
//! moves the clock.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use mahbot_peers::identity::PeerId;
use mahbot_peers::peer::{Executed, Execution, ExecutionFuture, Executor};
use quinn::Runtime;

#[derive(Clone, Debug)]
pub enum Behaviour {
    Run(Vec<u8>),
    Decline,
    Hold { by: Duration, result: Vec<u8> },
    HoldPanic { by: Duration },
}

pub struct Executions {
    runtime: Arc<dyn Runtime>,
    behaviour: Mutex<BTreeMap<Option<PeerId>, Behaviour>>,
    handed: Mutex<Vec<Execution>>,
}

impl Executions {
    /// An executor that declines everything until a case says otherwise.
    #[must_use]
    pub fn new(runtime: Arc<dyn Runtime>) -> Arc<Self> {
        Arc::new(Self {
            runtime,
            behaviour: Mutex::new(BTreeMap::new()),
            handed: Mutex::new(Vec::new()),
        })
    }

    pub fn run(&self, result: impl Into<Vec<u8>>) {
        self.set(None, Behaviour::Run(result.into()));
    }

    pub fn run_for(&self, peer: &PeerId, result: impl Into<Vec<u8>>) {
        self.set(Some(*peer), Behaviour::Run(result.into()));
    }

    pub fn decline(&self) {
        self.set(None, Behaviour::Decline);
    }

    pub fn hold(&self, by: Duration, result: impl Into<Vec<u8>>) {
        self.set(
            None,
            Behaviour::Hold {
                by,
                result: result.into(),
            },
        );
    }

    pub fn hold_for(&self, peer: &PeerId, by: Duration, result: impl Into<Vec<u8>>) {
        self.set(
            Some(*peer),
            Behaviour::Hold {
                by,
                result: result.into(),
            },
        );
    }
    pub fn hold_panic_for(&self, peer: &PeerId, by: Duration) {
        self.set(Some(*peer), Behaviour::HoldPanic { by });
    }

    #[must_use]
    pub fn handed(&self) -> Vec<Execution> {
        self.lock().clone()
    }

    #[must_use]
    pub fn count(&self) -> usize {
        self.lock().len()
    }

    fn set(&self, peer: Option<PeerId>, behaviour: Behaviour) {
        self.behaviour
            .lock()
            .expect("the executor's behaviour is not poisoned")
            .insert(peer, behaviour);
    }

    fn lock(&self) -> MutexGuard<'_, Vec<Execution>> {
        self.handed
            .lock()
            .expect("the executed actions are not poisoned")
    }

    fn behaviour_for(&self, peer: &PeerId) -> Behaviour {
        let behaviour = self
            .behaviour
            .lock()
            .expect("the executor's behaviour is not poisoned");
        behaviour
            .get(&Some(*peer))
            .or_else(|| behaviour.get(&None))
            .cloned()
            .unwrap_or(Behaviour::Decline)
    }
}

impl Executor for Executions {
    fn execute(&self, action: Execution) -> ExecutionFuture<'_> {
        let behaviour = self.behaviour_for(&action.peer);
        self.lock().push(action);
        match behaviour {
            Behaviour::Run(result) => Box::pin(async move { Executed::Ran { result } }),
            Behaviour::Decline => Box::pin(async { Executed::Declined }),
            Behaviour::Hold { by, result } => {
                let mut timer = self.runtime.new_timer(self.runtime.now() + by);
                Box::pin(async move {
                    std::future::poll_fn(|context| timer.as_mut().poll(context)).await;
                    Executed::Ran { result }
                })
            }
            Behaviour::HoldPanic { by } => {
                let mut timer = self.runtime.new_timer(self.runtime.now() + by);
                Box::pin(async move {
                    std::future::poll_fn(|context| timer.as_mut().poll(context)).await;
                    panic!("the case's executor panics after its hold");
                })
            }
        }
    }
}

impl std::fmt::Debug for Executions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Executions")
            .field("handed", &self.count())
            .finish_non_exhaustive()
    }
}
