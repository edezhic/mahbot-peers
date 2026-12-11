//! The action layer's rig: an executor that records what it was handed and can run, decline, or
//! take its time.
//!
//! The layer has no clock and no executor of its own — both are injected — so a case hands it
//! this rig and the machine's runtime, and an execution moves only when the case moves the
//! clock. What a caller was told is the [`mahbot_peers::peer::ActionAnswer`] the request
//! returned; what the receiving machine's own code was handed is kept here, so a case asserts
//! on both.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use mahbot_peers::identity::PeerId;
use mahbot_peers::peer::{Executed, Execution, ExecutionFuture, Executor};
use quinn::Runtime;

/// What the case's own code does with one action.
#[derive(Clone, Debug)]
pub enum Behaviour {
    /// It ran, and this is what came back.
    Run(Vec<u8>),
    /// It declined to run it.
    Decline,
    /// It is still running until this much virtual time passes, then answers.
    Hold {
        /// How long it takes.
        by: Duration,
        /// What it answers when it finishes.
        result: Vec<u8>,
    },
}

/// One machine's executor, and the actions it was handed.
pub struct Executions {
    runtime: Arc<dyn Runtime>,
    /// The behaviour for a peer, or the default under `None`.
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

    /// Run every action, answering this result.
    pub fn run(&self, result: impl Into<Vec<u8>>) {
        self.set(None, Behaviour::Run(result.into()));
    }

    /// Run every action from `peer`, answering this result.
    pub fn run_for(&self, peer: &PeerId, result: impl Into<Vec<u8>>) {
        self.set(Some(*peer), Behaviour::Run(result.into()));
    }

    /// Decline every action.
    pub fn decline(&self) {
        self.set(None, Behaviour::Decline);
    }

    /// Take `by` of virtual time before answering every action.
    pub fn hold(&self, by: Duration, result: impl Into<Vec<u8>>) {
        self.set(
            None,
            Behaviour::Hold {
                by,
                result: result.into(),
            },
        );
    }

    /// Take `by` of virtual time before answering every action from `peer`.
    pub fn hold_for(&self, peer: &PeerId, by: Duration, result: impl Into<Vec<u8>>) {
        self.set(
            Some(*peer),
            Behaviour::Hold {
                by,
                result: result.into(),
            },
        );
    }

    /// Everything the machine's own code was handed, in the order it arrived.
    #[must_use]
    pub fn handed(&self) -> Vec<Execution> {
        self.lock().clone()
    }

    /// How many actions the machine's own code was handed.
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
