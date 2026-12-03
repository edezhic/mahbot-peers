//! The seam as a product runs it: one machine runner and one runner per paired peer.
//!
//! Every case here builds a machine exactly as a product does and calls what the published crate
//! exposes. The rig's fixtures it builds them with — the machine handle, the test beacon, the
//! store — are the workspace's own, built on the one `internals` mechanism, so a case may reach a
//! closed item through them; what this file never does is name the mechanism itself. The presence,
//! the accept loop, a keeper, a reader, the start-up prune, the cadence, the default a
//! finished ceremony owes and the connection a withdrawal closes are inside these two runners.

use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use mahbot_peers::peer::{
    ActionAnswer, ActionId, ActionKind, Authority, Capability, Catalogue, Label, Link, Listing,
    MessageError, NoFloor, Opening, Outcome, Pair, PersonName, Recovery, Refusal, Registration,
    Tool, TransferName, TransferState,
};
#[cfg(unix)]
use mahbot_peers::peer::{Comparison, Person};

use crate::actions::Executions;
use crate::beacon::TestBeacon;
use crate::clock::block_on;
use crate::link::{FaultPlan, Rates};
use crate::machine::Machine;
use crate::messages::{Collected, NOW};
use crate::pairing::{self, LEFT_ASSISTANT, RIGHT_ASSISTANT, binding};
use crate::runner::{Runner, SEAM_BUDGET};
use crate::sim::{Sim, within};
use crate::transfers::{Generated, Store};

use super::peer::Shown;
#[cfg(unix)]
use super::support::PAIR_RECORD_PAUSE;
use super::support::io_error;

/// Two machines a person pairs through the seam, each with its machine runner.
struct SeamPair {
    sim: Sim,
    _beacon: TestBeacon,
    left: Machine,
    right: Machine,
    left_runner: Arc<Runner>,
    right_runner: Arc<Runner>,
    executions: Arc<Executions>,
    right_deliveries: Arc<Collected>,
}

impl SeamPair {
    async fn start() -> Result<Self, String> {
        Self::start_catalogued(
            None,
            None,
            Catalogue::new(Vec::new()),
            Catalogue::new(Vec::new()),
        )
        .await
    }

    /// The same, with the catalogues the two machines declare.
    async fn start_with_tools(left: Catalogue, right: Catalogue) -> Result<Self, String> {
        Self::start_catalogued(None, None, left, right).await
    }

    /// Two machines registered, paired and running, each serving the catalogue it declares.
    async fn start_catalogued(
        source: Option<Arc<dyn mahbot_peers::peer::Source + Send + Sync>>,
        sink: Option<Arc<dyn mahbot_peers::peer::Sink + Send + Sync>>,
        left: Catalogue,
        right: Catalogue,
    ) -> Result<Self, String> {
        let this = Self::registered_with_tools(source, sink, left, right).await?;
        this.ceremony().await?;
        this.left_runner.run_peer(&this.right)?;
        this.right_runner.run_peer(&this.left)?;
        Ok(this)
    }

    /// Two machines a person pairs, with a runner only for the left one: a case that needs the
    /// pair's own side to stop or to be unreachable without the other side dialling it back.
    async fn start_left_only() -> Result<Self, String> {
        let this = Self::registered().await?;
        this.ceremony().await?;
        this.left_runner.run_peer(&this.right)?;
        Ok(this)
    }

    /// Run the comparison on both machines and require both to accept it.
    async fn ceremony(&self) -> Result<(), String> {
        pairing::ceremony(
            &self.sim,
            &self.left_runner,
            &self.right_runner,
            &self.right,
            Shown::accepting(),
            Shown::accepting(),
        )
        .await
    }

    /// Two machines with their runners, registered with the beacon, and no ceremony run: the
    /// state a person's comparison has not happened in yet.
    async fn registered() -> Result<Self, String> {
        Self::registered_with_tools(
            None,
            None,
            Catalogue::new(Vec::new()),
            Catalogue::new(Vec::new()),
        )
        .await
    }

    async fn registered_with_tools(
        source: Option<Arc<dyn mahbot_peers::peer::Source + Send + Sync>>,
        sink: Option<Arc<dyn mahbot_peers::peer::Sink + Send + Sync>>,
        left_tools: Catalogue,
        right_tools: Catalogue,
    ) -> Result<Self, String> {
        let scaffold = pairing::scaffold()?;
        let right_deliveries = Collected::new();
        let left = crate::runner::Supplies {
            source,
            tools: left_tools,
            ..Default::default()
        };
        let right = crate::runner::Supplies {
            deliveries: Arc::clone(&right_deliveries)
                as Arc<dyn mahbot_peers::peer::Deliveries + Send + Sync>,
            sink,
            tools: right_tools,
            ..Default::default()
        };
        let (left_runner, right_runner) = pairing::runners(&scaffold, left, right)?;
        pairing::registered(&scaffold.sim, &left_runner, &right_runner).await?;
        Ok(Self {
            sim: scaffold.sim,
            _beacon: scaffold.beacon,
            left: scaffold.left,
            right: scaffold.right,
            left_runner,
            right_runner,
            executions: scaffold.executions,
            right_deliveries,
        })
    }

    async fn connected(&self) -> Result<(), String> {
        pairing::connected(
            &self.sim,
            &self.left_runner,
            &self.right_runner,
            &self.left,
            &self.right,
        )
        .await
    }

    /// The pair the receiving machine's rights are for: the sender and the receiver's own
    /// assistant.
    fn receiving_pair(&self) -> Result<Pair, String> {
        Ok(Pair::new(
            self.left.fingerprint(),
            &Label::new(RIGHT_ASSISTANT).map_err(|error| error.to_string())?,
        ))
    }

    /// The pair the sending machine's rights are for.
    fn sending_pair(&self) -> Result<Pair, String> {
        Ok(Pair::new(
            self.right.fingerprint(),
            &Label::new(LEFT_ASSISTANT).map_err(|error| error.to_string())?,
        ))
    }
}

pub(super) fn person_name(name: &str) -> Result<PersonName, String> {
    PersonName::new(name).map_err(|error| error.to_string())
}

/// The machine runner and the peer runner do the whole job: pair, connect, and carry a
/// message with no keeper, reader or presence the case started.
pub(crate) fn a_machine_runner_pairs_and_speaks() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::start().await?;
        pair.connected().await?;
        let body = b"the seam carries this";
        pair.left_runner
            .machine
            .send(&pair.right.fingerprint(), NOW, body)
            .map_err(|error| error.to_string())?;
        within(&pair.sim, SEAM_BUDGET, async {
            loop {
                let pending = pair
                    .left_runner
                    .machine
                    .messages()
                    .pending(&pair.right.fingerprint())
                    .map_err(|error| error.to_string())?;
                if pending.is_empty() {
                    return Ok::<(), String>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        let delivered = pair.right_deliveries.deliveries();
        if delivered.len() != 1 {
            return Err(format!(
                "the receiving machine's sink holds {} messages, not one",
                delivered.len()
            ));
        }
        if delivered[0].sender != pair.left.fingerprint() {
            return Err("the delivered message names another author".to_owned());
        }
        if delivered[0].body != body {
            return Err("the delivered body is not the one composed".to_owned());
        }
        Ok(())
    })
}

/// A finished ceremony leaves a pair that can speak, including when the records directory cannot
/// be read at the instant the ceremony completes.
///
/// The first half runs the whole ceremony and then sends a message: a pair this machine has not
/// bound and holds no right for delivers nothing, because its offer loop stays
/// `WaitingForBinding`.
///
/// The second half hides the left machine's records directory after both people have answered —
/// while the last flight is in the air and the ceremony's own record write is still ahead — and
/// restores it while that write is still retrying: the ceremony answers `Paired` and the finished
/// pair speaks. A record write reads the same file a record read does, so this is the earliest
/// instant a records directory can be out of reach while a ceremony finishes; a later read cannot
/// meet the hidden directory, because it follows a write that had to succeed first, so the case
/// proves the property and does not claim to tell one read from another.
#[cfg(unix)]
pub(crate) fn the_ceremony_leaves_a_working_pair() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::start().await?;
        pair.connected().await?;
        let left = pair
            .left_runner
            .peer_state(&pair.right)
            .ok_or("the machine keeps no runner for the peer")?;
        if left.rights.is_empty() {
            return Err("the pair holds no right after the ceremony".to_owned());
        }
        let right = pair
            .right_runner
            .peer_state(&pair.left)
            .ok_or("the machine keeps no runner for the peer")?;
        if right.rights.is_empty() {
            return Err("the other side holds no right after the ceremony".to_owned());
        }
        let body = b"the ceremony leaves a pair that speaks";
        pair.left_runner
            .machine
            .send(&pair.right.fingerprint(), NOW, body)
            .map_err(|error| error.to_string())?;
        within(&pair.sim, SEAM_BUDGET, async {
            loop {
                let delivered = pair.right_deliveries.deliveries();
                if delivered.len() == 1
                    && delivered[0].sender == pair.left.fingerprint()
                    && delivered[0].body == body
                {
                    return Ok::<(), String>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        let pair = SeamPair::registered().await?;
        let answers = Arc::new(AtomicUsize::new(0));
        let left = &pair.left_runner.machine;
        let right = &pair.right_runner.machine;
        let (left_outcome, right_outcome, driver) = within(&pair.sim, SEAM_BUDGET, async {
            tokio::join!(
                left.pair(
                    Opening::Initiate(pair.right.fingerprint()),
                    Answering(Arc::clone(&answers)),
                ),
                right.pair(Opening::Respond, Answering(Arc::clone(&answers))),
                async {
                    while answers.load(Ordering::SeqCst) < 2 {
                        tokio::task::yield_now().await;
                    }
                    let hidden = pair.left.storage().hide_records_dir().map_err(io_error)?;
                    // Three halves of a record-write pause, with the write tried three times: the
                    // first try meets the hidden directory and the last lands after the restore.
                    let until = pair.sim.clock().elapsed() + PAIR_RECORD_PAUSE * 3 / 2;
                    while pair.sim.clock().elapsed() < until {
                        tokio::task::yield_now().await;
                    }
                    drop(hidden);
                    Ok::<(), String>(())
                },
            )
        })
        .await?;
        driver?;
        if !matches!(left_outcome, Ok(Outcome::Paired { .. })) {
            return Err(format!("the initiator did not pair: {left_outcome:?}"));
        }
        if !matches!(right_outcome, Ok(Outcome::Paired { .. })) {
            return Err(format!("the responder did not pair: {right_outcome:?}"));
        }
        pair.left_runner.run_peer(&pair.right)?;
        pair.right_runner.run_peer(&pair.left)?;
        pair.connected().await?;
        let body = b"a pair whose record was hidden still speaks";
        pair.left_runner
            .machine
            .send(&pair.right.fingerprint(), NOW, body)
            .map_err(|error| error.to_string())?;
        within(&pair.sim, SEAM_BUDGET, async {
            loop {
                let delivered = pair.right_deliveries.deliveries();
                if delivered.len() == 1
                    && delivered[0].sender == pair.left.fingerprint()
                    && delivered[0].body == body
                {
                    return Ok::<(), String>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        Ok(())
    })
}

/// A person who answers at once and counts the answers, so a case can hide the records directory
/// once both people have compared and the last flight is in the air.
#[cfg(unix)]
struct Answering(Arc<AtomicUsize>);

#[cfg(unix)]
impl Person for Answering {
    async fn ask(&mut self, _comparison: Comparison) -> bool {
        self.0.fetch_add(1, Ordering::SeqCst);
        true
    }
}

/// A person's withdrawal stops the pair on its own: the peer runner ends naming the
/// withdrawal, and the far side sees the connection go.
pub(crate) fn withdrawal_stops_the_peer_runner() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::start().await?;
        pair.connected().await?;
        pair.left_runner
            .machine
            .rights()
            .withdraw_trust(&pair.right.fingerprint(), person_name("egor")?, NOW)
            .map_err(|error| error.to_string())?;
        let reason = within(&pair.sim, SEAM_BUDGET, pair.left_runner.wait_end())
            .await?
            .ok_or("the peer runner did not end")?;
        if reason != Refusal::TrustWithdrawn {
            return Err(format!(
                "the peer runner ended as {reason}, not the withdrawal"
            ));
        }
        within(&pair.sim, SEAM_BUDGET, async {
            loop {
                if pair
                    .right_runner
                    .peer_state(&pair.left)
                    .is_some_and(|state| state.link == Link::Down)
                {
                    return Ok::<(), String>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        Ok(())
    })
}

/// A peer runner asked to run after its machine has been dropped answers `None`: there is no
/// decision to report about a machine that is gone.
pub(crate) fn a_peer_runner_without_a_machine_answers_nothing() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::registered().await?;
        pair.ceremony().await?;
        let peer = pair.left_runner.peer(&pair.right)?;
        let running = tokio::spawn(Arc::clone(&peer).run());
        // The runner is dropped before the spawned future is polled, so the machine is gone
        // when it first looks for one.
        let SeamPair {
            sim, left_runner, ..
        } = pair;
        drop(left_runner);
        let answer = within(&sim, SEAM_BUDGET, running)
            .await?
            .map_err(|error| error.to_string())?;
        if answer.is_some() {
            return Err(format!(
                "a runner without its machine answered {answer:?}, not nothing"
            ));
        }
        // The state read says the same: there is no machine left to describe.
        if peer.state().is_some() {
            return Err("a peer whose machine is gone still answers a state".to_owned());
        }
        Ok(())
    })
}

/// A second run for the same peer answers `None` and starts no second reader: the one runner
/// keeps carrying messages, which is what proves there is still exactly one reader.
pub(crate) fn a_second_peer_runner_starts_nothing() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::start().await?;
        pair.connected().await?;
        let peer = pair.left_runner.peer(&pair.right)?;
        let second = peer.run().await;
        if second.is_some() {
            return Err(format!(
                "a second concurrent run answered {second:?}, not nothing"
            ));
        }
        let body = b"one reader is enough";
        pair.left_runner
            .machine
            .send(&pair.right.fingerprint(), NOW, body)
            .map_err(|error| error.to_string())?;
        within(&pair.sim, SEAM_BUDGET, async {
            loop {
                let delivered = pair.right_deliveries.deliveries();
                if delivered.len() == 1 {
                    if delivered[0].body != body {
                        return Err("the delivered body is not the one composed".to_owned());
                    }
                    return Ok::<(), String>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        Ok(())
    })
}

/// A cancelled peer runner lets go of its peer: the connection closes, the state stops claiming
/// a link, and the same runner starts again and carries a message.
///
/// The far side has no runner in this case, so nothing re-dials while the cancellation is
/// observed: the only thing that can change this side's state is its own runner letting go.
pub(crate) fn a_cancelled_runner_lets_go() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::start_left_only().await?;
        pair.connected().await?;
        let peer = pair.left_runner.peer(&pair.right)?;
        // The product drops the future it was driving, as a runtime shutting down would.
        pair.left_runner.cancel_peer();
        within(&pair.sim, SEAM_BUDGET, async {
            loop {
                if let Some(state) = peer.state()
                    && state.link == Link::Down
                    && matches!(state.recovery, Recovery::Idle)
                {
                    return Ok::<(), String>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        // The claim was released: the same runner starts again, dials, and the pair is live.
        pair.left_runner.run_peer(&pair.right)?;
        within(&pair.sim, SEAM_BUDGET, async {
            loop {
                if peer.state().is_some_and(|state| {
                    state.link == Link::Up && state.recovery == Recovery::Connected
                }) {
                    return Ok::<(), String>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        // The restarted runner reads: the far side's runner is started, and the pair carries a
        // message.
        pair.right_runner.run_peer(&pair.left)?;
        let body = b"after the cancellation";
        pair.left_runner
            .machine
            .send(&pair.right.fingerprint(), NOW, body)
            .map_err(|error| error.to_string())?;
        within(&pair.sim, SEAM_BUDGET, async {
            loop {
                let delivered = pair.right_deliveries.deliveries();
                if delivered.len() == 1 {
                    if delivered[0].body != body {
                        return Err("the delivered body is not the one composed".to_owned());
                    }
                    return Ok::<(), String>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        Ok(())
    })
}

/// A runner cancelled while it is dialling does not leave the pair claiming a dial: the state
/// reads `Idle`, and a fresh runner makes the dial the pair was waiting for.
pub(crate) fn a_cancelled_dial_is_idle() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::start_left_only().await?;
        pair.connected().await?;
        let peer = pair.left_runner.peer(&pair.right)?;
        // Nothing answers at the peer's address, so the dial the network change starts stays in
        // flight long enough to be cancelled inside it.
        pair.sim.link().silence(pair.right.addr());
        pair.left_runner.machine.network_changed();
        within(&pair.sim, SEAM_BUDGET, async {
            loop {
                if peer
                    .state()
                    .is_some_and(|state| matches!(state.recovery, Recovery::Dialling { .. }))
                {
                    return Ok::<(), String>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        pair.left_runner.cancel_peer();
        // Nothing is dialling and no keeper is left: the state must not promise a dial.
        within(&pair.sim, SEAM_BUDGET, async {
            loop {
                let state = peer.state().ok_or("the peer runner has no state")?;
                if matches!(state.recovery, Recovery::Idle) && state.link == Link::Down {
                    return Ok::<(), String>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        // A fresh runner dials once the address answers again.
        pair.sim.link().resume(pair.right.addr());
        pair.left_runner.run_peer(&pair.right)?;
        within(&pair.sim, SEAM_BUDGET, async {
            loop {
                if peer
                    .state()
                    .is_some_and(|state| state.recovery == Recovery::Connected)
                {
                    return Ok::<(), String>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        Ok(())
    })
}

/// A runner that ended on a decision starts again once the person has acted: the same runner
/// answers a fresh run and the pair carries a message.
pub(crate) fn a_runner_restarts_after_a_decision() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::start().await?;
        pair.connected().await?;
        pair.left_runner
            .machine
            .rights()
            .withdraw_trust(&pair.right.fingerprint(), person_name("egor")?, NOW)
            .map_err(|error| error.to_string())?;
        let reason = within(&pair.sim, SEAM_BUDGET, pair.left_runner.wait_end())
            .await?
            .ok_or("the peer runner did not end")?;
        if reason != Refusal::TrustWithdrawn {
            return Err(format!(
                "the peer runner ended as {reason}, not the withdrawal"
            ));
        }
        // The person returns the peer to trust, and the product restarts the runner it holds.
        pair.left_runner
            .machine
            .rights()
            .restore_trust(&pair.sending_pair()?, person_name("egor")?, NOW)
            .map_err(|error| error.to_string())?;
        pair.left_runner.run_peer(&pair.right)?;
        pair.connected().await?;
        let body = b"after the decision";
        pair.left_runner
            .machine
            .send(&pair.right.fingerprint(), NOW, body)
            .map_err(|error| error.to_string())?;
        within(&pair.sim, SEAM_BUDGET, async {
            loop {
                let delivered = pair.right_deliveries.deliveries();
                if delivered.len() == 1 {
                    if delivered[0].body != body {
                        return Err("the delivered body is not the one composed".to_owned());
                    }
                    return Ok::<(), String>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        Ok(())
    })
}

/// A runner stopped by a withdrawal reads `Idle` once the trust is restored, before any
/// restart: the stop's cause has gone, so the state is no longer a decision that holds.
pub(crate) fn a_restored_pair_is_idle_before_restart() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::start_left_only().await?;
        pair.connected().await?;
        let peer = pair.left_runner.peer(&pair.right)?;
        pair.left_runner
            .machine
            .rights()
            .withdraw_trust(&pair.right.fingerprint(), person_name("egor")?, NOW)
            .map_err(|error| error.to_string())?;
        let reason = within(&pair.sim, SEAM_BUDGET, pair.left_runner.wait_end())
            .await?
            .ok_or("the peer runner did not end")?;
        if reason != Refusal::TrustWithdrawn {
            return Err(format!(
                "the peer runner ended as {reason}, not the withdrawal"
            ));
        }
        let stopped = peer.state().ok_or("the peer runner has no state")?;
        if !matches!(stopped.recovery, Recovery::Stopped { .. }) {
            return Err(format!(
                "the stopped pair reads {:?}, not a stop",
                stopped.recovery
            ));
        }
        pair.left_runner
            .machine
            .rights()
            .restore_trust(&pair.sending_pair()?, person_name("egor")?, NOW)
            .map_err(|error| error.to_string())?;
        let restored = peer.state().ok_or("the peer runner has no state")?;
        if !matches!(restored.recovery, Recovery::Idle) {
            return Err(format!(
                "the restored pair reads {:?}, not idle",
                restored.recovery
            ));
        }
        Ok(())
    })
}

/// The machine's state names its identity, its registration and its paired peer.
pub(crate) fn the_machine_state_is_true_when_read() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::start().await?;
        let state = pair.left_runner.state();
        if state.identity != pair.left.fingerprint() {
            return Err("the state names another identity".to_owned());
        }
        if state.registration != Some(Registration::Registered) {
            return Err(format!(
                "the state does not say registered: {:?}",
                state.registration
            ));
        }
        if !state
            .peers
            .iter()
            .any(|peer| peer.peer == pair.right.fingerprint())
        {
            return Err("the state does not name the paired peer".to_owned());
        }
        // The assistant this machine bound the peer to: the ceremony's own act, shown per peer.
        let bound = state
            .peers
            .iter()
            .find(|peer| peer.peer == pair.right.fingerprint())
            .and_then(|peer| peer.assistant.clone());
        if bound.as_ref().map(Label::as_str) != Some(LEFT_ASSISTANT) {
            return Err(format!(
                "the state names the assistant {bound:?}, not the machine's own"
            ));
        }
        Ok(())
    })
}

/// The peer's state, read through `Peer::state`, shows the link, the recovery — including the
/// named moment a `Waiting` dial waits for and the last refusal — the rights and the queue.
pub(crate) fn the_peer_state_shows_everything() -> Result<(), String> {
    block_on(async {
        // One keeper only: the other side must not reconnect while this side's dial is made to
        // meet nothing, or the wait this case observes would be a connection instead.
        let pair = SeamPair::start_left_only().await?;
        pair.connected().await?;
        pair.left_runner
            .machine
            .send(&pair.right.fingerprint(), NOW, b"queued")
            .map_err(|error| error.to_string())?;
        let peer = pair.left_runner.peer(&pair.right)?;
        let state = peer.state().ok_or("the peer runner has no state")?;
        if state.link != Link::Up {
            return Err(format!("the link reads {:?}", state.link));
        }
        if !matches!(state.recovery, Recovery::Connected) {
            return Err(format!("the recovery reads {:?}", state.recovery));
        }
        if state.waiting != 1 {
            return Err(format!("the queue reads {} waiting", state.waiting));
        }
        if state.rights.is_empty() {
            return Err("the state holds no right".to_owned());
        }
        // The right is for the assistant this machine bound the peer to, shown per assistant.
        if !state
            .rights
            .iter()
            .any(|right| right.assistant().as_str() == LEFT_ASSISTANT)
        {
            return Err("the state's rights name another assistant".to_owned());
        }
        // Move the peer off its address and tell this side its own network changed: the live
        // connection closes, the keeper dials the remembered address, and nothing answers there.
        let home = pair.right.addr();
        pair.right.rebind_next();
        pair.left_runner.machine.network_changed();
        // The pattern names the moment the wait is for; the case's claim is that the state
        // carries it, which the match above is what proves.
        let _until = within(&pair.sim, SEAM_BUDGET, async {
            loop {
                let state = peer.state().ok_or("the peer runner has no state")?;
                match state.recovery {
                    Recovery::Waiting {
                        until,
                        last: Some(_),
                        ..
                    } => return Ok(until),
                    Recovery::Waiting { last: None, .. }
                    | Recovery::Dialling { .. }
                    | Recovery::Idle
                    | Recovery::Connected => {}
                    other => {
                        return Err(format!(
                            "the recovery reads {other:?} while the peer is away, not a dial"
                        ));
                    }
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        // Put the peer back where this machine remembers it: the next dial connects, and the
        // refusal stays in the state while the pair is live again.
        pair.right.rebind(home).map_err(|error| error.to_string())?;
        within(&pair.sim, SEAM_BUDGET, async {
            loop {
                let state = peer.state().ok_or("the peer runner has no state")?;
                if state.link == Link::Up && matches!(state.recovery, Recovery::Connected) {
                    return Ok::<(), String>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        let state = peer.state().ok_or("the peer runner has no state")?;
        if state.last.is_none() {
            return Err("the live pair forgot the last refusal".to_owned());
        }
        Ok(())
    })
}

/// The one vocabulary says for each reason whether a person's act can help, answers a send
/// through the seam with the reason the pair is not working, and one key type is the machine's
/// one name.
pub(crate) fn one_vocabulary_one_key() -> Result<(), String> {
    // What a person decides or repairs, and what the network, the beacon or a moment decides.
    let decided_by_a_person = [
        Refusal::NotPaired,
        Refusal::Untrusted,
        Refusal::TrustWithdrawn,
        Refusal::Closed,
        Refusal::Unreadable {
            detail: "a record another writer holds".to_owned(),
        },
        Refusal::RightWithdrawn { at: NOW },
        Refusal::RightEnded { at: NOW },
        Refusal::NoRight {
            capability: Capability::WORK,
        },
        Refusal::Floor {
            reason: "the host's own policy".to_owned(),
        },
        Refusal::Disproved {
            addresses: Vec::new(),
        },
        Refusal::Layer {
            detail: "a queue this build cannot read".to_owned(),
        },
        Refusal::Nowhere,
    ];
    for reason in &decided_by_a_person {
        if !reason.person_can_help() {
            return Err(format!(
                "{reason} is a person's to change, and the vocabulary says it is not"
            ));
        }
    }
    let decided_by_the_world = [
        Refusal::NotAuthenticated,
        Refusal::NoPath {
            candidates: Vec::new(),
            cause: "nothing answered".to_owned(),
        },
        Refusal::BeaconUnreachable {
            cause: "no answer".to_owned(),
        },
        Refusal::PeerUnknown {
            cause: "not registered".to_owned(),
        },
        Refusal::Lost {
            address: std::net::SocketAddr::from(([127, 0, 0, 1], 9)),
            cause: "the connection ended".to_owned(),
        },
        // Another machine answered at that address: the policy retries it, so a person is not
        // asked to act.
        Refusal::WrongKey {
            answered: Vec::new(),
        },
        Refusal::Momentary {
            detail: "a lock".to_owned(),
        },
    ];
    for reason in &decided_by_the_world {
        if reason.person_can_help() {
            return Err(format!(
                "{reason} is the network's or a moment's, and the vocabulary says a person can \
                 change it"
            ));
        }
    }
    block_on(async {
        // A send to a peer no person paired this machine with, and to a pair whose comparisons
        // closed it, are answered in the same vocabulary the runner ends with.
        let unpaired = SeamPair::registered().await?;
        expect_refusal(
            unpaired
                .left_runner
                .machine
                .send(&unpaired.right.fingerprint(), NOW, b"x"),
            Refusal::NotPaired,
            "a peer this machine has no record of",
        )?;
        // Three comparisons a person said no to close the pair; the fourth send is the one
        // vocabulary's closed reason, not a message queued for a pair nobody will speak to.
        for ceremony in 0..3 {
            let (left_outcome, right_outcome) = within(&unpaired.sim, SEAM_BUDGET, async {
                tokio::join!(
                    unpaired.left_runner.machine.pair(
                        Opening::Initiate(unpaired.right.fingerprint()),
                        Shown::rejecting(),
                    ),
                    unpaired
                        .right_runner
                        .machine
                        .pair(Opening::Respond, Shown::rejecting()),
                )
            })
            .await?;
            if !matches!(left_outcome, Ok(Outcome::Rejected { .. })) {
                return Err(format!(
                    "comparison {ceremony} did not answer the rejecting person: {left_outcome:?}"
                ));
            }
            if !matches!(right_outcome, Ok(Outcome::Rejected { .. })) {
                return Err(format!(
                    "the other side's comparison {ceremony} answered {right_outcome:?}"
                ));
            }
        }
        expect_refusal(
            unpaired
                .left_runner
                .machine
                .send(&unpaired.right.fingerprint(), NOW, b"x"),
            Refusal::Closed,
            "a pair three rejected comparisons closed",
        )?;
        // A withdrawal is the same answer on a pair that had been working.
        let paired = SeamPair::start().await?;
        paired
            .left_runner
            .machine
            .rights()
            .withdraw_trust(&paired.right.fingerprint(), person_name("egor")?, NOW)
            .map_err(|error| error.to_string())?;
        expect_refusal(
            paired
                .left_runner
                .machine
                .send(&paired.right.fingerprint(), NOW, b"x"),
            Refusal::TrustWithdrawn,
            "a pair whose trust a person withdrew",
        )?;
        Ok(())
    })?;
    let sim = Sim::new().map_err(io_error)?;
    let machine = sim.machine().map_err(io_error)?;
    let rendered = machine.fingerprint().to_string();
    if rendered.len() != 88
        || rendered
            .chars()
            .any(|character| !character.is_ascii_hexdigit() || character.is_ascii_uppercase())
    {
        return Err(format!(
            "the one rendering is not 88 lowercase hex characters: {rendered}"
        ));
    }
    if mahbot_peers::identity::Fingerprint::from_hex(&rendered) != Some(machine.fingerprint()) {
        return Err("the one rendering does not round-trip".to_owned());
    }
    Ok(())
}

/// Assert that a send through the seam answered one exact refusal, and name what was attempted.
///
/// The reason is printed with the sentence a person reads, so a wrong one is reported in the
/// vocabulary's own words rather than as a debug dump.
fn expect_refusal<T>(
    answer: Result<T, MessageError>,
    expected: Refusal,
    what: &str,
) -> Result<(), String> {
    match answer {
        Err(MessageError::Refused(refusal)) if refusal == expected => Ok(()),
        Err(MessageError::Refused(refusal)) => Err(format!(
            "{what} was refused as `{refusal}`, not `{expected}`"
        )),
        Err(other) => Err(format!("{what} was answered `{other}`, not a refusal")),
        Ok(_) => Err(format!(
            "{what} was accepted, so the vocabulary decided nothing"
        )),
    }
}

/// The path-naming calls name the files a backup must copy, without opening anything.
pub(crate) fn paths_name_a_backup() -> Result<(), String> {
    let sim = Sim::new().map_err(io_error)?;
    let machine = sim.machine().map_err(io_error)?;
    let peer = sim.machine().map_err(io_error)?;
    let root = machine.root.path();
    let key = peer.fingerprint();
    let named = |path: std::path::PathBuf, what: &str, expected: &str| -> Result<(), String> {
        let name = path
            .file_name()
            .and_then(|held| held.to_str())
            .unwrap_or_default();
        if !path.starts_with(root) || name != expected {
            return Err(format!(
                "the {what} path is `{}`, not `{expected}` under the root",
                path.display()
            ));
        }
        Ok(())
    };
    let ending = |path: std::path::PathBuf, what: &str, suffix: &str| -> Result<(), String> {
        if !path.starts_with(root) || !path.to_string_lossy().ends_with(suffix) {
            return Err(format!(
                "the {what} path is `{}`, not a `{suffix}` under the root",
                path.display()
            ));
        }
        Ok(())
    };
    named(mahbot_peers::peer::paths::audit(root), "audit", "audit.log")?;
    named(mahbot_peers::peer::paths::records(root), "records", "peers")?;
    named(
        mahbot_peers::peer::paths::messages(root),
        "messages",
        "messages",
    )?;
    named(
        mahbot_peers::peer::paths::actions(root),
        "actions",
        "actions",
    )?;
    named(
        mahbot_peers::peer::paths::identity(root),
        "identity",
        "identity.key",
    )?;
    named(
        mahbot_peers::peer::paths::record_lock(root),
        "record lock",
        "lock",
    )?;
    ending(
        mahbot_peers::peer::paths::record(root, &key),
        "record",
        ".record",
    )?;
    ending(
        mahbot_peers::peer::paths::message_queue(root, &key),
        "message queue",
        ".messages",
    )?;
    ending(
        mahbot_peers::peer::paths::message_lock(root, &key),
        "message lock",
        ".lock",
    )?;
    ending(
        mahbot_peers::peer::paths::action_memory(root, &key),
        "action memory",
        ".actions",
    )?;
    ending(
        mahbot_peers::peer::paths::action_lock(root, &key),
        "action lock",
        ".lock",
    )?;
    // A root that cannot be opened is still nameable: the calls open nothing and create
    // nothing, which is what lets a backup name a file on a root it cannot read.
    let absent = root.join("absent-root");
    let _ = mahbot_peers::peer::paths::records(&absent);
    let _ = mahbot_peers::peer::paths::audit(&absent);
    let _ = mahbot_peers::peer::paths::identity(&absent);
    if absent.exists() {
        return Err("a path call created the root it named".to_owned());
    }
    Ok(())
}

/// Three comparisons a person said no to close the pair on both machines.
async fn reject_every_comparison(pair: &SeamPair) -> Result<(), String> {
    for ceremony in 0..3 {
        let (left_outcome, right_outcome) = within(&pair.sim, SEAM_BUDGET, async {
            tokio::join!(
                pair.left_runner.machine.pair(
                    Opening::Initiate(pair.right.fingerprint()),
                    Shown::rejecting()
                ),
                pair.right_runner
                    .machine
                    .pair(Opening::Respond, Shown::rejecting()),
            )
        })
        .await?;
        if !matches!(left_outcome, Ok(Outcome::Rejected { .. })) {
            return Err(format!(
                "comparison {ceremony} did not answer the rejecting person: {left_outcome:?}"
            ));
        }
        if !matches!(right_outcome, Ok(Outcome::Rejected { .. })) {
            return Err(format!(
                "the other side's comparison {ceremony} answered {right_outcome:?}"
            ));
        }
    }
    Ok(())
}

/// A person's grant, withdrawal, return and clear work through the seam, and the audit
/// records them.
pub(crate) fn the_persons_acts_through_the_seam() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::start().await?;
        pair.connected().await?;
        let egor = person_name("egor")?;
        let pair_right = pair.receiving_pair()?;
        pair.right_runner
            .machine
            .rights()
            .grant(
                &pair_right,
                Capability::WORK,
                Authority::Person(egor.clone()),
                Some(Duration::from_secs(60)),
                NOW,
            )
            .map_err(|error| error.to_string())?;
        let state = pair
            .right_runner
            .peer_state(&pair.left)
            .ok_or("the machine keeps no runner for the peer")?;
        if !state
            .rights
            .iter()
            .any(|right| right.capability() == Capability::WORK)
        {
            return Err("the grant is not in the state".to_owned());
        }
        pair.right_runner
            .machine
            .rights()
            .withdraw(&pair_right, Capability::WORK, egor.clone(), NOW)
            .map_err(|error| error.to_string())?;
        let state = pair
            .right_runner
            .peer_state(&pair.left)
            .ok_or("the machine keeps no runner for the peer")?;
        if !state
            .rights
            .iter()
            .any(|right| right.capability() == Capability::WORK && right.withdrawn_at().is_some())
        {
            return Err("the withdrawal is not in the state".to_owned());
        }
        // Choose another assistant: a new pair, and the default for it.
        pair.right_runner
            .machine
            .rights()
            .bind(&pair.left.fingerprint(), binding("another-assistant")?, NOW)
            .map_err(|error| error.to_string())?;
        if !pair.right_runner.state().peers.iter().any(|held| {
            held.peer == pair.left.fingerprint()
                && held
                    .assistant
                    .as_ref()
                    .is_some_and(|name| name.as_str() == "another-assistant")
        }) {
            return Err("the state does not show the new assistant".to_owned());
        }
        pair.left_runner
            .machine
            .rights()
            .withdraw_trust(&pair.right.fingerprint(), egor.clone(), NOW)
            .map_err(|error| error.to_string())?;
        pair.left_runner
            .machine
            .rights()
            .restore_trust(&pair.sending_pair()?, egor.clone(), NOW)
            .map_err(|error| error.to_string())?;
        let entries = pair
            .right_runner
            .machine
            .audit()
            .entries()
            .map_err(|error| error.to_string())?;
        if entries.is_empty() {
            return Err("the audit holds nothing after the acts".to_owned());
        }
        // A pair three rejected comparisons closed is a locked attempt a person can clear. A send
        // answers the lock before the clear and the unpaired fact after it, so the act is visible
        // in the seam's next answer rather than being a call that changed nothing.
        let locked = SeamPair::registered().await?;
        reject_every_comparison(&locked).await?;
        expect_refusal(
            locked
                .left_runner
                .machine
                .send(&locked.right.fingerprint(), NOW, b"x"),
            Refusal::Closed,
            "a pair three rejected comparisons closed",
        )?;
        locked
            .left_runner
            .machine
            .rights()
            .clear_attempt_lock(&locked.right.fingerprint(), egor, NOW)
            .map_err(|error| error.to_string())?;
        expect_refusal(
            locked
                .left_runner
                .machine
                .send(&locked.right.fingerprint(), NOW, b"x"),
            Refusal::NotPaired,
            "a pair whose attempt lock a person cleared",
        )?;
        Ok(())
    })
}

/// An action runs through the seam.
pub(crate) fn an_action_runs_through_the_seam() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::start().await?;
        pair.connected().await?;
        pair.executions.run("ran through the seam");
        pair.right_runner
            .machine
            .rights()
            .grant(
                &pair.receiving_pair()?,
                Capability::WORK,
                Authority::Person(person_name("egor")?),
                None,
                NOW,
            )
            .map_err(|error| error.to_string())?;
        let answer = within(&pair.sim, SEAM_BUDGET, async {
            pair.left_runner
                .machine
                .request(
                    &pair.right.fingerprint(),
                    ActionId::from_bytes([0x11; 16]),
                    ActionKind::COMMAND,
                    b"do the thing",
                )
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
        match answer {
            ActionAnswer::Ran { result } if result == b"ran through the seam" => Ok(()),
            other => Err(format!("the action answered {other:?}")),
        }
    })
}

/// A product declares tools in its machine's configuration, and a peer holding "work on me"
/// lists them by name and description in declaration order.
pub(crate) fn a_product_declares_tools_and_a_peer_lists_them() -> Result<(), String> {
    block_on(async {
        let catalogue = Catalogue::new(vec![
            Tool::new("read-file", "read a file the person names"),
            Tool::new("list-dir", "list the entries of one directory"),
        ]);
        let pair =
            SeamPair::start_with_tools(Catalogue::new(Vec::new()), catalogue.clone()).await?;
        pair.connected().await?;
        pair.right_runner
            .machine
            .rights()
            .grant(
                &pair.receiving_pair()?,
                Capability::WORK,
                Authority::Person(person_name("egor")?),
                None,
                NOW,
            )
            .map_err(|error| error.to_string())?;
        let listing = within(
            &pair.sim,
            SEAM_BUDGET,
            pair.left_runner
                .machine
                .list_tools(&pair.right.fingerprint()),
        )
        .await?
        .map_err(|error| error.to_string())?;
        let Listing::Catalogue(returned) = listing else {
            return Err(format!("the listing answered {listing:?}"));
        };
        let listed: Vec<(&str, &str)> = returned
            .iter()
            .map(|tool| (tool.name(), tool.description()))
            .collect();
        let declared: Vec<(&str, &str)> = catalogue
            .iter()
            .map(|tool| (tool.name(), tool.description()))
            .collect();
        if listed != declared {
            return Err(format!(
                "the listing carried {listed:?}, not the declared {declared:?}"
            ));
        }
        // The other direction, asked as a product would ask it: the left declared nothing, and the
        // right's own listing of it says so.
        pair.left_runner
            .machine
            .rights()
            .grant(
                &pair.sending_pair()?,
                Capability::WORK,
                Authority::Person(person_name("egor")?),
                None,
                NOW,
            )
            .map_err(|error| error.to_string())?;
        let empty = within(
            &pair.sim,
            SEAM_BUDGET,
            pair.right_runner
                .machine
                .list_tools(&pair.left.fingerprint()),
        )
        .await?
        .map_err(|error| error.to_string())?;
        match empty {
            Listing::Catalogue(tools) if tools.iter().next().is_none() => {}
            other => {
                return Err(format!(
                    "the left machine answered {other:?}, not the empty catalogue it declared"
                ));
            }
        }
        Ok(())
    })
}

/// A product invokes a declared tool through the seam, and a repeat of the identifier is
/// answered already executed.
pub(crate) fn a_product_invokes_a_named_tool_and_a_repeat_is_already_executed() -> Result<(), String>
{
    block_on(async {
        let catalogue =
            Catalogue::new(vec![Tool::new("read-file", "read a file the person names")]);
        let pair = SeamPair::start_with_tools(Catalogue::new(Vec::new()), catalogue).await?;
        pair.connected().await?;
        pair.executions.run("ran through the seam");
        pair.right_runner
            .machine
            .rights()
            .grant(
                &pair.receiving_pair()?,
                Capability::WORK,
                Authority::Person(person_name("egor")?),
                None,
                NOW,
            )
            .map_err(|error| error.to_string())?;
        let id = ActionId::from_bytes([0x21; 16]);
        let answer = within(&pair.sim, SEAM_BUDGET, async {
            pair.left_runner
                .machine
                .invoke(&pair.right.fingerprint(), id, "read-file", b"body")
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
        match answer {
            ActionAnswer::Ran { result } if result == b"ran through the seam" => {}
            other => return Err(format!("the tool call answered {other:?}")),
        }
        let handed = pair.executions.handed();
        let [execution] = &handed[..] else {
            return Err(format!(
                "the right machine's own code was handed {} actions, not one",
                handed.len()
            ));
        };
        if execution.tool != Some("read-file".to_owned()) {
            return Err(format!(
                "the executor was handed the tool {:?}, not `read-file`",
                execution.tool
            ));
        }
        let repeat = within(&pair.sim, SEAM_BUDGET, async {
            pair.left_runner
                .machine
                .invoke(&pair.right.fingerprint(), id, "read-file", b"body")
                .await
        })
        .await?
        .map_err(|error| error.to_string())?;
        if repeat != ActionAnswer::AlreadyExecuted {
            return Err(format!("the repeat answered {repeat:?}"));
        }
        if pair.executions.count() != 1 {
            return Err(format!(
                "the right machine's own code was handed {} actions, not one",
                pair.executions.count()
            ));
        }
        Ok(())
    })
}

/// A catalogue that breaks a declaration rule fails the start before anything is written: the
/// refusal names the entries at fault, and the root gains no key file of its own.
pub(crate) fn a_bad_catalogue_fails_the_start_and_leaves_nothing() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let cases: [(Catalogue, [&str; 2]); 5] = [
            (
                Catalogue::new(vec![
                    Tool::new("Read", "the first tool"),
                    Tool::new("read", "the second tool"),
                ]),
                ["tool 2", "tool 1"],
            ),
            (
                Catalogue::new(vec![
                    Tool::new("read", "the first tool"),
                    Tool::new("read", "the second tool"),
                ]),
                ["tool 2", "tool 1"],
            ),
            (
                Catalogue::new(vec![Tool::new("read file", "one tool")]),
                ["tool 1", "cannot hold"],
            ),
            (
                Catalogue::new(vec![Tool::new("read", "\u{202e}hidden")]),
                ["tool 1", "description"],
            ),
            (
                Catalogue::new(vec![Tool::new(
                    "read",
                    "a".repeat(mahbot_peers::peer::MAX_CATALOGUE_BYTES),
                )]),
                ["encoded size", "more than"],
            ),
        ];
        for (catalogue, expected) in cases {
            let machine = sim.machine().map_err(io_error)?;
            let root = machine.root.path();
            // The machine handle mints its key when it is built, so the case removes it: a start
            // that got past the catalogue would put one back, and a refused one must not.
            std::fs::remove_file(mahbot_peers::peer::paths::identity(root)).map_err(io_error)?;
            let supplies = crate::runner::Supplies {
                tools: catalogue,
                ..Default::default()
            };
            let started = Runner::start_with(
                &sim,
                None,
                &machine,
                supplies,
                Executions::new(sim.clock().runtime()),
                binding(LEFT_ASSISTANT)?,
            );
            let Err(text) = started else {
                return Err("a bad catalogue started a machine".to_owned());
            };
            for needle in expected {
                if !text.contains(needle) {
                    return Err(format!(
                        "the refusal is `{text}`, which does not name `{needle}`"
                    ));
                }
            }
            if mahbot_peers::peer::paths::identity(root).exists() {
                return Err("a refused start minted the root's key file".to_owned());
            }
        }
        Ok(())
    })
}

/// A listing for a peer this machine never paired fails locally, in the one refusal vocabulary,
/// before anything is dialled.
pub(crate) fn a_listing_for_a_peer_with_no_pair_fails_locally() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::start().await?;
        pair.connected().await?;
        let stranger = pair.sim.machine().map_err(io_error)?;
        let refused = within(
            &pair.sim,
            SEAM_BUDGET,
            pair.left_runner.machine.list_tools(&stranger.fingerprint()),
        )
        .await?;
        match refused {
            Err(Refusal::NotPaired) => {}
            other => return Err(format!("the listing answered {other:?}")),
        }
        // Nothing was dialled: no datagram reached the stranger's address, and the machine keeps
        // no runner for a peer it holds no record of.
        if let Some(event) = pair
            .sim
            .link()
            .trace()
            .iter()
            .find(|event| event.to == stranger.addr())
        {
            return Err(format!(
                "the listing dialled a peer this machine never paired: {:?}",
                event.faults
            ));
        }
        if !matches!(
            pair.left_runner.machine.peer(&stranger.fingerprint()),
            Err(Refusal::NotPaired)
        ) {
            return Err("the machine keeps a runner for a peer it never paired".to_owned());
        }
        Ok(())
    })
}

/// A whole file moves through the seam.
pub(crate) fn a_file_moves_through_the_seam() -> Result<(), String> {
    block_on(async {
        let source = Generated::new("seam-file", 4096);
        let sink = Store::holding();
        let pair = SeamPair::start_catalogued(
            Some(source.clone()),
            Some(sink.clone()),
            Catalogue::new(Vec::new()),
            Catalogue::new(Vec::new()),
        )
        .await?;
        pair.connected().await?;
        pair.right_runner
            .machine
            .rights()
            .grant(
                &pair.receiving_pair()?,
                Capability::PUT_FILES,
                Authority::Person(person_name("egor")?),
                None,
                NOW,
            )
            .map_err(|error| error.to_string())?;
        let name = TransferName::new("seam-file").map_err(|error| error.to_string())?;
        let offering = source.offering();
        let transfer = pair
            .left_runner
            .machine
            .offer(
                &pair.right.fingerprint(),
                name.clone(),
                offering.length,
                offering.digest,
            )
            .map_err(|error| error.to_string())?;
        within(&pair.sim, SEAM_BUDGET, async {
            loop {
                match transfer.state() {
                    TransferState::Finished { .. } => return Ok::<(), String>(()),
                    TransferState::Failed { failure } => {
                        return Err(format!("the transfer failed: {failure:?}"));
                    }
                    _ => tokio::task::yield_now().await,
                }
            }
        })
        .await??;
        if sink.bytes(&pair.left.peer_id(), &name).len() != 4096 {
            return Err("the receiver does not hold the whole file".to_owned());
        }
        Ok(())
    })
}

/// A right lapses on time with the machine's own cadence: no product call.
pub(crate) fn a_right_lapses_on_time() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::start().await?;
        pair.connected().await?;
        pair.right_runner
            .machine
            .rights()
            .grant(
                &pair.receiving_pair()?,
                Capability::WORK,
                Authority::Person(person_name("egor")?),
                Some(Duration::from_secs(2)),
                NOW,
            )
            .map_err(|error| error.to_string())?;
        within(&pair.sim, SEAM_BUDGET, async {
            loop {
                let state = pair
                    .right_runner
                    .peer_state(&pair.left)
                    .ok_or("the machine keeps no runner for the peer")?;
                if state.rights.iter().any(|right| {
                    right.capability() == Capability::WORK && right.ended_at().is_some()
                }) {
                    return Ok::<(), String>(());
                }
                pair.sim.clock().advance(Duration::from_secs(5)).await;
                tokio::task::yield_now().await;
            }
        })
        .await?
    })
}

/// A pair that lost its connection comes back by itself through the peer runner's keeper.
///
/// The link drops every datagram until the connection is declared dead, and the case requires a
/// side to read `Down` before it lets anything through again — so the `Up` that follows is a
/// reconnection and not a link that never moved.
pub(crate) fn a_pair_comes_back_by_itself() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::start().await?;
        pair.connected().await?;
        pair.sim.link().set_plan(FaultPlan::Seeded {
            seed: 1,
            rates: Rates {
                drop: 100,
                ..Rates::default()
            },
        });
        // Past the transport's idle timeout, so both sides declare the connection dead.
        pair.sim.clock().advance(Duration::from_secs(31)).await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        if pair
            .left_runner
            .peer_state(&pair.right)
            .is_some_and(|state| state.link == Link::Up)
        {
            return Err("the link stayed up while every datagram was dropped".to_owned());
        }
        pair.sim.link().set_plan(FaultPlan::Clean);
        within(&pair.sim, SEAM_BUDGET, async {
            loop {
                if pair
                    .left_runner
                    .peer_state(&pair.right)
                    .is_some_and(|state| state.link == Link::Up)
                    && pair
                        .right_runner
                        .peer_state(&pair.left)
                        .is_some_and(|state| state.link == Link::Up)
                {
                    return Ok::<(), String>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await?
    })
}

/// A momentary fault — the records directory gone — does not end the peer runner.
#[cfg(unix)]
pub(crate) fn a_momentary_fault_does_not_end_the_runner() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::start().await?;
        pair.connected().await?;
        let hidden = pair.right.storage().hide_records_dir().map_err(io_error)?;
        for _ in 0..20 {
            pair.sim.clock().advance(Duration::from_millis(500)).await;
            tokio::task::yield_now().await;
        }
        if pair.left_runner.any_ended() || pair.right_runner.any_ended() {
            return Err("a momentary fault ended a peer runner".to_owned());
        }
        drop(hidden);
        within(&pair.sim, SEAM_BUDGET, async {
            loop {
                if pair
                    .left_runner
                    .peer_state(&pair.right)
                    .is_some_and(|state| state.link == Link::Up)
                {
                    return Ok::<(), String>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await?
    })
}

/// A record that went away ends the runner, naming what it found.
pub(crate) fn a_record_that_went_away_ends_the_runner() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::start().await?;
        pair.connected().await?;
        pair.right
            .storage()
            .remove_record(&pair.left.peer_id())
            .map_err(io_error)?;
        let reason = within(&pair.sim, SEAM_BUDGET, pair.right_runner.wait_end())
            .await?
            .ok_or("the peer runner did not end")?;
        if reason != Refusal::NotPaired {
            return Err(format!("the runner ended as {reason}, not as not-paired"));
        }
        Ok(())
    })
}

/// Dropping the machine runner stops its registration.
pub(crate) fn a_dropped_machine_stops_its_registration() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let runner = Runner::start(
            &sim,
            Some(&beacon),
            &machine,
            Arc::new(NoFloor),
            Executions::new(sim.clock().runtime()),
            binding(LEFT_ASSISTANT)?,
        )?;
        runner.run();
        wait_registered(&sim, &runner).await?;
        drop(runner);
        for _ in 0..20 {
            sim.clock().advance(Duration::from_millis(500)).await;
            tokio::task::yield_now().await;
        }
        let held = beacon
            .registry()
            .lock()
            .expect("the beacon registry is not poisoned")
            .snapshot()
            .iter()
            .any(|(id, _)| *id == machine.peer_id());
        if held {
            return Err("the beacon still holds a dropped machine's registration".to_owned());
        }
        Ok(())
    })
}

/// Stopping the machine runner's future, with the handle still held, stops the registration too:
/// a machine nothing is accepting for is not left findable, and a later run registers again.
pub(crate) fn a_stopped_machine_run_stops_its_registration() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let runner = Runner::start(
            &sim,
            Some(&beacon),
            &machine,
            Arc::new(NoFloor),
            Executions::new(sim.clock().runtime()),
            binding(LEFT_ASSISTANT)?,
        )?;
        runner.run();
        wait_registered(&sim, &runner).await?;
        // The product stops the runner but keeps the handle: nothing accepts any more, so the
        // machine must not stay findable at the beacon.
        runner.abort_machine();
        for _ in 0..20 {
            sim.clock().advance(Duration::from_millis(500)).await;
            tokio::task::yield_now().await;
        }
        let held = beacon
            .registry()
            .lock()
            .expect("the beacon registry is not poisoned")
            .snapshot()
            .iter()
            .any(|(id, _)| *id == machine.peer_id());
        if held {
            return Err("the beacon still holds a stopped machine's registration".to_owned());
        }
        // A later run is a runner again: it registers on a fresh session.
        runner.run();
        wait_registered(&sim, &runner).await
    })
}

/// A stopped machine's own news does not claim a renewal: the state stays idle rather than
/// promising a registration nothing will make.
///
/// The control is in the same case: the same call on the same machine, run again, does move the
/// state to `Renewing` — so the idle above is the stop's doing and not a call that does nothing.
pub(crate) fn a_stopped_machine_does_not_renew() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let runner = Runner::start(
            &sim,
            Some(&beacon),
            &machine,
            Arc::new(NoFloor),
            Executions::new(sim.clock().runtime()),
            binding(LEFT_ASSISTANT)?,
        )?;
        runner.run();
        wait_registered(&sim, &runner).await?;
        runner.abort_machine();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        // The product reports a network change after the runner ended.
        runner.machine.network_changed();
        match runner.state().registration {
            Some(Registration::Idle) => {}
            other => {
                return Err(format!(
                    "a stopped machine reports {other:?} after its network changed, not idle"
                ));
            }
        }
        // The control: the same news on a running machine does claim the renewal.
        runner.run();
        wait_registered(&sim, &runner).await?;
        runner.machine.network_changed();
        match runner.state().registration {
            Some(Registration::Renewing) => Ok(()),
            other => Err(format!(
                "a running machine reports {other:?} after its network changed, not renewing"
            )),
        }
    })
}

/// A stop that lands while the beacon is being dialled still wins: the task that outlived its
/// presence does not go on to report an outage for a machine whose runner has ended.
pub(crate) fn a_stop_during_a_dial_stays_idle() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let runner = Runner::start(
            &sim,
            Some(&beacon),
            &machine,
            Arc::new(NoFloor),
            Executions::new(sim.clock().runtime()),
            binding(LEFT_ASSISTANT)?,
        )?;
        // A beacon that answers nothing keeps the first dial out for its whole bound.
        sim.link().silence(beacon.address());
        runner.run();
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        sim.clock().advance(Duration::from_millis(200)).await;
        if runner.state().registration != Some(Registration::Idle) {
            return Err("the dial did not stay in flight".to_owned());
        }
        // The product stops the runner while that dial is still out.
        runner.abort_machine();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        // The dial times out after the stop. A task that outlived its presence must not report
        // that outage for it: the machine is not registered, and nothing is trying.
        sim.clock().advance(Duration::from_secs(60)).await;
        match runner.state().registration {
            Some(Registration::Idle) => {}
            other => {
                return Err(format!("a stopped machine reports {other:?}, not idle"));
            }
        }
        // The control: the same silenced beacon does make a running machine report that outage, so
        // the idle above is the stop's doing and not a presence that never started.
        runner.run();
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        sim.clock().advance(Duration::from_secs(60)).await;
        match runner.state().registration {
            Some(Registration::Unreachable { .. }) => Ok(()),
            other => Err(format!(
                "a running machine whose beacon answers nothing reports {other:?}, not an outage"
            )),
        }
    })
}

/// Wait until the machine's registration is held by the beacon.
async fn wait_registered(sim: &Sim, runner: &Runner) -> Result<(), String> {
    within(sim, SEAM_BUDGET, async {
        loop {
            if runner.state().registration == Some(Registration::Registered) {
                return Ok::<(), String>(());
            }
            tokio::task::yield_now().await;
        }
    })
    .await?
}

/// A deferrable record fault reads as `Momentary`, not `Unreadable`, from the machine's state
/// and its peer lookup: a product that retries outlasts it. A records directory that cannot be
/// listed is that read's own answer, so the peer list is empty and says why.
pub(crate) fn a_momentary_record_fault_reads_as_momentary() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::registered().await?;
        pair.ceremony().await?;
        let hidden = pair.left.storage().remove_records_dir().map_err(io_error)?;
        let state = pair.left_runner.state();
        if !matches!(state.unread, Some(Refusal::Momentary { .. })) {
            return Err(format!(
                "the machine's read answers {:?}, not a momentary fault",
                state.unread
            ));
        }
        if !state.peers.is_empty() {
            return Err("a directory that cannot be listed still answered peers".to_owned());
        }
        if state.trouble.is_some() {
            return Err(format!(
                "a failed read was written into the cadence's slot as {:?}",
                state.trouble
            ));
        }
        match pair.left_runner.machine.peer(&pair.right.fingerprint()) {
            Err(Refusal::Momentary { .. }) => {}
            other => {
                return Err(format!(
                    "the peer lookup answered {other:?}, not a momentary fault"
                ));
            }
        }
        hidden.restore().map_err(io_error)?;
        let state = pair.left_runner.state();
        if state.unread.is_some() || state.trouble.is_some() {
            return Err(format!(
                "the restored machine still reports {:?} / {:?}",
                state.unread, state.trouble
            ));
        }
        if state.peers.len() != 1 {
            return Err(format!(
                "the restored read answers {} peers, not the paired one",
                state.peers.len()
            ));
        }
        if pair
            .left_runner
            .machine
            .peer(&pair.right.fingerprint())
            .is_err()
        {
            return Err("the restored peer lookup did not answer the runner".to_owned());
        }
        Ok(())
    })
}

/// This machine's own network change renews the registration, and nothing belonging to the attempt
/// that preceded it is installed, registered on or cached.
///
/// The first half proves the machine reports `Renewing` and reaches `Registered` again. The
/// second half parks the first dial on a silent beacon, reports the change while it is out, and
/// resumes the beacon: the parked dial is the beacon's connection 0, and the machine must not
/// register on it — the session a superseded attempt produced is closed unregistered, and the
/// registration the machine reports is one on a connection the attempt that replaced it dialled.
pub(crate) fn network_changed_re_registers() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::start().await?;
        pair.connected().await?;
        pair.left_runner.machine.network_changed();
        let state = pair.left_runner.state();
        if state.registration != Some(Registration::Renewing) {
            return Err(format!(
                "the state after a change reads {:?}, not renewing",
                state.registration
            ));
        }
        within(&pair.sim, SEAM_BUDGET, async {
            loop {
                if pair.left_runner.state().registration == Some(Registration::Registered) {
                    return Ok::<(), String>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;

        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let runner = Runner::start(
            &sim,
            Some(&beacon),
            &machine,
            Arc::new(NoFloor),
            Executions::new(sim.clock().runtime()),
            binding(LEFT_ASSISTANT)?,
        )?;
        // A beacon that answers nothing keeps the first dial out, so the change lands while it is
        // still in flight.
        sim.link().silence(beacon.address());
        runner.run();
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        sim.clock().advance(Duration::from_millis(200)).await;
        if runner.state().registration != Some(Registration::Idle) {
            return Err(format!(
                "a parked dial reads {:?}, not idle",
                runner.state().registration
            ));
        }
        if beacon.registration_connection(&machine.peer_id()).is_some() {
            return Err(
                "the beacon holds a registration for a machine whose dial is out".to_owned(),
            );
        }
        runner.machine.network_changed();
        match runner.state().registration {
            Some(Registration::Renewing) => {}
            other => {
                return Err(format!(
                    "the state after a change during a dial reads {other:?}, not renewing"
                ));
            }
        }
        // Both the parked dial and the next one complete now; the parked one is the beacon's
        // connection 0.
        sim.link().resume(beacon.address());
        wait_registered(&sim, &runner).await?;
        match beacon.registration_connection(&machine.peer_id()) {
            Some(0) => Err(
                "the machine registered on the connection its pre-change dial opened".to_owned(),
            ),
            Some(_) => Ok(()),
            None => Err("the beacon holds no registration after the renewal".to_owned()),
        }
    })
}

/// A second machine run answers at once: one accept loop and one cadence per machine.
pub(crate) fn a_machine_runner_starts_once() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::start().await?;
        // The pair's own runner is already running; a second one must not start a second accept
        // loop, which would keep this future pending for ever.
        within(
            &pair.sim,
            Duration::from_secs(5),
            pair.left_runner.machine.run(),
        )
        .await
        .map_err(|_| "a second machine run started a second accept loop".to_owned())?;
        Ok(())
    })
}

/// A fault the cadence meets is shown in the machine's state instead of being swallowed.
///
/// The record is put back before the state is read, so a fault still shown is the cadence's own
/// answer rather than the state read's — the state read reads each record on its own and would
/// report the record beside its peer instead.
pub(crate) fn a_cadence_fault_is_reported() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::start().await?;
        let peer = pair.right.peer_id();
        let storage = pair.left.storage();
        let good = storage.read_record(&peer).map_err(io_error)?;
        storage
            .write_record(&peer, b"not a record")
            .map_err(io_error)?;
        // The cadence's first round is thirty seconds in; drive past it.
        pair.sim.clock().advance(Duration::from_secs(35)).await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        // Put the record back: the state read is clean now, so what remains is the cadence's.
        storage.write_record(&peer, &good).map_err(io_error)?;
        let state = pair.left_runner.state();
        if state.trouble.is_none() {
            return Err("the cadence swallowed the unreadable record".to_owned());
        }
        // The next round clears it.
        pair.sim.clock().advance(Duration::from_secs(35)).await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        if pair.left_runner.state().trouble.is_some() {
            return Err("the cadence never cleared a fault that had gone".to_owned());
        }
        Ok(())
    })
}

/// A term that passed while the machine was off is marked ended when it starts again.
pub(crate) fn a_lapsed_term_is_ended_at_startup() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::start().await?;
        pair.connected().await?;
        let egor = person_name("egor")?;
        let receiving = pair.receiving_pair()?;
        pair.right_runner
            .machine
            .rights()
            .grant(
                &receiving,
                Capability::WORK,
                Authority::Person(egor),
                Some(Duration::from_secs(1)),
                NOW,
            )
            .map_err(|error| error.to_string())?;
        // The machine stops before its cadence can run, and the term passes while it is off.
        let SeamPair {
            sim,
            _beacon: beacon,
            left,
            right,
            left_runner,
            right_runner,
            executions,
            right_deliveries,
        } = pair;
        drop(left_runner);
        drop(right_runner);
        sim.clock().advance(Duration::from_secs(60)).await;
        // The machine starts again over its own root: the lapsed term is ended at start-up.
        let restarted = Runner::start_with(
            &sim,
            Some(&beacon),
            &right,
            crate::runner::Supplies {
                deliveries: right_deliveries,
                ..Default::default()
            },
            executions,
            binding(RIGHT_ASSISTANT)?,
        )?;
        let state = restarted
            .peer_state(&left)
            .ok_or("the restarted machine keeps no runner for the peer")?;
        if !state
            .rights
            .iter()
            .any(|right| right.capability() == Capability::WORK && right.ended_at().is_some())
        {
            return Err("the lapsed term was not ended at start-up".to_owned());
        }
        Ok(())
    })
}
