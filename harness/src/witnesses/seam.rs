//! The seam as a product runs it: one machine runner and one runner per paired peer.
//!
//! Every case here builds a machine exactly as a product does and calls what the published crate
//! exposes. The rig's fixtures it builds them with — the machine handle, the test beacon, the
//! store — are the workspace's own, built on the one `internals` mechanism, so a case may reach a
//! closed item through them; what this file never does is name the mechanism itself. The presence,
//! the accept loop, a keeper, a reader, the start-up prune, the cadence, the default a finished
//! ceremony owes a machine that has a binding, the claim a machine that has none reads and the
//! connection a withdrawal closes are inside these two runners.

use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use mahbot_peers::peer::{
    Account, Act, ActionAnswer, ActionId, Authority, Binding, Capability, Catalogue, DropReason,
    Dropped, Envelope, Instance, Issuer, Label, Listing, MessageError, NoFloor, Opening, Outcome,
    Pair, PersonName, QueueState, Recovery, Refusal, RefusedReason, Registration, RightsError,
    Standing, Step, Tool, TransferName, TransferOutcome, TransferState, TunnelReason,
};
#[cfg(unix)]
use mahbot_peers::peer::{Comparison, Person};

use crate::actions::Executions;
use crate::beacon::TestBeacon;
use crate::clock::{block_on, block_on_slow};
use crate::link::{FaultPlan, Rates};
use crate::machine::Machine;
use crate::messages::{Collected, NOW};
use crate::pairing::{self, LEFT_ASSISTANT, RIGHT_ASSISTANT, binding};
use crate::runner::{Runner, SEAM_BUDGET, Supplies};
use crate::sim::{Sim, within};
use crate::transfers::{Generated, Store};

use super::peer::Shown;
#[cfg(unix)]
use super::support::PAIR_RECORD_PAUSE;
use super::support::io_error;
use super::support::{MESSAGE_RETENTION, TRANSFER_WAIT, right_standing};

/// Two machines a person pairs through the seam, each with its machine runner.
struct SeamPair {
    sim: Sim,
    _beacon: TestBeacon,
    left: Machine,
    right: Machine,
    left_runner: Arc<Runner>,
    right_runner: Arc<Runner>,
    executions: Arc<Executions>,
    /// The right machine's delivery sink. A case that needs a machine taking no message makes the
    /// left one sinkless instead: its refusal is the floor's.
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
        source: Option<Arc<dyn mahbot_peers::peer::Source>>,
        sink: Option<Arc<dyn mahbot_peers::peer::Sink>>,
        left: Catalogue,
        right: Catalogue,
    ) -> Result<Self, String> {
        let this = Self::registered_with_tools(
            Supplies {
                source,
                tools: left,
                ..Supplies::default()
            },
            sink,
            right,
        )
        .await?;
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
        Self::registered_with_tools(Supplies::default(), None, Catalogue::new(Vec::new())).await
    }

    /// The same, with the left machine bound and taking no message: its own binding names the
    /// pair, and its floor is what refuses a message.
    async fn registered_bound_sinkless() -> Result<Self, String> {
        Self::registered_with_tools(
            Supplies {
                deliveries: None,
                ..Supplies::default()
            },
            None,
            Catalogue::new(Vec::new()),
        )
        .await
    }

    /// Two machines with their runners and no ceremony: the left one built from `left`, the right
    /// one serving `sink` and `right_tools` and taking messages into the sink this fixture keeps.
    async fn registered_with_tools(
        left: Supplies,
        sink: Option<Arc<dyn mahbot_peers::peer::Sink>>,
        right_tools: Catalogue,
    ) -> Result<Self, String> {
        Self::assemble(
            Some(binding(LEFT_ASSISTANT)?),
            left,
            Some(binding(RIGHT_ASSISTANT)?),
            sink,
            right_tools,
        )
        .await
    }

    /// The same, with the left machine hosting no assistant: the state a machine that hosts no
    /// assistant pairs in.
    async fn registered_unbound(left: Supplies) -> Result<Self, String> {
        Self::assemble(
            None,
            left,
            Some(binding(RIGHT_ASSISTANT)?),
            None,
            Catalogue::new(Vec::new()),
        )
        .await
    }

    /// The same, with neither machine hosting an assistant: a finished ceremony leaves neither
    /// side with a claim, so nothing ever names the pair.
    async fn registered_unbound_both() -> Result<Self, String> {
        Self::assemble(
            None,
            Supplies::default(),
            None,
            None,
            Catalogue::new(Vec::new()),
        )
        .await
    }

    /// Two machines registered with the beacon, the right one bound to `right_binding`, serving
    /// `right_sink` and `right_tools` and taking messages into the sink this fixture keeps; the left
    /// one bound to `left_binding` and built from `left`.
    async fn assemble(
        left_binding: Option<Binding>,
        left: Supplies,
        right_binding: Option<Binding>,
        right_sink: Option<Arc<dyn mahbot_peers::peer::Sink>>,
        right_tools: Catalogue,
    ) -> Result<Self, String> {
        let deliveries = Collected::new();
        let right = Supplies {
            sink: right_sink,
            tools: right_tools,
            deliveries: Some(Arc::clone(&deliveries) as Arc<dyn mahbot_peers::peer::Deliveries>),
            ..Supplies::default()
        };
        let scaffold = pairing::scaffold()?;
        let (left_runner, right_runner) =
            pairing::runners(&scaffold, left, right, left_binding, right_binding)?;
        pairing::registered(&scaffold.sim, &left_runner, &right_runner).await?;
        Ok(Self {
            sim: scaffold.sim,
            _beacon: scaffold.beacon,
            left: scaffold.left,
            right: scaffold.right,
            left_runner,
            right_runner,
            executions: scaffold.executions,
            right_deliveries: deliveries,
        })
    }

    /// The left machine's claim about the right one, waited for: a claim arrives with the pair's
    /// connection, and the default follows it.
    async fn claim(&self) -> Result<mahbot_peers::peer::Claim, String> {
        within(&self.sim, SEAM_BUDGET, async {
            loop {
                if let Some(claim) = self
                    .left_runner
                    .machine
                    .claim(&self.right.fingerprint())
                    .map_err(|error| error.to_string())?
                {
                    return Ok::<_, String>(claim);
                }
                tokio::task::yield_now().await;
            }
        })
        .await?
    }

    /// The same, with the default this machine's own policy issues for the pair the claim names: a
    /// case that reads either first waits here.
    async fn claimed(&self) -> Result<mahbot_peers::peer::Claim, String> {
        let claim = self.claim().await?;
        within(&self.sim, SEAM_BUDGET, async {
            loop {
                let held = self
                    .left_runner
                    .peer_state(&self.right)
                    .ok_or("the machine keeps no runner for the peer")?;
                if held.rights.iter().any(|right| {
                    right.assistant() == claim.fact().assistant()
                        && right.capability() == Capability::WRITE
                        && *right.issuer() == Issuer::Default
                        && right_standing(right, NOW) == Standing::Live
                }) {
                    return Ok::<_, String>(claim);
                }
                tokio::task::yield_now().await;
            }
        })
        .await?
    }

    /// `sink`, once it holds the one message `sender` sent with `body`.
    async fn receives(
        &self,
        sink: &Collected,
        sender: &Machine,
        body: &[u8],
    ) -> Result<(), String> {
        within(&self.sim, SEAM_BUDGET, async {
            loop {
                let held = sink.deliveries();
                if let Some(first) = held.first() {
                    if held.len() != 1 {
                        return Err(format!(
                            "the receiving machine's sink holds {} messages, not one",
                            held.len()
                        ));
                    }
                    if first.sender != sender.fingerprint() {
                        return Err("the delivered message names another author".to_owned());
                    }
                    if first.body != body {
                        return Err("the delivered body is not the one composed".to_owned());
                    }
                    return Ok::<(), String>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await?
    }

    /// `runner`'s queue for `peer`, once it is empty: the offer loop took the message or dropped it.
    async fn drained(&self, runner: &Runner, peer: &Machine) -> Result<(), String> {
        within(&self.sim, SEAM_BUDGET, async {
            loop {
                let pending = runner
                    .machine
                    .messages()
                    .pending(&peer.fingerprint())
                    .map_err(|error| error.to_string())?;
                if pending.is_empty() {
                    return Ok::<(), String>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await?
    }

    /// Both sides' record of one refusal: the sender dropped `envelope` once, and the receiver
    /// recorded one refusal of "write to me" that `expected` accepts.
    fn refused_once(
        &self,
        envelope: &Envelope,
        expected: impl Fn(&Refusal) -> bool,
    ) -> Result<(), String> {
        let id = *envelope.id().as_bytes();
        let drops = self
            .right
            .audit()?
            .entries()
            .map_err(|error| error.to_string())?
            .into_iter()
            .filter(|entry| {
                matches!(
                    entry.act,
                    Act::MessageRefused {
                        id: dropped,
                        reason: RefusedReason::Rights,
                        ..
                    } if dropped == id
                )
            })
            .count();
        if drops != 1 {
            return Err(format!(
                "the sender recorded {drops} refusals of one message, not one"
            ));
        }
        let refusals: Vec<Refusal> = self
            .left
            .audit()?
            .entries()
            .map_err(|error| error.to_string())?
            .into_iter()
            .filter_map(|entry| match entry.act {
                Act::Refused {
                    capability: Capability::WRITE,
                    refusal,
                    ..
                } => Some(refusal),
                _ => None,
            })
            .collect();
        match refusals.as_slice() {
            [refusal] if expected(refusal) => Ok(()),
            [refusal] => Err(format!(
                "the machine that refused the message recorded `{refusal}`, not the refusal this case expects"
            )),
            _ => Err(format!(
                "the machine that refused the message recorded {} refusals, not one",
                refusals.len()
            )),
        }
    }

    /// Five seconds of virtual time with both services running: an offer that was going to act on
    /// the queue has every round it needs.
    async fn rounds(&self) {
        self.sim
            .clock()
            .drive(Duration::from_secs(5), std::future::pending::<()>())
            .await;
    }

    /// The pair the far side's claim alone names, with no default issued for it: the log is a
    /// directory when the pair first connects, so the claim lands and the default's own entry
    /// cannot. The log is back with the connection still up, so nothing issues the default until
    /// the next connection, and the pair stays named and rightless while the caller drives it.
    async fn named_by_claim_alone(&self) -> Result<(), String> {
        let log = self.left.storage().read_audit().map_err(io_error)?;
        self.left
            .storage()
            .replace_audit_with_a_directory()
            .map_err(io_error)?;
        self.left_runner.run_peer(&self.right)?;
        self.right_runner.run_peer(&self.left)?;
        self.connected().await?;
        self.claim().await?;
        let held = self
            .left_runner
            .peer_state(&self.right)
            .ok_or("the machine keeps no runner for the peer")?;
        if !held.rights.is_empty() {
            return Err(format!(
                "the pair holds {} rights while its default could not be issued",
                held.rights.len()
            ));
        }
        self.left.storage().restore_audit(&log).map_err(io_error)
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
            .send(&pair.right.fingerprint(), body)
            .map_err(|error| error.to_string())?;
        pair.drained(&pair.left_runner, &pair.right).await?;
        pair.receives(&pair.right_deliveries, &pair.left, body)
            .await
    })
}

/// A finished ceremony leaves a pair that can speak, including when the records directory cannot
/// be read at the instant the ceremony completes.
///
/// The first half runs the whole ceremony and then sends a message: the ceremony bound each machine
/// to its own assistant and issued the default, so the pair speaks with no second call.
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
            .send(&pair.right.fingerprint(), body)
            .map_err(|error| error.to_string())?;
        pair.receives(&pair.right_deliveries, &pair.left, body)
            .await?;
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
            .send(&pair.right.fingerprint(), body)
            .map_err(|error| error.to_string())?;
        pair.receives(&pair.right_deliveries, &pair.left, body)
            .await?;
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

/// A machine that hosts no assistant pairs without inventing one, reads the far side's claim, and
/// speaks under the default that claim names.
///
/// The left machine starts with no binding and the right one is bound to its assistant. The
/// ceremony pairs both, and on the unbound machine the pair is listed with no assistant and holds
/// no right yet: nothing has named it. The pair's own connection then carries the right machine's
/// fact, and the claim reads as the assistant that machine bound this one to, while the pair still
/// reports what is bound locally — `None`. The default this machine's own policy issues for the
/// claim's pair is the one it holds, and messages travel both ways under it: the unbound machine
/// offers, and it takes what the bound one sends.
pub(crate) fn an_unbound_machine_pairs_reads_the_claim_and_speaks() -> Result<(), String> {
    block_on(async {
        let left_mail = Collected::new();
        let left = Supplies {
            deliveries: Some(Arc::clone(&left_mail) as Arc<dyn mahbot_peers::peer::Deliveries>),
            ..Supplies::default()
        };
        let pair = SeamPair::registered_unbound(left).await?;
        pair.ceremony().await?;
        let peer = pair.right.fingerprint();
        let listed = pair.left_runner.state().peers;
        if listed.len() != 1 || listed[0].peer != peer {
            return Err(format!(
                "the unbound machine lists {} peers, not the one it paired",
                listed.len()
            ));
        }
        if listed[0].assistant.is_some() {
            return Err(format!(
                "the ceremony invented an assistant on a machine that has none: {:?}",
                listed[0].assistant
            ));
        }
        if pair
            .left_runner
            .machine
            .rights()
            .bound_pair(&peer)
            .map_err(|error| error.to_string())?
            .is_some()
        {
            return Err("the ceremony bound a machine that has no binding".to_owned());
        }
        // No connection has carried a fact yet, so there is no claim to read.
        if pair
            .left_runner
            .machine
            .claim(&peer)
            .map_err(|error| error.to_string())?
            .is_some()
        {
            return Err("a claim was read before any connection carried one".to_owned());
        }
        pair.left_runner.run_peer(&pair.right)?;
        pair.right_runner.run_peer(&pair.left)?;
        pair.connected().await?;
        // The claim is one write and the default it selects is the next, so both are waited for:
        // a read between them would see a pair with a name and no right.
        let claim = pair.claimed().await?;
        let claimed = Label::new(RIGHT_ASSISTANT).map_err(|error| error.to_string())?;
        if claim.fact().assistant() != &claimed {
            return Err(format!(
                "the claim names `{}`, not the assistant the far side bound this machine to",
                claim.fact().assistant()
            ));
        }
        // The pair still reports what is bound locally: the claim is a separate read.
        let listed = pair.left_runner.state().peers;
        if listed.len() != 1 || listed[0].assistant.is_some() {
            return Err("the claim was merged into the pair this machine reports".to_owned());
        }
        let body = b"an unbound machine speaks under the default";
        pair.left_runner
            .machine
            .send(&peer, body)
            .map_err(|error| error.to_string())?;
        pair.receives(&pair.right_deliveries, &pair.left, body)
            .await?;
        // And the other way: the bound machine offers, and the unbound one takes it under the
        // default its own policy issued for the claim's pair.
        let reply = b"and it takes what the bound one sends";
        pair.right_runner
            .machine
            .send(&pair.left.fingerprint(), reply)
            .map_err(|error| error.to_string())?;
        pair.receives(&left_mail, &pair.right, reply).await?;
        Ok(())
    })
}

/// A product that started unbound binds itself to the assistant the claim names, with no second
/// ceremony, and holds the pair under that assistant.
///
/// The bind is the product's own act: the account and the instance it supplies are its own, and
/// only the assistant comes from the claim. The pair is then bound locally, a person's grant
/// beyond the default is held for it, and a message still reaches the far side. The claim and the
/// binding are both durable: a store opened afresh over the same root — the crate keeps no
/// process-global state, so that is what a restart is — reads them.
pub(crate) fn a_product_binds_from_the_claim_without_a_second_ceremony() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::registered_unbound(Supplies::default()).await?;
        pair.ceremony().await?;
        pair.left_runner.run_peer(&pair.right)?;
        pair.right_runner.run_peer(&pair.left)?;
        pair.connected().await?;
        let peer = pair.right.fingerprint();
        let claim = pair.claimed().await?;
        let binding = Binding::new(
            Account::new("laptop-account").map_err(|error| error.to_string())?,
            Instance::new("laptop-instance").map_err(|error| error.to_string())?,
            claim.fact().assistant().clone(),
        );
        pair.left_runner
            .machine
            .rights()
            .bind(&peer, binding)
            .map_err(|error| error.to_string())?;
        let bound = pair
            .left_runner
            .machine
            .rights()
            .bound_pair(&peer)
            .map_err(|error| error.to_string())?
            .ok_or("the product's bind left the pair unbound")?;
        if bound.assistant() != claim.fact().assistant() {
            return Err(format!(
                "the pair is bound to `{}`, not the assistant the claim named",
                bound.assistant()
            ));
        }
        // The claim, and the binding it led to, are durable like any other record fact: a store
        // opened afresh over the same root — what a restart is — reads both, and the binding
        // records the account and instance this machine supplied rather than the far side's.
        let reopened = pair.left.reopen_records()?;
        let record = reopened
            .get(&peer)
            .ok_or("the peer's record did not survive the store")?;
        if record
            .claim()
            .is_none_or(|held| held.fact().assistant() != claim.fact().assistant())
        {
            return Err("the claim did not survive the store".to_owned());
        }
        let stored = record
            .binding()
            .cloned()
            .ok_or("the product's bind did not survive the store")?;
        if stored.fact().assistant() != bound.assistant()
            || stored.fact().account().label().as_str() != "laptop-account"
            || stored.fact().instance().label().as_str() != "laptop-instance"
        {
            return Err(format!(
                "the stored binding is {:?}, not this machine's own account and instance under \
                 the claim's assistant",
                stored.fact()
            ));
        }
        let listed = pair.left_runner.state().peers;
        if listed.len() != 1 || listed[0].assistant.as_ref() != Some(bound.assistant()) {
            return Err(format!(
                "the machine lists the pair as {:?}, not under the assistant it was bound to",
                listed.first().and_then(|peer| peer.assistant.as_ref())
            ));
        }
        let granted = pair
            .left_runner
            .machine
            .rights()
            .grant(
                &bound,
                Capability::WORK,
                Authority::Person(person_name("egor")?),
                None,
            )
            .map_err(|error| error.to_string())?;
        if granted.capability() != Capability::WORK {
            return Err("a person's grant beyond the default was not kept".to_owned());
        }
        let held = pair
            .left_runner
            .peer_state(&pair.right)
            .ok_or("the machine keeps no runner for the peer")?;
        if !held.rights.iter().any(|right| {
            right.assistant() == bound.assistant() && right.capability() == Capability::WORK
        }) {
            return Err(
                "the pair bound from the claim holds no right beyond the default".to_owned(),
            );
        }
        let body = b"the bound pair still speaks";
        pair.left_runner
            .machine
            .send(&peer, body)
            .map_err(|error| error.to_string())?;
        pair.receives(&pair.right_deliveries, &pair.left, body)
            .await?;
        Ok(())
    })
}

/// A bound machine that takes no message refuses one once, and the far side drops it.
///
/// The receiving machine has a binding and no delivery sink: its own binding names the pair, and
/// its own policy issues no default for it, because a machine with nowhere to put a message issues
/// nothing and does not spend its one act. The refusal is the machine's own inability —
/// [`Refusal::NotSupplied`], asked before any row's standing — which no person can mend. The sender
/// drops its copy and records the drop, and the receiver records the refusal, once.
pub(crate) fn a_bound_machine_with_no_delivery_sink_refuses_a_message_once() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::registered_bound_sinkless().await?;
        pair.ceremony().await?;
        pair.left_runner.run_peer(&pair.right)?;
        pair.right_runner.run_peer(&pair.left)?;
        pair.connected().await?;
        let envelope = pair
            .right_runner
            .machine
            .send(&pair.left.fingerprint(), b"nobody is here to take this")
            .map_err(|error| error.to_string())?;
        pair.drained(&pair.right_runner, &pair.left).await?;
        pair.rounds().await;
        pair.refused_once(&envelope, |refusal| {
            matches!(refusal, Refusal::NotSupplied { .. })
        })
    })
}

/// A row granted earlier on a machine that had the supply is refused at use on one that has
/// none, recorded at the floor step and reported on file but not live — and the same machine
/// still sends its own message, because the supply governs what it can take and never what it may
/// send.
///
/// The receiving machine has a binding and no delivery sink. Its runner refuses to grant the
/// capability, so the row is granted through a handle that still has one, over the same record:
/// that is the row a machine that had the supply then leaves behind. At use the decision refuses
/// it as [`Refusal::NotSupplied`], which no person can mend, and the state lists the row on file
/// and not among the live ones; the sender's gate is its trust and its pair, so the message it
/// composes is delivered.
pub(crate) fn a_sinkless_machine_refuses_at_use_and_still_sends() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::registered_bound_sinkless().await?;
        let left_pair = Pair::of_binding(pair.right.fingerprint(), &binding(LEFT_ASSISTANT)?);
        pair.ceremony().await?;
        pair.left_runner.run_peer(&pair.right)?;
        pair.right_runner.run_peer(&pair.left)?;
        pair.connected().await?;
        // A machine with no delivery sink and no row of its own still speaks: taking is what the
        // supply governs, so its own sending asks for no right it cannot grant.
        let early = b"no row, and it still speaks";
        pair.left_runner
            .machine
            .send(&pair.right.fingerprint(), early)
            .map_err(|error| error.to_string())?;
        pair.drained(&pair.left_runner, &pair.right).await?;
        pair.receives(&pair.right_deliveries, &pair.left, early)
            .await?;
        // The sink is emptied so the later assertion is about the message sent then; `receives`
        // above has already checked this one.
        if pair.right_deliveries.take().len() != 1 {
            return Err("the sink did not hold the message the sinkless machine sent".to_owned());
        }
        // The row a machine that had a delivery sink granted earlier, through a handle that has
        // one: the runner's own handle has none, and both read the same record.
        let owner = PersonName::new("owner").map_err(|error| error.to_string())?;
        pair.left
            .rights()?
            .grant(
                &left_pair,
                Capability::WRITE,
                Authority::Person(owner),
                None,
            )
            .map_err(|error| error.to_string())?;
        // A message from the pair is refused at use: the row is on file, and this machine has
        // nowhere to put a message.
        let envelope = pair
            .right_runner
            .machine
            .send(&pair.left.fingerprint(), b"a row this machine cannot serve")
            .map_err(|error| error.to_string())?;
        pair.drained(&pair.right_runner, &pair.left).await?;
        pair.rounds().await;
        pair.refused_once(&envelope, |refusal| {
            matches!(refusal, Refusal::NotSupplied { capability } if *capability == Capability::WRITE)
        })?;
        // The record still carries what the person granted; the live view does not report it.
        let on_file = pair
            .left
            .rights()?
            .rights(&left_pair)
            .map_err(|error| error.to_string())?;
        if on_file.len() != 1 {
            return Err(format!(
                "the row granted earlier is {on_file:?}, not one row on file"
            ));
        }
        let state = pair
            .left_runner
            .peer_state(&pair.right)
            .ok_or("the machine keeps no runner for the peer")?;
        if state.rights.len() != 1 || !state.live_rights.is_empty() {
            return Err(format!(
                "the state reports {} rows on file and {} live for a machine with no delivery sink",
                state.rights.len(),
                state.live_rights.len()
            ));
        }
        // The same machine still sends: taking is what the supply governs.
        let body = b"a machine that takes no message still speaks";
        pair.left_runner
            .machine
            .send(&pair.right.fingerprint(), body)
            .map_err(|error| error.to_string())?;
        pair.drained(&pair.left_runner, &pair.right).await?;
        pair.receives(&pair.right_deliveries, &pair.left, body)
            .await
    })
}

/// A message a sinkless machine refused is never offered again, across the whole retention window.
///
/// The receiving machine has neither a binding nor a delivery sink: the far side's claim names the
/// pair, its own policy issues no default for it, and the refusal is the machine's own inability —
/// [`Refusal::NotSupplied`], asked before any row's standing — and not a sink answering "not now".
/// The sender drops its copy and records the drop,
/// and the receiver records the refusal, once. The whole retention window is then walked, with a reconnect
/// after the offer loop's rounds and the runners restarted at the end: the refusal removed the queue
/// entry both the offer loop and the sweep read, so nothing is offered again, nothing expires, and
/// neither side records a second entry. This is the slow run's: seventy-two hours of virtual time is
/// thousands of rounds.
pub(crate) fn a_refused_message_is_never_offered_again() -> Result<(), String> {
    block_on_slow(async {
        let pair = SeamPair::registered_unbound(Supplies {
            deliveries: None,
            ..Supplies::default()
        })
        .await?;
        pair.ceremony().await?;
        pair.left_runner.run_peer(&pair.right)?;
        pair.right_runner.run_peer(&pair.left)?;
        pair.connected().await?;
        // The claim names the pair, and no default was issued for it, so the machine's own lack of
        // a supply is what refuses: the case waits for the claim itself, not for a default that is
        // never issued.
        pair.claim().await?;
        let peer = pair.left.fingerprint();
        let envelope = pair
            .right_runner
            .machine
            .send(&peer, b"nobody is here to take this")
            .map_err(|error| error.to_string())?;
        pair.drained(&pair.right_runner, &pair.left).await?;
        pair.refused_once(&envelope, |refusal| {
            matches!(refusal, Refusal::NotSupplied { .. })
        })?;
        // The offer loop's poll and the keeper's rounds get their time, and a reconnect is the other
        // window a re-offer could come from.
        pair.sim.clock().advance(Duration::from_secs(65)).await;
        pair.right_runner.cancel_peer();
        pair.right_runner.run_peer(&pair.left)?;
        pair.connected().await?;
        pair.sim.clock().advance(Duration::from_secs(65)).await;
        // The rest of the window is walked with the peer runners stopped: the machine runner's
        // cadence still sweeps every queue, and stopping them keeps the walk to one timer a round.
        pair.left_runner.cancel_peer();
        pair.right_runner.cancel_peer();
        // A chunk at a time: one `advance` refuses a walk past the clock's own bound.
        let chunk = Duration::from_mins(30);
        let mut walked = Duration::from_secs(130);
        while walked < MESSAGE_RETENTION + Duration::from_mins(1) {
            pair.sim.clock().advance(chunk).await;
            walked += chunk;
        }
        // The restart a product makes: both runners again, the pair reconnected, and nothing offered.
        pair.left_runner.run_peer(&pair.right)?;
        pair.right_runner.run_peer(&pair.left)?;
        pair.connected().await?;
        pair.rounds().await;
        pair.refused_once(&envelope, |refusal| {
            matches!(refusal, Refusal::NotSupplied { .. })
        })?;
        if !pair
            .right_runner
            .machine
            .messages()
            .pending(&peer)
            .map_err(|error| error.to_string())?
            .is_empty()
        {
            return Err("a refused message was queued again".to_owned());
        }
        let expired = pair
            .right
            .audit()?
            .entries()
            .map_err(|error| error.to_string())?
            .into_iter()
            .any(|entry| {
                matches!(
                    &entry.act,
                    Act::MessagesDropped {
                        peer: dropped_for,
                        reason: DropReason::Expired,
                        ..
                    } if *dropped_for == peer
                )
            });
        if expired {
            return Err("the sender's sweep expired a message the refusal had dropped".to_owned());
        }
        Ok(())
    })
}

/// A "write to me" a person withdrew stops the peer writing here, and never this machine's own
/// sending.
///
/// The unbound machine's own policy issued the default for the pair the claim names, and a person
/// then withdraws it: the queue still reports `Ready`, the message is offered, and the far side
/// takes it under its own live default — a row is an inbound grant, so it says nothing about what
/// the machine that holds it may send.
pub(crate) fn a_withdrawn_write_does_not_stop_the_sender() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::registered_unbound(Supplies::default()).await?;
        pair.ceremony().await?;
        pair.left_runner.run_peer(&pair.right)?;
        pair.right_runner.run_peer(&pair.left)?;
        pair.connected().await?;
        let claim = pair.claimed().await?;
        pair.left_runner
            .machine
            .rights()
            .withdraw(
                &Pair::of_claim(&claim),
                Capability::WRITE,
                person_name("egor")?,
            )
            .map_err(|error| error.to_string())?;
        let peer = pair.right.fingerprint();
        pair.left_runner
            .machine
            .send(&peer, b"offered though the inbound row is gone")
            .map_err(|error| error.to_string())?;
        let state = pair
            .left_runner
            .machine
            .messages()
            .state(&peer)
            .map_err(|error| error.to_string())?;
        if !matches!(state, QueueState::Ready) {
            return Err(format!(
                "a sender whose own \"write to me\" was withdrawn reports `{state:?}`, not `ready`"
            ));
        }
        pair.rounds().await;
        if pair.right_deliveries.deliveries().is_empty() {
            return Err("the peer took no message under its own live \"write to me\"".to_owned());
        }
        Ok(())
    })
}

/// A claim read over a record this machine cannot read is that read's fault, not "no claim".
///
/// The record's file is replaced by a directory, which the record refuses as not a regular file: the
/// answer is the record's own refusal in the one vocabulary, so a product never reads a fault as a
/// pair nothing has named yet.
pub(crate) fn a_claim_read_over_an_unreadable_record_is_the_reads_fault() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let runner = Runner::start(
            &sim,
            None,
            &machine,
            Arc::new(NoFloor),
            Executions::new(sim.clock().runtime()),
            Some(binding(LEFT_ASSISTANT)?),
        )?;
        let path = mahbot_peers::peer::paths::record(machine.root.path(), &peer.fingerprint());
        std::fs::create_dir(&path).map_err(io_error)?;
        match runner.machine.claim(&peer.fingerprint()) {
            Err(Refusal::RecordUnusable { .. }) => Ok(()),
            other => Err(format!(
                "a claim read over an unreadable record answered {other:?}, not the record's \
                 unreadable refusal"
            )),
        }
    })
}

/// A claim whose write met another writer's lock is carried again by the pair's next connection.
///
/// The left machine's record is held by another writer — this case, through the lock every record
/// write takes — while the pair connects, so the claim write is refused and the read answers
/// `None`. Once the lock is released and the pair reconnects, the far side sends its fact again and
/// the claim names the pair.
pub(crate) fn a_claim_a_held_record_kept_out_is_carried_by_the_next_connection()
-> Result<(), String> {
    block_on(async {
        let pair = SeamPair::registered_unbound(Supplies::default()).await?;
        pair.ceremony().await?;
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(mahbot_peers::peer::paths::record_lock(
                pair.left.root.path(),
            ))
            .map_err(io_error)?;
        lock.try_lock().map_err(|error| error.to_string())?;
        pair.left_runner.run_peer(&pair.right)?;
        pair.right_runner.run_peer(&pair.left)?;
        pair.connected().await?;
        let peer = pair.right.fingerprint();
        // Five seconds of virtual time with both services running: the exchange has run on the
        // live connection, so its one attempt to keep the fact has been made — and the lock this
        // case holds is what refused it.
        pair.rounds().await;
        if pair
            .left_runner
            .machine
            .claim(&peer)
            .map_err(|error| error.to_string())?
            .is_some()
        {
            return Err("a claim was written while another writer held the record".to_owned());
        }
        drop(lock);
        // The fact is carried by a connection and not retried on a live one: with the lock gone the
        // claim stays absent, which is what makes the assertion above evidence of a refused write
        // rather than of an exchange that had not run yet.
        pair.rounds().await;
        if pair
            .left_runner
            .machine
            .claim(&peer)
            .map_err(|error| error.to_string())?
            .is_some()
        {
            return Err("a claim appeared on a connection that had already exchanged".to_owned());
        }
        // The next connection carries the fact again, and the default follows the claim.
        pair.left_runner.cancel_peer();
        pair.left_runner.run_peer(&pair.right)?;
        let claim = pair.claimed().await?;
        let claimed = Label::new(RIGHT_ASSISTANT).map_err(|error| error.to_string())?;
        if claim.fact().assistant() != &claimed {
            return Err(format!(
                "the carried claim names `{}`, not the assistant the far side bound this machine \
                 to",
                claim.fact().assistant()
            ));
        }
        Ok(())
    })
}

/// A pair the far side's claim names, before this machine issued its default, refuses a message
/// once: the sender drops its copy and records the drop instead of the message waiting for a
/// default that may never come.
///
/// [`SeamPair::named_by_claim_alone`] leaves the pair named and rightless with a working log: a
/// message offered then is refused with no right, and both sides record it.
pub(crate) fn a_pair_named_before_its_default_is_issued_refuses_a_message() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::registered_unbound(Supplies::default()).await?;
        pair.ceremony().await?;
        pair.named_by_claim_alone().await?;
        let peer = pair.left.fingerprint();
        let envelope = pair
            .right_runner
            .machine
            .send(&peer, b"named, but no write to me yet")
            .map_err(|error| error.to_string())?;
        pair.drained(&pair.right_runner, &pair.left).await?;
        pair.refused_once(&envelope, |refusal| {
            matches!(refusal, Refusal::NoRight { .. })
        })
    })
}

/// A message on a pair that never gets a name expires through the runners, and the sender records
/// its own drop.
///
/// Neither machine hosts an assistant, so neither sends a fact and no claim ever arrives: the pair
/// is trusted and connected, and there is nothing to offer a message under. The queue waits, both
/// services have their rounds and offer nothing, and the machine runner's cadence — which sweeps a
/// peer whose runner has ended too — expires the message once [`MESSAGE_RETENTION`] has passed,
/// with the sender's own entry. This is the slow run's: seventy-two hours of virtual time is
/// thousands of rounds, and the standard run does not pay for them.
pub(crate) fn a_never_named_pair_expires_a_message_through_the_runners() -> Result<(), String> {
    block_on_slow(async {
        let pair = SeamPair::registered_unbound_both().await?;
        pair.ceremony().await?;
        pair.left_runner.run_peer(&pair.right)?;
        pair.right_runner.run_peer(&pair.left)?;
        pair.connected().await?;
        let peer = pair.right.fingerprint();
        let envelope = pair
            .left_runner
            .machine
            .send(&peer, b"for a pair nothing ever names")
            .map_err(|error| error.to_string())?;
        let state = pair
            .left_runner
            .machine
            .messages()
            .state(&peer)
            .map_err(|error| error.to_string())?;
        if state != QueueState::WaitingForPair {
            return Err(format!("a pair no claim names reports `{state:?}`"));
        }
        // Both services have had their rounds with the message queued and offered nothing, so what
        // is left is the sweep: the machine runner's cadence runs it for a peer whose runner has
        // ended too, and stopping them here is what keeps the walk to one timer a round.
        pair.rounds().await;
        if !pair.right_deliveries.deliveries().is_empty() {
            return Err("a pair no claim names delivered a message".to_owned());
        }
        pair.left_runner.cancel_peer();
        pair.right_runner.cancel_peer();
        // A chunk at a time: one `advance` refuses a walk past the clock's own bound.
        let chunk = Duration::from_mins(30);
        let mut walked = Duration::ZERO;
        while walked < MESSAGE_RETENTION + Duration::from_mins(1) {
            pair.sim.clock().advance(chunk).await;
            walked += chunk;
        }
        if !pair
            .left_runner
            .machine
            .messages()
            .pending(&peer)
            .map_err(|error| error.to_string())?
            .is_empty()
        {
            return Err("a message past its retention is still queued".to_owned());
        }
        let named = pair
            .left
            .audit()?
            .entries()
            .map_err(|error| error.to_string())?
            .into_iter()
            .any(|entry| {
                matches!(
                    &entry.act,
                    Act::MessagesDropped { peer: dropped_for, dropped, reason: DropReason::Expired }
                        if *dropped_for == peer
                            && dropped.as_slice()
                                == [Dropped {
                                    count: envelope.count(),
                                    id: *envelope.id().as_bytes(),
                                }]
                )
            });
        if !named {
            return Err("the sender recorded no expiry of the message it queued".to_owned());
        }
        Ok(())
    })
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
            .withdraw_trust(&pair.right.fingerprint(), person_name("egor")?)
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
                    .is_some_and(|state| state.route.is_none())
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
            .send(&pair.right.fingerprint(), body)
            .map_err(|error| error.to_string())?;
        pair.receives(&pair.right_deliveries, &pair.left, body)
            .await?;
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
                    && state.route.is_none()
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
                    state.route.is_some() && state.recovery == Recovery::Connected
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
            .send(&pair.right.fingerprint(), body)
            .map_err(|error| error.to_string())?;
        pair.receives(&pair.right_deliveries, &pair.left, body)
            .await?;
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
                if matches!(state.recovery, Recovery::Idle) && state.route.is_none() {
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
            .withdraw_trust(&pair.right.fingerprint(), person_name("egor")?)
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
            .restore_trust(&pair.sending_pair()?, person_name("egor")?)
            .map_err(|error| error.to_string())?;
        pair.left_runner.run_peer(&pair.right)?;
        pair.connected().await?;
        let body = b"after the decision";
        pair.left_runner
            .machine
            .send(&pair.right.fingerprint(), body)
            .map_err(|error| error.to_string())?;
        pair.receives(&pair.right_deliveries, &pair.left, body)
            .await?;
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
            .withdraw_trust(&pair.right.fingerprint(), person_name("egor")?)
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
            .restore_trust(&pair.sending_pair()?, person_name("egor")?)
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

/// The machine's own identity and its state are both true when read.
pub(crate) fn the_machine_state_is_true_when_read() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::start().await?;
        let state = pair.left_runner.state();
        if pair.left_runner.machine.identity() != pair.left.fingerprint() {
            return Err("the machine names another identity".to_owned());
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

/// The peer's state, read through `Peer::state`, shows the route, the recovery — including how
/// long a `Waiting` dial waits and the last refusal — the rights and the queue, and drops a
/// tunnel's refusal once a direct path carries the pair.
pub(crate) fn the_peer_state_shows_everything() -> Result<(), String> {
    block_on(async {
        // One keeper only: the other side must not reconnect while this side's dial is made to
        // meet nothing, or the wait this case observes would be a connection instead.
        let pair = SeamPair::start_left_only().await?;
        pair.connected().await?;
        pair.left_runner
            .machine
            .send(&pair.right.fingerprint(), b"queued")
            .map_err(|error| error.to_string())?;
        let peer = pair.left_runner.peer(&pair.right)?;
        let state = peer.state().ok_or("the peer runner has no state")?;
        if state.route.is_none() {
            return Err("the pair has no live route".to_owned());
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
                        after,
                        last: Some(_),
                        ..
                    } => return Ok(after),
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
        // Put the peer back where this machine remembers it: the next dial connects, directly,
        // and the refusal the pair met on the way — the tunnel's, because the seam's machines
        // have a beacon — is not kept: it is not what is wrong with a pair a direct path carries.
        pair.right.rebind(home).map_err(|error| error.to_string())?;
        within(&pair.sim, SEAM_BUDGET, async {
            loop {
                let state = peer.state().ok_or("the peer runner has no state")?;
                if state.route.is_some() && matches!(state.recovery, Recovery::Connected) {
                    return Ok::<(), String>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        let state = peer.state().ok_or("the peer runner has no state")?;
        if state.last.is_some() {
            return Err(format!(
                "the live pair keeps a tunnel refusal as its last: {:?}",
                state.last
            ));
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
        Refusal::TrustWithdrawn,
        Refusal::Closed,
        Refusal::RecordUnusable {
            detail: "a record another writer holds".to_owned(),
        },
        Refusal::RightWithdrawn { at: NOW },
        Refusal::RightEnded { at: NOW },
        Refusal::NoRight {
            capability: Capability::WORK,
        },
        Refusal::Layer {
            detail: "a layer decision a person repairs".to_owned(),
        },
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
        // A queue this build cannot read is no decision of a person's: it is a fault.
        Refusal::Failed {
            detail: "a queue this build cannot read".to_owned(),
        },
        // The beacon is the network's: it may be unreachable, full, or paired with the wrong
        // machine, and no act of a person's changes that.
        Refusal::Tunnel {
            reason: TunnelReason::NotAsked,
        },
        Refusal::TunnelLost {
            cause: "the beacon went away".to_owned(),
        },
        // The floor and this machine's own supplies are the host's configuration, not a person's
        // act: the product changes them, and no person gives the machine a different one.
        Refusal::Floor {
            reason: "the host's own policy".to_owned(),
        },
        Refusal::NotSupplied {
            capability: Capability::WORK,
        },
        Refusal::FloorBroken,
        // No beacon configured is a configuration the host passed, not a person's act.
        Refusal::Nowhere,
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
                .send(&unpaired.right.fingerprint(), b"x"),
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
                .send(&unpaired.right.fingerprint(), b"x"),
            Refusal::Closed,
            "a pair three rejected comparisons closed",
        )?;
        // A withdrawal is the same answer on a pair that had been working.
        let paired = SeamPair::start().await?;
        paired
            .left_runner
            .machine
            .rights()
            .withdraw_trust(&paired.right.fingerprint(), person_name("egor")?)
            .map_err(|error| error.to_string())?;
        expect_refusal(
            paired
                .left_runner
                .machine
                .send(&paired.right.fingerprint(), b"x"),
            Refusal::TrustWithdrawn,
            "a pair whose trust a person withdrew",
        )?;
        Ok(())
    })?;
    let sim = Sim::new().map_err(io_error)?;
    let machine = sim.machine().map_err(io_error)?;
    let rendered = machine.fingerprint().to_string();
    if rendered.len() != mahbot_peers::identity::FINGERPRINT_LEN * 2
        || rendered
            .chars()
            .any(|character| !character.is_ascii_hexdigit() || character.is_ascii_uppercase())
    {
        return Err(format!(
            "the one rendering is not the 64 lowercase hex characters of a digest: {rendered}"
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
    named(
        mahbot_peers::peer::paths::audit_lock(root),
        "audit lock",
        "audit.lock",
    )?;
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
            .withdraw(&pair_right, Capability::WORK, egor.clone())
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
            .bind(&pair.left.fingerprint(), binding("another-assistant")?)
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
            .withdraw_trust(&pair.right.fingerprint(), egor.clone())
            .map_err(|error| error.to_string())?;
        pair.left_runner
            .machine
            .rights()
            .restore_trust(&pair.sending_pair()?, egor.clone())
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
                .send(&locked.right.fingerprint(), b"x"),
            Refusal::Closed,
            "a pair three rejected comparisons closed",
        )?;
        locked
            .left_runner
            .machine
            .rights()
            .clear_attempt_lock(&locked.right.fingerprint(), egor)
            .map_err(|error| error.to_string())?;
        expect_refusal(
            locked
                .left_runner
                .machine
                .send(&locked.right.fingerprint(), b"x"),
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
            )
            .map_err(|error| error.to_string())?;
        let answer = within(&pair.sim, SEAM_BUDGET, async {
            pair.left_runner
                .machine
                .request(
                    &pair.right.fingerprint(),
                    ActionId::from_bytes([0x11; 16]),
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

/// A machine with no action executor serves no "work on me": a person's grant is refused as
/// [`RightsError::NotSupplied`], and a peer's listing or tool call is refused at use at the floor
/// step.
pub(crate) fn a_machine_without_an_executor_refuses_work_at_grant_and_at_use() -> Result<(), String>
{
    block_on(async {
        let scaffold = pairing::scaffold()?;
        let left_runner = pairing::runner(
            &scaffold.sim,
            &scaffold.beacon,
            &scaffold.left,
            Supplies::default(),
            Some(binding(LEFT_ASSISTANT)?),
            &scaffold.executions,
        )?;
        let right_runner = Runner::start_without_executor(
            &scaffold.sim,
            Some(&scaffold.beacon),
            &scaffold.right,
            Supplies {
                tools: Catalogue::new(vec![Tool::new("read-file", "read a file the person names")]),
                ..Supplies::default()
            },
            Some(binding(RIGHT_ASSISTANT)?),
        )?;
        left_runner.run();
        right_runner.run();
        pairing::registered(&scaffold.sim, &left_runner, &right_runner).await?;
        pairing::ceremony(
            &scaffold.sim,
            &left_runner,
            &right_runner,
            &scaffold.right,
            Shown::accepting(),
            Shown::accepting(),
        )
        .await?;
        left_runner.run_peer(&scaffold.right)?;
        right_runner.run_peer(&scaffold.left)?;
        pairing::connected(
            &scaffold.sim,
            &left_runner,
            &right_runner,
            &scaffold.left,
            &scaffold.right,
        )
        .await?;
        let pair = Pair::new(
            scaffold.left.fingerprint(),
            &Label::new(RIGHT_ASSISTANT).map_err(|error| error.to_string())?,
        );
        match right_runner.machine.rights().grant(
            &pair,
            Capability::WORK,
            Authority::Person(person_name("egor")?),
            None,
        ) {
            Err(RightsError::NotSupplied { capability }) if capability == Capability::WORK => {}
            other => {
                return Err(format!(
                    "a grant of `work on me` on a machine with no executor was answered {other:?}"
                ));
            }
        }
        let listing = within(
            &scaffold.sim,
            SEAM_BUDGET,
            left_runner
                .machine
                .list_tools(&scaffold.right.fingerprint()),
        )
        .await?;
        // The listing answers the failure question too, and with the answer the refusal it came
        // from gives: an absent executor is not a person's to give the machine.
        match &listing {
            Ok(Listing::Refused { step: Step::Floor }) => {
                let refusal = Refusal::NotSupplied {
                    capability: Capability::WORK,
                };
                if listing.as_ref().ok().and_then(Listing::person_can_help)
                    != Some(refusal.person_can_help())
                {
                    return Err(
                        "a listing refused for a missing executor does not answer as the refusal \
                         it came from"
                            .to_owned(),
                    );
                }
            }
            other => {
                return Err(format!(
                    "a listing asked of a machine with no executor was answered {other:?}"
                ));
            }
        }
        let id = ActionId::from_bytes([0x5a; 16]);
        let answer = within(
            &scaffold.sim,
            SEAM_BUDGET,
            left_runner
                .machine
                .invoke(&scaffold.right.fingerprint(), id, "read-file", b"body"),
        )
        .await?;
        match &answer {
            Ok(ActionAnswer::Refused { step: Step::Floor }) => {
                let refusal = Refusal::NotSupplied {
                    capability: Capability::WORK,
                };
                if answer.as_ref().ok().and_then(ActionAnswer::person_can_help)
                    != Some(refusal.person_can_help())
                {
                    return Err(
                        "a tool call refused for a missing executor does not answer as the \
                         refusal it came from"
                            .to_owned(),
                    );
                }
            }
            other => {
                return Err(format!(
                    "a tool call asked of a machine with no executor was answered {other:?}"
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
                Some(binding(LEFT_ASSISTANT)?),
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
        if sink.bytes(&pair.left.fingerprint(), &name).len() != 4096 {
            return Err("the receiver does not hold the whole file".to_owned());
        }
        Ok(())
    })
}

/// A transfer whose pair never comes back is ended by the machine's own cadence: no product call.
///
/// Nothing here asks the receiving machine for its view and nothing stops the transfer, so the only
/// thing that can end it is the expiry the machine runner runs every cadence round. The sending
/// side moves a byte, then the receiving machine's connection goes away and neither address
/// answers, so the transfer is one waiting for a pair — which no stall bound touches, because its
/// connection is gone rather than stuck — and its sink is told `unfinished` and its name released
/// with nobody looking. This is the slow run's: ten minutes of virtual time is a walk the standard
/// run does not pay for.
pub(crate) fn a_waiting_transfer_is_ended_by_the_machines_own_cycle() -> Result<(), String> {
    block_on_slow(async {
        let source = Generated::new("cadence-file", 4 * 64 * 1024);
        // One chunk a second, so the transfer is still crossing — and the receiving machine's
        // task is waiting on the next one — when the pair goes away, rather than racing the case
        // to the file's end.
        source.stall_every(1);
        let sink = Store::hashing();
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
            )
            .map_err(|error| error.to_string())?;
        let name = TransferName::new("cadence-file").map_err(|error| error.to_string())?;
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
                    TransferState::Running { moved, .. } if moved > 0 => {
                        return Ok::<(), String>(());
                    }
                    TransferState::Failed { failure } => {
                        return Err(format!(
                            "the transfer failed before the pair went away: {failure:?}"
                        ));
                    }
                    _ => tokio::task::yield_now().await,
                }
            }
        })
        .await??;
        let quiet = pair.sim.clock().elapsed();
        // The receiving machine's own connection goes away — the product's news that its network
        // changed closes what is live — and both addresses stop answering, so no keeper can bring
        // the pair back: the transfer is left waiting for a pair, which no stall bound touches,
        // because its connection is gone rather than stuck.
        pair.right_runner.machine.network_changed();
        pair.sim.link().silence(pair.right.addr());
        pair.sim.link().silence(pair.left.addr());
        let budget = TRANSFER_WAIT + Duration::from_secs(120);
        let ended = pair
            .sim
            .clock()
            .advance_until(budget, Duration::from_secs(5), || {
                sink.outcome_count(&pair.left.fingerprint(), &name) == 1
            })
            .await;
        if !ended {
            return Err(format!(
                "the machine's own cadence did not end the transfer within {budget:?} of virtual \
                 time: the sink was told {} time(s)",
                sink.outcome_count(&pair.left.fingerprint(), &name)
            ));
        }
        let outcome = sink.outcome(&pair.left.fingerprint(), &name);
        if outcome != Some(TransferOutcome::Unfinished) {
            return Err(format!(
                "the sink was told `{outcome:?}` of a transfer whose pair never came back, not \
                 `unfinished`"
            ));
        }
        // A transfer the stall bound ended would have been told inside a minute; the wait bound is
        // the only thing that takes this long.
        let took = pair.sim.clock().elapsed() - quiet;
        if took < TRANSFER_WAIT {
            return Err(format!(
                "the sink was told after {took:?} of virtual time, inside the {TRANSFER_WAIT:?} a \
                 transfer waits for its pair: something other than the wait bound ended it"
            ));
        }
        if sink.outcome_count(&pair.left.fingerprint(), &name) != 1 {
            return Err(format!(
                "the sink was told how the transfer ended {} times, not once",
                sink.outcome_count(&pair.left.fingerprint(), &name)
            ));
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
            .is_some_and(|state| state.route.is_some())
        {
            return Err("the link stayed up while every datagram was dropped".to_owned());
        }
        pair.sim.link().set_plan(FaultPlan::Clean);
        within(&pair.sim, SEAM_BUDGET, async {
            loop {
                if pair
                    .left_runner
                    .peer_state(&pair.right)
                    .is_some_and(|state| state.route.is_some())
                    && pair
                        .right_runner
                        .peer_state(&pair.left)
                        .is_some_and(|state| state.route.is_some())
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
                    .is_some_and(|state| state.route.is_some())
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
            .remove_record(&pair.left.fingerprint())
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
            Some(binding(LEFT_ASSISTANT)?),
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
            .any(|(id, _)| *id == machine.fingerprint());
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
            Some(binding(LEFT_ASSISTANT)?),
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
            .any(|(id, _)| *id == machine.fingerprint());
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
            Some(binding(LEFT_ASSISTANT)?),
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
            Some(binding(LEFT_ASSISTANT)?),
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

/// A deferrable record fault reads as `Momentary`, not `RecordUnusable`, from the machine's state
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
            Some(binding(LEFT_ASSISTANT)?),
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
        if beacon
            .registration_connection(machine.identity.public_key())
            .is_some()
        {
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
        match beacon.registration_connection(machine.identity.public_key()) {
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
        let peer = pair.right.fingerprint();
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
                deliveries: Some(right_deliveries as Arc<dyn mahbot_peers::peer::Deliveries>),
                ..Default::default()
            },
            executions,
            Some(binding(RIGHT_ASSISTANT)?),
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
