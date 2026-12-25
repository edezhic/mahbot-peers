//! The seam as a product runs it: one machine runner and one runner per paired peer.
//!
//! This is the one product-only case file: every case builds a machine as a product does and calls
//! only what the published crate exposes. Its text must not name `mahbot_peers::internals` as code,
//! though the rig's fixtures are built on it.

use std::future::Future as _;
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use mahbot_peers::peer::{
    Account, Act, ActionAnswer, ActionId, Binding, Capability, Catalogue, Envelope, Instance,
    Issuer, Label, Listing, Listings, MAX_ACTION_BODY_BYTES, MessageError, Opening, Outcome, Pair,
    Peer, PersonName, Recovery, Refusal, RefusedReason, Registration, Retry, RightsError, Standing,
    Step, Tool, Transfer, TransferFailure, TransferName, TransferOutcome, TransferState,
    TunnelReason,
};
#[cfg(unix)]
use mahbot_peers::peer::{Confirmation, Person};

use crate::actions::Executions;
use crate::beacon::TestBeacon;
use crate::clock::{block_on, block_on_slow};
use crate::folders::ListingsGate;
use crate::link::{FaultPlan, Rates};
use crate::machine::Machine;
use crate::messages::{Collected, NOW};
use crate::pairing::{self, LEFT_ASSISTANT, RIGHT_ASSISTANT, binding};
use crate::runner::{Runner, SEAM_BUDGET, Supplies};
use crate::sim::{Sim, poll_until, within};
use crate::transfers::{Generated, Store};

use super::peer::Shown;
#[cfg(unix)]
use super::support::PAIR_RECORD_PAUSE;
use super::support::io_error;
use super::support::{
    StrErr, TRANSFER_WAIT, audit_acts, moment_now, registered_at, right_standing, world,
};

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

    async fn start_with_tools(left: Catalogue, right: Catalogue) -> Result<Self, String> {
        Self::start_catalogued(None, None, left, right).await
    }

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

    async fn start_left_only() -> Result<Self, String> {
        let this = Self::registered().await?;
        this.ceremony().await?;
        this.left_runner.run_peer(&this.right)?;
        Ok(this)
    }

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

    async fn registered() -> Result<Self, String> {
        Self::registered_with_tools(Supplies::default(), None, Catalogue::new(Vec::new())).await
    }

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

    /// A claim arrives with the pair's connection, and the default follows it.
    async fn claim(&self) -> Result<mahbot_peers::peer::Claim, String> {
        poll_until(&self.sim, SEAM_BUDGET, || {
            self.left_runner
                .machine
                .claim(&self.right.fingerprint())
                .str_err()
        })
        .await
    }

    async fn claimed(&self) -> Result<mahbot_peers::peer::Claim, String> {
        let claim = self.claim().await?;
        poll_until(&self.sim, SEAM_BUDGET, || {
            let held = self
                .left_runner
                .peer_state(&self.right)
                .ok_or("the machine keeps no runner for the peer")?;
            Ok(held
                .rights
                .iter()
                .any(|right| {
                    right.assistant() == claim.fact().assistant()
                        && right.capability() == Capability::WRITE
                        && *right.issuer() == Issuer::Default
                        && right_standing(right, NOW) == Standing::Live
                })
                .then_some(claim.clone()))
        })
        .await
    }

    async fn receives(
        &self,
        sink: &Collected,
        sender: &Machine,
        body: &[u8],
    ) -> Result<(), String> {
        poll_until(&self.sim, SEAM_BUDGET, || {
            let held = sink.deliveries();
            let Some(first) = held.first() else {
                return Ok(None);
            };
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
            Ok(Some(()))
        })
        .await
    }

    async fn drained(&self, runner: &Runner, peer: &Machine) -> Result<(), String> {
        poll_until(&self.sim, SEAM_BUDGET, || {
            let pending = runner
                .machine
                .messages()
                .pending(&peer.fingerprint())
                .str_err()?;
            Ok(pending.is_empty().then_some(()))
        })
        .await
    }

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
            .str_err()?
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
            .str_err()?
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

    async fn rounds(&self) {
        self.sim
            .clock()
            .drive(Duration::from_secs(5), std::future::pending::<()>())
            .await;
    }

    /// The claim lands and the default's own entry cannot while the log is a directory, so the pair
    /// stays named and rightless until the next connection.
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

    fn receiving_pair(&self) -> Result<Pair, String> {
        Ok(Pair::new(
            self.left.fingerprint(),
            &Label::new(RIGHT_ASSISTANT).str_err()?,
        ))
    }

    fn grant_receiving(
        &self,
        capability: Capability,
        person: PersonName,
        term: Option<Duration>,
    ) -> Result<(), String> {
        self.right_runner
            .machine
            .rights()
            .grant(&self.receiving_pair()?, capability, person, term)
            .map(drop)
            .str_err()
    }

    fn sending_pair(&self) -> Result<Pair, String> {
        Ok(Pair::new(
            self.right.fingerprint(),
            &Label::new(LEFT_ASSISTANT).str_err()?,
        ))
    }
}

pub(super) fn person_name(name: &str) -> Result<PersonName, String> {
    PersonName::new(name).str_err()
}

pub(crate) fn a_machine_runner_pairs_and_speaks() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::start().await?;
        pair.connected().await?;
        let body = b"the seam carries this";
        pair.left_runner
            .machine
            .send(&pair.right.fingerprint(), body)
            .str_err()?;
        pair.drained(&pair.left_runner, &pair.right).await?;
        pair.receives(&pair.right_deliveries, &pair.left, body)
            .await
    })
}

/// A record write reads the same file a read does, so the earliest a records directory can be
/// unreachable mid-ceremony is after the last flight, with its write still retrying.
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
            .str_err()?;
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
            .str_err()?;
        pair.receives(&pair.right_deliveries, &pair.left, body)
            .await?;
        Ok(())
    })
}

#[cfg(unix)]
struct Answering(Arc<AtomicUsize>);

#[cfg(unix)]
impl Person for Answering {
    async fn ask(&mut self, _confirmation: Confirmation) -> bool {
        self.0.fetch_add(1, Ordering::SeqCst);
        true
    }
}

/// An unbound machine lists the pair with no assistant and holds no right until the far side's fact
/// arrives; the claim then names the assistant that machine bound this one to.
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
            .str_err()?
            .is_some()
        {
            return Err("the ceremony bound a machine that has no binding".to_owned());
        }
        if pair.left_runner.machine.claim(&peer).str_err()?.is_some() {
            return Err("a claim was read before any connection carried one".to_owned());
        }
        pair.left_runner.run_peer(&pair.right)?;
        pair.right_runner.run_peer(&pair.left)?;
        pair.connected().await?;
        // The claim is one write and the default it selects the next, so a read between them sees a
        // pair with a name and no right.
        let claim = pair.claimed().await?;
        let claimed = Label::new(RIGHT_ASSISTANT).str_err()?;
        if claim.fact().assistant() != &claimed {
            return Err(format!(
                "the claim names `{}`, not the assistant the far side bound this machine to",
                claim.fact().assistant()
            ));
        }
        let listed = pair.left_runner.state().peers;
        if listed.len() != 1 || listed[0].assistant.is_some() {
            return Err("the claim was merged into the pair this machine reports".to_owned());
        }
        let body = b"an unbound machine speaks under the default";
        pair.left_runner.machine.send(&peer, body).str_err()?;
        pair.receives(&pair.right_deliveries, &pair.left, body)
            .await?;
        let reply = b"and it takes what the bound one sends";
        pair.right_runner
            .machine
            .send(&pair.left.fingerprint(), reply)
            .str_err()?;
        pair.receives(&left_mail, &pair.right, reply).await?;
        Ok(())
    })
}

/// The claim and the binding are durable: a store opened afresh over the same root reads them.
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
            Account::new("laptop-account").str_err()?,
            Instance::new("laptop-instance").str_err()?,
            claim.fact().assistant().clone(),
        );
        pair.left_runner
            .machine
            .rights()
            .bind(&peer, binding)
            .str_err()?;
        let bound = pair
            .left_runner
            .machine
            .rights()
            .bound_pair(&peer)
            .str_err()?
            .ok_or("the product's bind left the pair unbound")?;
        if bound.assistant() != claim.fact().assistant() {
            return Err(format!(
                "the pair is bound to `{}`, not the assistant the claim named",
                bound.assistant()
            ));
        }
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
            .grant(&bound, Capability::WORK, person_name("egor")?, None)
            .str_err()?;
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
        pair.left_runner.machine.send(&peer, body).str_err()?;
        pair.receives(&pair.right_deliveries, &pair.left, body)
            .await?;
        Ok(())
    })
}

/// A machine with a binding and no sink issues no default and spends no act; the refusal is
/// [`Refusal::NotSupplied`], asked before any row's standing.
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
            .str_err()?;
        pair.drained(&pair.right_runner, &pair.left).await?;
        pair.rounds().await;
        pair.refused_once(&envelope, |refusal| {
            matches!(refusal, Refusal::NotSupplied { .. })
        })
    })
}

/// The supply governs what a machine can take and never what it may send.
pub(crate) fn a_sinkless_machine_refuses_at_use_and_still_sends() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::registered_bound_sinkless().await?;
        let left_pair = Pair::of_binding(pair.right.fingerprint(), &binding(LEFT_ASSISTANT)?);
        pair.ceremony().await?;
        pair.left_runner.run_peer(&pair.right)?;
        pair.right_runner.run_peer(&pair.left)?;
        pair.connected().await?;
        let early = b"no row, and it still speaks";
        pair.left_runner
            .machine
            .send(&pair.right.fingerprint(), early)
            .str_err()?;
        pair.drained(&pair.left_runner, &pair.right).await?;
        pair.receives(&pair.right_deliveries, &pair.left, early)
            .await?;
        if pair.right_deliveries.take().len() != 1 {
            return Err("the sink did not hold the message the sinkless machine sent".to_owned());
        }
        let owner = PersonName::new("owner").str_err()?;
        pair.left
            .rights()?
            .grant(&left_pair, Capability::WRITE, owner, None)
            .str_err()?;
        let envelope = pair
            .right_runner
            .machine
            .send(&pair.left.fingerprint(), b"a row this machine cannot serve")
            .str_err()?;
        pair.drained(&pair.right_runner, &pair.left).await?;
        pair.rounds().await;
        pair.refused_once(&envelope, |refusal| {
            matches!(refusal, Refusal::NotSupplied { capability } if *capability == Capability::WRITE)
        })?;
        let on_file = pair.left.rights()?.rights(&left_pair).str_err()?;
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
        let body = b"a machine that takes no message still speaks";
        pair.left_runner
            .machine
            .send(&pair.right.fingerprint(), body)
            .str_err()?;
        pair.drained(&pair.left_runner, &pair.right).await?;
        pair.receives(&pair.right_deliveries, &pair.left, body)
            .await
    })
}

/// A record this machine cannot read is that read's fault, not "no claim": the answer is the
/// record's own refusal.
pub(crate) fn a_claim_read_over_an_unreadable_record_is_the_reads_fault() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let runner = Runner::bare(&sim, None, &machine, Some(binding(LEFT_ASSISTANT)?))?;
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

/// The fact is carried by a connection and not retried on a live one; the next connection carries
/// it again.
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
        lock.try_lock().str_err()?;
        pair.left_runner.run_peer(&pair.right)?;
        pair.right_runner.run_peer(&pair.left)?;
        pair.connected().await?;
        let peer = pair.right.fingerprint();
        pair.rounds().await;
        if pair.left_runner.machine.claim(&peer).str_err()?.is_some() {
            return Err("a claim was written while another writer held the record".to_owned());
        }
        drop(lock);
        pair.rounds().await;
        if pair.left_runner.machine.claim(&peer).str_err()?.is_some() {
            return Err("a claim appeared on a connection that had already exchanged".to_owned());
        }
        pair.left_runner.cancel_peer();
        pair.left_runner.run_peer(&pair.right)?;
        let claim = pair.claimed().await?;
        let claimed = Label::new(RIGHT_ASSISTANT).str_err()?;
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

/// A pair named by the far side's claim before this machine issued its default refuses a message
/// once, rather than waiting for a default that may never come.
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
            .str_err()?;
        pair.drained(&pair.right_runner, &pair.left).await?;
        pair.refused_once(&envelope, |refusal| {
            matches!(refusal, Refusal::NoRight { .. })
        })
    })
}

/// A person's withdrawal ends the peer runner naming the withdrawal, and the far side sees the
/// connection go. A runner handle still alive answers `Err` while the peer is withdrawn and the
/// same handle again after a restore.
pub(crate) fn withdrawal_stops_the_peer_runner() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::start().await?;
        pair.connected().await?;
        let held = pair.left_runner.peer(&pair.right)?;
        pair.left_runner
            .machine
            .rights()
            .withdraw_trust(&pair.right.fingerprint(), person_name("egor")?)
            .str_err()?;
        let reason = within(&pair.sim, SEAM_BUDGET, pair.left_runner.wait_end())
            .await?
            .ok_or("the peer runner did not end")?;
        if reason != Refusal::TrustWithdrawn {
            return Err(format!(
                "the peer runner ended as {reason}, not the withdrawal"
            ));
        }
        match pair.left_runner.machine.peer(&pair.right.fingerprint()) {
            Err(Refusal::TrustWithdrawn) => {}
            Ok(_) => {
                return Err(
                    "a withdrawn peer with a live runner answered a runner, not the withdrawal"
                        .to_owned(),
                );
            }
            Err(other) => {
                return Err(format!(
                    "a withdrawn peer with a live runner answered {other}, not the withdrawal"
                ));
            }
        }
        pair.left_runner
            .machine
            .rights()
            .restore_trust(&pair.sending_pair()?, person_name("egor")?)
            .str_err()?;
        match pair.left_runner.machine.peer(&pair.right.fingerprint()) {
            Ok(again) if Arc::ptr_eq(&again, &held) => {}
            Ok(_) => {
                return Err("a restored peer answered a new runner, not the live one".to_owned());
            }
            Err(other) => {
                return Err(format!(
                    "a restored peer answered {other}, not its live runner"
                ));
            }
        }
        poll_until(&pair.sim, SEAM_BUDGET, || {
            Ok(pair
                .right_runner
                .peer_state(&pair.left)
                .is_some_and(|state| state.route.is_none())
                .then_some(()))
        })
        .await?;
        Ok(())
    })
}

pub(crate) fn a_peer_runner_without_a_machine_answers_nothing() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::registered().await?;
        pair.ceremony().await?;
        let peer = pair.left_runner.peer(&pair.right)?;
        let running = tokio::spawn(Arc::clone(&peer).run());
        let SeamPair {
            sim, left_runner, ..
        } = pair;
        drop(left_runner);
        let answer = within(&sim, SEAM_BUDGET, running).await?.str_err()?;
        if answer.is_some() {
            return Err(format!(
                "a runner without its machine answered {answer:?}, not nothing"
            ));
        }
        if peer.state().is_some() {
            return Err("a peer whose machine is gone still answers a state".to_owned());
        }
        Ok(())
    })
}

/// A runner started while another is claimed waits for the old one to finish and then runs; a
/// stopping runner closes only the connection it owned, leaving a request-adopted connection alone.
pub(crate) fn a_second_peer_runner_starts_nothing() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::start().await?;
        pair.connected().await?;
        let peer = pair.left_runner.peer(&pair.right)?;
        let (second, polled) = spawn_observed_runner(Arc::clone(&peer));
        while !polled.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
        if second.is_finished() {
            let answer = second.await.str_err()?;
            return Err(format!(
                "a runner started while another was claimed answered {answer:?}, not waiting"
            ));
        }
        pair.rounds().await;
        within(
            &pair.sim,
            SEAM_BUDGET,
            pair.left_runner.cancel_peer_and_wait(),
        )
        .await?;
        pair.connected().await?;
        let body = b"the waiting runner takes over";
        pair.left_runner
            .machine
            .send(&pair.right.fingerprint(), body)
            .str_err()?;
        pair.receives(&pair.right_deliveries, &pair.left, body)
            .await?;
        if second.is_finished() {
            return Err("the runner that waited ended while it was still needed".to_owned());
        }
        let (third, third_polled) = spawn_observed_runner(Arc::clone(&peer));
        while !third_polled.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
        pair.left_runner
            .machine
            .rights()
            .withdraw_trust(&pair.right.fingerprint(), person_name("egor")?)
            .str_err()?;
        let ended = within(&pair.sim, SEAM_BUDGET, second).await?.str_err()?;
        if ended != Some(Refusal::TrustWithdrawn) {
            return Err(format!(
                "the running runner ended as {ended:?}, not the withdrawal"
            ));
        }
        let refused = within(&pair.sim, SEAM_BUDGET, third).await?.str_err()?;
        if refused != Some(Refusal::TrustWithdrawn) {
            return Err(format!(
                "a waiting runner whose turn came on a withdrawn peer answered {refused:?}, not \
                 the withdrawal"
            ));
        }
        a_stopping_runner_keeps_an_adopted_connection().await
    })
}

fn spawn_observed_runner(
    peer: Arc<Peer>,
) -> (tokio::task::JoinHandle<Option<Refusal>>, Arc<AtomicBool>) {
    let polled = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&polled);
    let handle = tokio::spawn(async move {
        let mut run = Box::pin(peer.run());
        std::future::poll_fn(|context| {
            let result = run.as_mut().poll(context);
            flag.store(true, Ordering::SeqCst);
            result
        })
        .await
    });
    (handle, polled)
}

/// Stopping a runner closes the connection it owns, while a fresh connection a request adopted
/// after the runner stopped watching stays live.
async fn a_stopping_runner_keeps_an_adopted_connection() -> Result<(), String> {
    let pair = SeamPair::registered().await?;
    pair.ceremony().await?;
    let left_paused = Arc::new(AtomicBool::new(false));
    let right_paused = Arc::new(AtomicBool::new(false));
    pair.left_runner
        .run_peer_pausable(&pair.right, Arc::clone(&left_paused))?;
    pair.right_runner
        .run_peer_pausable(&pair.left, Arc::clone(&right_paused))?;
    pair.connected().await?;
    // Let the left keeper watch the connection it will own.
    pair.rounds().await;
    left_paused.store(true, Ordering::SeqCst);
    right_paused.store(true, Ordering::SeqCst);
    // Stopping a runner while it owns a live connection closes that connection.
    within(
        &pair.sim,
        SEAM_BUDGET,
        pair.left_runner.cancel_peer_and_wait(),
    )
    .await?;
    poll_until(&pair.sim, SEAM_BUDGET, || {
        let left = pair.left_runner.peer_state(&pair.right);
        let right = pair.right_runner.peer_state(&pair.left);
        Ok((left.is_some_and(|state| state.route.is_none())
            && right.is_some_and(|state| state.route.is_none()))
        .then_some(()))
    })
    .await?;
    // Start a fresh left runner and let it own a connection again.
    left_paused.store(false, Ordering::SeqCst);
    pair.left_runner
        .run_peer_pausable(&pair.right, Arc::clone(&left_paused))?;
    pair.connected().await?;
    pair.rounds().await;
    left_paused.store(true, Ordering::SeqCst);
    // Close the owned connection; the frozen keepers dial nothing.
    pair.left_runner.machine.network_changed();
    poll_until(&pair.sim, SEAM_BUDGET, || {
        let left = pair.left_runner.peer_state(&pair.right);
        let right = pair.right_runner.peer_state(&pair.left);
        Ok((left.is_some_and(|state| state.route.is_none())
            && right.is_some_and(|state| state.route.is_none()))
        .then_some(()))
    })
    .await?;
    // A request adopts a fresh connection while the left runner is frozen.
    let machine = Arc::clone(&pair.left_runner.machine);
    let peer = pair.right.fingerprint();
    let request = tokio::spawn(async move {
        let _ = machine.list_tools(&peer).await;
    });
    poll_until(&pair.sim, SEAM_BUDGET, || {
        let left = pair.left_runner.peer_state(&pair.right);
        let right = pair.right_runner.peer_state(&pair.left);
        Ok((left.is_some_and(|state| state.route.is_some())
            && right.is_some_and(|state| state.route.is_some()))
        .then_some(()))
    })
    .await?;
    // Stopping the runner that never watched the new connection leaves it alive.
    within(
        &pair.sim,
        SEAM_BUDGET,
        pair.left_runner.cancel_peer_and_wait(),
    )
    .await?;
    let left = pair
        .left_runner
        .peer_state(&pair.right)
        .ok_or("the machine keeps no runner for the peer")?;
    if left.route.is_none() {
        return Err(
            "a stopping runner closed a connection a request adopted after it stopped watching"
                .to_owned(),
        );
    }
    let right = pair
        .right_runner
        .peer_state(&pair.left)
        .ok_or("the machine keeps no runner for the peer")?;
    if right.route.is_none() {
        return Err("the adopted connection ended when the old runner stopped".to_owned());
    }
    request.abort();
    let _ = request.await;
    within(
        &pair.sim,
        SEAM_BUDGET,
        pair.right_runner.cancel_peer_and_wait(),
    )
    .await?;
    Ok(())
}

/// A runner that ended on a decision starts again once the person has acted.
pub(crate) fn a_runner_restarts_after_a_decision() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::start().await?;
        pair.connected().await?;
        pair.left_runner
            .machine
            .rights()
            .withdraw_trust(&pair.right.fingerprint(), person_name("egor")?)
            .str_err()?;
        let reason = within(&pair.sim, SEAM_BUDGET, pair.left_runner.wait_end())
            .await?
            .ok_or("the peer runner did not end")?;
        if reason != Refusal::TrustWithdrawn {
            return Err(format!(
                "the peer runner ended as {reason}, not the withdrawal"
            ));
        }
        pair.left_runner
            .machine
            .rights()
            .restore_trust(&pair.sending_pair()?, person_name("egor")?)
            .str_err()?;
        pair.left_runner.run_peer(&pair.right)?;
        pair.connected().await?;
        let body = b"after the decision";
        pair.left_runner
            .machine
            .send(&pair.right.fingerprint(), body)
            .str_err()?;
        pair.receives(&pair.right_deliveries, &pair.left, body)
            .await?;
        Ok(())
    })
}

/// A runner stopped by a withdrawal reads `Idle` once the trust is restored, before any restart.
pub(crate) fn a_restored_pair_is_idle_before_restart() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::start_left_only().await?;
        pair.connected().await?;
        let peer = pair.left_runner.peer(&pair.right)?;
        pair.left_runner
            .machine
            .rights()
            .withdraw_trust(&pair.right.fingerprint(), person_name("egor")?)
            .str_err()?;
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
            .str_err()?;
        let restored = peer.state().ok_or("the peer runner has no state")?;
        if !matches!(restored.recovery, Recovery::Idle) {
            return Err(format!(
                "the restored pair reads {:?}, not idle",
                restored.recovery
            ));
        }
        if restored.last.is_some() {
            return Err(format!(
                "the restored pair still names {:?} as last",
                restored.last
            ));
        }
        Ok(())
    })
}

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

/// The one vocabulary says for each reason whether a person's act can help.
pub(crate) fn one_vocabulary_one_key() -> Result<(), String> {
    let decided_by_a_person = [
        Refusal::NotPaired,
        Refusal::TrustWithdrawn,
        Refusal::Closed,
        Refusal::Version {
            spoken: 1,
            theirs: 2,
        },
        Refusal::BeaconVersion {
            spoken: 1,
            theirs: 2,
        },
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
            retry: Retry::Never,
        },
        Refusal::BeaconFull {
            cause: "no room".to_owned(),
        },
        Refusal::Tunnel {
            reason: TunnelReason::AtCapacity,
        },
        Refusal::Nowhere,
    ];
    for reason in &decided_by_a_person {
        if !reason.person_can_help() {
            return Err(format!(
                "{reason} is a person's to change, and the vocabulary says it is not"
            ));
        }
        let retry = match reason {
            Refusal::BeaconFull { .. }
            | Refusal::Tunnel {
                reason: TunnelReason::AtCapacity,
            } => Retry::Later,
            _ => Retry::Never,
        };
        if reason.retry() != retry {
            return Err(format!(
                "{reason} answers retry {:?}, not {retry:?}",
                reason.retry()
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
        Refusal::WrongKey {
            answered: Vec::new(),
        },
        Refusal::Momentary {
            detail: "a lock".to_owned(),
            retry: Retry::Now,
        },
        Refusal::Failed {
            detail: "a queue this build cannot read".to_owned(),
        },
        Refusal::Tunnel {
            reason: TunnelReason::NotAsked,
        },
        Refusal::TunnelLost {
            cause: "the beacon went away".to_owned(),
        },
        Refusal::Floor {
            reason: "the host's own policy".to_owned(),
        },
        Refusal::NotSupplied {
            capability: Capability::WORK,
        },
        Refusal::FloorBroken,
    ];
    for reason in &decided_by_the_world {
        if reason.person_can_help() {
            return Err(format!(
                "{reason} is the network's or a moment's, and the vocabulary says a person can \
                 change it"
            ));
        }
        let retry = match reason {
            Refusal::Momentary { .. } => Retry::Now,
            Refusal::Failed { .. }
            | Refusal::Floor { .. }
            | Refusal::NotSupplied { .. }
            | Refusal::FloorBroken => Retry::Never,
            _ => Retry::Now,
        };
        if reason.retry() != retry {
            return Err(format!(
                "{reason} answers retry {:?}, not {retry:?}",
                reason.retry()
            ));
        }
    }
    let layer = Refusal::Layer {
        detail: "a lock another writer holds".to_owned(),
        retry: Retry::Now,
    };
    if !layer.person_can_help() {
        return Err(
            "a layer decision retryable now is a person's to change, and it says it is not"
                .to_owned(),
        );
    }
    if layer.retry() != Retry::Now {
        return Err(format!(
            "a layer decision retryable now answers retry {:?}, not now",
            layer.retry()
        ));
    }
    let waited = Refusal::Momentary {
        detail: "a full queue".to_owned(),
        retry: Retry::After(Duration::from_secs(5)),
    };
    if waited.person_can_help() {
        return Err("a fault of the moment is answered as a person's to change".to_owned());
    }
    if waited.retry() != Retry::After(Duration::from_secs(5)) {
        return Err(format!(
            "a moment with a named wait answers retry {:?}, not the wait",
            waited.retry()
        ));
    }
    block_on(async {
        let unpaired = SeamPair::registered().await?;
        expect_refusal(
            unpaired
                .left_runner
                .machine
                .send(&unpaired.right.fingerprint(), b"x"),
            Refusal::NotPaired,
            "a peer this machine has no record of",
        )?;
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
        let paired = SeamPair::start().await?;
        paired
            .left_runner
            .machine
            .rights()
            .withdraw_trust(&paired.right.fingerprint(), person_name("egor")?)
            .str_err()?;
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

pub(crate) fn the_persons_acts_through_the_seam() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::start().await?;
        pair.connected().await?;
        let egor = person_name("egor")?;
        let pair_right = pair.receiving_pair()?;
        pair.grant_receiving(
            Capability::WORK,
            egor.clone(),
            Some(Duration::from_secs(60)),
        )?;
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
            .str_err()?;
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
        pair.right_runner
            .machine
            .rights()
            .bind(&pair.left.fingerprint(), binding("another-assistant")?)
            .str_err()?;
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
            .str_err()?;
        pair.left_runner
            .machine
            .rights()
            .restore_trust(&pair.sending_pair()?, egor.clone())
            .str_err()?;
        let entries = pair.right_runner.machine.audit().entries().str_err()?;
        if entries.is_empty() {
            return Err("the audit holds nothing after the acts".to_owned());
        }
        // A send answers the lock before the clear and the unpaired fact after it.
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
            .str_err()?;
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

pub(crate) fn an_action_runs_through_the_seam() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::start().await?;
        pair.connected().await?;
        pair.executions.run("ran through the seam");
        pair.grant_receiving(Capability::WORK, person_name("egor")?, None)?;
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
        .str_err()?;
        match answer {
            ActionAnswer::Ran { result } if result == b"ran through the seam" => Ok(()),
            other => Err(format!("the action answered {other:?}")),
        }
    })
}

/// A machine with no executor serves no "work on me": the grant is refused as
/// [`RightsError::NotSupplied`], a listing or tool call at use at the floor step.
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
        pairing::joined(&scaffold, &left_runner, &right_runner).await?;
        let pair = Pair::new(
            scaffold.left.fingerprint(),
            &Label::new(RIGHT_ASSISTANT).str_err()?,
        );
        match right_runner.machine.rights().grant(
            &pair,
            Capability::WORK,
            person_name("egor")?,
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
        match &listing {
            Ok(Listing::Refused {
                step: Step::Floor, ..
            }) => {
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
            Ok(ActionAnswer::Refused {
                step: Step::Floor, ..
            }) => {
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

pub(crate) fn a_product_invokes_a_named_tool_and_a_repeat_is_already_executed() -> Result<(), String>
{
    block_on(async {
        let catalogue =
            Catalogue::new(vec![Tool::new("read-file", "read a file the person names")]);
        let pair = SeamPair::start_with_tools(Catalogue::new(Vec::new()), catalogue).await?;
        pair.connected().await?;
        pair.executions.run("ran through the seam");
        pair.grant_receiving(Capability::WORK, person_name("egor")?, None)?;
        let id = ActionId::from_bytes([0x21; 16]);
        let answer = within(&pair.sim, SEAM_BUDGET, async {
            pair.left_runner
                .machine
                .invoke(&pair.right.fingerprint(), id, "read-file", b"body")
                .await
        })
        .await?
        .str_err()?;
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
        .str_err()?;
        if repeat != ActionAnswer::AlreadyExecuted {
            return Err(format!("the repeat answered {repeat:?}"));
        }
        if pair.executions.count() != 1 {
            return Err(format!(
                "the right machine's own code was handed {} actions, not one",
                pair.executions.count()
            ));
        }
        let body = vec![b'b'; MAX_ACTION_BODY_BYTES];
        let large = ActionId::from_bytes([0x22; 16]);
        let answer = within(&pair.sim, SEAM_BUDGET, async {
            pair.left_runner
                .machine
                .invoke(&pair.right.fingerprint(), large, "read-file", &body)
                .await
        })
        .await?
        .str_err()?;
        match &answer {
            ActionAnswer::Ran { result } if result.as_slice() == b"ran through the seam" => {}
            other => return Err(format!("the four-mebibyte tool call answered {other:?}")),
        }
        let handed = pair.executions.handed();
        let Some(last) = handed.last() else {
            return Err("the right machine's own code was handed no action".to_owned());
        };
        if last.tool.as_deref() != Some("read-file") || last.body != body {
            return Err(format!(
                "the four-mebibyte tool call was handed as tool {:?} and {} bytes",
                last.tool,
                last.body.len()
            ));
        }
        Ok(())
    })
}

async fn settled(sim: &Sim, transfer: &Transfer) -> Result<TransferState, String> {
    poll_until(sim, SEAM_BUDGET, || {
        let state = transfer.state();
        Ok(state.is_over().then_some(state))
    })
    .await
}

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
        pair.grant_receiving(Capability::PUT_FILES, person_name("egor")?, None)?;
        let name = TransferName::new("seam-file").str_err()?;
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
            .str_err()?;
        if settled(&pair.sim, &transfer).await? != (TransferState::Finished { bytes: 4096 }) {
            return Err("the transfer did not finish".to_owned());
        }
        if sink.bytes(&pair.left.fingerprint(), &name).len() != 4096 {
            return Err("the receiver does not hold the whole file".to_owned());
        }
        // A receiver configured without a sink still answers an offer through the transfer layer:
        // the floor refusal, not the message layer's unreadable answer.
        let refused_source = Generated::new("seam-file-refused", 4096);
        let pair = SeamPair::start_catalogued(
            Some(refused_source.clone()),
            None,
            Catalogue::new(Vec::new()),
            Catalogue::new(Vec::new()),
        )
        .await?;
        pair.connected().await?;
        let name = TransferName::new("seam-file-refused").str_err()?;
        let offering = refused_source.offering();
        let transfer = pair
            .left_runner
            .machine
            .offer(
                &pair.right.fingerprint(),
                name,
                offering.length,
                offering.digest,
            )
            .str_err()?;
        let state = settled(&pair.sim, &transfer).await?;
        if !matches!(
            state,
            TransferState::Failed {
                failure: TransferFailure::Refused {
                    step: Step::Floor,
                    ..
                }
            }
        ) {
            return Err(format!(
                "the sinkless receiver answered `{state:?}`, not a refusal at the floor"
            ));
        }
        let refusals = pair
            .right
            .audit()?
            .entries()
            .str_err()?
            .into_iter()
            .filter(|entry| {
                matches!(
                    entry.act,
                    Act::Refused {
                        capability: Capability::PUT_FILES,
                        ..
                    }
                )
            })
            .count();
        if refusals != 1 {
            return Err(format!(
                "the sinkless receiver logged {refusals} refusals of one offer, not one"
            ));
        }
        Ok(())
    })
}

/// A transfer whose pair never comes back is ended by the machine's own cadence: no stall bound
/// touches a connection gone rather than stuck.
pub(crate) fn a_waiting_transfer_is_ended_by_the_machines_own_cycle() -> Result<(), String> {
    block_on_slow(async {
        let source = Generated::new("cadence-file", 4 * 64 * 1024);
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
        pair.grant_receiving(Capability::PUT_FILES, person_name("egor")?, None)?;
        let name = TransferName::new("cadence-file").str_err()?;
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
            .str_err()?;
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

pub(crate) fn a_right_lapses_on_time() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::start().await?;
        pair.connected().await?;
        pair.grant_receiving(
            Capability::WORK,
            person_name("egor")?,
            Some(Duration::from_secs(2)),
        )?;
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
        poll_until(&pair.sim, SEAM_BUDGET, || {
            let both = pair
                .left_runner
                .peer_state(&pair.right)
                .is_some_and(|state| state.route.is_some())
                && pair
                    .right_runner
                    .peer_state(&pair.left)
                    .is_some_and(|state| state.route.is_some());
            Ok(both.then_some(()))
        })
        .await
    })
}

#[cfg(unix)]
pub(crate) fn a_momentary_fault_does_not_end_the_runner() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::start().await?;
        pair.connected().await?;
        let hidden = pair.right.storage().hide_records_dir().map_err(io_error)?;
        // A message offered to the machine whose record the OS refuses meets the fault on its
        // admission path, which defers it: a record fault is no decision to end the reading
        // service over.
        let body = b"a record fault on the way in is not a decision";
        pair.left_runner
            .machine
            .send(&pair.right.fingerprint(), body)
            .str_err()?;
        for _ in 0..20 {
            pair.sim.clock().advance(Duration::from_millis(500)).await;
            tokio::task::yield_now().await;
        }
        if pair.left_runner.any_ended() || pair.right_runner.any_ended() {
            return Err("a momentary fault ended a peer runner".to_owned());
        }
        drop(hidden);
        poll_until(&pair.sim, SEAM_BUDGET, || {
            Ok(pair
                .left_runner
                .peer_state(&pair.right)
                .is_some_and(|state| state.route.is_some())
                .then_some(()))
        })
        .await?;
        pair.drained(&pair.left_runner, &pair.right).await?;
        pair.receives(&pair.right_deliveries, &pair.left, body)
            .await
    })
}

pub(crate) fn a_record_that_went_away_ends_the_runner() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::start().await?;
        pair.connected().await?;
        let held = pair.right_runner.peer(&pair.left)?;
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
        // A removed record leaves the peer unpaired: a trouble and not a stop the library keeps.
        let state = held.state().ok_or("the peer runner has no state")?;
        if !matches!(state.recovery, Recovery::Idle) {
            return Err(format!(
                "a removed record left the pair reading {:?}, not idle",
                state.recovery
            ));
        }
        if !matches!(state.trouble, Some(Refusal::NotPaired)) {
            return Err(format!(
                "a removed record reports {:?}, not an unpaired pair",
                state.trouble
            ));
        }
        if state.last.is_some() {
            return Err(format!(
                "a removed record still names {:?} as last",
                state.last
            ));
        }
        match pair.right_runner.machine.peer(&pair.left.fingerprint()) {
            Err(Refusal::NotPaired) => {}
            other => {
                return Err(format!(
                    "a removed record answered {other:?}, not not-paired"
                ));
            }
        }
        Ok(())
    })
}

pub(crate) fn a_dropped_machine_stops_its_registration() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let machine = sim.machine().map_err(io_error)?;
        let runner = Runner::bare(
            &sim,
            Some(&beacon),
            &machine,
            Some(binding(LEFT_ASSISTANT)?),
        )?;
        runner.run();
        wait_registered(&sim, &runner).await?;
        drop(runner);
        for _ in 0..20 {
            sim.clock().advance(Duration::from_millis(500)).await;
            tokio::task::yield_now().await;
        }
        let held = registered_at(&beacon, &machine.fingerprint(), moment_now(&sim));
        if held {
            return Err("the beacon still holds a dropped machine's registration".to_owned());
        }
        Ok(())
    })
}

/// Stopping the runner's future with the handle held stops the registration too: a machine nothing
/// accepts for is not findable.
pub(crate) fn a_stopped_machine_run_stops_its_registration() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let machine = sim.machine().map_err(io_error)?;
        let runner = Runner::bare(
            &sim,
            Some(&beacon),
            &machine,
            Some(binding(LEFT_ASSISTANT)?),
        )?;
        runner.run();
        wait_registered(&sim, &runner).await?;
        runner.abort_machine();
        for _ in 0..20 {
            sim.clock().advance(Duration::from_millis(500)).await;
            tokio::task::yield_now().await;
        }
        let held = registered_at(&beacon, &machine.fingerprint(), moment_now(&sim));
        if held {
            return Err("the beacon still holds a stopped machine's registration".to_owned());
        }
        runner.run();
        wait_registered(&sim, &runner).await
    })
}

/// A stop that lands while the beacon is being dialled still wins.
pub(crate) fn a_stop_during_a_dial_stays_idle() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let machine = sim.machine().map_err(io_error)?;
        let runner = Runner::bare(
            &sim,
            Some(&beacon),
            &machine,
            Some(binding(LEFT_ASSISTANT)?),
        )?;
        sim.link().silence(beacon.address());
        runner.run();
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        sim.clock().advance(Duration::from_millis(200)).await;
        if runner.state().registration != Some(Registration::Idle) {
            return Err("the dial did not stay in flight".to_owned());
        }
        runner.abort_machine();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        sim.clock().advance(Duration::from_secs(60)).await;
        match runner.state().registration {
            Some(Registration::Idle) => {}
            other => {
                return Err(format!("a stopped machine reports {other:?}, not idle"));
            }
        }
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

async fn wait_registered(sim: &Sim, runner: &Runner) -> Result<(), String> {
    poll_until(sim, SEAM_BUDGET, || {
        Ok((runner.state().registration == Some(Registration::Registered)).then_some(()))
    })
    .await
}

/// A records directory that is gone reads as `Momentary`, not `RecordUnusable`: it is a fault of
/// the moment a retry outlasts.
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
        // A read inside the wait the fault earned answers the fault on file without touching the
        // disk, and the restored record is read again when the wait is over.
        let inside = pair.left_runner.state();
        if !inside
            .peers
            .iter()
            .any(|peer| matches!(&peer.trouble, Some(Refusal::Momentary { .. })))
        {
            return Err(
                "a projection read inside the record-fault wait did not answer the fault on file"
                    .to_owned(),
            );
        }
        pair.sim.clock().advance(Duration::from_secs(1)).await;
        pair.sim.clock().settle().await;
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
        if let Some(trouble) = state.peers.iter().find_map(|peer| peer.trouble.as_ref()) {
            return Err(format!(
                "the restored read still reports {trouble:?} for the paired peer"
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

/// A second machine run answers at once: one accept loop and one cadence per machine.
pub(crate) fn a_machine_runner_starts_once() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::start().await?;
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

/// A term that passed while the machine was off is marked ended when it starts again.
pub(crate) fn a_lapsed_term_is_ended_at_startup() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::start().await?;
        pair.connected().await?;
        pair.grant_receiving(
            Capability::WORK,
            person_name("egor")?,
            Some(Duration::from_secs(1)),
        )?;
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

pub(crate) fn a_product_refuses_a_tool_listing() -> Result<(), String> {
    block_on(async {
        let scaffold = pairing::scaffold()?;
        let gate = ListingsGate::new();
        let left = Supplies::default();
        let right = Supplies {
            tools: Catalogue::new(vec![Tool::new("read-file", "read a file the person names")]),
            listings: Some(Arc::clone(&gate) as Arc<dyn Listings>),
            ..Supplies::default()
        };
        let (left_runner, right_runner) = pairing::paired(&scaffold, left, right).await?;
        let bound = Pair::new(
            scaffold.left.fingerprint(),
            &Label::new(RIGHT_ASSISTANT).str_err()?,
        );
        right_runner
            .machine
            .rights()
            .grant(&bound, Capability::WORK, person_name("egor")?, None)
            .str_err()?;
        gate.refuse_tools(scaffold.left.fingerprint());
        let refused = within(
            &scaffold.sim,
            SEAM_BUDGET,
            left_runner
                .machine
                .list_tools(&scaffold.right.fingerprint()),
        )
        .await?;
        match &refused {
            Ok(Listing::RefusedByProduct) => {
                if refused.as_ref().ok().and_then(Listing::person_can_help) != Some(false) {
                    return Err(
                        "a product-refused listing does not answer as a product refusal".to_owned(),
                    );
                }
            }
            other => return Err(format!("a refused listing answered {other:?}")),
        }
        if gate.seen_tools() != vec![scaffold.left.fingerprint()] {
            return Err("the listing refusal was not asked with the asking peer".to_owned());
        }
        let acts = audit_acts(right_runner.machine.audit())?;
        if !acts.iter().any(|act| {
            matches!(
                act,
                Act::ListingRefused {
                    refusal: Refusal::Product,
                    capability: Capability::WORK,
                    ..
                }
            )
        }) {
            return Err("the refused tool listing left no listing refusal row".to_owned());
        }
        gate.allow();
        gate.panic_refuses(true);
        let panicked = within(
            &scaffold.sim,
            SEAM_BUDGET,
            left_runner
                .machine
                .list_tools(&scaffold.right.fingerprint()),
        )
        .await?;
        if !matches!(panicked, Ok(Listing::RefusedByProduct)) {
            return Err(format!(
                "a panicking listing refusal answered {panicked:?}, not the product refusal"
            ));
        }
        gate.panic_refuses(false);
        let allowed = within(
            &scaffold.sim,
            SEAM_BUDGET,
            left_runner
                .machine
                .list_tools(&scaffold.right.fingerprint()),
        )
        .await?;
        if !matches!(allowed, Ok(Listing::Catalogue(_))) {
            return Err(format!("a listing the product allows answered {allowed:?}"));
        }
        gate.refuse_tools(scaffold.left.fingerprint());
        scaffold
            .right
            .storage()
            .write_audit(b"not an audit")
            .map_err(io_error)?;
        let unauthorised = within(
            &scaffold.sim,
            SEAM_BUDGET,
            left_runner
                .machine
                .list_tools(&scaffold.right.fingerprint()),
        )
        .await?;
        match &unauthorised {
            Ok(Listing::Unauthorised { retry }) => {
                if unauthorised
                    .as_ref()
                    .ok()
                    .and_then(Listing::person_can_help)
                    != Some(true)
                    || *retry != Retry::Never
                {
                    return Err(
                        "an unauthorised listing does not answer as an unauthorised refusal"
                            .to_owned(),
                    );
                }
            }
            other => {
                return Err(format!(
                    "a listing whose refusal audit failed answered {other:?}, not unauthorised"
                ));
            }
        }
        Ok(())
    })
}
