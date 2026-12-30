//! The seam as a product runs it: one machine runner and one runner per paired peer.
//!
//! This is the one product-only case file: every case builds a machine as a product does and calls
//! only what the published crate exposes. Its text must not name the internal module as code,
//! though the rig's fixtures are built on it.

use std::future::Future as _;
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use mahbot_peers::peer::{
    ActionAnswer, ActionId, Binding, Envelope, FileStorage, Label, MessageError, Opening,
    Operation, Outcome, Pair, Peer, PersonName, RecordError, Recovery, Refusal, Registration,
    Retry, RightName, RightsError, Step, TunnelReason,
};
#[cfg(unix)]
use mahbot_peers::peer::{Confirmation, Person};

use crate::actions::Executions;
use crate::beacon::TestBeacon;
use crate::clock::block_on;
use crate::link::{FaultPlan, Rates};
use crate::machine::Machine;
use crate::messages::{Collected, NOW, document_content, draft};
use crate::pairing::{self, LEFT_LABEL, RIGHT_LABEL, binding};
use crate::runner::{Runner, SEAM_BUDGET, Supplies};
use crate::sim::{Sim, poll_until, within};

use super::peer::Shown;
#[cfg(unix)]
use super::support::PAIR_RECORD_PAUSE;
use super::support::io_error;
use super::support::{Captured, StrErr, moment_now, named, record_pair, registered_at, world};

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
        let this = Self::registered().await?;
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
            Shown::accepting(),
            Shown::accepting(),
        )
        .await
    }

    async fn registered() -> Result<Self, String> {
        Self::registered_with(Supplies::default()).await
    }

    async fn registered_bound_sinkless() -> Result<Self, String> {
        Self::registered_with(Supplies {
            deliveries: None,
            ..Supplies::default()
        })
        .await
    }

    async fn registered_with(left: Supplies) -> Result<Self, String> {
        Self::assemble(
            Some(binding(LEFT_LABEL)?),
            left,
            Some(binding(RIGHT_LABEL)?),
        )
        .await
    }

    async fn registered_unbound(left: Supplies) -> Result<Self, String> {
        Self::assemble(None, left, Some(binding(RIGHT_LABEL)?)).await
    }
    async fn assemble(
        left_binding: Option<Binding>,
        left: Supplies,
        right_binding: Option<Binding>,
    ) -> Result<Self, String> {
        let deliveries = Collected::new();
        let right = Supplies {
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

    /// A claim arrives with the pair's connection; the library grants nothing on it.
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
        let held = self
            .left_runner
            .peer_state(&self.right)
            .ok_or("the machine keeps no runner for the peer")?;
        if !held.rights.is_empty() {
            return Err(format!(
                "the library issued {} rights when the claim landed, not none",
                held.rights.len()
            ));
        }
        Ok(claim)
    }

    /// The product grants `write to me` on the receiving machine for the pair the connection
    /// serves.
    fn grant_write_receiving(&self) -> Result<(), String> {
        self.right_runner
            .machine
            .rights()
            .grant(
                &Pair::new(self.left.fingerprint(), &Label::new(RIGHT_LABEL).str_err()?),
                crate::rights::write(),
                person_name("egor")?,
                None,
            )
            .map(drop)
            .str_err()
    }

    /// The product grants `write to me` on the sending machine for the pair the connection
    /// serves.
    fn grant_write_sending(&self) -> Result<(), String> {
        self.left_runner
            .machine
            .rights()
            .grant(
                &Pair::new(self.right.fingerprint(), &Label::new(LEFT_LABEL).str_err()?),
                crate::rights::write(),
                person_name("egor")?,
                None,
            )
            .map(drop)
            .str_err()
    }

    fn grant_write_both(&self) -> Result<(), String> {
        self.grant_write_receiving()?;
        self.grant_write_sending()
    }

    async fn receives(&self, sink: &Collected, sender: &Machine, body: &str) -> Result<(), String> {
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
            if document_content(&first.document)? != body {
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
        reason: &str,
        expected: impl Fn(&str) -> bool,
        captured: &Captured,
    ) -> Result<(), String> {
        let pending = self
            .right_runner
            .machine
            .messages()
            .pending(&self.left.fingerprint())
            .str_err()?;
        if pending.iter().any(|queued| queued.id() == envelope.id()) {
            return Err("the refused message is still queued on the sender".to_owned());
        }
        let held = self
            .left_runner
            .peer_state(&self.right)
            .ok_or("the machine keeps no runner for the peer")?;
        if held
            .live_rights
            .iter()
            .any(|right| right.name() == &crate::rights::write())
        {
            return Err(
                "the refusing machine holds a live write-to-me right for the sender".to_owned(),
            );
        }
        let events = captured.events();
        let sender = format!("peer={}", self.left.fingerprint());
        let refused = named(&events, "message_refused");
        if !refused.iter().any(|fields| {
            fields.contains(&sender) && fields.contains(&format!("reason=\"{reason}\""))
        }) {
            return Err(format!(
                "the sender emitted no `{reason}` refusal of the message: {refused:?}"
            ));
        }
        let refusals: Vec<&str> = named(&events, "refused")
            .into_iter()
            .filter(|fields| fields.contains("operation=receiving a message"))
            .collect();
        match refusals.as_slice() {
            [fields] if expected(fields) => Ok(()),
            [fields] => Err(format!(
                "the machine that refused the message emitted `{fields}`, not the refusal this \
                 case expects"
            )),
            _ => Err(format!(
                "the machine that refused the message emitted {} refusal events, not one",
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

    /// The claim lands and no right is issued, so the pair stays named and rightless: the far
    /// side's fact is filed as the claim first, and the records lock is held while the connection
    /// arrives so the product's grant cannot land yet.
    async fn named_by_claim_alone(&self) -> Result<(), String> {
        let fact = self
            .right
            .reopen_records()?
            .reread(&self.left.fingerprint())
            .str_err()?
            .and_then(|record| record.binding().map(|binding| binding.fact().encode()))
            .ok_or("the right machine holds no binding for the left")?
            .str_err()?;
        self.left
            .records()
            .record_claim(&self.right.fingerprint(), &fact)
            .str_err()?;
        self.left_runner.run_peer(&self.right)?;
        self.right_runner.run_peer(&self.left)?;
        self.connected().await?;
        let claim = self.claim().await?;
        let expected = Label::new(RIGHT_LABEL).str_err()?;
        if claim.fact().label() != &expected {
            return Err(format!(
                "the claim names `{}`, not the label the far side bound this machine to",
                claim.fact().label()
            ));
        }
        let held = self
            .left_runner
            .peer_state(&self.right)
            .ok_or("the machine keeps no runner for the peer")?;
        if !held.rights.is_empty() {
            return Err(format!(
                "the pair holds {} rights while the product granted none",
                held.rights.len()
            ));
        }
        Ok(())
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
            &Label::new(RIGHT_LABEL).str_err()?,
        ))
    }

    fn grant_receiving(
        &self,
        right: RightName,
        person: PersonName,
        term: Option<Duration>,
    ) -> Result<(), String> {
        self.right_runner
            .machine
            .rights()
            .grant(&self.receiving_pair()?, right, person, term)
            .map(drop)
            .str_err()
    }

    fn sending_pair(&self) -> Result<Pair, String> {
        Ok(Pair::new(
            self.right.fingerprint(),
            &Label::new(LEFT_LABEL).str_err()?,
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
        pair.grant_write_both()?;
        let body = "the seam carries this";
        pair.left_runner
            .machine
            .send(&pair.right.fingerprint(), draft(1, body))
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
        if !left.rights.is_empty() {
            return Err(format!(
                "the ceremony issued {} rights by itself, not none",
                left.rights.len()
            ));
        }
        let right = pair
            .right_runner
            .peer_state(&pair.left)
            .ok_or("the machine keeps no runner for the peer")?;
        if !right.rights.is_empty() {
            return Err(format!(
                "the other side holds {} rights the ceremony issued by itself, not none",
                right.rights.len()
            ));
        }
        pair.grant_write_both()?;
        let body = "the ceremony leaves a pair that speaks";
        pair.left_runner
            .machine
            .send(&pair.right.fingerprint(), draft(1, body))
            .str_err()?;
        pair.receives(&pair.right_deliveries, &pair.left, body)
            .await?;
        let pair = SeamPair::registered().await?;
        let answers = Arc::new(AtomicUsize::new(0));
        let left = &pair.left_runner.machine;
        let right = &pair.right_runner.machine;
        let invitation = within(&pair.sim, SEAM_BUDGET, right.invitation())
            .await?
            .map_err(|error| error.to_string())?;
        let (left_outcome, right_outcome, driver) = within(&pair.sim, SEAM_BUDGET, async {
            tokio::join!(
                left.pair(
                    Opening::Initiate(invitation.clone()),
                    Answering(Arc::clone(&answers)),
                ),
                right.pair(
                    Opening::Respond(invitation),
                    Answering(Arc::clone(&answers))
                ),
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
        pair.grant_write_receiving()?;
        let body = "a pair whose record was hidden still speaks";
        pair.left_runner
            .machine
            .send(&pair.right.fingerprint(), draft(1, body))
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

/// An unbound machine lists the pair with no label and holds no right until the far side's fact
/// arrives; the claim then names the label that machine bound this one to.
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
        if listed[0].label.is_some() {
            return Err(format!(
                "the ceremony invented a label on a machine that has none: {:?}",
                listed[0].label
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
        // The claim is one write and grants nothing, so a read after it sees a pair with a name
        // and no right.
        let claim = pair.claimed().await?;
        let claimed = Label::new(RIGHT_LABEL).str_err()?;
        if claim.fact().label() != &claimed {
            return Err(format!(
                "the claim names `{}`, not the label the far side bound this machine to",
                claim.fact().label()
            ));
        }
        let listed = pair.left_runner.state().peers;
        if listed.len() != 1 || listed[0].label.is_some() {
            return Err("the claim was merged into the pair this machine reports".to_owned());
        }
        // The library issued no right on the claim; the product grants both directions under the
        // label the claim named.
        let claimed = Label::new(RIGHT_LABEL).str_err()?;
        let egor = person_name("egor")?;
        pair.right_runner
            .machine
            .rights()
            .grant(
                &Pair::new(pair.left.fingerprint(), &claimed),
                crate::rights::write(),
                egor.clone(),
                None,
            )
            .str_err()?;
        pair.left_runner
            .machine
            .rights()
            .grant(
                &Pair::new(pair.right.fingerprint(), &claimed),
                crate::rights::write(),
                egor,
                None,
            )
            .str_err()?;
        let body = "an unbound machine speaks under the product's grant";
        pair.left_runner
            .machine
            .send(&peer, draft(1, body))
            .str_err()?;
        pair.receives(&pair.right_deliveries, &pair.left, body)
            .await?;
        let reply = "and it takes what the bound one sends";
        pair.right_runner
            .machine
            .send(&pair.left.fingerprint(), draft(1, reply))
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
        let binding = Binding::new(claim.fact().label().clone());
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
        if bound.label() != claim.fact().label() {
            return Err(format!(
                "the pair is bound to `{}`, not the label the claim named",
                bound.label()
            ));
        }
        let reopened = pair.left.reopen_records()?;
        let record = reopened
            .get(&peer)
            .ok_or("the peer's record did not survive the store")?;
        if record
            .claim()
            .is_none_or(|held| held.fact().label() != claim.fact().label())
        {
            return Err("the claim did not survive the store".to_owned());
        }
        let stored = record
            .binding()
            .cloned()
            .ok_or("the product's bind did not survive the store")?;
        if stored.fact().label() != bound.label() {
            return Err(format!(
                "the stored binding is {:?}, not this machine's own label",
                stored.fact()
            ));
        }
        let listed = pair.left_runner.state().peers;
        if listed.len() != 1 || listed[0].label.as_ref() != Some(bound.label()) {
            return Err(format!(
                "the machine lists the pair as {:?}, not under the label it was bound to",
                listed.first().and_then(|peer| peer.label.as_ref())
            ));
        }
        if !pair
            .left_runner
            .machine
            .rights()
            .rights(&bound)
            .str_err()?
            .is_empty()
        {
            return Err("the product's bind issued a right by itself".to_owned());
        }
        let granted = pair
            .left_runner
            .machine
            .rights()
            .grant(&bound, crate::rights::work(), person_name("egor")?, None)
            .str_err()?;
        if granted.name() != &crate::rights::work() {
            return Err("a person's grant was not kept".to_owned());
        }
        let held = pair
            .left_runner
            .peer_state(&pair.right)
            .ok_or("the machine keeps no runner for the peer")?;
        if !held
            .rights
            .iter()
            .any(|right| right.label() == bound.label() && right.name() == &crate::rights::work())
        {
            return Err("the pair bound from the claim holds no granted work right".to_owned());
        }
        pair.grant_write_receiving()?;
        let body = "the bound pair still speaks";
        pair.left_runner
            .machine
            .send(&peer, draft(1, body))
            .str_err()?;
        pair.receives(&pair.right_deliveries, &pair.left, body)
            .await?;
        Ok(())
    })
}

/// A machine with a binding and no sink takes no message; the refusal is
/// [`Refusal::NotSupplied`], asked before any right's standing.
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
            .send(
                &pair.left.fingerprint(),
                draft(1, "nobody is here to take this"),
            )
            .str_err()?;
        let captured = Captured::default();
        let _guard = tracing::subscriber::set_default(captured.clone());
        pair.drained(&pair.right_runner, &pair.left).await?;
        pair.rounds().await;
        pair.refused_once(
            &envelope,
            "not-supplied",
            |fields| fields.contains("this machine has no supply for receiving a message"),
            &captured,
        )
    })
}

/// The supply governs what a machine can take and never what it may send.
pub(crate) fn a_sinkless_machine_refuses_at_use_and_still_sends() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::registered_bound_sinkless().await?;
        let left_pair = Pair::of_binding(pair.right.fingerprint(), &binding(LEFT_LABEL)?);
        pair.ceremony().await?;
        pair.left_runner.run_peer(&pair.right)?;
        pair.right_runner.run_peer(&pair.left)?;
        pair.connected().await?;
        pair.grant_write_receiving()?;
        let early = "no row, and it still speaks";
        pair.left_runner
            .machine
            .send(&pair.right.fingerprint(), draft(1, early))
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
            .grant(&left_pair, crate::rights::write(), owner, None)
            .str_err()?;
        let envelope = pair
            .right_runner
            .machine
            .send(
                &pair.left.fingerprint(),
                draft(1, "a row this machine cannot serve"),
            )
            .str_err()?;
        let captured = Captured::default();
        let _guard = tracing::subscriber::set_default(captured.clone());
        pair.drained(&pair.right_runner, &pair.left).await?;
        pair.rounds().await;
        pair.refused_once(
            &envelope,
            "not-supplied",
            |fields| fields.contains("this machine has no supply for receiving a message"),
            &captured,
        )?;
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
        let body = "a machine that takes no message still speaks";
        pair.left_runner
            .machine
            .send(&pair.right.fingerprint(), draft(2, body))
            .str_err()?;
        pair.drained(&pair.left_runner, &pair.right).await?;
        pair.receives(&pair.right_deliveries, &pair.left, body)
            .await
    })
}

/// A record this machine cannot read is that read's fault, not "no claim": the answer is the
/// record's own refusal naming its key and the deletion repair.
pub(crate) fn a_claim_read_over_an_unreadable_record_is_the_reads_fault() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let machine = sim.machine().map_err(io_error)?;
        let peer = sim.machine().map_err(io_error)?;
        let runner = Runner::bare(&sim, None, &machine, Some(binding(LEFT_LABEL)?))?;
        let key = machine
            .storage()
            .record_name(&peer.fingerprint())
            .map_err(io_error)?;
        machine
            .storage()
            .write_record(&peer.fingerprint(), b"not a peer record")
            .map_err(io_error)?;
        match runner.machine.claim(&peer.fingerprint()) {
            Err(Refusal::RecordUnusable { detail })
                if detail.contains(&key) && detail.contains("deleting the record") =>
            {
                Ok(())
            }
            other => Err(format!(
                "a claim read over an unreadable record answered {other:?}, not the record's \
                 unusable refusal naming `{key}`"
            )),
        }
    })
}

/// The fact is carried by a connection and not retried on a live one; the next connection carries
/// it again.
pub(crate) fn a_claim_whose_write_failed_is_carried_by_the_next_connection() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::registered_unbound(Supplies::default()).await?;
        pair.ceremony().await?;
        let peer = pair.right.fingerprint();
        let key = pair.left.storage().record_name(&peer).map_err(io_error)?;
        let fact = pair
            .right
            .reopen_records()?
            .reread(&pair.left.fingerprint())
            .str_err()?
            .and_then(|record| record.binding().map(|binding| binding.fact().encode()))
            .ok_or("the right machine holds no binding for the left")?
            .str_err()?;
        let prefix = format!("{}/", key.split('/').next().unwrap_or_default());
        pair.left.storage().fail_writes(&prefix);
        match pair.left.records().record_claim(&peer, &fact) {
            Err(RecordError::Store { key: named, .. }) if named == key => {}
            other => {
                return Err(format!(
                    "a record write over a failing store answered {other:?}, not a store failure \
                     naming `{key}`"
                ));
            }
        }
        pair.left_runner.run_peer(&pair.right)?;
        pair.right_runner.run_peer(&pair.left)?;
        pair.connected().await?;
        pair.rounds().await;
        if pair.left_runner.machine.claim(&peer).str_err()?.is_some() {
            return Err("a claim was written while the record store failed".to_owned());
        }
        pair.left.storage().allow_all();
        pair.rounds().await;
        if pair.left_runner.machine.claim(&peer).str_err()?.is_some() {
            return Err("a claim appeared on a connection that had already exchanged".to_owned());
        }
        pair.left_runner.cancel_peer();
        pair.left_runner.run_peer(&pair.right)?;
        let claim = pair.claimed().await?;
        let claimed = Label::new(RIGHT_LABEL).str_err()?;
        if claim.fact().label() != &claimed {
            return Err(format!(
                "the carried claim names `{}`, not the label the far side bound this machine to",
                claim.fact().label()
            ));
        }
        Ok(())
    })
}

/// A pair named by the far side's claim before the product granted a right refuses a message once,
/// rather than waiting for a grant that may never come.
pub(crate) fn a_pair_named_before_its_default_is_issued_refuses_a_message() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::registered_unbound(Supplies::default()).await?;
        pair.ceremony().await?;
        pair.named_by_claim_alone().await?;
        let peer = pair.left.fingerprint();
        let envelope = pair
            .right_runner
            .machine
            .send(&peer, draft(1, "named, but no write to me yet"))
            .str_err()?;
        let captured = Captured::default();
        let _guard = tracing::subscriber::set_default(captured.clone());
        pair.drained(&pair.right_runner, &pair.left).await?;
        pair.refused_once(
            &envelope,
            "rights",
            |fields| fields.contains("the pair holds no `write to me` right"),
            &captured,
        )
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
        pair.grant_write_both()?;
        let body = "the waiting runner takes over";
        pair.left_runner
            .machine
            .send(&pair.right.fingerprint(), draft(1, body))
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
    let id = ActionId::from_bytes([0x5a; 16]);
    let request = tokio::spawn(async move {
        let _ = machine.request(&peer, id, b"adopt").await;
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
        pair.grant_write_receiving()?;
        let body = "after the decision";
        pair.left_runner
            .machine
            .send(&pair.right.fingerprint(), draft(1, body))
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
            .and_then(|peer| peer.label.clone());
        if bound.as_ref().map(Label::as_str) != Some(LEFT_LABEL) {
            return Err(format!(
                "the state names the label {bound:?}, not the machine's own"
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
        Refusal::RecordUnusable {
            detail: "a record another writer holds".to_owned(),
        },
        Refusal::RightWithdrawn { at: NOW },
        Refusal::RightEnded { at: NOW },
        Refusal::NoRight {
            right: crate::rights::work(),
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
            operation: Operation::RunAction,
        },
        Refusal::UnknownRight {
            right: crate::rights::write(),
        },
        Refusal::Unmapped {
            operation: Operation::RunAction,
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
            | Refusal::UnknownRight { .. }
            | Refusal::Unmapped { .. }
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
                .send(&unpaired.right.fingerprint(), draft(1, "x")),
            Refusal::NotPaired,
            "a peer this machine has no record of",
        )?;
        for ceremony in 0..3 {
            let invitation = within(
                &unpaired.sim,
                SEAM_BUDGET,
                unpaired.right_runner.machine.invitation(),
            )
            .await?
            .map_err(|error| error.to_string())?;
            let (left_outcome, right_outcome) = within(&unpaired.sim, SEAM_BUDGET, async {
                tokio::join!(
                    unpaired
                        .left_runner
                        .machine
                        .pair(Opening::Initiate(invitation.clone()), Shown::rejecting(),),
                    unpaired
                        .right_runner
                        .machine
                        .pair(Opening::Respond(invitation), Shown::rejecting()),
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
                .send(&unpaired.right.fingerprint(), draft(1, "x")),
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
                .send(&paired.right.fingerprint(), draft(1, "x")),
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
    let key = machine
        .storage()
        .record_name(&peer.fingerprint())
        .map_err(io_error)?;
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
    let ending = |path: &std::path::Path,
                  under: &std::path::Path,
                  what: &str,
                  suffix: &str|
     -> Result<(), String> {
        if !path.starts_with(under) || !path.to_string_lossy().ends_with(suffix) {
            return Err(format!(
                "the {what} path is `{}`, not a `{suffix}` under {}",
                path.display(),
                under.display()
            ));
        }
        Ok(())
    };
    let records = FileStorage::records_dir(root);
    named(records.clone(), "records directory", "records")?;
    named(FileStorage::lock_file(root), "root lock", "lock")?;
    let record = FileStorage::record_file(root, &key);
    ending(&record, &records, "record", ".record")?;
    if FileStorage::record_key(&record).as_deref() != Some(key.as_str()) {
        return Err(format!(
            "the record `{}` does not name back to its key `{key}`",
            record.display()
        ));
    }
    let identity = FileStorage::identity_file(root);
    ending(&identity, &records, "identity record", ".record")?;
    if FileStorage::record_key(&identity).as_deref() != Some("identity") {
        return Err(format!(
            "the identity record `{}` does not name back to the identity key",
            identity.display()
        ));
    }
    let absent = root.join("absent-root");
    let _ = FileStorage::records_dir(&absent);
    let _ = FileStorage::record_file(&absent, &key);
    let _ = FileStorage::lock_file(&absent);
    let _ = FileStorage::identity_file(&absent);
    let _ = FileStorage::record_key(&FileStorage::record_file(&absent, &key));
    if absent.exists() {
        return Err("a path call created the root it named".to_owned());
    }
    Ok(())
}

/// Three comparisons a person said no to close the pair on both machines.
async fn reject_every_comparison(pair: &SeamPair) -> Result<(), String> {
    for ceremony in 0..3 {
        let invitation = within(
            &pair.sim,
            SEAM_BUDGET,
            pair.right_runner.machine.invitation(),
        )
        .await?
        .map_err(|error| error.to_string())?;
        let (left_outcome, right_outcome) = within(&pair.sim, SEAM_BUDGET, async {
            tokio::join!(
                pair.left_runner
                    .machine
                    .pair(Opening::Initiate(invitation.clone()), Shown::rejecting()),
                pair.right_runner
                    .machine
                    .pair(Opening::Respond(invitation), Shown::rejecting()),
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
            crate::rights::work(),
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
            .any(|right| right.name() == &crate::rights::work())
        {
            return Err("the grant is not in the state".to_owned());
        }
        pair.right_runner
            .machine
            .rights()
            .withdraw(&pair_right, crate::rights::work(), egor.clone())
            .str_err()?;
        let state = pair
            .right_runner
            .peer_state(&pair.left)
            .ok_or("the machine keeps no runner for the peer")?;
        if !state
            .rights
            .iter()
            .any(|right| right.name() == &crate::rights::work() && right.withdrawn_at().is_some())
        {
            return Err("the withdrawal is not in the state".to_owned());
        }
        pair.right_runner
            .machine
            .rights()
            .bind(&pair.left.fingerprint(), binding("another-label")?)
            .str_err()?;
        if !pair.right_runner.state().peers.iter().any(|held| {
            held.peer == pair.left.fingerprint()
                && held
                    .label
                    .as_ref()
                    .is_some_and(|name| name.as_str() == "another-label")
        }) {
            return Err("the state does not show the new label".to_owned());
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
        // A send answers the lock before the clear and the unpaired fact after it.
        let locked = SeamPair::registered().await?;
        reject_every_comparison(&locked).await?;
        expect_refusal(
            locked
                .left_runner
                .machine
                .send(&locked.right.fingerprint(), draft(1, "x")),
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
                .send(&locked.right.fingerprint(), draft(1, "x")),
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
        pair.grant_receiving(crate::rights::work(), person_name("egor")?, None)?;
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
/// [`RightsError::NotSupplied`], an action at use at the floor step.
pub(crate) fn a_machine_without_an_executor_refuses_work_at_grant_and_at_use() -> Result<(), String>
{
    block_on(async {
        let scaffold = pairing::scaffold()?;
        let left_runner = pairing::runner(
            &scaffold.sim,
            &scaffold.beacon,
            &scaffold.left,
            Supplies::default(),
            Some(binding(LEFT_LABEL)?),
            &scaffold.executions,
        )?;
        let right_runner = Runner::start_without_executor(
            &scaffold.sim,
            Some(&scaffold.beacon),
            &scaffold.right,
            Supplies::default(),
            Some(binding(RIGHT_LABEL)?),
        )?;
        left_runner.run();
        right_runner.run();
        pairing::registered(&scaffold.sim, &left_runner, &right_runner).await?;
        pairing::joined(&scaffold, &left_runner, &right_runner).await?;
        let pair = Pair::new(
            scaffold.left.fingerprint(),
            &Label::new(RIGHT_LABEL).str_err()?,
        );
        match right_runner.machine.rights().grant(
            &pair,
            crate::rights::work(),
            person_name("egor")?,
            None,
        ) {
            Err(RightsError::NotSupplied { right }) if right == crate::rights::work() => {}
            other => {
                return Err(format!(
                    "a grant of `work on me` on a machine with no executor was answered {other:?}"
                ));
            }
        }
        let id = ActionId::from_bytes([0x5a; 16]);
        let answer = within(
            &scaffold.sim,
            SEAM_BUDGET,
            left_runner
                .machine
                .request(&scaffold.right.fingerprint(), id, b"body"),
        )
        .await?;
        match &answer {
            Ok(ActionAnswer::Refused {
                step: Step::Floor, ..
            }) => {
                let refusal = Refusal::NotSupplied {
                    operation: Operation::RunAction,
                };
                if answer.as_ref().ok().and_then(ActionAnswer::person_can_help)
                    != Some(refusal.person_can_help())
                {
                    return Err(
                        "an action refused for a missing executor does not answer as the refusal \
                         it came from"
                            .to_owned(),
                    );
                }
            }
            other => {
                return Err(format!(
                    "an action asked of a machine with no executor was answered {other:?}"
                ));
            }
        }
        Ok(())
    })
}
pub(crate) fn a_right_lapses_on_time() -> Result<(), String> {
    block_on(async {
        let pair = SeamPair::start().await?;
        pair.connected().await?;
        pair.grant_receiving(
            crate::rights::work(),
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
                    right.name() == &crate::rights::work() && right.ended_at().is_some()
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
        pair.grant_write_receiving()?;
        let hidden = pair.right.storage().hide_records_dir().map_err(io_error)?;
        // A message offered to the machine whose record the OS refuses meets the fault on its
        // admission path, which defers it: a record fault is no decision to end the reading
        // service over.
        let body = "a record fault on the way in is not a decision";
        pair.left_runner
            .machine
            .send(&pair.right.fingerprint(), draft(1, body))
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
        let peer = sim.machine().map_err(io_error)?;
        let store = machine.records();
        record_pair(&store, &peer)?;
        let runner = Runner::bare(&sim, Some(&beacon), &machine, Some(binding(LEFT_LABEL)?))?;
        runner.run();
        wait_registered(&sim, &runner).await?;
        if !registered_at(
            &beacon,
            &store,
            &machine.fingerprint(),
            &peer.fingerprint(),
            moment_now(&sim),
        ) {
            return Err("a running paired machine registered no pair handle".to_owned());
        }
        drop(runner);
        for _ in 0..20 {
            sim.clock().advance(Duration::from_millis(500)).await;
            tokio::task::yield_now().await;
        }
        let held = registered_at(
            &beacon,
            &store,
            &machine.fingerprint(),
            &peer.fingerprint(),
            moment_now(&sim),
        );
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
        let peer = sim.machine().map_err(io_error)?;
        let store = machine.records();
        record_pair(&store, &peer)?;
        let runner = Runner::bare(&sim, Some(&beacon), &machine, Some(binding(LEFT_LABEL)?))?;
        runner.run();
        wait_registered(&sim, &runner).await?;
        if !registered_at(
            &beacon,
            &store,
            &machine.fingerprint(),
            &peer.fingerprint(),
            moment_now(&sim),
        ) {
            return Err("a running paired machine registered no pair handle".to_owned());
        }
        runner.abort_machine();
        for _ in 0..20 {
            sim.clock().advance(Duration::from_millis(500)).await;
            tokio::task::yield_now().await;
        }
        let held = registered_at(
            &beacon,
            &store,
            &machine.fingerprint(),
            &peer.fingerprint(),
            moment_now(&sim),
        );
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
        let runner = Runner::bare(&sim, Some(&beacon), &machine, Some(binding(LEFT_LABEL)?))?;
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
        if let Some(trouble) = &state.trouble {
            return Err(format!(
                "the same directory failure was repeated in the machine's trouble as {trouble:?}"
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
            crate::rights::work(),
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
            Some(binding(RIGHT_LABEL)?),
        )?;
        let state = restarted
            .peer_state(&left)
            .ok_or("the restarted machine keeps no runner for the peer")?;
        if !state
            .rights
            .iter()
            .any(|right| right.name() == &crate::rights::work() && right.ended_at().is_some())
        {
            return Err("the lapsed term was not ended at start-up".to_owned());
        }
        Ok(())
    })
}
