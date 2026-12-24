//! Two machines on one simulation, registered with one beacon, with a runner each and the ceremony
//! between them: the scaffolding every pair-based case starts from.
//!
//! Written once here, so a change to what a pair needs cannot land in one place and not another.

use std::sync::Arc;

use mahbot_peers::peer::{
    Account, Binding, Confirmation, Executor, Instance, Label, Opening, Outcome, PeerState, Person,
    Registration, Route,
};

use crate::actions::Executions;
use crate::beacon::TestBeacon;
use crate::machine::Machine;
use crate::runner::{Runner, SEAM_BUDGET, Supplies};
use crate::sim::{Sim, poll_until, within};

pub const LEFT_ASSISTANT: &str = "left-assistant";

pub const RIGHT_ASSISTANT: &str = "right-assistant";

pub fn binding(assistant: &str) -> Result<Binding, String> {
    Ok(Binding::new(
        Account::new("harness-account").map_err(|error| error.to_string())?,
        Instance::new("harness-instance").map_err(|error| error.to_string())?,
        Label::new(assistant).map_err(|error| error.to_string())?,
    ))
}

pub async fn registered(sim: &Sim, left: &Arc<Runner>, right: &Arc<Runner>) -> Result<(), String> {
    poll_until(sim, SEAM_BUDGET, || {
        Ok((left.state().registration == Some(Registration::Registered)
            && right.state().registration == Some(Registration::Registered))
        .then_some(()))
    })
    .await
}

/// The left machine initiates and names `right`, the one fact the ceremony takes from outside.
pub async fn ceremony<L, R>(
    sim: &Sim,
    left_runner: &Arc<Runner>,
    right_runner: &Arc<Runner>,
    right: &Machine,
    left_person: L,
    right_person: R,
) -> Result<(), String>
where
    L: Person,
    R: Person,
{
    let (left_outcome, right_outcome) = within(sim, SEAM_BUDGET, async {
        tokio::join!(
            left_runner
                .machine
                .pair(Opening::Initiate(right.fingerprint()), left_person),
            right_runner.machine.pair(Opening::Respond, right_person),
        )
    })
    .await?;
    if !matches!(left_outcome, Ok(Outcome::Paired { .. })) {
        return Err(format!("the initiator did not pair: {left_outcome:?}"));
    }
    if !matches!(right_outcome, Ok(Outcome::Paired { .. })) {
        return Err(format!("the responder did not pair: {right_outcome:?}"));
    }
    Ok(())
}

fn accepting(_: Confirmation) -> bool {
    true
}

/// `left` and `right` are the handles the runners were built over, and each side is asked for the
/// other.
pub async fn connected(
    sim: &Sim,
    left_runner: &Arc<Runner>,
    right_runner: &Arc<Runner>,
    left: &Machine,
    right: &Machine,
) -> Result<(), String> {
    reached(sim, left_runner, right_runner, left, right, |state| {
        state.route.is_some()
    })
    .await
}

/// Waits until both sides see a connection for the other that `arrived` accepts.
async fn reached(
    sim: &Sim,
    left_runner: &Arc<Runner>,
    right_runner: &Arc<Runner>,
    left: &Machine,
    right: &Machine,
    arrived: impl Fn(&PeerState) -> bool,
) -> Result<(), String> {
    poll_until(sim, SEAM_BUDGET, || {
        let left_state = left_runner.peer_state(right);
        let right_state = right_runner.peer_state(left);
        let ready =
            left_state.as_ref().is_some_and(&arrived) && right_state.as_ref().is_some_and(&arrived);
        Ok(ready.then_some(()))
    })
    .await
}

/// Runs the accepting ceremony and starts both peer runners.
async fn started(
    scaffold: &Scaffold,
    left_runner: &Arc<Runner>,
    right_runner: &Arc<Runner>,
) -> Result<(), String> {
    ceremony(
        &scaffold.sim,
        left_runner,
        right_runner,
        &scaffold.right,
        accepting,
        accepting,
    )
    .await?;
    left_runner.run_peer(&scaffold.right)?;
    right_runner.run_peer(&scaffold.left)?;
    Ok(())
}

/// The accepting ceremony, both peer runners and a connection over any route.
pub async fn joined(
    scaffold: &Scaffold,
    left_runner: &Arc<Runner>,
    right_runner: &Arc<Runner>,
) -> Result<(), String> {
    started(scaffold, left_runner, right_runner).await?;
    connected(
        &scaffold.sim,
        left_runner,
        right_runner,
        &scaffold.left,
        &scaffold.right,
    )
    .await
}

/// The accepting ceremony, both peer runners and a connection over `route`.
pub async fn joined_over(
    scaffold: &Scaffold,
    left_runner: &Arc<Runner>,
    right_runner: &Arc<Runner>,
    route: Route,
) -> Result<(), String> {
    started(scaffold, left_runner, right_runner).await?;
    reached(
        &scaffold.sim,
        left_runner,
        right_runner,
        &scaffold.left,
        &scaffold.right,
        |state| state.route == Some(route),
    )
    .await
}

/// The standard pair: both machines bound to `LEFT_ASSISTANT` and `RIGHT_ASSISTANT`, then
/// registered at the beacon and joined (the accepting ceremony, both runners and a connection over
/// any route). A case with other bindings or a chosen route builds from `runners` directly.
pub async fn paired(
    scaffold: &Scaffold,
    left: Supplies,
    right: Supplies,
) -> Result<(Arc<Runner>, Arc<Runner>), String> {
    let (left_runner, right_runner) = runners(
        scaffold,
        left,
        right,
        Some(binding(LEFT_ASSISTANT)?),
        Some(binding(RIGHT_ASSISTANT)?),
    )?;
    registered(&scaffold.sim, &left_runner, &right_runner).await?;
    joined(scaffold, &left_runner, &right_runner).await?;
    Ok((left_runner, right_runner))
}

pub struct Scaffold {
    pub sim: Sim,
    pub beacon: TestBeacon,
    pub left: Machine,
    pub right: Machine,
    pub executions: Arc<Executions>,
}

pub fn scaffold() -> Result<Scaffold, String> {
    let sim = Sim::new().map_err(|error| error.to_string())?;
    let beacon = TestBeacon::start(&sim).map_err(|error| error.to_string())?;
    let left = sim.machine().map_err(|error| error.to_string())?;
    let right = sim.machine().map_err(|error| error.to_string())?;
    let executions = Executions::new(sim.clock().runtime());
    Ok(Scaffold {
        sim,
        beacon,
        left,
        right,
        executions,
    })
}

/// `binding` is the machine's own fact, `None` for a machine that hosts no assistant.
pub fn runner(
    sim: &Sim,
    beacon: &TestBeacon,
    machine: &Machine,
    supplies: Supplies,
    binding: Option<Binding>,
    executor: &Arc<Executions>,
) -> Result<Arc<Runner>, String> {
    Runner::start_with(
        sim,
        Some(beacon),
        machine,
        supplies,
        Arc::clone(executor) as Arc<dyn Executor>,
        binding,
    )
}

/// Started, so each registers at the beacon; each binding is that machine's own fact.
pub fn runners(
    scaffold: &Scaffold,
    left: Supplies,
    right: Supplies,
    left_binding: Option<Binding>,
    right_binding: Option<Binding>,
) -> Result<(Arc<Runner>, Arc<Runner>), String> {
    let left_runner = runner(
        &scaffold.sim,
        &scaffold.beacon,
        &scaffold.left,
        left,
        left_binding,
        &scaffold.executions,
    )?;
    let right_runner = runner(
        &scaffold.sim,
        &scaffold.beacon,
        &scaffold.right,
        right,
        right_binding,
        &scaffold.executions,
    )?;
    left_runner.run();
    right_runner.run();
    Ok((left_runner, right_runner))
}
