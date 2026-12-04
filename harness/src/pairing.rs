//! Two machines on one simulation, registered with one beacon, with a runner each and the
//! ceremony between them: the scaffolding every pair-based case starts from.
//!
//! Both rigs that build a pair — the screen rig's [`Duo`](crate::screen::Duo) and the seam's own
//! pair — build the same simulation, beacon, two machines, one executor and two runners, and then
//! take the same four steps: name each machine's binding, wait for both registrations, run the
//! ceremony and wait for both links. They are written once here, so a change to what a pair needs
//! cannot land in one rig and not the other.

use std::sync::Arc;

use mahbot_peers::peer::{
    Account, Binding, Executor, Instance, Label, Link, Opening, Outcome, Person, Registration,
};

use crate::actions::Executions;
use crate::beacon::TestBeacon;
use crate::machine::Machine;
use crate::messages::NOW;
use crate::runner::{Runner, SEAM_BUDGET, Supplies};
use crate::sim::{Sim, within};

/// The assistant the left machine of a pair declares.
pub const LEFT_ASSISTANT: &str = "left-assistant";

/// The assistant the right machine of a pair declares.
pub const RIGHT_ASSISTANT: &str = "right-assistant";

/// The machine's own connection-level fact: the account, instance and assistant a product names.
///
/// # Errors
///
/// The seam's refusal, as text: an account, an instance or an assistant name the product could
/// not have declared.
pub fn binding(assistant: &str) -> Result<Binding, String> {
    Ok(Binding::new(
        Account::new("harness-account").map_err(|error| error.to_string())?,
        Instance::new("harness-instance").map_err(|error| error.to_string())?,
        Label::new(assistant).map_err(|error| error.to_string())?,
        NOW,
    ))
}

/// Wait until both machines' registrations are live.
///
/// # Errors
///
/// The refusal, as text: a machine that never registered within [`SEAM_BUDGET`] of virtual time.
pub async fn registered(sim: &Sim, left: &Arc<Runner>, right: &Arc<Runner>) -> Result<(), String> {
    within(sim, SEAM_BUDGET, async {
        loop {
            if left.state().registration == Some(Registration::Registered)
                && right.state().registration == Some(Registration::Registered)
            {
                return Ok::<(), String>(());
            }
            tokio::task::yield_now().await;
        }
    })
    .await?
}

/// Run the ceremony between the two machines and require both to accept it.
///
/// The left machine initiates and names `right`, the one fact the ceremony takes from outside.
/// `left_person` and `right_person` are the comparison each side's person makes.
///
/// # Errors
///
/// The seam's refusal, as text: a ceremony that did not pair both sides, or a side that never
/// answered within [`SEAM_BUDGET`] of virtual time.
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

/// Wait until both sides call the pair's link up.
///
/// `left` and `right` are the handles the runners were built over, and each side is asked for the
/// other.
///
/// # Errors
///
/// The refusal, as text: a link that never came up within [`SEAM_BUDGET`] of virtual time.
pub async fn connected(
    sim: &Sim,
    left_runner: &Arc<Runner>,
    right_runner: &Arc<Runner>,
    left: &Machine,
    right: &Machine,
) -> Result<(), String> {
    within(sim, SEAM_BUDGET, async {
        loop {
            let left_state = left_runner.peer_state(right);
            let right_state = right_runner.peer_state(left);
            if left_state.is_some_and(|state| state.link == Link::Up)
                && right_state.is_some_and(|state| state.link == Link::Up)
            {
                return Ok::<(), String>(());
            }
            tokio::task::yield_now().await;
        }
    })
    .await?
}

/// The simulation, the one beacon, the two machines and the executor both pair-based rigs start
/// from.
pub struct Scaffold {
    pub sim: Sim,
    pub beacon: TestBeacon,
    pub left: Machine,
    pub right: Machine,
    pub executions: Arc<Executions>,
}

/// Build the scaffold: a simulation, a beacon on it, two machines with disjoint roots, and one
/// executor over the simulation's runtime.
///
/// # Errors
///
/// The rig's own refusal, as text: a simulation or a machine that could not be built, or a
/// beacon that did not start.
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

/// One machine's runner over `supplies`, with the rig's executor filled in: `binding` is the
/// machine's own fact, `None` for a machine that hosts no assistant.
///
/// # Errors
///
/// The seam's refusal, as text.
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
        Arc::clone(executor) as Arc<dyn Executor + Send + Sync>,
        binding,
    )
}

/// The two runners of a scaffold's pair, started, so each registers at the beacon: `left_binding`
/// and `right_binding` are each machine's own fact, `None` for a machine that hosts no assistant.
///
/// # Errors
///
/// The seam's refusal, as text.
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
