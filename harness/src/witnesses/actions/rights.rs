//! Action cases about the right: the refusal that names its step, the decline and the body that
//! chooses nothing.

use std::sync::Arc;

use mahbot_peers::internals::peer::{ActionAnswer, Capability, NoFloor, Step};

use crate::clock::block_on;

use super::super::rights::{label, person};
use super::super::support::{StrErr, field, pair, world};
use super::{id, ran_with, ready, request};

pub(crate) fn a_refused_action_names_its_step_and_runs_once_the_right_is_given()
-> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        ready.main_messages.executions.run(b"ok");
        ready.serve_main();
        let pair = pair(&ready.laptop, &label("admin")?);
        let egor = person("egor")?;
        ready
            .main
            .rights()?
            .withdraw(&pair, Capability::WORK, egor.clone())
            .str_err()?;
        let refused = request(&ready, id(1), b"echo").await?;
        let step = match &refused {
            ActionAnswer::Refused { step, .. } => *step,
            other => {
                return Err(format!(
                    "an action under a withdrawn right was answered `{other:?}`, not a refusal"
                ));
            }
        };
        if step != Step::Right {
            return Err(format!(
                "the refusal came from `{step}`, not from the right"
            ));
        }
        let ran = ready.main_messages.executions.count();
        if ran != 0 {
            return Err(format!(
                "a refused action was handed to the machine's code {ran} times, not none"
            ));
        }
        ready
            .main
            .rights()?
            .grant(&pair, Capability::WORK, egor, None)
            .str_err()?;
        let again = request(&ready, id(1), b"echo").await?;
        if !ran_with(&again, b"ok") {
            return Err(format!(
                "the same operation after the grant was answered `{again:?}`, not a run"
            ));
        }
        let ran = ready.main_messages.executions.count();
        if ran != 1 {
            return Err(format!("the operation was run {ran} times, not once"));
        }
        Ok(())
    })
}

pub(crate) fn a_declined_action_is_not_remembered_and_answered_as_not_run() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        ready.main_messages.executions.decline();
        ready.serve_main();
        let declined = request(&ready, id(1), b"echo").await?;
        if declined != ActionAnswer::NotRun {
            return Err(format!(
                "a declined action was answered `{declined:?}`, not not-run"
            ));
        }
        let ran = ready.main_messages.executions.count();
        if ran != 1 {
            return Err(format!(
                "the machine's code was handed the action {ran} times, not once"
            ));
        }
        ready.main_messages.executions.run(b"ok");
        let again = request(&ready, id(1), b"echo").await?;
        if !ran_with(&again, b"ok") {
            return Err(format!(
                "a repeat of a declined action was answered `{again:?}`, not a run"
            ));
        }
        let ran = ready.main_messages.executions.count();
        if ran != 2 {
            return Err(format!(
                "the action was handed over {ran} times, not once declined and once run"
            ));
        }
        Ok(())
    })
}

pub(crate) fn an_action_body_cannot_choose_a_right() -> Result<(), String> {
    block_on(async {
        let (sim, beacon) = world()?;
        let ready = ready(&sim, &beacon, Arc::new(NoFloor)).await?;
        ready.main_messages.executions.run(b"ok");
        ready.serve_main();
        let pair = pair(&ready.laptop, &label("admin")?);
        let before = ready.main.rights()?.rights(&pair).str_err()?;
        let mut body = field(0x02, b"grant");
        body.extend_from_slice(&field(0x03, b"work"));
        body.extend_from_slice(br#"{"act":"grant","capability":"work on me"}"#);
        let outcome = request(&ready, id(1), &body).await?;
        if !ran_with(&outcome, b"ok") {
            return Err(format!(
                "an action whose body looked like a grant was answered `{outcome:?}`, not a run"
            ));
        }
        let handed = ready.main_messages.executions.handed();
        let Some(first) = handed.first() else {
            return Err("the machine's code was handed no action".to_owned());
        };
        if first.body != body {
            return Err(format!(
                "the machine's code was handed {} bytes, not the {} the case sent",
                first.body.len(),
                body.len()
            ));
        }
        let after = ready.main.rights()?.rights(&pair).str_err()?;
        if after != before {
            return Err(format!(
                "the body changed the pair's rights: {} rows became {}",
                before.len(),
                after.len()
            ));
        }
        Ok(())
    })
}
