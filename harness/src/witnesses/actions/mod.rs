//! Action-layer cases: the at-most-once memory, the right, the one connection it shares with
//! messages, and the format on disk.

pub(crate) mod link;
pub(crate) mod memory;
pub(crate) mod rights;

use std::sync::Arc;
use std::time::Duration;

use mahbot_peers::internals::peer::actions::{self, ANSWER_BYTES};
use mahbot_peers::internals::peer::{
    ACTION_ID_BYTES, ActionAnswer, ActionId, Capability, Execution, Floor, Timestamp,
};
use quinn::Connection;

use crate::actions::Executions;
use crate::beacon::TestBeacon;
use crate::sim::{Sim, within};

use super::rights::{label, person};
use super::support::{Ready, offer_frame, pair};

pub(super) const PROMPT: Duration = Duration::from_secs(10);

pub(super) const LONG: Duration = Duration::from_secs(300);

pub(super) const ACTION_MAGIC: &[u8] = b"mahbot-peer-action";

/// The form byte after the magic: a frame's form, not a version.
pub(super) const ACTION_FORM: u8 = 1;

pub(super) fn ran_with(outcome: &ActionAnswer, expected: &[u8]) -> bool {
    matches!(outcome, ActionAnswer::Ran { result } if result == expected)
}

pub(super) async fn ready(
    sim: &Sim,
    beacon: &TestBeacon,
    floor: Arc<dyn Floor>,
) -> Result<Ready, String> {
    let ready = super::support::ready(sim, beacon, false, floor).await?;
    let admin = label("admin")?;
    ready
        .main
        .rights()?
        .grant(
            &pair(&ready.laptop, &admin),
            Capability::WORK,
            person("egor")?,
            None,
        )
        .map_err(|error| error.to_string())?;
    ready
        .laptop
        .rights()?
        .grant(
            &pair(&ready.main, &admin),
            Capability::WORK,
            person("egor")?,
            None,
        )
        .map_err(|error| error.to_string())?;
    Ok(ready)
}

pub(super) fn id(n: u64) -> ActionId {
    let mut bytes = [0u8; ACTION_ID_BYTES];
    bytes[..8].copy_from_slice(&n.to_be_bytes());
    ActionId::from_bytes(bytes)
}

pub(super) async fn request(
    ready: &Ready,
    id: ActionId,
    body: &[u8],
) -> Result<ActionAnswer, String> {
    actions::request(
        &ready.laptop_messages.actions,
        &ready.laptop_managed.connections,
        &ready.laptop_managed.endpoint,
        &ready.main.fingerprint(),
        id,
        body,
    )
    .await
    .map_err(|error| error.to_string())
}

pub(super) async fn offer_bytes(
    connection: &Connection,
    bytes: &[u8],
) -> Result<ActionAnswer, String> {
    actions::decode_answer(&offer_frame(connection, bytes, ANSWER_BYTES).await?)
        .map_err(|error| error.to_string())
}

pub(super) async fn wait_for_executions(
    sim: &Sim,
    executions: &Executions,
    count: usize,
    budget: Duration,
) -> Result<Vec<Execution>, String> {
    within(sim, budget, async {
        loop {
            if executions.count() >= count {
                return Ok::<Vec<Execution>, String>(executions.handed());
            }
            tokio::task::yield_now().await;
        }
    })
    .await?
}

pub(super) const NOW: Timestamp = crate::messages::NOW;
