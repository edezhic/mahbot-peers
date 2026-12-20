//! Action-layer cases: the at-most-once memory, the right, the one connection it shares with
//! messages, and the format on disk.

pub(crate) mod link;
pub(crate) mod memory;
pub(crate) mod rights;

use std::sync::Arc;
use std::time::Duration;

use mahbot_peers::internals::peer::actions::{self, ANSWER_BYTES};
use mahbot_peers::internals::peer::{
    ACTION_ID_BYTES, ActionAnswer, ActionId, Capability, Catalogue, Execution, Floor, Timestamp,
};
use quinn::Connection;

use crate::actions::Executions;
use crate::beacon::TestBeacon;
use crate::sim::{Sim, within};

use super::rights::{label, person};
use super::support::{Ready, offer_frame, pair};

pub(super) const PROMPT: Duration = Duration::from_secs(10);

pub(super) const LONG: Duration = Duration::from_secs(300);

/// How long a run of nearly an hour moves the clock per step: keep-alives fire at this interval,
/// and the virtual hours cost hundreds of steps rather than hundreds of thousands.
pub(super) const RUN_STEP: Duration = Duration::from_secs(10);

/// The action wire's field: `[tag][len u32 big-endian][body]`, unlike the shared durable TLV.
pub(super) fn action_field(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(
        &u32::try_from(body.len())
            .expect("a field this case writes fits a u32")
            .to_be_bytes(),
    );
    out.extend_from_slice(body);
    out
}

/// A whole action request frame: its magic, form, body length and fields.
pub(super) fn action_frame(fields: &[Vec<u8>]) -> Vec<u8> {
    let body: usize = fields.iter().map(Vec::len).sum();
    let mut out = ACTION_MAGIC.to_vec();
    out.push(ACTION_FORM);
    out.extend_from_slice(
        &u32::try_from(body)
            .expect("a frame this case writes fits a u32")
            .to_be_bytes(),
    );
    for field in fields {
        out.extend_from_slice(field);
    }
    out
}

pub(super) const ACTION_MAGIC: &[u8] = b"mahbot-peer-action";

/// The form byte after the magic: a frame's form, not a version.
pub(super) const ACTION_FORM: u8 = 1;

pub(super) fn ran_with(outcome: &ActionAnswer, expected: &[u8]) -> bool {
    matches!(outcome, ActionAnswer::Ran { result } if result == expected)
}

fn grant_work(ready: &Ready) -> Result<(), String> {
    let admin = label("admin")?;
    for (machine, peer) in [(&ready.main, &ready.laptop), (&ready.laptop, &ready.main)] {
        machine
            .rights()?
            .grant(&pair(peer, &admin), Capability::WORK, person("egor")?, None)
            .map_err(|error| error.to_string())?;
    }
    Ok(())
}

pub(super) async fn ready(
    sim: &Sim,
    beacon: &TestBeacon,
    floor: Arc<dyn Floor>,
) -> Result<Ready, String> {
    let ready = super::support::ready(sim, beacon, false, floor).await?;
    grant_work(&ready)?;
    Ok(ready)
}

/// As [`ready`], with direct addresses blocked so the pair comes up through the beacon tunnel.
pub(super) async fn ready_tunnelled(
    sim: &Sim,
    beacon: &TestBeacon,
    floor: Arc<dyn Floor>,
) -> Result<Ready, String> {
    let ready = super::support::ready_tunnelled(sim, beacon, floor).await?;
    grant_work(&ready)?;
    Ok(ready)
}

/// As [`ready`], with the main machine's declared tools.
pub(super) async fn ready_with_tools(
    sim: &Sim,
    beacon: &TestBeacon,
    floor: Arc<dyn Floor>,
    catalogue: Catalogue,
) -> Result<Ready, String> {
    let ready = super::support::ready_with_catalogue(sim, beacon, floor, catalogue).await?;
    grant_work(&ready)?;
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

pub(super) async fn invoke(
    ready: &Ready,
    id: ActionId,
    name: &str,
    body: &[u8],
) -> Result<ActionAnswer, String> {
    actions::invoke(
        &ready.laptop_messages.actions,
        &ready.laptop_managed.connections,
        &ready.laptop_managed.endpoint,
        &ready.main.fingerprint(),
        id,
        name,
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
