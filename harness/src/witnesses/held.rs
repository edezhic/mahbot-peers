//! The rights projection: what each side says it grants the other, exchanged on connect and pushed
//! when it changes, held only on the live connection and never authority.
use std::sync::Arc;
use std::time::Duration;

use crate::actions::Executions;
use crate::clock::{MockClock, block_on};
use crate::machine::Machine;
use crate::messages::Collected;
use crate::pairing::{self, LEFT_ASSISTANT, RIGHT_ASSISTANT, binding};
use crate::runner::{Runner, SEAM_BUDGET, Supplies};
use crate::sim::{Sim, within};
use mahbot_peers::peer::{
    Act, ActionAnswer, ActionId, Capability, Catalogue, Deliveries, Executor, HeldRight,
    HeldStatus, Label, Pair, Tool,
};

use super::peer::Shown;
use super::seam::person_name;

const RIGHT_TOOL: &str = "read-file";

struct HeldPair {
    sim: Sim,
    beacon: crate::beacon::TestBeacon,
    left: Machine,
    right: Machine,
    left_runner: Arc<Runner>,
    right_runner: Arc<Runner>,
    executions: Arc<Executions>,
}

impl HeldPair {
    /// The two machines paired, with both machine runners active but no peer runner: a raw peer
    /// can then connect to one side with nothing pushing a projection after the exchange.
    async fn paired(right_tools: Catalogue, left_clock: Option<MockClock>) -> Result<Self, String> {
        let pairing::Scaffold {
            sim,
            beacon,
            left,
            right,
            executions,
        } = pairing::scaffold()?;
        let left = left
            .with_idle_timeout(Duration::from_secs(3600))
            .with_keep_alive(None);
        let right = right
            .with_idle_timeout(Duration::from_secs(3600))
            .with_keep_alive(None);
        let left_supplies = Supplies {
            deliveries: Some(Collected::new() as Arc<dyn Deliveries>),
            ..Supplies::default()
        };
        let right_supplies = Supplies {
            deliveries: Some(Collected::new() as Arc<dyn Deliveries>),
            tools: right_tools,
            ..Supplies::default()
        };
        let executor = Arc::clone(&executions) as Arc<dyn Executor>;
        let left_runner = match &left_clock {
            Some(clock) => Runner::start_on_clock(
                Some(&beacon),
                &left,
                left_supplies,
                Some(executor),
                Some(binding(LEFT_ASSISTANT)?),
                clock,
            )?,
            None => pairing::runner(
                &sim,
                &beacon,
                &left,
                left_supplies,
                Some(binding(LEFT_ASSISTANT)?),
                &executions,
            )?,
        };
        let right_runner = pairing::runner(
            &sim,
            &beacon,
            &right,
            right_supplies,
            Some(binding(RIGHT_ASSISTANT)?),
            &executions,
        )?;
        left_runner.run();
        right_runner.run();
        pairing::registered(&sim, &left_runner, &right_runner).await?;
        pairing::ceremony(
            &sim,
            &left_runner,
            &right_runner,
            &right,
            Shown::accepting(),
            Shown::accepting(),
        )
        .await?;
        Ok(Self {
            sim,
            beacon,
            left,
            right,
            left_runner,
            right_runner,
            executions,
        })
    }

    async fn start(right_tools: Catalogue, left_clock: Option<MockClock>) -> Result<Self, String> {
        let pair = Self::paired(right_tools, left_clock).await?;
        pair.left_runner.run_peer(&pair.right)?;
        pair.right_runner.run_peer(&pair.left)?;
        Ok(pair)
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
            &Label::new(RIGHT_ASSISTANT).map_err(|error| error.to_string())?,
        ))
    }

    fn rows(&self, side: Side) -> Result<Vec<HeldRight>, String> {
        let state = match side {
            Side::Left => self.left_runner.peer_state(&self.right),
            Side::Right => self.right_runner.peer_state(&self.left),
        }
        .ok_or("the machine keeps no runner for the peer")?;
        Ok(state.held_rights)
    }

    async fn wait_held(
        &self,
        side: Side,
        what: &str,
        mut ready: impl FnMut(&[HeldRight]) -> bool,
    ) -> Result<Vec<HeldRight>, String> {
        within(&self.sim, SEAM_BUDGET, async {
            loop {
                let rows = self.rows(side)?;
                if ready(&rows) {
                    return Ok::<_, String>(rows);
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .map_err(|error| format!("{what}: {error}"))?
    }
}

#[derive(Clone, Copy)]
enum Side {
    Left,
    Right,
}

fn entry<'a>(
    rows: &'a [HeldRight],
    assistant: &str,
    capability: Capability,
) -> Option<&'a HeldRight> {
    rows.iter()
        .find(|row| row.assistant.as_str() == assistant && row.capability == capability)
}

fn live(rows: &[HeldRight], assistant: &str, capability: Capability) -> bool {
    entry(rows, assistant, capability)
        .is_some_and(|row| row.status == HeldStatus::Live && row.remaining.is_none())
}

/// One projection's bytes: a sequence and one live entry with its assistant label.
fn projection_bytes(seq: u64, capability: Capability, assistant: &str, remaining: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&seq.to_be_bytes());
    bytes.push(1);
    bytes.push(capability.as_byte());
    bytes.push(1);
    bytes.extend_from_slice(&remaining.to_be_bytes());
    let label = assistant.as_bytes();
    bytes.extend_from_slice(
        &u16::try_from(label.len())
            .expect("a test label fits a u16")
            .to_be_bytes(),
    );
    bytes.extend_from_slice(label);
    bytes
}

fn exchange_frame(projection: &[u8]) -> Vec<u8> {
    let mut frame = vec![mahbot_peers::internals::peer::PROTOCOL_VERSION, 0, 0];
    frame.extend_from_slice(projection);
    frame
}

fn answered_projection(answer: &[u8]) -> Result<&[u8], String> {
    let Some((&version, rest)) = answer.split_first() else {
        return Err("the exchange answer was empty".to_owned());
    };
    if version != mahbot_peers::internals::peer::PROTOCOL_VERSION {
        return Err(format!("the exchange answer spoke version {version}"));
    }
    let Some((length, rest)) = rest.split_first_chunk::<2>() else {
        return Err("the exchange answer carried no fact length".to_owned());
    };
    let fact_len = usize::from(u16::from_be_bytes(*length));
    let Some((_fact, projection)) = rest.split_at_checked(fact_len) else {
        return Err("the exchange answer's fact ran past its end".to_owned());
    };
    Ok(projection)
}

pub(crate) fn the_projection_is_exchanged_on_connect() -> Result<(), String> {
    block_on(async {
        let pair = HeldPair::start(Catalogue::new(Vec::new()), None).await?;
        pair.connected().await?;
        let left = pair
            .wait_held(Side::Left, "left sees right's grant", |rows| {
                live(rows, RIGHT_ASSISTANT, Capability::WRITE)
            })
            .await?;
        let right = pair
            .wait_held(Side::Right, "right sees left's grant", |rows| {
                live(rows, LEFT_ASSISTANT, Capability::WRITE)
            })
            .await?;
        if left.len() != 1 || right.len() != 1 {
            return Err(format!(
                "the exchange carried {} entries to the left and {} to the right, not one default each",
                left.len(),
                right.len()
            ));
        }

        // With no peer runner running there is no push, so both directions can only come from
        // the exchange: the raw peer reads the machine's own frame and offers a projection of its
        // own in the same frame.
        let wire = HeldPair::paired(Catalogue::new(Vec::new()), None).await?;
        let offered = projection_bytes(0, Capability::WORK, RIGHT_ASSISTANT, 0);
        let (endpoint, connection, answer) = within(
            &wire.sim,
            SEAM_BUDGET,
            super::messages::raw_peer_exchange(
                &wire.sim,
                &wire.right,
                wire.left.fingerprint(),
                wire.left.addr(),
                &exchange_frame(&offered),
            ),
        )
        .await??;
        let expected = projection_bytes(0, Capability::WRITE, LEFT_ASSISTANT, 0);
        let carried = answered_projection(&answer)?;
        if carried != expected.as_slice() {
            return Err(format!(
                "the exchange frame carried {} bytes of projection, not the machine's own grant",
                carried.len()
            ));
        }
        let rows = wire
            .wait_held(
                Side::Left,
                "the exchange installs the peer's projection",
                |rows| {
                    rows.len() == 1
                        && entry(rows, RIGHT_ASSISTANT, Capability::WORK).is_some_and(|row| {
                            row.status == HeldStatus::Live && row.remaining.is_none()
                        })
                },
            )
            .await?;
        if rows.len() != 1 {
            return Err(format!(
                "the exchange installed {} entries, not the one the peer offered",
                rows.len()
            ));
        }
        drop(connection);
        endpoint.close(0u32.into(), b"done");
        Ok(())
    })
}

pub(crate) fn a_grant_and_a_withdrawal_are_pushed() -> Result<(), String> {
    block_on(async {
        let pair = HeldPair::start(Catalogue::new(Vec::new()), None).await?;
        pair.connected().await?;
        pair.wait_held(Side::Left, "the default arrives", |rows| {
            live(rows, RIGHT_ASSISTANT, Capability::WRITE)
        })
        .await?;
        let receiving = pair.receiving_pair()?;
        let egor = person_name("egor")?;
        pair.right_runner
            .machine
            .rights()
            .grant(&receiving, Capability::WORK, egor.clone(), None)
            .map_err(|error| error.to_string())?;
        let granted = pair
            .wait_held(Side::Left, "the grant is pushed", |rows| {
                live(rows, RIGHT_ASSISTANT, Capability::WORK)
            })
            .await?;
        if !live(&granted, RIGHT_ASSISTANT, Capability::WRITE) {
            return Err("the pushed grant lost the default write".to_owned());
        }
        pair.right_runner
            .machine
            .rights()
            .withdraw(&receiving, Capability::WORK, egor)
            .map_err(|error| error.to_string())?;
        let withdrawn = pair
            .wait_held(Side::Left, "the withdrawal is pushed", |rows| {
                entry(rows, RIGHT_ASSISTANT, Capability::WORK)
                    .is_some_and(|row| row.status == HeldStatus::Withdrawn)
            })
            .await?;
        if !live(&withdrawn, RIGHT_ASSISTANT, Capability::WRITE) {
            return Err("the pushed withdrawal lost the default write".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn the_remaining_term_is_a_relative_wait() -> Result<(), String> {
    block_on(async {
        let clock = MockClock::new();
        let pair = HeldPair::start(Catalogue::new(Vec::new()), Some(clock.clone())).await?;
        pair.connected().await?;
        // Let the left machine's reader notice the live connection, then put its clock an hour
        // and change ahead of the granting machine's.
        clock.advance(Duration::from_secs(2)).await;
        clock.advance(Duration::from_secs(120)).await;
        let receiving = pair.receiving_pair()?;
        let egor = person_name("egor")?;
        pair.right_runner
            .machine
            .rights()
            .grant(
                &receiving,
                Capability::WORK,
                egor,
                Some(Duration::from_secs(60)),
            )
            .map_err(|error| error.to_string())?;
        let granted = pair
            .wait_held(Side::Left, "the term arrives", |rows| {
                entry(rows, RIGHT_ASSISTANT, Capability::WORK)
                    .is_some_and(|row| row.status == HeldStatus::Live && row.remaining.is_some())
            })
            .await?;
        let first = entry(&granted, RIGHT_ASSISTANT, Capability::WORK)
            .and_then(|row| row.remaining)
            .ok_or("the granted term carried no remaining wait")?;
        if first != Duration::from_secs(60) {
            return Err(format!(
                "a sixty-second term read as {first:?} on a machine whose clock is ahead"
            ));
        }
        clock.advance(Duration::from_secs(20)).await;
        let later = pair.rows(Side::Left)?;
        let second = entry(&later, RIGHT_ASSISTANT, Capability::WORK)
            .and_then(|row| row.remaining)
            .ok_or("the term lost its remaining wait as it counted down")?;
        if second != Duration::from_secs(40) {
            return Err(format!(
                "after twenty seconds the same term read as {second:?}, not forty"
            ));
        }
        clock.advance(Duration::from_secs(45)).await;
        let ended = pair.rows(Side::Left)?;
        let row = entry(&ended, RIGHT_ASSISTANT, Capability::WORK)
            .ok_or("the ended term left the projection")?;
        if row.status != HeldStatus::Ended || row.remaining.is_some() {
            return Err(format!(
                "past its term the right read as {:?} with {:?} remaining",
                row.status, row.remaining
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_reconnect_resynchronises() -> Result<(), String> {
    block_on(async {
        let pair = HeldPair::start(Catalogue::new(Vec::new()), None).await?;
        pair.connected().await?;
        pair.wait_held(Side::Left, "the default arrives", |rows| {
            live(rows, RIGHT_ASSISTANT, Capability::WRITE)
        })
        .await?;
        let receiving = pair.receiving_pair()?;
        let egor = person_name("egor")?;
        pair.right_runner
            .machine
            .rights()
            .grant(&receiving, Capability::WORK, egor.clone(), None)
            .map_err(|error| error.to_string())?;
        pair.wait_held(Side::Left, "the grant is pushed", |rows| {
            live(rows, RIGHT_ASSISTANT, Capability::WORK)
        })
        .await?;
        pair.left_runner.cancel_peer();
        pair.right_runner.cancel_peer();
        within(&pair.sim, SEAM_BUDGET, async {
            loop {
                let left = pair
                    .left_runner
                    .peer_state(&pair.right)
                    .ok_or("the machine keeps no runner for the peer")?;
                if left.route.is_none() && left.held_rights.is_empty() {
                    return Ok::<_, String>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        // A change made while the pair is down reaches the far side only on the next connection.
        pair.right_runner
            .machine
            .rights()
            .withdraw(&receiving, Capability::WORK, egor)
            .map_err(|error| error.to_string())?;
        pair.left_runner.run_peer(&pair.right)?;
        pair.right_runner.run_peer(&pair.left)?;
        pair.connected().await?;
        let left = pair
            .wait_held(Side::Left, "the reconnect resynchronises", |rows| {
                entry(rows, RIGHT_ASSISTANT, Capability::WORK)
                    .is_some_and(|row| row.status == HeldStatus::Withdrawn)
            })
            .await?;
        if !live(&left, RIGHT_ASSISTANT, Capability::WRITE) {
            return Err("the reconnect lost the default write".to_owned());
        }
        let right = pair
            .wait_held(Side::Right, "the other side resynchronises", |rows| {
                live(rows, LEFT_ASSISTANT, Capability::WRITE)
            })
            .await?;
        if right.len() != 1 {
            return Err(format!(
                "the reconnect carried {} entries to the right, not one",
                right.len()
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_restarted_machine_starts_empty() -> Result<(), String> {
    block_on(async {
        let pair = HeldPair::start(Catalogue::new(Vec::new()), None).await?;
        pair.connected().await?;
        pair.wait_held(Side::Left, "the default arrives", |rows| {
            live(rows, RIGHT_ASSISTANT, Capability::WRITE)
        })
        .await?;
        let HeldPair {
            sim,
            beacon,
            left,
            right,
            left_runner,
            right_runner,
            executions,
            ..
        } = pair;
        drop(left_runner);
        drop(right_runner);
        sim.clock().advance(Duration::from_secs(1)).await;
        let restarted = Runner::start_with(
            &sim,
            Some(&beacon),
            &left,
            Supplies {
                deliveries: Some(Collected::new() as Arc<dyn Deliveries>),
                ..Supplies::default()
            },
            Arc::clone(&executions) as Arc<dyn Executor>,
            Some(binding(LEFT_ASSISTANT)?),
        )?;
        let state = restarted
            .peer_state(&right)
            .ok_or("the restarted machine keeps no runner for the peer")?;
        if !state.held_rights.is_empty() {
            return Err(format!(
                "a restarted machine held {} projected rights before any connection",
                state.held_rights.len()
            ));
        }
        if state.live_rights.is_empty() {
            return Err("the restarted machine lost the rights it granted on disk".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn a_stale_projection_refuses_nothing() -> Result<(), String> {
    block_on(async {
        let pair = HeldPair::start(
            Catalogue::new(vec![Tool::new(RIGHT_TOOL, "read a file the person names")]),
            None,
        )
        .await?;
        pair.connected().await?;
        pair.wait_held(Side::Left, "the default arrives", |rows| {
            live(rows, RIGHT_ASSISTANT, Capability::WRITE)
        })
        .await?;
        let receiving = pair.receiving_pair()?;
        let egor = person_name("egor")?;
        pair.right_runner
            .machine
            .rights()
            .grant(&receiving, Capability::WORK, egor.clone(), None)
            .map_err(|error| error.to_string())?;
        pair.wait_held(Side::Left, "the grant is pushed", |rows| {
            live(rows, RIGHT_ASSISTANT, Capability::WORK)
        })
        .await?;
        // Lose the withdrawal's push while the far side keeps its stale live projection.
        pair.sim.link().blocks(pair.right.addr(), pair.left.addr());
        pair.right_runner
            .machine
            .rights()
            .withdraw(&receiving, Capability::WORK, egor)
            .map_err(|error| error.to_string())?;
        for _ in 0..32 {
            tokio::task::yield_now().await;
        }
        let stale = pair.rows(Side::Left)?;
        if !live(&stale, RIGHT_ASSISTANT, Capability::WORK) {
            return Err("the lost push still moved the far side's projection".to_owned());
        }
        let machine = Arc::clone(&pair.left_runner.machine);
        let peer = pair.right.fingerprint();
        let body = b"read it".to_vec();
        let id = ActionId::from_bytes([0x42; 16]);
        let asking =
            tokio::spawn(async move { machine.invoke(&peer, id, RIGHT_TOOL, &body).await });
        pair.sim.clock().advance(Duration::from_secs(1)).await;
        for _ in 0..32 {
            tokio::task::yield_now().await;
        }
        if asking.is_finished() {
            return Err("the stale projection refused the request locally".to_owned());
        }
        let refused = pair
            .right_runner
            .machine
            .audit()
            .entries()
            .map_err(|error| error.to_string())?
            .into_iter()
            .any(|entry| {
                matches!(
                    entry.act,
                    Act::Refused {
                        capability: Capability::WORK,
                        ..
                    }
                )
            });
        if !refused {
            return Err(
                "the granting machine wrote no refusal row for the stale request".to_owned(),
            );
        }
        pair.sim
            .link()
            .unblocks(pair.right.addr(), pair.left.addr());
        let answer = within(&pair.sim, SEAM_BUDGET, asking)
            .await?
            .map_err(|error| error.to_string())?
            .map_err(|error| error.to_string())?;
        if !matches!(answer, ActionAnswer::Refused { .. }) {
            return Err(format!(
                "the granting machine answered the stale request {answer:?}, not refused"
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_term_ending_is_pushed() -> Result<(), String> {
    block_on(async {
        let clock = MockClock::new();
        let pair = HeldPair::start(Catalogue::new(Vec::new()), Some(clock.clone())).await?;
        pair.connected().await?;
        // Let the left machine's reader notice the live connection; after this its clock stays
        // put while the granting machine's clock passes the term.
        clock.advance(Duration::from_secs(2)).await;
        let receiving = pair.receiving_pair()?;
        let egor = person_name("egor")?;
        pair.right_runner
            .machine
            .rights()
            .grant(
                &receiving,
                Capability::WORK,
                egor,
                Some(Duration::from_secs(60)),
            )
            .map_err(|error| error.to_string())?;
        pair.wait_held(Side::Left, "the term arrives", |rows| {
            entry(rows, RIGHT_ASSISTANT, Capability::WORK)
                .is_some_and(|row| row.status == HeldStatus::Live && row.remaining.is_some())
        })
        .await?;
        pair.sim.clock().advance(Duration::from_secs(61)).await;
        pair.wait_held(Side::Left, "the ending is pushed", |rows| {
            entry(rows, RIGHT_ASSISTANT, Capability::WORK)
                .is_some_and(|row| row.status == HeldStatus::Ended && row.remaining.is_none())
        })
        .await?;
        Ok(())
    })
}

pub(crate) fn a_rebind_is_pushed() -> Result<(), String> {
    block_on(async {
        let pair = HeldPair::start(Catalogue::new(Vec::new()), None).await?;
        pair.connected().await?;
        pair.wait_held(Side::Left, "the default arrives", |rows| {
            live(rows, RIGHT_ASSISTANT, Capability::WRITE)
        })
        .await?;
        pair.right_runner
            .machine
            .rights()
            .bind(&pair.left.fingerprint(), binding("new-right-assistant")?)
            .map_err(|error| error.to_string())?;
        let rows = pair
            .wait_held(Side::Left, "the rebind is pushed", |rows| {
                live(rows, "new-right-assistant", Capability::WRITE)
            })
            .await?;
        if entry(&rows, RIGHT_ASSISTANT, Capability::WRITE).is_some() {
            return Err("the rebind left the old assistant's right in the projection".to_owned());
        }
        Ok(())
    })
}
