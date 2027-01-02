//! The rights projection: what each side says it grants the other, exchanged on connect and pushed
//! when it changes, held only on the live connection and never authority.
use std::sync::Arc;
use std::time::Duration;

use crate::actions::Executions;
use crate::clock::{MockClock, block_on};
use crate::connect::TrustSet;
use crate::machine::Machine;
use crate::messages::{Collected, NOW};
use crate::pairing::{self, LEFT_LABEL, RIGHT_LABEL, binding};
use crate::runner::{Runner, SEAM_BUDGET, Supplies};
use crate::sim::{Sim, poll_until, within};
use mahbot_peers::internals::net::Transport;
use mahbot_peers::internals::peer::{
    MAX_DURATION, MAX_EXCHANGE_BYTES, PROTOCOL_VERSION, TRUST_POLL,
};
use mahbot_peers::peer::{
    ActionAnswer, ActionId, Binding, Deliveries, Executor, HeldRight, HeldStatus, Label, Pair,
    PersonName, RightName,
};

use super::peer::Shown;
use super::seam::person_name;
use super::support::StrErr;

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
    async fn paired(left_clock: Option<MockClock>) -> Result<Self, String> {
        Self::paired_with(left_clock, Some(binding(LEFT_LABEL)?)).await
    }

    /// As [`Self::paired`], with the left machine's own binding, or none for a machine that hosts
    /// no label and grants no right of its own.
    async fn paired_with(
        left_clock: Option<MockClock>,
        left_binding: Option<Binding>,
    ) -> Result<Self, String> {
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
            ..Supplies::default()
        };
        let executor = Arc::clone(&executions) as Arc<dyn Executor>;
        let left_runner = match &left_clock {
            Some(clock) => Runner::start_on_clock(
                Some(&beacon),
                &left,
                left_supplies,
                Some(executor),
                left_binding.clone(),
                clock,
            )?,
            None => pairing::runner(
                &sim,
                &beacon,
                &left,
                left_supplies,
                left_binding.clone(),
                &executions,
            )?,
        };
        let right_runner = pairing::runner(
            &sim,
            &beacon,
            &right,
            right_supplies,
            Some(binding(RIGHT_LABEL)?),
            &executions,
        )?;
        left_runner.run();
        right_runner.run();
        pairing::registered(&sim, &left_runner, &right_runner).await?;
        pairing::ceremony(
            &sim,
            &left_runner,
            &right_runner,
            Shown::accepting(),
            Shown::accepting(),
        )
        .await?;
        // The product grants the write right on each side that names a pair; the library grants
        // nothing by itself.
        let egor = person_name("egor")?;
        if let Some(binding) = &left_binding {
            left_runner
                .machine
                .rights()
                .grant(
                    &Pair::new(right.fingerprint(), binding.fact().label()),
                    crate::rights::write(),
                    egor.clone(),
                    None,
                )
                .str_err()?;
        }
        right_runner
            .machine
            .rights()
            .grant(
                &Pair::new(left.fingerprint(), &Label::new(RIGHT_LABEL).str_err()?),
                crate::rights::write(),
                egor,
                None,
            )
            .str_err()?;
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

    async fn start(left_clock: Option<MockClock>) -> Result<Self, String> {
        let pair = Self::paired(left_clock).await?;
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
        self.granting_pair(Side::Right)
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

    /// The pair under which `side` grants rights to the other machine.
    fn granting_pair(&self, side: Side) -> Result<Pair, String> {
        let (peer, label) = match side {
            Side::Left => (self.right.fingerprint(), LEFT_LABEL),
            Side::Right => (self.left.fingerprint(), RIGHT_LABEL),
        };
        Ok(Pair::new(peer, &Label::new(label).str_err()?))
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
        poll_until(&self.sim, SEAM_BUDGET, || {
            let rows = self.rows(side)?;
            Ok(ready(&rows).then_some(rows))
        })
        .await
        .map_err(|error| format!("{what}: {error}"))
    }
}

#[derive(Clone, Copy)]
enum Side {
    Left,
    Right,
}

fn entry<'a>(rows: &'a [HeldRight], label: &str, right: RightName) -> Option<&'a HeldRight> {
    rows.iter()
        .find(|row| row.label.as_str() == label && row.right == right)
}

fn live(rows: &[HeldRight], label: &str, right: RightName) -> bool {
    entry(rows, label, right)
        .is_some_and(|row| row.status == HeldStatus::Live && row.remaining.is_none())
}

/// One projection's bytes: one live entry with its right name and label.
fn projection_bytes(right: RightName, label: &str, remaining: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.push(1);
    let name = right.as_str().as_bytes();
    bytes.extend_from_slice(
        &u16::try_from(name.len())
            .expect("a test right name fits a u16")
            .to_be_bytes(),
    );
    bytes.extend_from_slice(name);
    bytes.push(1);
    bytes.extend_from_slice(&remaining.to_be_bytes());
    let raw = label.as_bytes();
    bytes.extend_from_slice(
        &u16::try_from(raw.len())
            .expect("a test label fits a u16")
            .to_be_bytes(),
    );
    bytes.extend_from_slice(raw);
    bytes
}

fn exchange_frame(projection: &[u8]) -> Vec<u8> {
    let mut frame = vec![PROTOCOL_VERSION, 0, 0];
    frame.extend_from_slice(projection);
    frame
}

fn answered_projection(answer: &[u8]) -> Result<&[u8], String> {
    let Some((&placeholder, rest)) = answer.split_first() else {
        return Err("the exchange answer was empty".to_owned());
    };
    if placeholder != 1 {
        return Err(format!(
            "the exchange answer wrote placeholder {placeholder}, not 1"
        ));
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

#[derive(Debug)]
struct DecodedEntry {
    right: RightName,
    status: HeldStatus,
    remaining: Option<u64>,
    label: String,
}

fn decode_projection(bytes: &[u8]) -> Result<Vec<DecodedEntry>, String> {
    let Some((&count, mut rest)) = bytes.split_first() else {
        return Err("a projection is shorter than its count".to_owned());
    };
    let mut entries = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let Some((length, after)) = rest.split_first_chunk::<2>() else {
            return Err("a projection entry has no right name length".to_owned());
        };
        let length = usize::from(u16::from_be_bytes(*length));
        let Some((name, after)) = after.split_at_checked(length) else {
            return Err("a projection entry's right name runs past its end".to_owned());
        };
        let name = std::str::from_utf8(name)
            .map_err(|_| "a projection entry's right name is not utf-8".to_owned())?;
        let right = RightName::new(name)
            .map_err(|error| format!("a projection entry's right name is invalid: {error}"))?;
        let Some((&status, after)) = after.split_first() else {
            return Err("a projection entry has no status".to_owned());
        };
        let status = match status {
            1 => HeldStatus::Live,
            2 => HeldStatus::Withdrawn,
            3 => HeldStatus::Ended,
            other => return Err(format!("unknown projection status byte {other}")),
        };
        let Some((remaining, after)) = after.split_first_chunk::<8>() else {
            return Err("a projection entry has no remaining wait".to_owned());
        };
        let seconds = u64::from_be_bytes(*remaining);
        let remaining = (status == HeldStatus::Live && seconds != 0).then_some(seconds);
        let Some((length, after)) = after.split_first_chunk::<2>() else {
            return Err("a projection entry has no label length".to_owned());
        };
        let length = usize::from(u16::from_be_bytes(*length));
        let Some((label, after)) = after.split_at_checked(length) else {
            return Err("a projection entry's label runs past its end".to_owned());
        };
        let label = String::from_utf8(label.to_vec())
            .map_err(|_| "a projection entry's label is not utf-8".to_owned())?;
        entries.push(DecodedEntry {
            right,
            status,
            remaining,
            label,
        });
        rest = after;
    }
    if !rest.is_empty() {
        return Err(format!(
            "a projection carries {} trailing bytes",
            rest.len()
        ));
    }
    Ok(entries)
}

fn decoded_entry<'a>(
    entries: &'a [DecodedEntry],
    label: &str,
    right: RightName,
) -> Option<&'a DecodedEntry> {
    entries
        .iter()
        .find(|entry| entry.label == label && entry.right == right)
}

fn decoded_live(entries: &[DecodedEntry], label: &str, right: RightName) -> bool {
    decoded_entry(entries, label, right)
        .is_some_and(|entry| entry.status == HeldStatus::Live && entry.remaining.is_none())
}

/// One push frame around a projection body.
fn push_frame(projection: &[u8]) -> Vec<u8> {
    let mut frame = b"mahbot-peer-rights".to_vec();
    frame.push(1);
    frame.extend_from_slice(
        &u32::try_from(projection.len())
            .expect("a test projection fits a u32")
            .to_be_bytes(),
    );
    frame.extend_from_slice(projection);
    frame
}

/// Send one raw push projection on the connection as the peer.
async fn raw_push(connection: &quinn::Connection, projection: Vec<u8>) -> Result<(), String> {
    let (mut send, _recv) = connection.open_bi().await.str_err()?;
    send.write_all(&push_frame(&projection)).await.str_err()?;
    send.finish().str_err()?;
    Ok(())
}

/// The projection bytes after a push frame's magic, form and four-byte body length.
fn pushed_projection(frame: &[u8]) -> Result<&[u8], String> {
    const MAGIC: &[u8] = b"mahbot-peer-rights";
    let rest = frame
        .strip_prefix(MAGIC)
        .ok_or("the push did not open with the rights magic")?;
    let Some((&form, rest)) = rest.split_first() else {
        return Err("the push had no form byte".to_owned());
    };
    if form != 1 {
        return Err(format!("the push spoke form {form}"));
    }
    let Some((length, rest)) = rest.split_first_chunk::<4>() else {
        return Err("the push had no body length".to_owned());
    };
    let length = usize::try_from(u32::from_be_bytes(*length))
        .map_err(|_| "the push's body length is too wide".to_owned())?;
    if rest.len() != length {
        return Err(format!(
            "the push named {length} body bytes and carried {}",
            rest.len()
        ));
    }
    Ok(rest)
}

pub(crate) fn the_projection_is_exchanged_on_connect() -> Result<(), String> {
    block_on(async {
        let pair = HeldPair::start(None).await?;
        pair.connected().await?;
        let left = pair
            .wait_held(Side::Left, "left sees right's grant", |rows| {
                live(rows, RIGHT_LABEL, crate::rights::write())
            })
            .await?;
        let right = pair
            .wait_held(Side::Right, "right sees left's grant", |rows| {
                live(rows, LEFT_LABEL, crate::rights::write())
            })
            .await?;
        if left.len() != 1 || right.len() != 1 {
            return Err(format!(
                "the exchange carried {} entries to the left and {} to the right, not one write right each",
                left.len(),
                right.len()
            ));
        }

        // With no peer runner running there is no push, so both directions can only come from
        // the exchange: the raw peer reads the machine's own frame and offers a projection of its
        // own in the same frame.
        let wire = HeldPair::paired(None).await?;
        let offered = projection_bytes(crate::rights::work(), RIGHT_LABEL, u64::MAX);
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
        let expected = projection_bytes(crate::rights::write(), LEFT_LABEL, 0);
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
                        && entry(rows, RIGHT_LABEL, crate::rights::work()).is_some_and(|row| {
                            row.status == HeldStatus::Live
                                && row
                                    .remaining
                                    .is_some_and(|remaining| remaining <= MAX_DURATION)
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
        wire.left_runner.run_peer(&wire.right)?;
        raw_push(
            &connection,
            projection_bytes(crate::rights::work(), RIGHT_LABEL, 0),
        )
        .await?;
        wire.wait_held(
            Side::Left,
            "a push replaces the exchange projection",
            |rows| {
                rows.len() == 1
                    && entry(rows, RIGHT_LABEL, crate::rights::work()).is_some_and(|row| {
                        row.status == HeldStatus::Live && row.remaining.is_none()
                    })
            },
        )
        .await?;
        raw_push(
            &connection,
            projection_bytes(crate::rights::write(), RIGHT_LABEL, 0),
        )
        .await?;
        let latest = wire
            .wait_held(
                Side::Left,
                "the latest push replaces the one before",
                |rows| {
                    rows.len() == 1
                        && live(rows, RIGHT_LABEL, crate::rights::write())
                        && entry(rows, RIGHT_LABEL, crate::rights::work()).is_none()
                },
            )
            .await?;
        if latest.len() != 1 {
            return Err(format!(
                "the latest push installed {} entries, not one",
                latest.len()
            ));
        }
        drop(connection);
        endpoint.close(0u32.into(), b"done");
        exchange_snapshot_is_current_after_the_round_trip().await?;
        dialling_exchange_change_is_pushed().await?;
        default_after_exchange_is_pushed().await
    })
}

/// A right granted while the accepting side is reading the peer's frame is carried in its answer.
async fn exchange_snapshot_is_current_after_the_round_trip() -> Result<(), String> {
    let wire = HeldPair::paired(None).await?;
    let offered = projection_bytes(crate::rights::take_files(), RIGHT_LABEL, 0);
    let left_runner = Arc::clone(&wire.left_runner);
    let pair = wire.granting_pair(Side::Left)?;
    let egor = person_name("egor")?;
    let (endpoint, connection, answer) = within(
        &wire.sim,
        SEAM_BUDGET,
        super::messages::raw_peer_exchange_after(
            &wire.sim,
            &wire.right,
            wire.left.fingerprint(),
            wire.left.addr(),
            &exchange_frame(&offered),
            move || async move {
                let machine = &left_runner.machine;
                while mahbot_peers::internals::peer::exchanging(machine.as_ref()) == 0 {
                    tokio::task::yield_now().await;
                }
                machine
                    .rights()
                    .grant(&pair, crate::rights::work(), egor, None)
                    .str_err()?;
                Ok(())
            },
        ),
    )
    .await??;
    let carried = answered_projection(&answer)?;
    let entries = decode_projection(carried)?;
    if !decoded_live(&entries, LEFT_LABEL, crate::rights::work())
        || !decoded_live(&entries, LEFT_LABEL, crate::rights::write())
    {
        return Err(format!(
            "the accepting exchange frame carried {entries:?}, not the right granted while the \
             round-trip was in flight"
        ));
    }
    drop(connection);
    endpoint.close(0u32.into(), b"done");
    Ok(())
}

/// A right granted after the dialling side wrote its exchange frame is pushed once the
/// connection is adopted, because the frame cannot carry it without a wire change.
async fn dialling_exchange_change_is_pushed() -> Result<(), String> {
    let dial = HeldPair::paired(None).await?;
    let policy = Arc::new(TrustSet::default());
    policy.insert(dial.left.fingerprint());
    let server = mahbot_peers::internals::net::server_config(
        &Transport::default(),
        &dial.right.identity,
        policy,
    )
    .str_err()?;
    let socket = dial.sim.link().attach_next();
    let raw_addr = socket.addr();
    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(server),
        socket,
        dial.sim.clock().runtime(),
    )
    .str_err()?;
    let now = NOW.plus(dial.sim.clock().elapsed());
    let records = dial.left.records();
    if records
        .reread(&dial.right.fingerprint())
        .str_err()?
        .is_some_and(|record| !record.addresses().is_empty())
    {
        records
            .forget_address(
                dial.right.addr(),
                now,
                &records.epoch(&dial.right.fingerprint()),
            )
            .str_err()?;
    }
    records
        .record_address(raw_addr, now, &records.epoch(&dial.right.fingerprint()))
        .str_err()?;
    dial.left_runner.run_peer(&dial.right)?;
    let left_runner = Arc::clone(&dial.left_runner);
    let pair = dial.granting_pair(Side::Left)?;
    let egor = person_name("egor")?;
    within(&dial.sim, SEAM_BUDGET, async {
        let incoming = endpoint
            .accept()
            .await
            .ok_or("the raw server accepted no dial")?;
        let connection = incoming.await.str_err()?;
        let (mut send, mut recv) = connection.accept_bi().await.str_err()?;
        let frame = recv.read_to_end(MAX_EXCHANGE_BYTES).await.str_err()?;
        let carried = answered_projection(&frame)?;
        let before = decode_projection(carried)?;
        if decoded_entry(&before, LEFT_LABEL, crate::rights::work()).is_some() {
            return Err(
                "the dialling exchange carried the right granted after it was written".to_owned(),
            );
        }
        left_runner
            .machine
            .rights()
            .grant(&pair, crate::rights::work(), egor, None)
            .str_err()?;
        let mut answer = vec![PROTOCOL_VERSION, 0, 0];
        answer.extend_from_slice(&[0u8; 1]);
        send.write_all(&answer).await.str_err()?;
        send.finish().str_err()?;
        let (mut push_send, mut push_recv) = connection
            .accept_bi()
            .await
            .map_err(|error| format!("the dialling machine pushed nothing: {error}"))?;
        let pushed = push_recv.read_to_end(MAX_EXCHANGE_BYTES).await.str_err()?;
        let _ = push_send.finish();
        let body = pushed_projection(&pushed)?;
        let entries = decode_projection(body)?;
        if !decoded_live(&entries, LEFT_LABEL, crate::rights::work())
            || !decoded_live(&entries, LEFT_LABEL, crate::rights::write())
        {
            return Err(format!(
                "the dialling machine pushed {entries:?}, not the right granted during the exchange"
            ));
        }
        Ok::<(), String>(())
    })
    .await??;
    endpoint.close(0u32.into(), b"done");
    Ok(())
}

/// A machine with no binding gains its right only when the product grants after the peer's claim
/// arrives, after the exchange frame, so the adoption settlement pushes it.
async fn default_after_exchange_is_pushed() -> Result<(), String> {
    let pair = HeldPair::paired_with(None, None).await?;
    let record = pair
        .left
        .records()
        .reread(&pair.right.fingerprint())
        .str_err()?
        .ok_or("the unbound left machine holds no record for the right")?;
    if record.binding().is_some() || !record.rights().is_empty() {
        return Err(
            "the unbound left machine already held a binding or a right before its first \
             connection"
                .to_owned(),
        );
    }
    pair.left_runner.run_peer(&pair.right)?;
    pair.right_runner.run_peer(&pair.left)?;
    pair.connected().await?;
    // The product binds from the claim that arrived with the connection and grants write; the
    // adoption settlement pushes the change made after the exchange frame.
    let claim = poll_until(&pair.sim, SEAM_BUDGET, || {
        Ok(pair
            .left
            .reopen_records()?
            .reread(&pair.right.fingerprint())
            .str_err()?
            .and_then(|record| record.claim()))
    })
    .await?;
    let label = claim.fact().label().clone();
    pair.left_runner
        .machine
        .rights()
        .bind(&pair.right.fingerprint(), Binding::new(label.clone()))
        .str_err()?;
    pair.left_runner
        .machine
        .rights()
        .grant(
            &Pair::new(pair.right.fingerprint(), &label),
            crate::rights::write(),
            person_name("egor")?,
            None,
        )
        .str_err()?;
    let rows = pair
        .wait_held(
            Side::Right,
            "the grant made after the exchange is pushed",
            |rows| live(rows, RIGHT_LABEL, crate::rights::write()),
        )
        .await?;
    if rows.len() != 1 {
        return Err(format!(
            "the right machine held {} entries, not the one write right the product granted after the exchange",
            rows.len()
        ));
    }
    Ok(())
}

pub(crate) fn a_grant_and_a_withdrawal_are_pushed() -> Result<(), String> {
    block_on(async {
        let pair = HeldPair::start(None).await?;
        pair.connected().await?;
        pair.wait_held(Side::Left, "the product's write grant arrives", |rows| {
            live(rows, RIGHT_LABEL, crate::rights::write())
        })
        .await?;
        let receiving = pair.receiving_pair()?;
        let egor = person_name("egor")?;
        pair.grant_receiving(crate::rights::work(), egor.clone(), None)?;
        let granted = pair
            .wait_held(Side::Left, "the grant is pushed", |rows| {
                live(rows, RIGHT_LABEL, crate::rights::work())
            })
            .await?;
        if !live(&granted, RIGHT_LABEL, crate::rights::write()) {
            return Err("the pushed grant lost the write right".to_owned());
        }
        pair.right_runner
            .machine
            .rights()
            .withdraw(&receiving, crate::rights::work(), egor.clone())
            .str_err()?;
        let withdrawn = pair
            .wait_held(Side::Left, "the withdrawal is pushed", |rows| {
                entry(rows, RIGHT_LABEL, crate::rights::work())
                    .is_some_and(|row| row.status == HeldStatus::Withdrawn)
            })
            .await?;
        if !live(&withdrawn, RIGHT_LABEL, crate::rights::write()) {
            return Err("the pushed withdrawal lost the write right".to_owned());
        }
        // Withdrawing trust clears the record's rights, and the push itself must clear the far
        // side's projection while the connection is still live. The wait stays inside the
        // keeper's trust poll, and requires a live route, so a teardown clearing `held_rights`
        // cannot pass for the push.
        let sends = mahbot_peers::internals::peer::projection_sends(&pair.right_runner.machine);
        pair.right_runner
            .machine
            .rights()
            .withdraw_trust(&pair.left.fingerprint(), egor.clone())
            .str_err()?;
        let budget = TRUST_POLL.saturating_sub(Duration::from_secs(1));
        poll_until(&pair.sim, budget, || {
            let state = pair
                .left_runner
                .peer_state(&pair.right)
                .ok_or("the machine keeps no runner for the peer")?;
            Ok((state.held_rights.is_empty() && state.route.is_some()).then_some(()))
        })
        .await
        .map_err(|error| format!("withdrawing trust is pushed: {error}"))?;
        if mahbot_peers::internals::peer::projection_sends(&pair.right_runner.machine) != sends + 1
        {
            return Err("withdrawing trust prepared no projection push".to_owned());
        }
        let repeated = pair
            .right_runner
            .machine
            .rights()
            .withdraw_trust(&pair.left.fingerprint(), egor)
            .str_err()?;
        if repeated != 0
            || mahbot_peers::internals::peer::projection_sends(&pair.right_runner.machine)
                != sends + 1
        {
            return Err("a repeated trust withdrawal pushed a projection".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn the_remaining_term_is_a_relative_wait() -> Result<(), String> {
    block_on(async {
        let clock = MockClock::new();
        let pair = HeldPair::start(Some(clock.clone())).await?;
        pair.connected().await?;
        // Let the left machine's reader notice the live connection, then put its clock an hour
        // and change ahead of the granting machine's.
        clock.advance(Duration::from_secs(2)).await;
        clock.advance(Duration::from_secs(120)).await;
        pair.grant_receiving(
            crate::rights::work(),
            person_name("egor")?,
            Some(Duration::from_secs(60)),
        )?;
        let granted = pair
            .wait_held(Side::Left, "the term arrives", |rows| {
                entry(rows, RIGHT_LABEL, crate::rights::work())
                    .is_some_and(|row| row.status == HeldStatus::Live && row.remaining.is_some())
            })
            .await?;
        let first = entry(&granted, RIGHT_LABEL, crate::rights::work())
            .and_then(|row| row.remaining)
            .ok_or("the granted term carried no remaining wait")?;
        if first != Duration::from_secs(60) {
            return Err(format!(
                "a sixty-second term read as {first:?} on a machine whose clock is ahead"
            ));
        }
        clock.advance(Duration::from_secs(20)).await;
        let later = pair.rows(Side::Left)?;
        let second = entry(&later, RIGHT_LABEL, crate::rights::work())
            .and_then(|row| row.remaining)
            .ok_or("the term lost its remaining wait as it counted down")?;
        if second != Duration::from_secs(40) {
            return Err(format!(
                "after twenty seconds the same term read as {second:?}, not forty"
            ));
        }
        clock.advance(Duration::from_secs(45)).await;
        let ended = pair.rows(Side::Left)?;
        let row = entry(&ended, RIGHT_LABEL, crate::rights::work())
            .ok_or("the ended term left the projection")?;
        if row.status != HeldStatus::Ended || row.remaining.is_some() {
            return Err(format!(
                "past its term the right read as {:?} with {:?} remaining",
                row.status, row.remaining
            ));
        }
        drop(pair);
        countdown_does_not_push_on_an_unrelated_wake().await
    })
}

/// A live term's remaining wait is counted down by the far side; the granting machine's own wake
/// with only that countdown ticked opens no push.
async fn countdown_does_not_push_on_an_unrelated_wake() -> Result<(), String> {
    let left_clock = MockClock::new();
    let pair = HeldPair::paired(Some(left_clock.clone())).await?;
    pair.grant_receiving(
        crate::rights::work(),
        person_name("egor")?,
        Some(Duration::from_secs(120)),
    )?;
    // Only the left peer runner is active: the right machine's accept loop adopts the connection
    // and exchanges its projection, but nothing on the right pushes yet. The left clock is driven
    // because the left machine is the one dialling.
    pair.left_runner.run_peer(&pair.right)?;
    let arrived = within(&pair.sim, SEAM_BUDGET, async {
        loop {
            left_clock.advance(Duration::from_secs(1)).await;
            let rows = pair.rows(Side::Left)?;
            if entry(&rows, RIGHT_LABEL, crate::rights::work())
                .is_some_and(|row| row.status == HeldStatus::Live && row.remaining.is_some())
            {
                return Ok::<_, String>(rows);
            }
            tokio::task::yield_now().await;
        }
    })
    .await??;
    let baseline = entry(&arrived, RIGHT_LABEL, crate::rights::work())
        .and_then(|row| row.remaining)
        .ok_or("the term carried no remaining wait")?;
    // The granting machine's clock moves twenty seconds into the term while the left clock stays
    // put: a push would visibly reset the left's remaining wait. The right runner is polled once
    // so its push loop makes that attempt before this side is read.
    pair.sim.clock().advance(Duration::from_secs(20)).await;
    let sends = mahbot_peers::internals::peer::projection_sends(&pair.right_runner.machine);
    pair.right_runner.run_peer_polled(&pair.left).await?;
    if mahbot_peers::internals::peer::projection_sends(&pair.right_runner.machine) != sends {
        return Err("a countdown-only wake prepared a projection push".to_owned());
    }
    let rows = pair.rows(Side::Left)?;
    let row = entry(&rows, RIGHT_LABEL, crate::rights::work())
        .ok_or("the live term left the projection")?;
    if row.status != HeldStatus::Live || row.remaining != Some(baseline) {
        return Err(format!(
            "a countdown-only wake pushed the term as {:?} with {:?} remaining, not the \
             {baseline:?} the far side counts down itself",
            row.status, row.remaining
        ));
    }
    Ok(())
}

pub(crate) fn a_reconnect_resynchronises() -> Result<(), String> {
    block_on(async {
        let pair = HeldPair::start(None).await?;
        pair.connected().await?;
        pair.wait_held(Side::Left, "the product's write grant arrives", |rows| {
            live(rows, RIGHT_LABEL, crate::rights::write())
        })
        .await?;
        let receiving = pair.receiving_pair()?;
        let egor = person_name("egor")?;
        pair.grant_receiving(crate::rights::work(), egor.clone(), None)?;
        pair.wait_held(Side::Left, "the grant is pushed", |rows| {
            live(rows, RIGHT_LABEL, crate::rights::work())
        })
        .await?;
        pair.left_runner.cancel_peer();
        pair.right_runner.cancel_peer();
        poll_until(&pair.sim, SEAM_BUDGET, || {
            let left = pair
                .left_runner
                .peer_state(&pair.right)
                .ok_or("the machine keeps no runner for the peer")?;
            Ok((left.route.is_none() && left.held_rights.is_empty()).then_some(()))
        })
        .await?;
        // A change made while the pair is down reaches the far side only on the next connection.
        pair.right_runner
            .machine
            .rights()
            .withdraw(&receiving, crate::rights::work(), egor)
            .str_err()?;
        pair.left_runner.run_peer(&pair.right)?;
        pair.right_runner.run_peer(&pair.left)?;
        pair.connected().await?;
        let left = pair
            .wait_held(Side::Left, "the reconnect resynchronises", |rows| {
                entry(rows, RIGHT_LABEL, crate::rights::work())
                    .is_some_and(|row| row.status == HeldStatus::Withdrawn)
            })
            .await?;
        if !live(&left, RIGHT_LABEL, crate::rights::write()) {
            return Err("the reconnect lost the write right".to_owned());
        }
        let right = pair
            .wait_held(Side::Right, "the other side resynchronises", |rows| {
                live(rows, LEFT_LABEL, crate::rights::write())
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
        let pair = HeldPair::start(None).await?;
        pair.connected().await?;
        pair.wait_held(Side::Left, "the product's write grant arrives", |rows| {
            live(rows, RIGHT_LABEL, crate::rights::write())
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
            Some(binding(LEFT_LABEL)?),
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
        let pair = HeldPair::start(None).await?;
        pair.connected().await?;
        pair.wait_held(Side::Left, "the product's write grant arrives", |rows| {
            live(rows, RIGHT_LABEL, crate::rights::write())
        })
        .await?;
        let receiving = pair.receiving_pair()?;
        let egor = person_name("egor")?;
        pair.grant_receiving(crate::rights::work(), egor.clone(), None)?;
        pair.wait_held(Side::Left, "the grant is pushed", |rows| {
            live(rows, RIGHT_LABEL, crate::rights::work())
        })
        .await?;
        // Lose the withdrawal's push while the far side keeps its stale live projection.
        pair.sim.link().blocks(pair.right.addr(), pair.left.addr());
        pair.right_runner
            .machine
            .rights()
            .withdraw(&receiving, crate::rights::work(), egor)
            .str_err()?;
        for _ in 0..32 {
            tokio::task::yield_now().await;
        }
        let stale = pair.rows(Side::Left)?;
        if !live(&stale, RIGHT_LABEL, crate::rights::work()) {
            return Err("the lost push still moved the far side's projection".to_owned());
        }
        let machine = Arc::clone(&pair.left_runner.machine);
        let peer = pair.right.fingerprint();
        let body = b"read it".to_vec();
        let id = ActionId::from_bytes([0x42; 16]);
        let asking = tokio::spawn(async move { machine.request(&peer, id, &body).await });
        pair.sim.clock().advance(Duration::from_secs(1)).await;
        for _ in 0..32 {
            tokio::task::yield_now().await;
        }
        if asking.is_finished() {
            return Err("the stale projection refused the request locally".to_owned());
        }
        pair.sim
            .link()
            .unblocks(pair.right.addr(), pair.left.addr());
        let answer = within(&pair.sim, SEAM_BUDGET, asking)
            .await?
            .str_err()?
            .str_err()?;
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
        let pair = HeldPair::start(Some(clock.clone())).await?;
        pair.connected().await?;
        // Let the left machine's reader notice the live connection; after this its clock stays
        // put while the granting machine's clock passes the term.
        clock.advance(Duration::from_secs(2)).await;
        let egor = person_name("egor")?;
        pair.grant_receiving(
            crate::rights::work(),
            egor.clone(),
            Some(Duration::from_secs(60)),
        )?;
        pair.wait_held(Side::Left, "the term arrives", |rows| {
            entry(rows, RIGHT_LABEL, crate::rights::work())
                .is_some_and(|row| row.status == HeldStatus::Live && row.remaining.is_some())
        })
        .await?;
        pair.grant_receiving(
            crate::rights::work(),
            egor.clone(),
            Some(Duration::from_secs(120)),
        )?;
        pair.wait_held(Side::Left, "the renewed term is pushed", |rows| {
            entry(rows, RIGHT_LABEL, crate::rights::work()).is_some_and(|row| {
                row.status == HeldStatus::Live && row.remaining == Some(Duration::from_secs(120))
            })
        })
        .await?;
        pair.grant_receiving(crate::rights::work(), egor, Some(Duration::from_secs(30)))?;
        pair.wait_held(Side::Left, "the shortened term is pushed", |rows| {
            entry(rows, RIGHT_LABEL, crate::rights::work()).is_some_and(|row| {
                row.status == HeldStatus::Live && row.remaining == Some(Duration::from_secs(30))
            })
        })
        .await?;
        pair.sim.clock().advance(Duration::from_secs(31)).await;
        pair.wait_held(Side::Left, "the ending is pushed", |rows| {
            entry(rows, RIGHT_LABEL, crate::rights::work())
                .is_some_and(|row| row.status == HeldStatus::Ended && row.remaining.is_none())
        })
        .await?;
        Ok(())
    })
}

pub(crate) fn a_rebind_is_pushed() -> Result<(), String> {
    block_on(async {
        let pair = HeldPair::start(None).await?;
        pair.connected().await?;
        pair.wait_held(Side::Left, "the product's write grant arrives", |rows| {
            live(rows, RIGHT_LABEL, crate::rights::write())
        })
        .await?;
        pair.right_runner
            .machine
            .rights()
            .bind(&pair.left.fingerprint(), binding("new-right-label")?)
            .str_err()?;
        pair.right_runner
            .machine
            .rights()
            .grant(
                &Pair::new(
                    pair.left.fingerprint(),
                    &Label::new("new-right-label").str_err()?,
                ),
                crate::rights::write(),
                person_name("egor")?,
                None,
            )
            .str_err()?;
        let rows = pair
            .wait_held(Side::Left, "the rebind is pushed", |rows| {
                live(rows, "new-right-label", crate::rights::write())
            })
            .await?;
        if entry(&rows, RIGHT_LABEL, crate::rights::write()).is_some() {
            return Err("the rebind left the old label's right in the projection".to_owned());
        }
        Ok(())
    })
}
