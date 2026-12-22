//! Message-layer cases: the queue, its format, the offer, the receiver's answers and the rights
//! around them.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use mahbot_peers::identity::Fingerprint;
use mahbot_peers::internals::peer::MAX_MESSAGES_BYTES;
use mahbot_peers::internals::peer::messages;
use mahbot_peers::internals::peer::refusal_step;
use mahbot_peers::internals::peer::{
    Act, Answer, Capability, Decision, DropReason, Dropped, Envelope, Floor, Gap, MAX_BODY_BYTES,
    MAX_EXCHANGE_BYTES, MAX_OFFERS_PER_WINDOW, MAX_QUEUE, MAX_RECEIPTS, MESSAGE_RETENTION,
    MESSAGE_WINDOW, Message, MessageError, MessageMalformed, NoFloor, Pair, Question, QueueState,
    RECOVERY_DIALS, Refusal, Speaker, TAKEN_RETENTION, Timestamp,
};
use quinn::Connection;

use crate::beacon::TestBeacon;
use crate::clock::block_on;
use crate::connect::TrustSet;
use crate::machine::Machine;
use crate::messages::{Messaging, NOW, wait_for, wait_for_state};
use crate::sim::{Sim, within};

use super::connection::Managed;
use super::rights::{label, paired_machines, person};
use super::support::{
    Ready, binding, field, holds_bytes, io_error, main_binding, offer_frame, pair, ready,
    single_ending, spawn_keeper, wait_live,
};

async fn offer_raw(connection: &Connection, message: &Message) -> Result<Answer, String> {
    let bytes = message.encode().map_err(|error| error.to_string())?;
    offer_bytes(connection, &bytes).await
}

async fn offer_bytes(connection: &Connection, bytes: &[u8]) -> Result<Answer, String> {
    messages::decode_answer(&offer_frame(connection, bytes, ANSWER_BYTES).await?)
        .map_err(|error| error.to_string())
}

/// Comfortably more than the longest answer this build writes, so a longer answer does not turn
/// the rig's read into a failure of its own.
const ANSWER_BYTES: usize = 256;

const OFFER_BYTES: usize = MAX_BODY_BYTES + 256;

/// A round is `MESSAGE_POLL` and the service's own sweep is `SWEEP_EVERY`, so a few seconds
/// cannot be the sweep.
const PROMPT: Duration = Duration::from_secs(5);

const LONG: Duration = Duration::from_secs(120);

const MESSAGE_MAGIC: &[u8] = b"mahbot-peer-message";

const QUEUE_MAGIC: &[u8] = b"mahbot-peer-messages";

const ANSWER_MAGIC: &[u8] = b"mahbot-peer-answer";

fn queue_head(next: u64, last: u64) -> Vec<u8> {
    let mut bytes = QUEUE_MAGIC.to_vec();
    bytes.push(2);
    bytes.extend_from_slice(&field(0x01, &next.to_be_bytes()));
    bytes.extend_from_slice(&field(0x02, &last.to_be_bytes()));
    bytes
}

fn rewrite(
    frame: &[u8],
    head: usize,
    tag: u8,
    with: impl Fn(&[u8]) -> Vec<u8>,
) -> Result<Vec<u8>, String> {
    let mut out = frame
        .get(..head)
        .ok_or("a frame is shorter than its magic and form")?
        .to_vec();
    let mut rest = &frame[head..];
    let mut replaced = false;
    while !rest.is_empty() {
        let (&each, after_tag) = rest.split_first().ok_or("a field has no tag")?;
        let (length, after_length) = after_tag
            .split_first_chunk::<2>()
            .ok_or("a field has no length")?;
        let length = usize::from(u16::from_be_bytes(*length));
        let (body, after_body) = after_length
            .split_at_checked(length)
            .ok_or("a field runs past the end")?;
        if each == tag && !replaced {
            replaced = true;
            out.extend_from_slice(&field(each, &with(body)));
        } else {
            out.push(each);
            out.extend_from_slice(
                &u16::try_from(length)
                    .expect("a field read from a frame is short")
                    .to_be_bytes(),
            );
            out.extend_from_slice(body);
        }
        rest = after_body;
    }
    if !replaced {
        return Err(format!("the frame has no {tag:#04x} field to rewrite"));
    }
    Ok(out)
}

fn pair_up(left: &Machine, right: &Machine) -> Result<(), String> {
    for (machine, peer) in [(left, right), (right, left)] {
        let store = machine.records();
        store
            .record_pairing(peer.identity.public_key(), NOW)
            .map_err(|error| error.to_string())?;
        store
            .record_address(&peer.fingerprint(), peer.addr(), NOW)
            .map_err(|error| error.to_string())?;
    }
    Ok(())
}

pub(crate) fn a_message_is_queued_and_stored_as_written() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let messaging = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        let body = "first line\ncaf\u{e9}\tand a tab\n".as_bytes().to_vec();
        let first = messages::send(&messaging.messages, &main.fingerprint(), &body)
            .map_err(|error| error.to_string())?;
        let second = messages::send(&messaging.messages, &main.fingerprint(), &body)
            .map_err(|error| error.to_string())?;
        if first.count() != 1 || second.count() != 2 {
            return Err(format!(
                "the two messages were counted {} and {}, not one and two",
                first.count(),
                second.count()
            ));
        }
        if first.id() == second.id() {
            return Err(format!("both messages are named {}", first.id()));
        }
        if first.composed_at() != NOW || second.composed_at() != NOW {
            return Err("a message was not recorded at the moment it was composed".to_owned());
        }
        let pending = messaging
            .messages
            .pending(&main.fingerprint())
            .map_err(|error| error.to_string())?;
        if pending != vec![first, second] {
            return Err(format!(
                "the queue holds {pending:?}, not the two envelopes in order"
            ));
        }
        let stored = laptop
            .storage()
            .read_message(&main.fingerprint())
            .map_err(io_error)?;
        if !holds_bytes(&stored, &body) {
            return Err(
                "the queue file does not hold the body byte for byte: it was escaped or rendered"
                    .to_owned(),
            );
        }
        if holds_bytes(&stored, b"\\n") {
            return Err("the queue file stores the newline escaped".to_owned());
        }
        let state = messaging
            .messages
            .state(&main.fingerprint())
            .map_err(|error| error.to_string())?;
        if state == QueueState::Empty {
            return Err("a machine with two queued messages reports an empty queue".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn a_body_longer_than_the_cap_is_refused() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let messaging = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        let at_cap = vec![b'a'; MAX_BODY_BYTES];
        let envelope =
            messages::send(&messaging.messages, &main.fingerprint(), &at_cap).map_err(|error| {
                format!("a body of exactly {MAX_BODY_BYTES} bytes was refused: {error}")
            })?;
        let before = laptop
            .storage()
            .read_message(&main.fingerprint())
            .map_err(io_error)?;
        let over = vec![b'b'; MAX_BODY_BYTES + 1];
        match messages::send(&messaging.messages, &main.fingerprint(), &over) {
            Err(MessageError::Body { bytes, limit })
                if bytes == MAX_BODY_BYTES + 1 && limit == MAX_BODY_BYTES => {}
            Err(error) => {
                return Err(format!(
                    "a body of {} bytes was refused with `{error}`, not as over the \
                     {MAX_BODY_BYTES}-byte cap",
                    over.len()
                ));
            }
            Ok(queued) => {
                return Err(format!(
                    "a body of {} bytes was queued as count {}",
                    over.len(),
                    queued.count()
                ));
            }
        }
        let pending = messaging
            .messages
            .pending(&main.fingerprint())
            .map_err(|error| error.to_string())?;
        if pending != vec![envelope] {
            return Err(format!(
                "the queue holds {pending:?} after a refusal, not the one message at the cap"
            ));
        }
        let after = laptop
            .storage()
            .read_message(&main.fingerprint())
            .map_err(io_error)?;
        if after != before {
            return Err("a refused body changed the queue file".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn a_full_queue_is_refused() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let messaging = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        let mut planted = queue_head(MAX_QUEUE as u64 + 1, 0);
        let body = vec![b'x'; MAX_BODY_BYTES];
        for index in 0..MAX_QUEUE {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(index as u64).to_be_bytes());
            planted.extend_from_slice(&queued_field(&id, index as u64 + 1, NOW, &body));
        }
        if u64::try_from(planted.len()).unwrap_or(u64::MAX) > MAX_MESSAGES_BYTES {
            return Err(format!(
                "a full queue of largest bodies is {} bytes, past the {MAX_MESSAGES_BYTES} cap",
                planted.len()
            ));
        }
        laptop
            .storage()
            .write_message(&main.fingerprint(), &planted)
            .map_err(io_error)?;
        match messages::send(&messaging.messages, &main.fingerprint(), b"one too many") {
            Err(MessageError::Full { limit, .. }) if limit == MAX_QUEUE => {}
            Err(error) => {
                return Err(format!(
                    "a full queue refused with `{error}`, not `full` at {MAX_QUEUE}"
                ));
            }
            Ok(envelope) => {
                return Err(format!(
                    "a full queue accepted count {} as well",
                    envelope.count()
                ));
            }
        }
        let pending = messaging
            .messages
            .pending(&main.fingerprint())
            .map_err(|error| error.to_string())?;
        if pending.len() != MAX_QUEUE {
            return Err(format!(
                "the queue holds {} messages after a refusal, not {MAX_QUEUE}",
                pending.len()
            ));
        }
        if pending.first().map(Envelope::count) != Some(1)
            || pending.last().map(Envelope::count) != Some(MAX_QUEUE as u64)
        {
            return Err("the refusal changed which messages the queue holds".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn the_queue_survives_the_senders_restart() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, mut laptop) = paired_machines(&sim)?;
        let bodies: [&[u8]; 2] = [b"the first thing said", b"the second thing said"];
        {
            let before = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
            for body in bodies {
                messages::send(&before.messages, &main.fingerprint(), body)
                    .map_err(|error| error.to_string())?;
            }
        }
        let _moved = laptop.restart().await?;
        laptop.reopen_records()?;
        let after = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        let pending = after
            .messages
            .pending(&main.fingerprint())
            .map_err(|error| error.to_string())?;
        if pending.len() != 2 {
            return Err(format!(
                "the reopened queue holds {} messages, not two",
                pending.len()
            ));
        }
        if pending[0].count() != 1 || pending[1].count() != 2 {
            return Err("the reopened queue lost the order of the two messages".to_owned());
        }
        if pending[0].composed_at() != NOW || pending[1].composed_at() != NOW {
            return Err("the reopened queue lost the moment a message was composed".to_owned());
        }
        let stored = laptop
            .storage()
            .read_message(&main.fingerprint())
            .map_err(io_error)?;
        for body in bodies {
            if !holds_bytes(&stored, body) {
                return Err("a reopened queue lost a body".to_owned());
            }
        }
        Ok(())
    })
}

/// The cap is the module's own `MAX_MESSAGES_BYTES`, and the planted file stops just under it.
pub(crate) fn a_queue_that_cannot_grow_is_refused() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let messaging = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        const CAP: usize = MAX_MESSAGES_BYTES as usize;
        const ROOM: usize = CAP - 32;
        let mut planted = queue_head(1, 0);
        let mut index = 0u64;
        while planted.len() + 33 <= ROOM {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&index.to_be_bytes());
            planted.extend_from_slice(&entry_field(0x04, &id, NOW, &[]));
            index += 1;
        }
        if planted.len() + 66 <= CAP {
            return Err(format!(
                "the planted queue is {} bytes, which leaves room for one more message",
                planted.len()
            ));
        }
        laptop
            .storage()
            .write_message(&main.fingerprint(), &planted)
            .map_err(io_error)?;
        match messages::send(&messaging.messages, &main.fingerprint(), b"one more") {
            Err(MessageError::TooLarge { .. }) => {}
            Err(error) => {
                return Err(format!(
                    "a queue that cannot grow refused with `{error}`, not `too large`"
                ));
            }
            Ok(envelope) => {
                return Err(format!(
                    "a queue that cannot grow accepted count {} as well",
                    envelope.count()
                ));
            }
        }
        let stored = laptop
            .storage()
            .read_message(&main.fingerprint())
            .map_err(io_error)?;
        if stored != planted {
            return Err(format!(
                "the refused message rewrote the queue: {} bytes, not the {} planted",
                stored.len(),
                planted.len()
            ));
        }
        Ok(())
    })
}

pub(crate) fn an_untaken_message_is_dropped_after_retention_and_recorded() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let messaging = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        let envelope = messages::send(
            &messaging.messages,
            &main.fingerprint(),
            b"nobody was there to take this",
        )
        .map_err(|error| error.to_string())?;
        let state = messaging
            .messages
            .state(&main.fingerprint())
            .map_err(|error| error.to_string())?;
        if state != QueueState::WaitingForPair {
            return Err(format!(
                "a pair with no binding and no claim reports `{state:?}`, not `WaitingForPair`"
            ));
        }
        let at = NOW.plus(MESSAGE_RETENTION);
        if messaging
            .messages
            .sweep()
            .map_err(|error| error.to_string())?
            .expired
            != 0
        {
            return Err("a message was expired before its retention".to_owned());
        }
        messaging.moment.shift(MESSAGE_RETENTION);
        let sweep = messaging
            .messages
            .sweep()
            .map_err(|error| error.to_string())?;
        if sweep.expired != 1 || sweep.withdrawn != 0 {
            return Err(format!(
                "the sweep dropped {} expired and {} withdrawn messages, not one and none",
                sweep.expired, sweep.withdrawn
            ));
        }
        if !messaging
            .messages
            .pending(&main.fingerprint())
            .map_err(|error| error.to_string())?
            .is_empty()
        {
            return Err("a message past its retention is still queued".to_owned());
        }
        let dropped = |entries: &[mahbot_peers::internals::peer::Entry]| {
            entries
                .iter()
                .filter(|entry| {
                    matches!(
                        entry.act,
                        Act::MessagesDropped {
                            reason: DropReason::Expired,
                            ..
                        }
                    )
                })
                .count()
        };
        let entries = laptop
            .audit()?
            .entries()
            .map_err(|error| error.to_string())?;
        if dropped(&entries) != 1 {
            return Err(format!(
                "the log holds {} recorded expiries, not one",
                dropped(&entries)
            ));
        }
        let named = entries.iter().any(|entry| {
            matches!(
                &entry.act,
                Act::MessagesDropped { peer, dropped, reason: DropReason::Expired }
                    if *peer == main.fingerprint()
                        && dropped.as_slice()
                            == [Dropped {
                                count: envelope.count(),
                                id: *envelope.id().as_bytes(),
                            }]
            ) && entry.at == at
        });
        if !named {
            return Err(format!(
                "no expiry at {at} names count {} and its identifier",
                envelope.count()
            ));
        }
        let again = messaging
            .messages
            .sweep()
            .map_err(|error| error.to_string())?;
        if again.expired != 0 {
            return Err("a second sweep expired a message the first one dropped".to_owned());
        }
        let entries = laptop
            .audit()?
            .entries()
            .map_err(|error| error.to_string())?;
        if dropped(&entries) != 1 {
            return Err("a second sweep recorded the same expiry again".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn a_withdrawn_trust_drops_the_queue_and_records_it() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let messaging = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        let envelope = messages::send(
            &messaging.messages,
            &main.fingerprint(),
            b"said to a machine no longer trusted",
        )
        .map_err(|error| error.to_string())?;
        laptop
            .rights()?
            .withdraw_trust(&main.fingerprint(), person("owner")?)
            .map_err(|error| error.to_string())?;
        let sweep = messaging
            .messages
            .sweep()
            .map_err(|error| error.to_string())?;
        if sweep.withdrawn != 1 || sweep.expired != 0 {
            return Err(format!(
                "the sweep dropped {} withdrawn and {} expired messages, not one and none",
                sweep.withdrawn, sweep.expired
            ));
        }
        if !messaging
            .messages
            .pending(&main.fingerprint())
            .map_err(|error| error.to_string())?
            .is_empty()
        {
            return Err(
                "a queue for a machine this one no longer trusts is still there".to_owned(),
            );
        }
        let entries = laptop
            .audit()?
            .entries()
            .map_err(|error| error.to_string())?;
        let named = entries.iter().any(|entry| {
            matches!(
                &entry.act,
                Act::MessagesDropped { peer, dropped, reason: DropReason::TrustWithdrawn }
                    if *peer == main.fingerprint()
                        && dropped.as_slice()
                            == [Dropped {
                                count: envelope.count(),
                                id: *envelope.id().as_bytes(),
                            }]
            )
        });
        if !named {
            return Err("the withdrawal of trust recorded no dropped queue".to_owned());
        }
        match messages::send(&messaging.messages, &main.fingerprint(), b"still there?") {
            Err(MessageError::Refused(Refusal::TrustWithdrawn)) => Ok(()),
            Err(error) => Err(format!(
                "a message to a withdrawn machine was refused with `{error}`, not as withdrawn"
            )),
            Ok(_) => Err("a message to a withdrawn machine was queued".to_owned()),
        }
    })
}

pub(crate) fn the_service_sweeps_its_own_queue() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let connected = ready(&sim, &beacon, false, Arc::new(NoFloor)).await?;
        let envelope = messages::send(
            &connected.laptop_messages.messages,
            &connected.main.fingerprint(),
            b"for a machine this one stops trusting",
        )
        .map_err(|error| error.to_string())?;
        connected
            .laptop_messages
            .serve(&connected.laptop_managed.connections, &connected.main);
        connected
            .laptop
            .rights()?
            .withdraw_trust(&connected.main.fingerprint(), person("owner")?)
            .map_err(|error| error.to_string())?;
        sim.clock().advance(Duration::from_secs(31)).await;
        let pending = connected
            .laptop_messages
            .messages
            .pending(&connected.main.fingerprint())
            .map_err(|error| error.to_string())?;
        if !pending.is_empty() {
            return Err(format!(
                "a running service kept {} messages for a machine this one no longer trusts",
                pending.len()
            ));
        }
        let recorded = connected
            .laptop
            .audit()?
            .entries()
            .map_err(|error| error.to_string())?;
        let named = recorded.iter().any(|entry| {
            matches!(
                &entry.act,
                Act::MessagesDropped { peer, dropped, reason: DropReason::TrustWithdrawn }
                    if *peer == connected.main.fingerprint()
                        && dropped.as_slice()
                            == [Dropped {
                                count: envelope.count(),
                                id: *envelope.id().as_bytes(),
                            }]
            )
        });
        if !named {
            return Err("the service dropped the queue without recording it".to_owned());
        }
        if !connected.laptop_messages.collected.deliveries().is_empty() {
            return Err("a queue dropped by the service still delivered something".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn a_message_for_a_closed_pair_is_refused() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let messaging = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        let store = laptop.records();
        for _ in 0..3 {
            store
                .record_failure(&main.fingerprint())
                .map_err(|error| error.to_string())?;
        }
        if !store.is_closed(&main.fingerprint()) {
            return Err("three failed comparisons did not close the pair".to_owned());
        }
        match messages::send(
            &messaging.messages,
            &main.fingerprint(),
            b"to a pair nobody can reopen",
        ) {
            Err(MessageError::Refused(Refusal::Closed)) => {}
            Err(error) => {
                return Err(format!(
                    "a message to a closed pair was refused with `{error}`, not as closed"
                ));
            }
            Ok(queued) => {
                return Err(format!(
                    "a message to a closed pair was queued as count {}",
                    queued.count()
                ));
            }
        }
        if !messaging
            .messages
            .pending(&main.fingerprint())
            .map_err(|error| error.to_string())?
            .is_empty()
        {
            return Err("a message refused for a closed pair was written to the queue".to_owned());
        }
        laptop
            .rights()?
            .withdraw_trust(&main.fingerprint(), person("owner")?)
            .map_err(|error| error.to_string())?;
        match messages::send(
            &messaging.messages,
            &main.fingerprint(),
            b"to a machine no longer trusted",
        ) {
            Err(MessageError::Refused(Refusal::TrustWithdrawn)) => Ok(()),
            Err(error) => Err(format!(
                "a message to a withdrawn trust was refused with `{error}`, not as withdrawn"
            )),
            Ok(_) => Err("a message to a withdrawn trust was queued".to_owned()),
        }
    })
}

pub(crate) fn the_same_envelope_reaches_the_caller_once() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        main.rights()?
            .bind(&laptop.fingerprint(), main_binding(&label("admin")?)?)
            .map_err(|error| error.to_string())?;
        let main_managed = Managed::start(&sim, &beacon, &main, &main.records())?;
        let laptop_managed = Managed::start(&sim, &beacon, &laptop, &laptop.records())?;
        let main_messages = Messaging::open(&sim, &main, Arc::new(NoFloor))?;
        let laptop_messages = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        let connection = crate::connect::dial(
            sim.clock(),
            &laptop_managed.connections,
            &laptop_managed.endpoint,
            &main.fingerprint(),
        )
        .await
        .map_err(|error| error.to_string())?;
        wait_live(&sim, &main_managed.connections, &laptop.fingerprint()).await?;
        wait_live(&sim, &laptop_managed.connections, &main.fingerprint()).await?;
        main_messages.serve(&main_managed.connections, &laptop);
        let envelope = messages::send(&laptop_messages.messages, &main.fingerprint(), b"hello")
            .map_err(|error| error.to_string())?;
        let message =
            Message::new(envelope, b"hello".to_vec()).map_err(|error| error.to_string())?;
        let answers = within(&sim, Duration::from_secs(60), async {
            let mut answers = Vec::with_capacity(3);
            for _ in 0..3 {
                answers.push(offer_raw(&connection, &message).await?);
            }
            Ok::<Vec<Answer>, String>(answers)
        })
        .await??;
        if answers != vec![Answer::Taken, Answer::AlreadyTaken, Answer::AlreadyTaken] {
            return Err(format!(
                "three offers of one envelope were answered {answers:?}, not taken then twice \
                 already taken"
            ));
        }
        let bumped = rewrite(
            &message.encode().map_err(|error| error.to_string())?,
            MESSAGE_MAGIC.len() + 1,
            0x02,
            |_| 2u64.to_be_bytes().to_vec(),
        )?;
        let answer = within(
            &sim,
            Duration::from_secs(60),
            offer_bytes(&connection, &bumped),
        )
        .await??;
        if answer != Answer::AlreadyTaken {
            return Err(format!(
                "an already-taken identifier offered under a higher count was answered \
                 `{answer:?}`, not already taken"
            ));
        }
        let rewound = rewrite(
            &message.encode().map_err(|error| error.to_string())?,
            MESSAGE_MAGIC.len() + 1,
            0x01,
            |_| vec![0xab; 16],
        )?;
        let answer = within(
            &sim,
            Duration::from_secs(60),
            offer_bytes(&connection, &rewound),
        )
        .await??;
        if answer != Answer::Taken {
            return Err(format!(
                "a fresh identifier under a count already taken was answered `{answer:?}`, not \
                 taken"
            ));
        }
        let delivered = main_messages.collected.deliveries();
        if delivered.len() != 2 {
            return Err(format!(
                "the receiver's caller was handed {} messages, not the two that were offered \
                 under fresh identifiers",
                delivered.len()
            ));
        }
        if delivered[1].envelope.count() != 1 || delivered[1].gap != Some(Gap::Rewound) {
            return Err(format!(
                "a fresh identifier under a taken count arrived as count {} with gap {:?}, not \
                 as a declared rewind",
                delivered[1].envelope.count(),
                delivered[1].gap
            ));
        }
        let delivery = &delivered[0];
        if delivery.envelope.id() != envelope.id()
            || delivery.envelope.count() != envelope.count()
            || delivery.body != b"hello"
            || delivery.sender != laptop.fingerprint()
        {
            return Err(format!(
                "the delivery is not the message offered: {delivery:?}"
            ));
        }
        Ok(())
    })
}

pub(crate) fn the_receivers_memory_survives_its_restart() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (mut main, laptop) = paired_machines(&sim)?;
        main.rights()?
            .bind(&laptop.fingerprint(), main_binding(&label("admin")?)?)
            .map_err(|error| error.to_string())?;
        let mut main_managed = Managed::start(&sim, &beacon, &main, &main.records())?;
        let laptop_managed = Managed::start(&sim, &beacon, &laptop, &laptop.records())?;
        let laptop_messages = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        let connection = crate::connect::dial(
            sim.clock(),
            &laptop_managed.connections,
            &laptop_managed.endpoint,
            &main.fingerprint(),
        )
        .await
        .map_err(|error| error.to_string())?;
        wait_live(&sim, &main_managed.connections, &laptop.fingerprint()).await?;
        wait_live(&sim, &laptop_managed.connections, &main.fingerprint()).await?;
        let envelope = messages::send(
            &laptop_messages.messages,
            &main.fingerprint(),
            b"taken once",
        )
        .map_err(|error| error.to_string())?;
        let message =
            Message::new(envelope, b"taken once".to_vec()).map_err(|error| error.to_string())?;
        {
            let before = Messaging::open(&sim, &main, Arc::new(NoFloor))?;
            before.serve(&main_managed.connections, &laptop);
            let answer = within(
                &sim,
                Duration::from_secs(60),
                offer_raw(&connection, &message),
            )
            .await??;
            if answer != Answer::Taken {
                return Err(format!(
                    "the first offer was answered `{answer:?}`, not taken"
                ));
            }
            if before.collected.len() != 1 {
                return Err("the first offer was not handed to the caller".to_owned());
            }
        }
        let remembered = main.addr();
        drop(main_managed);
        let moved = main.restart().await?;
        if moved != remembered {
            main.rebind(remembered).map_err(|error| {
                format!("the restarted machine could not take its address back: {error}")
            })?;
        }
        main_managed = Managed::start(&sim, &beacon, &main, &main.records())?;
        let after = Messaging::open(&sim, &main, Arc::new(NoFloor))?;
        after.serve(&main_managed.connections, &laptop);
        let connection = crate::connect::dial(
            sim.clock(),
            &laptop_managed.connections,
            &laptop_managed.endpoint,
            &main.fingerprint(),
        )
        .await
        .map_err(|error| error.to_string())?;
        wait_live(&sim, &main_managed.connections, &laptop.fingerprint()).await?;
        let answer = within(
            &sim,
            Duration::from_secs(60),
            offer_raw(&connection, &message),
        )
        .await??;
        if answer != Answer::AlreadyTaken {
            return Err(format!(
                "a restarted machine answered the same envelope `{answer:?}`, not already taken"
            ));
        }
        let bumped = rewrite(
            &message.encode().map_err(|error| error.to_string())?,
            MESSAGE_MAGIC.len() + 1,
            0x02,
            |_| 2u64.to_be_bytes().to_vec(),
        )?;
        let answer = within(
            &sim,
            Duration::from_secs(60),
            offer_bytes(&connection, &bumped),
        )
        .await??;
        if answer != Answer::AlreadyTaken {
            return Err(format!(
                "a restarted machine answered a renumbered identifier `{answer:?}`, not already \
                 taken"
            ));
        }
        let rewound = rewrite(
            &message.encode().map_err(|error| error.to_string())?,
            MESSAGE_MAGIC.len() + 1,
            0x01,
            |_| vec![0xcd; 16],
        )?;
        let answer = within(
            &sim,
            Duration::from_secs(60),
            offer_bytes(&connection, &rewound),
        )
        .await??;
        if answer != Answer::Taken {
            return Err(format!(
                "a restarted machine answered a fresh identifier under a taken count \
                 `{answer:?}`, not taken"
            ));
        }
        let handed = after.collected.deliveries();
        if handed.len() != 1
            || handed[0].envelope.count() != 1
            || handed[0].gap != Some(Gap::Rewound)
        {
            return Err(format!(
                "a restarted machine handed its caller {handed:?}, not the one rewound message \
                 with its count declared"
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_message_the_receiver_took_is_never_recorded_as_a_drop() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let connected = ready(&sim, &beacon, false, Arc::new(NoFloor)).await?;
        messages::send(
            &connected.laptop_messages.messages,
            &connected.main.fingerprint(),
            b"taken once",
        )
        .map_err(|error| error.to_string())?;
        let queue = connected
            .laptop
            .storage()
            .read_message(&connected.main.fingerprint())
            .map_err(io_error)?;
        connected
            .laptop_messages
            .serve(&connected.laptop_managed.connections, &connected.main);
        connected
            .main_messages
            .serve(&connected.main_managed.connections, &connected.laptop);
        wait_for(
            &sim,
            &connected.main_messages.collected,
            1,
            Duration::from_secs(120),
        )
        .await?;
        wait_for_state(
            &sim,
            &connected.laptop_messages.messages,
            &connected.main.fingerprint(),
            |state| *state == QueueState::Empty,
            Duration::from_secs(120),
        )
        .await?;
        connected
            .laptop
            .storage()
            .write_message(&connected.main.fingerprint(), &queue)
            .map_err(io_error)?;
        wait_for_state(
            &sim,
            &connected.laptop_messages.messages,
            &connected.main.fingerprint(),
            |state| *state == QueueState::Empty,
            Duration::from_secs(120),
        )
        .await?;
        if connected.main_messages.collected.len() != 1 {
            return Err(format!(
                "the receiver's caller was handed the message {} times, not once",
                connected.main_messages.collected.len()
            ));
        }
        let entries = connected
            .laptop
            .audit()?
            .entries()
            .map_err(|error| error.to_string())?;
        if let Some(entry) = entries
            .iter()
            .find(|entry| matches!(entry.act, Act::MessagesDropped { .. }))
        {
            return Err(format!(
                "a message the receiver took was recorded as a drop: {:?}",
                entry.act
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_rewound_count_is_declared_and_the_message_is_delivered() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let connected = ready(&sim, &beacon, false, Arc::new(NoFloor)).await?;
        connected
            .laptop_messages
            .serve(&connected.laptop_managed.connections, &connected.main);
        connected
            .main_messages
            .serve(&connected.main_managed.connections, &connected.laptop);
        let first = messages::send(
            &connected.laptop_messages.messages,
            &connected.main.fingerprint(),
            b"the first",
        )
        .map_err(|error| error.to_string())?;
        wait_for(
            &sim,
            &connected.main_messages.collected,
            1,
            Duration::from_secs(120),
        )
        .await?;
        connected
            .laptop
            .storage()
            .remove_message(&connected.main.fingerprint())
            .map_err(io_error)?;
        let second = messages::send(
            &connected.laptop_messages.messages,
            &connected.main.fingerprint(),
            b"the second",
        )
        .map_err(|error| error.to_string())?;
        if second.count() != 1 || second.id() == first.id() {
            return Err(format!(
                "a queue that was lost did not count again from one: count {}, identifier {}",
                second.count(),
                second.id()
            ));
        }
        let delivered = wait_for(
            &sim,
            &connected.main_messages.collected,
            2,
            Duration::from_secs(120),
        )
        .await?;
        if delivered[0].envelope.id() != first.id() {
            return Err(format!(
                "the first delivery is {:?}, not the message that was sent first",
                delivered[0].envelope.id()
            ));
        }
        if delivered[1].envelope.id() != second.id()
            || delivered[1].envelope.count() != 1
            || delivered[1].gap != Some(Gap::Rewound)
        {
            return Err(format!(
                "a rewound count was handed over as {:?} with gap {:?}, not as count one with \
                 a declared rewind",
                delivered[1].envelope.id(),
                delivered[1].gap
            ));
        }
        let entries = connected
            .laptop
            .audit()?
            .entries()
            .map_err(|error| error.to_string())?;
        if entries
            .iter()
            .any(|entry| matches!(entry.act, Act::MessagesDropped { .. }))
        {
            return Err("a rewound message was recorded as dropped".to_owned());
        }
        wait_for_state(
            &sim,
            &connected.laptop_messages.messages,
            &connected.main.fingerprint(),
            |state| *state == QueueState::Empty,
            Duration::from_secs(120),
        )
        .await?;
        Ok(())
    })
}

pub(crate) fn the_queue_waits_for_the_pair_and_a_message_composed_while_away_arrives()
-> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        main.rights()?
            .bind(&laptop.fingerprint(), main_binding(&label("admin")?)?)
            .map_err(|error| error.to_string())?;
        let main_managed = Managed::start(&sim, &beacon, &main, &main.records())?;
        let laptop_managed = Managed::start(&sim, &beacon, &laptop, &laptop.records())?;
        let main_messages = Messaging::open(&sim, &main, Arc::new(NoFloor))?;
        let laptop_messages = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        let bodies: [&[u8]; 2] = [b"composed while away", b"and a second one"];
        for body in bodies {
            messages::send(&laptop_messages.messages, &main.fingerprint(), body)
                .map_err(|error| error.to_string())?;
        }
        let state = laptop_messages
            .messages
            .state(&main.fingerprint())
            .map_err(|error| error.to_string())?;
        if state != QueueState::WaitingForPair {
            return Err(format!(
                "a queue with no binding and no claim reports `{state:?}`, not `WaitingForPair`"
            ));
        }
        if !main_messages.collected.is_empty() {
            return Err("a message arrived before any connection".to_owned());
        }
        main_messages.serve(&main_managed.connections, &laptop);
        laptop_messages.serve(&laptop_managed.connections, &main);
        let _keeper = spawn_keeper(&laptop_managed, &main);
        let delivered = wait_for(
            &sim,
            &main_messages.collected,
            bodies.len(),
            Duration::from_secs(120),
        )
        .await?;
        for (delivery, body) in delivered.iter().zip(bodies) {
            if delivery.body != body {
                return Err(format!(
                    "the deliveries are out of order: `{}` arrived where `{}` was composed",
                    String::from_utf8_lossy(&delivery.body),
                    String::from_utf8_lossy(body)
                ));
            }
        }
        if delivered[0].envelope.count() != 1 || delivered[1].envelope.count() != 2 {
            return Err(
                "the two messages did not arrive in the order they were counted".to_owned(),
            );
        }
        Ok(())
    })
}

pub(crate) fn order_is_kept_within_a_pair_and_two_peers_do_not_share_it() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let receiver = sim.machine().map_err(io_error)?;
        let first = sim.machine().map_err(io_error)?;
        let second = sim.machine().map_err(io_error)?;
        pair_up(&receiver, &first)?;
        pair_up(&receiver, &second)?;
        for sender in [&first, &second] {
            receiver
                .rights()?
                .bind(&sender.fingerprint(), main_binding(&label("admin")?)?)
                .map_err(|error| error.to_string())?;
        }
        let receiver_managed = Managed::start(&sim, &beacon, &receiver, &receiver.records())?;
        let first_managed = Managed::start(&sim, &beacon, &first, &first.records())?;
        let second_managed = Managed::start(&sim, &beacon, &second, &second.records())?;
        let receiver_messages = Messaging::open(&sim, &receiver, Arc::new(NoFloor))?;
        let first_messages = Messaging::open(&sim, &first, Arc::new(NoFloor))?;
        let second_messages = Messaging::open(&sim, &second, Arc::new(NoFloor))?;
        for round in 0..3u64 {
            messages::send(
                &first_messages.messages,
                &receiver.fingerprint(),
                format!("first {round}").as_bytes(),
            )
            .map_err(|error| error.to_string())?;
            messages::send(
                &second_messages.messages,
                &receiver.fingerprint(),
                format!("second {round}").as_bytes(),
            )
            .map_err(|error| error.to_string())?;
        }
        receiver_messages.serve(&receiver_managed.connections, &first);
        receiver_messages.serve(&receiver_managed.connections, &second);
        first_messages.serve(&first_managed.connections, &receiver);
        second_messages.serve(&second_managed.connections, &receiver);
        let _first_keeper = spawn_keeper(&first_managed, &receiver);
        let _second_keeper = spawn_keeper(&second_managed, &receiver);
        let delivered = wait_for(
            &sim,
            &receiver_messages.collected,
            6,
            Duration::from_secs(180),
        )
        .await?;
        let counts_of = |sender: &Machine| -> Vec<u64> {
            delivered
                .iter()
                .filter(|delivery| delivery.sender == sender.fingerprint())
                .map(|delivery| delivery.envelope.count())
                .collect()
        };
        let first_counts = counts_of(&first);
        let second_counts = counts_of(&second);
        if first_counts != vec![1, 2, 3] {
            return Err(format!(
                "the first sender's counts arrived as {first_counts:?}, not 1, 2, 3 in order"
            ));
        }
        if second_counts != vec![1, 2, 3] {
            return Err(format!(
                "the second sender's counts arrived as {second_counts:?}, not 1, 2, 3 in order"
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_dropped_message_is_declared_as_a_gap() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        main.rights()?
            .bind(&laptop.fingerprint(), main_binding(&label("admin")?)?)
            .map_err(|error| error.to_string())?;
        let main_managed = Managed::start(&sim, &beacon, &main, &main.records())?;
        let laptop_managed = Managed::start(&sim, &beacon, &laptop, &laptop.records())?;
        let main_messages = Messaging::open(&sim, &main, Arc::new(NoFloor))?;
        let laptop_messages = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        let first = messages::send(&laptop_messages.messages, &main.fingerprint(), b"first")
            .map_err(|error| error.to_string())?;
        let lost = messages::send(
            &laptop_messages.messages,
            &main.fingerprint(),
            b"lost on the way",
        )
        .map_err(|error| error.to_string())?;
        let third = messages::send(&laptop_messages.messages, &main.fingerprint(), b"third")
            .map_err(|error| error.to_string())?;
        if lost.count() != 2 || third.count() != 3 {
            return Err("the sender did not count the three messages one, two, three".to_owned());
        }
        let connection = crate::connect::dial(
            sim.clock(),
            &laptop_managed.connections,
            &laptop_managed.endpoint,
            &main.fingerprint(),
        )
        .await
        .map_err(|error| error.to_string())?;
        wait_live(&sim, &main_managed.connections, &laptop.fingerprint()).await?;
        main_messages.serve(&main_managed.connections, &laptop);
        let one = Message::new(first, b"first".to_vec()).map_err(|error| error.to_string())?;
        let three = Message::new(third, b"third".to_vec()).map_err(|error| error.to_string())?;
        for (message, expected) in [(&one, "taken"), (&three, "taken")] {
            let answer = within(
                &sim,
                Duration::from_secs(60),
                offer_raw(&connection, message),
            )
            .await??;
            if answer != Answer::Taken {
                return Err(format!(
                    "the offer of a {expected} message was answered {answer:?}"
                ));
            }
        }
        let delivered = main_messages.collected.deliveries();
        if delivered.len() != 2 {
            return Err(format!(
                "the receiver's caller was handed {} messages, not two",
                delivered.len()
            ));
        }
        if delivered[0].envelope.count() != 1 || delivered[0].gap.is_some() {
            return Err(format!(
                "the first delivery is count {} with gap {:?}, not one with no gap",
                delivered[0].envelope.count(),
                delivered[0].gap
            ));
        }
        if delivered[1].envelope.count() != 3 || delivered[1].gap != Some(Gap::Missing { count: 1 })
        {
            return Err(format!(
                "the second delivery is count {} with gap {:?}, not three declaring one missing",
                delivered[1].envelope.count(),
                delivered[1].gap
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_queue_that_cannot_be_read_ends_the_service() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let connected = ready(&sim, &beacon, false, Arc::new(NoFloor)).await?;
        messages::send(
            &connected.laptop_messages.messages,
            &connected.main.fingerprint(),
            b"a message the queue can no longer hold",
        )
        .map_err(|error| error.to_string())?;
        let connection = wait_live(
            &sim,
            &connected.laptop_managed.connections,
            &connected.main.fingerprint(),
        )
        .await?;

        let receiver_name = connected
            .main
            .storage()
            .message_name(&connected.laptop.fingerprint())
            .map_err(io_error)?;
        connected
            .main
            .storage()
            .write_message(&connected.laptop.fingerprint(), b"not a queue")
            .map_err(io_error)?;
        connected
            .main_messages
            .serve(&connected.main_managed.connections, &connected.laptop);
        let envelope = connected
            .laptop_messages
            .messages
            .pending(&connected.main.fingerprint())
            .map_err(|error| error.to_string())?
            .into_iter()
            .next()
            .ok_or("the sender's queue lost the message the case composed")?;
        let message = Message::new(envelope, b"a message the queue can no longer hold".to_vec())
            .map_err(|error| error.to_string())?;
        let offered = within(
            &sim,
            Duration::from_secs(30),
            offer_raw(&connection, &message),
        )
        .await;
        let ending = single_ending(&sim, &connected.main_messages, LONG).await?;
        let Err(text) = ending else {
            return Err(format!(
                "an offer the receiver could not record ended its service cleanly \
                 (the offer answered `{offered:?}`)"
            ));
        };
        if !text.contains("is not a message queue") || !text.contains(&receiver_name) {
            return Err(format!(
                "the receiver's ending does not name {receiver_name}: `{text}`"
            ));
        }
        if !connected.main_messages.collected.is_empty() {
            return Err(format!(
                "a queue that cannot be read still delivered {} messages",
                connected.main_messages.collected.len()
            ));
        }

        let sender_name = connected
            .laptop
            .storage()
            .message_name(&connected.main.fingerprint())
            .map_err(io_error)?;
        connected
            .laptop
            .storage()
            .write_message(&connected.main.fingerprint(), b"not a queue")
            .map_err(io_error)?;
        connected
            .laptop_messages
            .serve(&connected.laptop_managed.connections, &connected.main);
        let ending = single_ending(&sim, &connected.laptop_messages, LONG).await?;
        let Err(text) = ending else {
            return Err(
                "a queue that cannot be read ended the sender's service cleanly".to_owned(),
            );
        };
        if !text.contains("is not a message queue") || !text.contains(&sender_name) {
            return Err(format!(
                "the sender's ending does not name {sender_name}: `{text}`"
            ));
        }
        Ok(())
    })
}

pub(super) async fn raw_peer(
    sim: &Sim,
    peer: &Machine,
    trusts: Fingerprint,
    at: SocketAddr,
    window: Option<u32>,
    version: Option<u8>,
) -> Result<(quinn::Endpoint, Connection), String> {
    let policy = TrustSet::default();
    policy.insert(trusts);
    let tls = mahbot_peers::internals::tls::client_config(
        &peer.identity,
        Arc::new(policy),
        mahbot_peers::internals::tls::ALPN,
    )
    .map_err(|error| error.to_string())?;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls))
        .map_err(|error| format!("{error:?}"))?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    if let Some(window) = window {
        transport.stream_receive_window(window.into());
    }
    config.transport_config(Arc::new(transport));
    let socket = sim.link().attach_next();
    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        Arc::clone(&socket) as Arc<dyn quinn::AsyncUdpSocket>,
        sim.clock().runtime(),
    )
    .map_err(|error| error.to_string())?;
    let connection = endpoint
        .connect_with(config, at, mahbot_peers::internals::net::SERVER_NAME)
        .map_err(|error| error.to_string())?
        .await
        .map_err(|error| error.to_string())?;
    if let Some(version) = version {
        let (mut send, mut recv) = connection
            .open_bi()
            .await
            .map_err(|error| error.to_string())?;
        send.write_all(&[version])
            .await
            .map_err(|error| error.to_string())?;
        send.finish().map_err(|error| error.to_string())?;
        let _ = recv.read_to_end(MAX_EXCHANGE_BYTES).await;
    }
    Ok((endpoint, connection))
}

async fn next_offer(connection: &Connection) -> Result<quinn::SendStream, String> {
    let (send, mut recv) = connection
        .accept_bi()
        .await
        .map_err(|error| error.to_string())?;
    recv.read_to_end(OFFER_BYTES)
        .await
        .map_err(|error| error.to_string())?;
    Ok(send)
}

const ANSWER_TAKEN: u8 = 1;

fn answer_bytes(status: u8) -> Vec<u8> {
    let mut bytes = ANSWER_MAGIC.to_vec();
    bytes.push(1);
    bytes.extend_from_slice(&field(0x01, &[status]));
    bytes
}

struct HandDriven {
    laptop: Machine,
    managed: Managed,
    messages: Messaging,
    peer: Fingerprint,
    envelope: Envelope,
    offer: quinn::SendStream,
}

impl HandDriven {
    async fn answer(&mut self, status: u8) -> Result<(), String> {
        self.offer
            .write_all(&answer_bytes(status))
            .await
            .map_err(|error| error.to_string())?;
        self.offer.finish().map_err(|error| error.to_string())
    }
}

async fn hand_driven_sender(
    sim: &Sim,
    beacon: &TestBeacon,
    body: &[u8],
) -> Result<(HandDriven, quinn::Endpoint), String> {
    let (main, laptop) = paired_machines(sim)?;
    laptop
        .rights()?
        .bind(
            &main.fingerprint(),
            binding("laptop-account", "laptop-instance", &label("admin")?)?,
        )
        .map_err(|error| error.to_string())?;
    let managed = Managed::start(sim, beacon, &laptop, &laptop.records())?;
    let messages = Messaging::open(sim, &laptop, Arc::new(NoFloor))?;
    messages.serve(&managed.connections, &main);
    let peer = main.fingerprint();
    let envelope =
        messages::send(&messages.messages, &peer, body).map_err(|error| error.to_string())?;
    let (endpoint, connection) = raw_peer(
        sim,
        &main,
        laptop.fingerprint(),
        laptop.addr(),
        None,
        Some(mahbot_peers::internals::peer::PROTOCOL_VERSION),
    )
    .await?;
    let offer = within(sim, Duration::from_secs(120), next_offer(&connection)).await??;
    Ok((
        HandDriven {
            laptop,
            managed,
            messages,
            peer,
            envelope,
            offer,
        },
        endpoint,
    ))
}

pub(crate) fn a_held_queue_does_not_stop_the_service() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let connected = ready(&sim, &beacon, false, Arc::new(NoFloor)).await?;
        connected
            .laptop_messages
            .serve(&connected.laptop_managed.connections, &connected.main);
        connected
            .main_messages
            .serve(&connected.main_managed.connections, &connected.laptop);
        messages::send(
            &connected.laptop_messages.messages,
            &connected.main.fingerprint(),
            b"held by another writer",
        )
        .map_err(|error| error.to_string())?;
        let held = connected
            .laptop
            .storage()
            .lock_message(&connected.main.fingerprint())
            .map_err(io_error)?;
        sim.clock().advance(Duration::from_secs(5)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        let pending = connected
            .laptop_messages
            .messages
            .pending(&connected.main.fingerprint())
            .map_err(|error| error.to_string())?;
        if pending.len() != 1 {
            return Err(format!(
                "a queue another writer held kept {} messages, not the one it could not remove",
                pending.len()
            ));
        }
        sim.clock().advance(Duration::from_secs(3)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        held.unlock().map_err(io_error)?;
        sim.clock().advance(Duration::from_secs(1)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        let pending = connected
            .laptop_messages
            .messages
            .pending(&connected.main.fingerprint())
            .map_err(|error| error.to_string())?;
        if !pending.is_empty() {
            return Err(format!(
                "the queue still holds {} messages after the other writer let go",
                pending.len()
            ));
        }
        if connected.main_messages.collected.len() != 1 {
            return Err(format!(
                "the caller was handed the message {} times, not once",
                connected.main_messages.collected.len()
            ));
        }
        let receipts = connected
            .laptop_messages
            .messages
            .receipts(&connected.main.fingerprint())
            .map_err(|error| error.to_string())?;
        if receipts.len() != 1 {
            return Err(format!(
                "a take that waited for another writer left {} receipts, not one",
                receipts.len()
            ));
        }
        let late = NOW.plus(Duration::from_secs(8));
        if receipts[0].recorded_at() < late {
            return Err(format!(
                "the receipt is stamped {}, before the retry that could write it ({late})",
                receipts[0].recorded_at()
            ));
        }
        let admin = label("admin")?;
        let bound = pair(&connected.laptop, &admin);
        let owner = person("owner")?;
        connected
            .main
            .rights()?
            .withdraw(&bound, Capability::WRITE, owner.clone())
            .map_err(|error| error.to_string())?;
        messages::send(
            &connected.laptop_messages.messages,
            &connected.main.fingerprint(),
            b"refused while the queue is held",
        )
        .map_err(|error| error.to_string())?;
        let held = connected
            .laptop
            .storage()
            .lock_message(&connected.main.fingerprint())
            .map_err(io_error)?;
        sim.clock().advance(Duration::from_secs(10)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        let refusals = connected
            .laptop
            .audit()?
            .entries()
            .map_err(|error| error.to_string())?
            .iter()
            .filter(|entry| matches!(entry.act, Act::MessageRefused { .. }))
            .count();
        if refusals == 0 {
            return Err("a refusal met while the queue was held was not written down".to_owned());
        }
        if refusals > 15 {
            return Err(format!(
                "a queue another writer held was refused {refusals} times in ten seconds: the \
                 service is spinning through its queue files"
            ));
        }
        held.unlock().map_err(io_error)?;
        sim.clock().advance(Duration::from_secs(3)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        let pending = connected
            .laptop_messages
            .messages
            .pending(&connected.main.fingerprint())
            .map_err(|error| error.to_string())?;
        if !pending.is_empty() {
            return Err(format!(
                "the queue still holds {} refused messages after the other writer let go",
                pending.len()
            ));
        }
        if connected.main_messages.collected.len() != 1 {
            return Err(format!(
                "a refused message reached the caller: {} deliveries, not the one taken before",
                connected.main_messages.collected.len()
            ));
        }
        Ok(())
    })
}

#[cfg(unix)]
pub(crate) fn a_queue_that_cannot_be_written_is_retried_and_a_record_that_cannot_be_read_ends()
-> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let connected = ready(&sim, &beacon, false, Arc::new(NoFloor)).await?;
        messages::send(
            &connected.laptop_messages.messages,
            &connected.main.fingerprint(),
            b"taken into a queue that cannot shrink",
        )
        .map_err(|error| error.to_string())?;
        // The queue is published by a rename inside `messages/`, so a directory without write
        // permission cannot lose a message it has taken.
        connected
            .laptop
            .storage()
            .set_message_dir_mode(0o500)
            .map_err(io_error)?;
        connected
            .laptop_messages
            .serve(&connected.laptop_managed.connections, &connected.main);
        connected
            .main_messages
            .serve(&connected.main_managed.connections, &connected.laptop);
        wait_for(
            &sim,
            &connected.main_messages.collected,
            1,
            Duration::from_secs(120),
        )
        .await?;
        sim.clock().advance(PROMPT).await;
        if !connected.laptop_messages.running() {
            return Err(
                "a queue the operating system will not write ended the sender's service instead \
                 of being retried"
                    .to_owned(),
            );
        }
        let pending = connected
            .laptop_messages
            .messages
            .pending(&connected.main.fingerprint())
            .map_err(|error| error.to_string())?;
        if pending.len() != 1 {
            return Err(format!(
                "a queue that could not remove a taken message holds {} of them, not the one",
                pending.len()
            ));
        }
        connected
            .laptop
            .storage()
            .set_message_dir_mode(0o700)
            .map_err(io_error)?;
        wait_for_state(
            &sim,
            &connected.laptop_messages.messages,
            &connected.main.fingerprint(),
            |state| *state == QueueState::Empty,
            Duration::from_secs(120),
        )
        .await?;
        if connected.main_messages.collected.len() != 1 {
            return Err(format!(
                "the caller was handed {} messages, not the one the receiver took once",
                connected.main_messages.collected.len()
            ));
        }
        if !connected.laptop_messages.running() {
            return Err("the sender's service ended after the fault passed".to_owned());
        }

        let second = ready(&sim, &beacon, false, Arc::new(NoFloor)).await?;
        let record = second
            .laptop
            .storage()
            .record_name(&second.main.fingerprint())
            .map_err(io_error)?;
        second
            .laptop_messages
            .serve(&second.laptop_managed.connections, &second.main);
        sim.clock().advance(Duration::from_secs(3)).await;
        second
            .laptop
            .storage()
            .write_record(&second.main.fingerprint(), b"not a record")
            .map_err(io_error)?;
        let ending = single_ending(&sim, &second.laptop_messages, PROMPT).await?;
        let Err(text) = ending else {
            return Err("a record that cannot be read ended the service cleanly".to_owned());
        };
        if !text.contains(&record) {
            return Err(format!(
                "the service's ending does not name {record}: `{text}`"
            ));
        }
        Ok(())
    })
}

pub(crate) fn the_hosts_floor_refuses_a_message_and_its_words_stay_local() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let words = "the host does not take messages";
        let floor: Arc<dyn Floor> = Arc::new(|_pair: &Pair, capability: Capability| {
            (capability == Capability::WRITE).then(|| words.to_owned())
        });
        let connected = ready(&sim, &beacon, false, floor).await?;
        messages::send(
            &connected.laptop_messages.messages,
            &connected.main.fingerprint(),
            b"will you take this?",
        )
        .map_err(|error| error.to_string())?;
        connected
            .laptop_messages
            .serve(&connected.laptop_managed.connections, &connected.main);
        connected
            .main_messages
            .serve(&connected.main_managed.connections, &connected.laptop);
        wait_for_state(
            &sim,
            &connected.laptop_messages.messages,
            &connected.main.fingerprint(),
            |state| *state == QueueState::Empty,
            Duration::from_secs(120),
        )
        .await?;
        if !connected.main_messages.collected.is_empty() {
            return Err(format!(
                "a host whose floor refuses messages was handed {} of them",
                connected.main_messages.collected.len()
            ));
        }
        super::support::floor_refused(
            &sim,
            &connected.laptop.audit()?,
            &connected.main.audit()?,
            connected.main.fingerprint(),
            Capability::WRITE,
            words,
        )
        .await?;
        let admin = label("admin")?;
        let question = Question {
            speaker: Speaker::Authenticated(connected.laptop.fingerprint()),
            pair: pair(&connected.laptop, &admin),
            capability: Capability::WRITE,
        };
        match mahbot_peers::internals::peer::rights::decide(
            &connected.main.rights()?,
            &question,
            &NoFloor,
            NOW,
        )
        .map_err(|error| error.to_string())?
        {
            Decision::Allowed { .. } => Ok(()),
            Decision::Refused { refusal } => Err(format!(
                "a host's floor refusal left the pair's write right refused at the `{}` step",
                refusal_step(&refusal)
            )),
        }
    })
}

pub(crate) fn a_refusal_is_final_and_the_queue_moves_on() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let connected = ready(&sim, &beacon, false, Arc::new(NoFloor)).await?;
        let admin = label("admin")?;
        let pair = pair(&connected.laptop, &admin);
        let owner = person("owner")?;
        connected
            .main
            .rights()?
            .withdraw(&pair, Capability::WRITE, owner.clone())
            .map_err(|error| error.to_string())?;
        let bodies: [&[u8]; 2] = [b"refused one", b"refused two"];
        let mut envelopes = Vec::new();
        for body in bodies {
            envelopes.push(
                messages::send(
                    &connected.laptop_messages.messages,
                    &connected.main.fingerprint(),
                    body,
                )
                .map_err(|error| error.to_string())?,
            );
        }
        connected
            .laptop_messages
            .serve(&connected.laptop_managed.connections, &connected.main);
        connected
            .main_messages
            .serve(&connected.main_managed.connections, &connected.laptop);
        wait_for_state(
            &sim,
            &connected.laptop_messages.messages,
            &connected.main.fingerprint(),
            |state| *state == QueueState::Empty,
            Duration::from_secs(120),
        )
        .await?;
        let refused_here = connected
            .laptop
            .audit()?
            .entries()
            .map_err(|error| error.to_string())?;
        for envelope in &envelopes {
            let named = refused_here.iter().any(|entry| {
                matches!(
                    &entry.act,
                    Act::MessageRefused { peer, id, count, .. }
                        if *peer == connected.main.fingerprint()
                            && *id == *envelope.id().as_bytes()
                            && *count == envelope.count()
                )
            });
            if !named {
                return Err(format!(
                    "the sender recorded no refusal of count {}",
                    envelope.count()
                ));
            }
        }
        let refused_there = connected
            .main
            .audit()?
            .entries()
            .map_err(|error| error.to_string())?;
        let refusals = refused_there
            .iter()
            .filter(|entry| {
                matches!(
                    &entry.act,
                    Act::Refused { pair: refused, capability, .. }
                        if *refused == pair && *capability == Capability::WRITE
                )
            })
            .count();
        if refusals != envelopes.len() {
            return Err(format!(
                "the receiver recorded {refusals} refusals, not {}",
                envelopes.len()
            ));
        }
        sim.clock().advance(Duration::from_secs(5)).await;
        if !connected
            .laptop_messages
            .messages
            .pending(&connected.main.fingerprint())
            .map_err(|error| error.to_string())?
            .is_empty()
        {
            return Err("a refused message was queued again".to_owned());
        }
        if !connected.main_messages.collected.is_empty() {
            return Err("a refused message reached the receiver's caller".to_owned());
        }
        connected
            .main
            .rights()?
            .grant(&pair, Capability::WRITE, owner, None)
            .map_err(|error| error.to_string())?;
        messages::send(
            &connected.laptop_messages.messages,
            &connected.main.fingerprint(),
            b"and this one",
        )
        .map_err(|error| error.to_string())?;
        let delivered = wait_for(
            &sim,
            &connected.main_messages.collected,
            1,
            Duration::from_secs(120),
        )
        .await?;
        let delivery = &delivered[0];
        if delivery.body != b"and this one" {
            return Err("the message after the refusals did not arrive".to_owned());
        }
        if delivery.envelope.count() != 3 || delivery.gap != Some(Gap::Missing { count: 2 }) {
            return Err(format!(
                "the message after two refusals is count {} with gap {:?}, not three declaring \
                 two missing",
                delivery.envelope.count(),
                delivery.gap
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_flood_is_throttled_and_the_sender_is_told() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let connected = ready(&sim, &beacon, false, Arc::new(NoFloor)).await?;
        let admin = label("admin")?;
        let bound = pair(&connected.laptop, &admin);
        let rights = connected.main.rights()?;
        let before = rights.rights(&bound).map_err(|error| error.to_string())?;
        let connection = crate::connect::dial(
            sim.clock(),
            &connected.laptop_managed.connections,
            &connected.laptop_managed.endpoint,
            &connected.main.fingerprint(),
        )
        .await
        .map_err(|error| error.to_string())?;
        wait_live(
            &sim,
            &connected.main_managed.connections,
            &connected.laptop.fingerprint(),
        )
        .await?;
        wait_live(
            &sim,
            &connected.laptop_managed.connections,
            &connected.main.fingerprint(),
        )
        .await?;
        connected
            .main_messages
            .serve(&connected.main_managed.connections, &connected.laptop);
        let envelope = messages::send(
            &connected.laptop_messages.messages,
            &connected.main.fingerprint(),
            b"flood",
        )
        .map_err(|error| error.to_string())?;
        let message =
            Message::new(envelope, b"flood".to_vec()).map_err(|error| error.to_string())?;
        let answers = within(&sim, LONG, async {
            let mut answers = Vec::with_capacity(MAX_OFFERS_PER_WINDOW as usize + 1);
            for _ in 0..=MAX_OFFERS_PER_WINDOW {
                answers.push(offer_raw(&connection, &message).await?);
            }
            Ok::<Vec<Answer>, String>(answers)
        })
        .await??;
        if answers.first() != Some(&Answer::Taken) {
            return Err(format!(
                "the first offer was answered `{:?}`, not taken",
                answers.first()
            ));
        }
        if answers[1..MAX_OFFERS_PER_WINDOW as usize]
            .iter()
            .any(|answer| *answer != Answer::AlreadyTaken)
        {
            return Err("an offer inside the window was not answered already taken".to_owned());
        }
        match answers.last() {
            Some(Answer::Throttled { retry_after }) => {
                if *retry_after > MESSAGE_WINDOW {
                    return Err(format!(
                        "the sender was told to wait {retry_after:?}, past one {MESSAGE_WINDOW:?} \
                         window"
                    ));
                }
            }
            other => {
                return Err(format!(
                    "offer {} was answered `{other:?}`, not throttled",
                    MAX_OFFERS_PER_WINDOW + 1
                ));
            }
        }
        let entries = connected
            .laptop
            .audit()?
            .entries()
            .map_err(|error| error.to_string())?;
        if entries
            .iter()
            .any(|entry| matches!(entry.act, Act::MessageRefused { .. }))
        {
            return Err("a throttle was recorded as a refusal".to_owned());
        }
        let after = rights.rights(&bound).map_err(|error| error.to_string())?;
        if after != before {
            return Err(format!(
                "a throttle changed the pair's rights: {before:?} became {after:?}"
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_taken_message_is_the_pairs_traffic() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let connected = ready(&sim, &beacon, false, Arc::new(NoFloor)).await?;
        let keeper = &connected.keeper;
        connected
            .laptop_messages
            .serve(&connected.laptop_managed.connections, &connected.main);
        connected
            .main_messages
            .serve(&connected.main_managed.connections, &connected.laptop);
        let mut delivered = 0usize;
        for round in 0..=RECOVERY_DIALS {
            messages::send(
                &connected.laptop_messages.messages,
                &connected.main.fingerprint(),
                format!("round {round}").as_bytes(),
            )
            .map_err(|error| error.to_string())?;
            delivered += 1;

            wait_for(
                &sim,
                &connected.main_messages.collected,
                delivered,
                Duration::from_secs(120),
            )
            .await?;
            wait_for_state(
                &sim,
                &connected.laptop_messages.messages,
                &connected.main.fingerprint(),
                |state| *state == QueueState::Empty,
                Duration::from_secs(120),
            )
            .await?;

            connected
                .main_managed
                .connections
                .disconnect(&connected.laptop.fingerprint());

            wait_live(
                &sim,
                &connected.laptop_managed.connections,
                &connected.main.fingerprint(),
            )
            .await?;
        }
        if keeper.is_finished() {
            return Err(format!(
                "the keeper stopped after {delivered} dials that each carried a taken message"
            ));
        }
        keeper.abort();
        Ok(())
    })
}

#[cfg(unix)]
pub(crate) fn a_message_file_is_private_to_the_account() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let opened = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        let mode = laptop.storage().message_dir_mode().map_err(io_error)?;
        if mode != 0o700 {
            return Err(format!(
                "the messages directory the layer creates is {mode:o}, not 0700"
            ));
        }
        messages::send(&opened.messages, &main.fingerprint(), b"private")
            .map_err(|error| error.to_string())?;
        drop(opened);
        laptop
            .storage()
            .set_message_dir_mode(0o777)
            .map_err(io_error)?;
        match Messaging::open(&sim, &laptop, Arc::new(NoFloor)) {
            Err(error) if error.contains("not private") => {}
            Err(error) => {
                return Err(format!(
                    "a messages directory another account can write reads `{error}`"
                ));
            }
            Ok(_) => {
                return Err(
                    "a messages directory another account can write was accepted".to_owned(),
                );
            }
        }
        laptop
            .storage()
            .set_message_dir_mode(0o700)
            .map_err(io_error)?;
        let reopened = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        laptop
            .storage()
            .set_message_mode(&main.fingerprint(), 0o644)
            .map_err(io_error)?;
        match reopened.messages.pending(&main.fingerprint()) {
            Err(MessageError::Insecure { .. }) => {}
            Err(error) => {
                return Err(format!("an insecure queue reads `{error}`"));
            }
            Ok(pending) => {
                return Err(format!(
                    "a queue another account can read was read as {} envelopes",
                    pending.len()
                ));
            }
        }
        match reopened.messages.state(&main.fingerprint()) {
            Err(MessageError::Insecure { .. }) => {}
            Err(error) => return Err(format!("the insecure queue's state reads `{error}`")),
            Ok(state) => {
                return Err(format!(
                    "a queue another account can read reported `{state:?}`"
                ));
            }
        }
        laptop
            .storage()
            .set_message_mode(&main.fingerprint(), 0o600)
            .map_err(io_error)?;
        let pending = reopened
            .messages
            .pending(&main.fingerprint())
            .map_err(|error| error.to_string())?;
        if pending.len() != 1 {
            return Err(format!(
                "the repaired queue holds {} messages, not one",
                pending.len()
            ));
        }
        laptop
            .storage()
            .replace_message_dir_with_a_link()
            .map_err(io_error)?;
        match Messaging::open(&sim, &laptop, Arc::new(NoFloor)) {
            Err(error) if error.contains("not private") => Ok(()),
            Err(error) => Err(format!("a linked messages directory reads `{error}`")),
            Ok(_) => Err("a linked messages directory was accepted".to_owned()),
        }
    })
}

/// A queue this build cannot read is a person's to clear or repair, and the file is never
/// rewritten.
pub(crate) fn a_message_file_of_another_version_is_refused() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let messaging = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        let peer = main.fingerprint();
        messages::send(&messaging.messages, &peer, b"the first")
            .map_err(|error| error.to_string())?;
        let bytes = laptop.storage().read_message(&peer).map_err(io_error)?;
        let path = mahbot_peers::peer::paths::message_queue(laptop.root.path(), &peer);
        let mut newer = bytes.clone();
        newer[QUEUE_MAGIC.len()] = 3;
        let refused = refused_and_kept(
            &laptop,
            &messaging,
            &peer,
            &newer,
            "the version byte is 3; this build writes 2",
            &path,
        )?;
        if !refused.person_can_help() {
            return Err("a queue of another version is not a person's to mend".to_owned());
        }
        let top = field(0x7f, b"written-by-another-build");
        let mut with_top = bytes.clone();
        with_top.extend_from_slice(&top);
        refused_and_kept(
            &laptop,
            &messaging,
            &peer,
            &with_top,
            "its field 0x7f is not a field this build reads",
            &path,
        )?;
        let inner = field(0x7e, b"nested-in-a-queued-message");
        let grown = rewrite(&bytes, QUEUE_MAGIC.len() + 1, 0x03, |body| {
            let mut grown = body.to_vec();
            grown.extend_from_slice(&inner);
            grown
        })?;
        refused_and_kept(
            &laptop,
            &messaging,
            &peer,
            &grown,
            "its field 0x7e is not a field this build reads",
            &path,
        )?;
        for (tag, nested, what) in [
            (0x04u8, field(0x7d, b"nested-in-a-taken-identifier"), 0x7du8),
            (0x05u8, field(0x7c, b"nested-in-a-receipt"), 0x7cu8),
        ] {
            let mut planted = bytes.clone();
            planted.extend_from_slice(&entry_field(tag, &[tag; 16], NOW, &nested));
            refused_and_kept(
                &laptop,
                &messaging,
                &peer,
                &planted,
                &format!("its field {what:#04x} is not a field this build reads"),
                &path,
            )?;
        }
        // A queue missing the field this build always writes: the high-water mark.
        let mut no_high_water = QUEUE_MAGIC.to_vec();
        no_high_water.push(2);
        no_high_water.extend_from_slice(&field(0x01, &1u64.to_be_bytes()));
        refused_and_kept(
            &laptop,
            &messaging,
            &peer,
            &no_high_water,
            "its field 0x02 is missing",
            &path,
        )?;
        let mut twice = bytes.clone();
        twice.extend_from_slice(&field(0x01, &1u64.to_be_bytes()));
        refused_and_kept(
            &laptop,
            &messaging,
            &peer,
            &twice,
            "its field 0x01 appears twice",
            &path,
        )?;
        let doubled = rewrite(&bytes, QUEUE_MAGIC.len() + 1, 0x03, |body| {
            let mut doubled = body.to_vec();
            doubled.extend_from_slice(&field(0x02, &1u64.to_be_bytes()));
            doubled
        })?;
        refused_and_kept(
            &laptop,
            &messaging,
            &peer,
            &doubled,
            "its field 0x02 appears twice",
            &path,
        )?;
        laptop
            .storage()
            .write_message(&peer, b"not a queue")
            .map_err(io_error)?;
        match messaging.messages.pending(&peer) {
            Err(MessageError::Malformed { .. }) => Ok(()),
            Err(error) => Err(format!(
                "bytes that are not a queue were refused as `{error}`"
            )),
            Ok(pending) => Err(format!(
                "bytes that are not a queue were read as {} envelopes",
                pending.len()
            )),
        }
    })
}

fn refused_and_kept(
    laptop: &Machine,
    messaging: &Messaging,
    peer: &Fingerprint,
    planted: &[u8],
    named: &str,
    path: &std::path::Path,
) -> Result<MessageMalformed, String> {
    laptop
        .storage()
        .write_message(peer, planted)
        .map_err(io_error)?;
    match messages::send(&messaging.messages, peer, b"one more") {
        Err(MessageError::Malformed {
            path: refused,
            reason,
        }) => {
            if refused != path {
                return Err(format!(
                    "a queue of another build was refused naming {}, not {}",
                    refused.display(),
                    path.display()
                ));
            }
            let said = reason.to_string();
            if !said.contains(named) {
                return Err(format!(
                    "a queue of another build was refused as `{said}`, not `{named}`"
                ));
            }
            if laptop.storage().read_message(peer).map_err(io_error)? != planted {
                return Err("the refusal rewrote the queue".to_owned());
            }
            Ok(reason)
        }
        Err(error) => Err(format!(
            "a queue of another build was refused as `{error}`, not as its fields"
        )),
        Ok(envelope) => Err(format!(
            "a queue of another build accepted count {} as well",
            envelope.count()
        )),
    }
}

async fn serving(sim: &Sim, beacon: &TestBeacon) -> Result<(Ready, Fingerprint), String> {
    let connected = ready(sim, beacon, false, Arc::new(NoFloor)).await?;
    connected
        .laptop_messages
        .serve(&connected.laptop_managed.connections, &connected.main);
    connected
        .main_messages
        .serve(&connected.main_managed.connections, &connected.laptop);
    let peer = connected.main.fingerprint();
    Ok((connected, peer))
}

async fn send_and_settle(
    sim: &Sim,
    connected: &Ready,
    peer: &Fingerprint,
    body: &[u8],
    delivered: usize,
) -> Result<Envelope, String> {
    let envelope = messages::send(&connected.laptop_messages.messages, peer, body)
        .map_err(|error| error.to_string())?;
    wait_for(
        sim,
        &connected.main_messages.collected,
        delivered,
        Duration::from_secs(60),
    )
    .await?;
    wait_for_state(
        sim,
        &connected.laptop_messages.messages,
        peer,
        |state| *state == QueueState::Empty,
        Duration::from_secs(60),
    )
    .await?;
    Ok(envelope)
}

fn entry_field(tag: u8, id: &[u8; 16], at: Timestamp, unknown: &[u8]) -> Vec<u8> {
    let mut entry = field(0x01, id);
    entry.extend_from_slice(&field(0x02, &at.unix_seconds().to_be_bytes()));
    entry.extend_from_slice(unknown);
    field(tag, &entry)
}

fn queued_field(id: &[u8; 16], count: u64, at: Timestamp, body: &[u8]) -> Vec<u8> {
    let mut queued = field(0x01, id);
    queued.extend_from_slice(&field(0x02, &count.to_be_bytes()));
    queued.extend_from_slice(&field(0x03, &at.unix_seconds().to_be_bytes()));
    queued.extend_from_slice(&field(0x04, &at.unix_seconds().to_be_bytes()));
    queued.extend_from_slice(&field(0x05, body));
    field(0x03, &queued)
}

pub(crate) fn a_taken_message_leaves_a_receipt() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (connected, peer) = serving(&sim, &beacon).await?;
        let log = connected.laptop.audit()?;
        let before = log.entries().map_err(|error| error.to_string())?.len();
        let envelope = messages::send(&connected.laptop_messages.messages, &peer, b"taken")
            .map_err(|error| error.to_string())?;
        if !connected
            .laptop_messages
            .messages
            .receipts(&peer)
            .map_err(|error| error.to_string())?
            .is_empty()
        {
            return Err("a message that was never answered left a receipt".to_owned());
        }
        wait_for(
            &sim,
            &connected.main_messages.collected,
            1,
            Duration::from_secs(60),
        )
        .await?;
        wait_for_state(
            &sim,
            &connected.laptop_messages.messages,
            &peer,
            |state| *state == QueueState::Empty,
            Duration::from_secs(60),
        )
        .await?;
        let receipts = connected
            .laptop_messages
            .messages
            .receipts(&peer)
            .map_err(|error| error.to_string())?;
        let [receipt] = <[_; 1]>::try_from(receipts).map_err(|receipts: Vec<_>| {
            format!("the take left {} receipts, not one", receipts.len())
        })?;
        if receipt.id() != envelope.id() {
            return Err(
                "the receipt names another identifier than the message was sent under".to_owned(),
            );
        }
        if receipt.recorded_at() < NOW {
            return Err(format!(
                "the receipt's moment {} is before the message was composed",
                receipt.recorded_at()
            ));
        }
        let after = log.entries().map_err(|error| error.to_string())?.len();
        if after != before {
            return Err(format!(
                "the take added {} entries to the log, which is the queue's record and not the \
                 log's",
                after - before
            ));
        }
        if connected.main_messages.collected.len() != 1 {
            return Err("the receiver's caller was not handed the message exactly once".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn a_refused_or_dropped_message_leaves_no_receipt() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let connected = ready(&sim, &beacon, false, Arc::new(NoFloor)).await?;
        let peer = connected.main.fingerprint();
        connected
            .main
            .rights()?
            .withdraw(
                &pair(&connected.laptop, &label("admin")?),
                Capability::WRITE,
                person("owner")?,
            )
            .map_err(|error| error.to_string())?;
        messages::send(
            &connected.laptop_messages.messages,
            &peer,
            b"refused, not taken",
        )
        .map_err(|error| error.to_string())?;
        connected
            .laptop_messages
            .serve(&connected.laptop_managed.connections, &connected.main);
        connected
            .main_messages
            .serve(&connected.main_managed.connections, &connected.laptop);
        wait_for_state(
            &sim,
            &connected.laptop_messages.messages,
            &peer,
            |state| *state == QueueState::Empty,
            Duration::from_secs(120),
        )
        .await?;
        if !connected
            .laptop_messages
            .messages
            .receipts(&peer)
            .map_err(|error| error.to_string())?
            .is_empty()
        {
            return Err("a message the far side refused left a receipt".to_owned());
        }
        let (main, laptop) = paired_machines(&sim)?;
        let idle = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        messages::send(&idle.messages, &main.fingerprint(), b"never answered")
            .map_err(|error| error.to_string())?;
        idle.moment
            .shift(MESSAGE_RETENTION + Duration::from_secs(1));
        let sweep = idle.messages.sweep().map_err(|error| error.to_string())?;
        if sweep.expired != 1 {
            return Err(format!(
                "the sweep dropped {} expired messages, not the one that waited out its \
                 retention",
                sweep.expired
            ));
        }
        if !idle
            .messages
            .receipts(&main.fingerprint())
            .map_err(|error| error.to_string())?
            .is_empty()
        {
            return Err("a message dropped at the end of its life left a receipt".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn a_take_for_a_message_already_gone_leaves_no_receipt() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (mut sending, _endpoint) =
            hand_driven_sender(&sim, &beacon, b"gone before the answer").await?;
        sending
            .laptop
            .storage()
            .write_message(&sending.peer, &queue_head(sending.envelope.count() + 1, 0))
            .map_err(io_error)?;
        sending.answer(ANSWER_TAKEN).await?;
        let applied = sim
            .clock()
            .advance_until(Duration::from_secs(60), Duration::from_secs(1), || {
                sending
                    .managed
                    .connections
                    .traffic(&sending.peer)
                    .is_some_and(|traffic| traffic.taken() == 1)
            })
            .await;
        if !applied {
            return Err("the take answer never reached the sender's round".to_owned());
        }
        if !sending
            .messages
            .messages
            .receipts(&sending.peer)
            .map_err(|error| error.to_string())?
            .is_empty()
        {
            return Err("a take for a message the queue no longer held left a receipt".to_owned());
        }
        Ok(())
    })
}

pub(crate) fn a_receipt_survives_a_restart() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (connected, peer) = serving(&sim, &beacon).await?;
        send_and_settle(&sim, &connected, &peer, b"taken once", 1).await?;
        let before = connected
            .laptop_messages
            .messages
            .receipts(&peer)
            .map_err(|error| error.to_string())?;
        if before.len() != 1 {
            return Err(format!(
                "the take left {} receipts, not the one the restart is about",
                before.len()
            ));
        }
        connected.laptop_messages.stop();
        let restarted = Messaging::open(&sim, &connected.laptop, Arc::new(NoFloor))?;
        let after = restarted
            .messages
            .receipts(&peer)
            .map_err(|error| error.to_string())?;
        if after != before {
            return Err(format!(
                "a restarted layer read {after:?}, not the receipts the take left: {before:?}"
            ));
        }
        Ok(())
    })
}

/// A receipt is kept for the taken identifiers' seven days and no longer.
pub(crate) fn a_receipt_ages_out_after_the_taken_week_even_when_withdrawn() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (connected, peer) = serving(&sim, &beacon).await?;
        send_and_settle(&sim, &connected, &peer, b"taken", 1).await?;
        connected
            .laptop
            .rights()?
            .withdraw_trust(&peer, person("owner")?)
            .map_err(|error| error.to_string())?;
        connected.laptop_messages.moment.shift(
            TAKEN_RETENTION
                .checked_sub(Duration::from_hours(1))
                .ok_or("the taken retention is shorter than an hour")?,
        );
        connected
            .laptop_messages
            .messages
            .sweep()
            .map_err(|error| error.to_string())?;
        let receipts = connected
            .laptop_messages
            .messages
            .receipts(&peer)
            .map_err(|error| error.to_string())?;
        if receipts.len() != 1 {
            return Err(format!(
                "a withdrawn peer's receipt an hour short of the week was {} entries, not one",
                receipts.len()
            ));
        }
        connected
            .laptop_messages
            .moment
            .shift(Duration::from_hours(2));
        connected
            .laptop_messages
            .messages
            .sweep()
            .map_err(|error| error.to_string())?;
        if !connected
            .laptop_messages
            .messages
            .receipts(&peer)
            .map_err(|error| error.to_string())?
            .is_empty()
        {
            return Err(
                "a withdrawn peer's receipt outlived the taken identifiers' week".to_owned(),
            );
        }
        Ok(())
    })
}

pub(crate) fn a_receipt_list_keeps_the_newest_2048() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let messaging = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        let peer = main.fingerprint();
        let mut bytes = queue_head(1, 0);
        for index in 0..MAX_RECEIPTS as u64 + 1 {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&index.to_be_bytes());
            bytes.extend_from_slice(&entry_field(0x05, &id, NOW, &[]));
        }
        laptop
            .storage()
            .write_message(&peer, &bytes)
            .map_err(io_error)?;
        messaging
            .messages
            .sweep()
            .map_err(|error| error.to_string())?;
        let receipts = messaging
            .messages
            .receipts(&peer)
            .map_err(|error| error.to_string())?;
        if receipts.len() != MAX_RECEIPTS {
            return Err(format!(
                "a queue holding {} receipts kept {} of them, not the newest {MAX_RECEIPTS}",
                MAX_RECEIPTS + 1,
                receipts.len()
            ));
        }
        let mut oldest = [0u8; 16];
        oldest[..8].copy_from_slice(&1u64.to_be_bytes());
        if receipts.first().map(|receipt| *receipt.id().as_bytes()) != Some(oldest) {
            return Err("the count bound did not forget the oldest receipt first".to_owned());
        }
        let mut newest = [0u8; 16];
        newest[..8].copy_from_slice(&(MAX_RECEIPTS as u64).to_be_bytes());
        if receipts.last().map(|receipt| *receipt.id().as_bytes()) != Some(newest) {
            return Err("the count bound did not keep the newest receipt".to_owned());
        }
        Ok(())
    })
}
