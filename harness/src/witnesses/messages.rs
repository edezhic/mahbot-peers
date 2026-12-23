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
    RECOVERY_DIALS, Refusal, RefusedReason, Speaker, TAKEN_RETENTION, Timestamp,
};
use mahbot_peers::peer::MAX_TAKEN;
use quinn::Connection;

use crate::beacon::TestBeacon;
use crate::clock::block_on;
use crate::connect::TrustSet;
use crate::machine::Machine;
use crate::messages::{Messaging, NOW, wait_for, wait_for_refused, wait_for_state};
use crate::sim::{Sim, within};

use super::connection::Managed;
use super::rights::{label, paired_machines, person};
use super::support::{
    Ready, binding, exchange_frame, field, holds_bytes, io_error, main_binding, offer_frame, pair,
    ready, single_ending, spawn_keeper, wait_live,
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

fn queue_head(next: u64, last: u64, records: u64) -> Vec<u8> {
    let mut bytes = QUEUE_MAGIC.to_vec();
    bytes.push(3);
    bytes.extend_from_slice(&1u64.to_be_bytes());
    bytes.extend_from_slice(&next.to_be_bytes());
    bytes.extend_from_slice(&last.to_be_bytes());
    bytes.extend_from_slice(&records.to_be_bytes());
    bytes
}

const QUEUE_RECORDS_AT: usize = QUEUE_MAGIC.len() + 1 + 3 * 8;

fn queue_records(bytes: &[u8]) -> u64 {
    u64::from_be_bytes(
        bytes[QUEUE_RECORDS_AT..QUEUE_RECORDS_AT + 8]
            .try_into()
            .expect("a record count is eight bytes"),
    )
}

fn set_queue_records(bytes: &mut [u8], records: u64) {
    bytes[QUEUE_RECORDS_AT..QUEUE_RECORDS_AT + 8].copy_from_slice(&records.to_be_bytes());
}

fn queue_record(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![tag];
    bytes.extend_from_slice(
        &u32::try_from(body.len())
            .expect("a record this case writes fits a u32")
            .to_be_bytes(),
    );
    bytes.extend_from_slice(body);
    bytes
}

fn queued_record(id: &[u8; 16], count: u64, at: Timestamp, body: &[u8]) -> Vec<u8> {
    let mut queued = Vec::with_capacity(40 + body.len());
    queued.extend_from_slice(id);
    queued.extend_from_slice(&count.to_be_bytes());
    queued.extend_from_slice(&at.unix_seconds().to_be_bytes());
    queued.extend_from_slice(&at.unix_seconds().to_be_bytes());
    queued.extend_from_slice(body);
    queue_record(0x01, &queued)
}

fn receipt_record(id: &[u8; 16], at: Timestamp) -> Vec<u8> {
    let mut body = Vec::with_capacity(24);
    body.extend_from_slice(id);
    body.extend_from_slice(&at.unix_seconds().to_be_bytes());
    queue_record(0x03, &body)
}

fn taken_record(id: &[u8; 16], count: u64, at: Timestamp) -> Vec<u8> {
    let mut body = Vec::with_capacity(32);
    body.extend_from_slice(id);
    body.extend_from_slice(&count.to_be_bytes());
    body.extend_from_slice(&at.unix_seconds().to_be_bytes());
    queue_record(0x02, &body)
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
            .split_first_chunk::<4>()
            .ok_or("a field has no length")?;
        let length = usize::try_from(u32::from_be_bytes(*length))
            .map_err(|_| "a field is longer than this host can hold".to_owned())?;
        let (body, after_body) = after_length
            .split_at_checked(length)
            .ok_or("a field runs past the end")?;
        if each == tag && !replaced {
            replaced = true;
            let body = with(body);
            out.push(each);
            out.extend_from_slice(
                &u32::try_from(body.len())
                    .map_err(|_| "a rewritten field is longer than a u32".to_owned())?
                    .to_be_bytes(),
            );
            out.extend_from_slice(&body);
        } else {
            out.push(each);
            out.extend_from_slice(
                &u32::try_from(length)
                    .expect("a field read from a frame fits a u32")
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
        let sim2 = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim2).map_err(io_error)?;
        let connected = ready(&sim2, &beacon, false, Arc::new(NoFloor)).await?;
        connected
            .laptop_messages
            .serve(&connected.laptop_managed.connections, &connected.main);
        connected
            .main_messages
            .serve(&connected.main_managed.connections, &connected.laptop);
        let full = vec![b'z'; MAX_BODY_BYTES];
        messages::send(
            &connected.laptop_messages.messages,
            &connected.main.fingerprint(),
            &full,
        )
        .map_err(|error| error.to_string())?;
        let delivered = wait_for(
            &sim2,
            &connected.main_messages.collected,
            1,
            Duration::from_secs(60),
        )
        .await?;
        if delivered.len() != 1 || delivered[0].body != full {
            return Err(format!(
                "the {MAX_BODY_BYTES}-byte body arrived as {} bytes, not byte-exact",
                delivered.first().map_or(0, |delivery| delivery.body.len())
            ));
        }
        Ok(())
    })
}

pub(crate) fn a_full_queue_is_refused() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let messaging = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        let header = queue_head(1, 0, 0).len() as u64;
        let queued = queued_record(&[0u8; 16], 1, NOW, b"").len() as u64 + MAX_BODY_BYTES as u64;
        let taken = queue_record(0x02, &[0u8; 32]).len() as u64;
        let receipt = receipt_record(&[0u8; 16], NOW).len() as u64;
        let cut = queue_record(0x05, &[0u8; 8]).len() as u64;
        let full_of_largest = header
            + MAX_QUEUE as u64 * queued
            + MAX_TAKEN as u64 * taken
            + MAX_RECEIPTS as u64 * receipt
            + cut;
        if full_of_largest != MAX_MESSAGES_BYTES {
            return Err(format!(
                "a full queue of largest bodies needs {full_of_largest} bytes, not the \
                 {MAX_MESSAGES_BYTES} cap"
            ));
        }
        let mut planted = queue_head(MAX_QUEUE as u64 + 1, 0, MAX_QUEUE as u64);
        for index in 0..MAX_QUEUE {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(index as u64).to_be_bytes());
            planted.extend_from_slice(&queued_record(&id, index as u64 + 1, NOW, b"x"));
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

/// The ceiling is derived from the body cap, and a file over it is refused from its length
/// without being read whole or rewritten.
pub(crate) fn a_queue_that_cannot_grow_is_refused() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let messaging = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        let peer = main.fingerprint();
        let path = mahbot_peers::peer::paths::message_queue(laptop.root.path(), &peer);
        let ceiling = 200u64;
        messages::set_limits(&messaging.messages, ceiling, ceiling, u64::MAX);
        let oversized = ceiling + 1;
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&path)
            .map_err(io_error)?;
        file.set_len(oversized).map_err(io_error)?;
        drop(file);
        laptop
            .storage()
            .set_message_mode(&peer, 0o600)
            .map_err(io_error)?;
        match messaging.messages.pending(&peer) {
            Err(MessageError::Malformed {
                reason: MessageMalformed::TooLarge { bytes },
                ..
            }) if bytes == oversized => {}
            Err(error) => {
                return Err(format!(
                    "a queue past the ceiling refused with `{error}`, not `too large` at \
                     {oversized}"
                ));
            }
            Ok(pending) => {
                return Err(format!(
                    "a queue past the ceiling was read as {} envelopes",
                    pending.len()
                ));
            }
        }
        if std::fs::metadata(&path).map_err(io_error)?.len() != oversized {
            return Err("the refusal rewrote the oversized queue".to_owned());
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
            MESSAGE_MAGIC.len() + 5,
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
            MESSAGE_MAGIC.len() + 5,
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
            MESSAGE_MAGIC.len() + 5,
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
            MESSAGE_MAGIC.len() + 5,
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
    let (endpoint, connection) = raw_connection(sim, peer, trusts, at, window).await?;
    if let Some(version) = version {
        let (mut send, mut recv) = connection
            .open_bi()
            .await
            .map_err(|error| error.to_string())?;
        send.write_all(&exchange_frame(version))
            .await
            .map_err(|error| error.to_string())?;
        send.finish().map_err(|error| error.to_string())?;
        let _ = recv.read_to_end(MAX_EXCHANGE_BYTES).await;
    }
    Ok((endpoint, connection))
}

/// A raw peer that sends `frame` as the connection exchange and answers with the machine's own
/// exchange frame.
pub(super) async fn raw_peer_exchange(
    sim: &Sim,
    peer: &Machine,
    trusts: Fingerprint,
    at: SocketAddr,
    frame: &[u8],
) -> Result<(quinn::Endpoint, Connection, Vec<u8>), String> {
    let (endpoint, connection) = raw_connection(sim, peer, trusts, at, None).await?;
    let answer = raw_exchange(&connection, frame, async { Ok(()) }).await?;
    Ok((endpoint, connection, answer))
}

/// As [`raw_peer_exchange`], running `before_frame` after the exchange stream is opened and
/// before the raw frame is written.
pub(super) async fn raw_peer_exchange_after<F, Fut>(
    sim: &Sim,
    peer: &Machine,
    trusts: Fingerprint,
    at: SocketAddr,
    frame: &[u8],
    before_frame: F,
) -> Result<(quinn::Endpoint, Connection, Vec<u8>), String>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    let (endpoint, connection) = raw_connection(sim, peer, trusts, at, None).await?;
    let answer = raw_exchange(&connection, frame, before_frame()).await?;
    Ok((endpoint, connection, answer))
}

async fn raw_exchange(
    connection: &Connection,
    frame: &[u8],
    before_frame: impl std::future::Future<Output = Result<(), String>>,
) -> Result<Vec<u8>, String> {
    let (mut send, mut recv) = connection
        .open_bi()
        .await
        .map_err(|error| error.to_string())?;
    before_frame.await?;
    send.write_all(frame)
        .await
        .map_err(|error| error.to_string())?;
    send.finish().map_err(|error| error.to_string())?;
    recv.read_to_end(MAX_EXCHANGE_BYTES)
        .await
        .map_err(|error| error.to_string())
}

async fn raw_connection(
    sim: &Sim,
    peer: &Machine,
    trusts: Fingerprint,
    at: SocketAddr,
    window: Option<u32>,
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
        // An append needs a writable queue file, so a read-only queue cannot lose a message it
        // has taken.
        connected
            .laptop
            .storage()
            .set_message_mode(&connected.main.fingerprint(), 0o400)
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
            .set_message_mode(&connected.main.fingerprint(), 0o600)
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
        newer[QUEUE_MAGIC.len()] = 4;
        let refused = refused_and_kept(
            &laptop,
            &messaging,
            &peer,
            &newer,
            "the version byte is 4; this build writes 3",
            &path,
        )?;
        if !refused.person_can_help() {
            return Err("a queue of another version is not a person's to mend".to_owned());
        }
        let top = queue_record(0x7f, b"written-by-another-build");
        let mut with_top = bytes.clone();
        with_top.extend_from_slice(&top);
        set_queue_records(&mut with_top, queue_records(&bytes) + 1);
        refused_and_kept(
            &laptop,
            &messaging,
            &peer,
            &with_top,
            "its field 0x7f is not a record this build reads",
            &path,
        )?;
        let mut wrong_length = bytes.clone();
        wrong_length.extend_from_slice(&queue_record(0x02, &[0u8; 31]));
        set_queue_records(&mut wrong_length, queue_records(&bytes) + 1);
        refused_and_kept(
            &laptop,
            &messaging,
            &peer,
            &wrong_length,
            "its field 0x02 is not 32 bytes",
            &path,
        )?;
        let mut too_many = queue_head(MAX_QUEUE as u64 + 2, 0, MAX_QUEUE as u64 + 1);
        for index in 0..=MAX_QUEUE {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(index as u64).to_be_bytes());
            too_many.extend_from_slice(&queued_record(&id, index as u64 + 1, NOW, b"x"));
        }
        refused_and_kept(
            &laptop,
            &messaging,
            &peer,
            &too_many,
            "its field 0x01 the queue is longer than its cap",
            &path,
        )?;
        // A queue missing the header's next count.
        let mut short_header = QUEUE_MAGIC.to_vec();
        short_header.push(3);
        short_header.extend_from_slice(&1u64.to_be_bytes());
        refused_and_kept(
            &laptop,
            &messaging,
            &peer,
            &short_header,
            "it stops before the byte that follows the magic",
            &path,
        )?;
        let zero_next = queue_head(0, 0, 0);
        refused_and_kept(
            &laptop,
            &messaging,
            &peer,
            &zero_next,
            "its field 0x00 the next count is zero",
            &path,
        )?;
        let huge_records = queue_head(1, 0, u64::MAX);
        refused_and_kept(
            &laptop,
            &messaging,
            &peer,
            &huge_records,
            "its field 0x00 the record count is larger than the queue allows",
            &path,
        )?;
        let empty = queued_record(&[0u8; 16], 1, NOW, b"").len();
        let mut too_long = queue_head(1, 0, 0);
        too_long.resize(too_long.len() + empty + MAX_BODY_BYTES + 1, 0);
        refused_and_kept(
            &laptop,
            &messaging,
            &peer,
            &too_long,
            "the file is longer than its record count allows",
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

/// A crafted journal within the record bound alternating enqueued and removed records keeps only
/// the messages still live after its removals.
pub(crate) fn an_alternating_journal_keeps_only_live_messages() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let messaging = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        let peer = main.fingerprint();
        let pairs = 2048u64;
        let mut alternating = queue_head(pairs + 2, 0, pairs * 2);
        for index in 0..pairs {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(index + 1).to_be_bytes());
            alternating.extend_from_slice(&queued_record(&id, index + 1, NOW, b"x"));
            alternating.extend_from_slice(&queue_record(0x04, &id));
        }
        laptop
            .storage()
            .write_message(&peer, &alternating)
            .map_err(io_error)?;
        let after = messages::send(&messaging.messages, &peer, b"after alternating")
            .map_err(|error| error.to_string())?;
        let pending = messaging
            .messages
            .pending(&peer)
            .map_err(|error| error.to_string())?;
        if pending.len() != 1 || pending[0].id() != after.id() {
            return Err(format!(
                "an alternating enqueued/removed journal left {} live messages, not the one enqueued after it",
                pending.len()
            ));
        }
        Ok(())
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
            .write_message(
                &sending.peer,
                &queue_head(sending.envelope.count() + 1, 0, 0),
            )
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

pub(crate) fn a_receipt_list_keeps_the_newest_65536() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let messaging = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        let peer = main.fingerprint();
        let mut bytes = queue_head(1, 0, MAX_RECEIPTS as u64 + 1);
        for index in 0..MAX_RECEIPTS as u64 + 1 {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&index.to_be_bytes());
            bytes.extend_from_slice(&receipt_record(&id, NOW));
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

pub(crate) fn a_taken_list_keeps_the_newest_65536() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let messaging = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        let peer = main.fingerprint();
        let mut bytes = queue_head(1, 0, MAX_TAKEN as u64 + 1);
        for index in 0..MAX_TAKEN as u64 + 1 {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&index.to_be_bytes());
            bytes.extend_from_slice(&taken_record(&id, index + 1, NOW));
        }
        laptop
            .storage()
            .write_message(&peer, &bytes)
            .map_err(io_error)?;
        let taken =
            messages::taken(&messaging.messages, &peer).map_err(|error| error.to_string())?;
        if taken.len() != MAX_TAKEN {
            return Err(format!(
                "a queue holding {} taken identifiers kept {} of them, not the newest \
                 {MAX_TAKEN}",
                MAX_TAKEN + 1,
                taken.len()
            ));
        }
        let mut oldest = [0u8; 16];
        oldest[..8].copy_from_slice(&1u64.to_be_bytes());
        if taken.first().map(|id| *id.as_bytes()) != Some(oldest) {
            return Err(
                "the count bound did not forget the oldest taken identifier first".to_owned(),
            );
        }
        let mut newest = [0u8; 16];
        newest[..8].copy_from_slice(&(MAX_TAKEN as u64).to_be_bytes());
        if taken.last().map(|id| *id.as_bytes()) != Some(newest) {
            return Err("the count bound did not keep the newest taken identifier".to_owned());
        }
        Ok(())
    })
}

/// A receiving product's refusal is its own typed answer; the sender drops the message at once and
/// records the reason in its own log, so its product can learn of it.
pub(crate) fn a_product_refuses_a_message_and_the_sender_drops_it() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let connected = ready(&sim, &beacon, false, Arc::new(NoFloor)).await?;
        let peer = connected.main.fingerprint();
        let connection = wait_live(&sim, &connected.laptop_managed.connections, &peer).await?;
        connected
            .main_messages
            .serve(&connected.main_managed.connections, &connected.laptop);
        connected.main_messages.collected.refuse();
        let envelope = messages::send(
            &connected.laptop_messages.messages,
            &peer,
            b"the product will not take this",
        )
        .map_err(|error| error.to_string())?;
        let message = Message::new(envelope, b"the product will not take this".to_vec())
            .map_err(|error| error.to_string())?;
        let answer = within(
            &sim,
            Duration::from_secs(60),
            offer_raw(&connection, &message),
        )
        .await??;
        if answer != Answer::RefusedByProduct {
            return Err(format!(
                "a refusing product answered `{answer:?}`, not the typed product refusal"
            ));
        }
        if !connected.main_messages.collected.is_empty() {
            return Err("a refusing product still handed the message to its caller".to_owned());
        }
        let receiver_acts = connected
            .main
            .audit()?
            .entries()
            .map_err(|error| error.to_string())?
            .into_iter()
            .map(|entry| entry.act)
            .collect::<Vec<_>>();
        if !receiver_acts.iter().any(|act| {
            matches!(
                act,
                Act::Refused {
                    refusal: Refusal::Product,
                    capability: Capability::WRITE,
                    ..
                }
            )
        }) {
            return Err("the receiving product's refusal left no refusal row".to_owned());
        }
        connected
            .laptop_messages
            .serve(&connected.laptop_managed.connections, &connected.main);
        wait_for_state(
            &sim,
            &connected.laptop_messages.messages,
            &peer,
            |state| *state == QueueState::Empty,
            Duration::from_secs(60),
        )
        .await?;
        if !connected
            .laptop_messages
            .messages
            .receipts(&peer)
            .map_err(|error| error.to_string())?
            .is_empty()
        {
            return Err("a product-refused message left a receipt".to_owned());
        }
        let sender_acts = connected
            .laptop
            .audit()?
            .entries()
            .map_err(|error| error.to_string())?
            .into_iter()
            .map(|entry| entry.act)
            .collect::<Vec<_>>();
        if !sender_acts.iter().any(|act| {
            matches!(
                act,
                Act::MessageRefused {
                    peer: named,
                    id,
                    count,
                    reason: RefusedReason::Product,
                } if *named == peer
                    && *id == *envelope.id().as_bytes()
                    && *count == envelope.count()
            )
        }) {
            return Err(
                "the sender's log does not name the product's refusal for the message".to_owned(),
            );
        }
        if !connected.main_messages.collected.is_empty() {
            return Err("a refused message reached the receiving product".to_owned());
        }
        connected.main_messages.collected.allow();
        messages::send(
            &connected.laptop_messages.messages,
            &peer,
            b"the product will take this one",
        )
        .map_err(|error| error.to_string())?;
        let delivered = wait_for(
            &sim,
            &connected.main_messages.collected,
            1,
            Duration::from_secs(60),
        )
        .await?;
        if delivered[0].gap.is_some() {
            return Err(format!(
                "the message after a refused one reported a gap: {:?}",
                delivered[0].gap
            ));
        }
        connected.main_messages.collected.refuse();
        let laptop_audit = connected.laptop.storage().read_audit().map_err(io_error)?;
        connected
            .laptop
            .storage()
            .write_audit(b"not an audit")
            .map_err(io_error)?;
        messages::send(
            &connected.laptop_messages.messages,
            &peer,
            b"the sender cannot record the refusal",
        )
        .map_err(|error| error.to_string())?;
        let endings = within(
            &sim,
            Duration::from_secs(60),
            connected.laptop_messages.endings(),
        )
        .await?;
        if !endings
            .iter()
            .any(|ending| matches!(ending, Err(text) if text.contains("audit")))
        {
            return Err(format!(
                "a refusal the sender could not audit ended the service as `{endings:?}`, not an audit fault"
            ));
        }
        let kept = connected
            .laptop_messages
            .messages
            .pending(&peer)
            .map_err(|error| error.to_string())?;
        if kept.len() != 1 {
            return Err(format!(
                "a message whose refusal could not be audited left {} queued messages, not one",
                kept.len()
            ));
        }
        connected
            .laptop
            .storage()
            .write_audit(&laptop_audit)
            .map_err(io_error)?;
        connected
            .laptop_messages
            .serve(&connected.laptop_managed.connections, &connected.main);
        wait_for_state(
            &sim,
            &connected.laptop_messages.messages,
            &peer,
            |state| *state == QueueState::Empty,
            Duration::from_secs(60),
        )
        .await?;
        let main_audit = connected.main.storage().read_audit().map_err(io_error)?;
        connected
            .main
            .storage()
            .write_audit(b"not an audit")
            .map_err(io_error)?;
        messages::send(
            &connected.laptop_messages.messages,
            &peer,
            b"the receiver cannot record the refusal",
        )
        .map_err(|error| error.to_string())?;
        let receiver_endings = within(
            &sim,
            Duration::from_secs(60),
            connected.main_messages.endings(),
        )
        .await?;
        if !receiver_endings
            .iter()
            .any(|ending| matches!(ending, Err(text) if text.contains("audit")))
        {
            return Err(format!(
                "a receiver refusal the receiver could not audit ended the service as `{receiver_endings:?}`, not an audit fault"
            ));
        }
        let before_retry = connected.main_messages.collected.refused_len();
        connected
            .main
            .storage()
            .write_audit(&main_audit)
            .map_err(io_error)?;
        connected
            .main_messages
            .serve(&connected.main_managed.connections, &connected.laptop);
        let refused = wait_for_refused(
            &sim,
            &connected.main_messages.collected,
            before_retry + 1,
            Duration::from_secs(60),
        )
        .await?;
        if let Some(delivery) = refused.last()
            && delivery.gap.is_some()
        {
            return Err(format!(
                "a refusal the receiver could not audit made the retry report a gap: {:?}",
                delivery.gap
            ));
        }
        Ok(())
    })
}

/// One enqueue or take appends one record; it does not rewrite the file, and a torn tail is cut by
/// the next write.
pub(crate) fn the_queue_appends_and_cuts_a_torn_tail() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let messaging = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        let peer = main.fingerprint();
        let path = mahbot_peers::peer::paths::message_queue(laptop.root.path(), &peer);
        messages::send(&messaging.messages, &peer, b"first").map_err(|error| error.to_string())?;
        let before = std::fs::read(&path).map_err(io_error)?;
        #[cfg(unix)]
        let before_ino = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&path).map_err(io_error)?.ino()
        };
        messages::send(&messaging.messages, &peer, b"second").map_err(|error| error.to_string())?;
        let after = std::fs::read(&path).map_err(io_error)?;
        let header = queue_head(1, 0, 0).len();
        if !after[header..].starts_with(&before[header..]) || after.len() <= before.len() {
            return Err("a second enqueue rewrote the queue instead of appending to it".to_owned());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if std::fs::metadata(&path).map_err(io_error)?.ino() != before_ino {
                return Err("a second enqueue replaced the queue file".to_owned());
            }
        }
        let torn = [0x01u8, 0, 0];
        {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .map_err(io_error)?;
            file.write_all(&torn).map_err(io_error)?;
        }
        let third = messages::send(&messaging.messages, &peer, b"third")
            .map_err(|error| error.to_string())?;
        let pending = messaging
            .messages
            .pending(&peer)
            .map_err(|error| error.to_string())?;
        if pending.len() != 3 || pending.last().map(Envelope::id) != Some(third.id()) {
            return Err(format!(
                "a queue with a torn tail recovered {} messages, not the three enqueued",
                pending.len()
            ));
        }
        let cut = std::fs::read(&path).map_err(io_error)?;
        let expected = after.len()
            + queued_record(
                third.id().as_bytes(),
                third.count(),
                third.composed_at(),
                b"third",
            )
            .len();
        if cut.len() != expected {
            return Err(format!(
                "the next enqueue left the queue {} bytes, not the {expected} that cut the torn tail",
                cut.len()
            ));
        }

        let sim2 = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim2).map_err(io_error)?;
        let connected = ready(&sim2, &beacon, false, Arc::new(NoFloor)).await?;
        let taken_peer = connected.main.fingerprint();
        let taken_path =
            mahbot_peers::peer::paths::message_queue(connected.laptop.root.path(), &taken_peer);
        messages::send(&connected.laptop_messages.messages, &taken_peer, b"taken")
            .map_err(|error| error.to_string())?;
        let before_take = std::fs::read(&taken_path).map_err(io_error)?;
        #[cfg(unix)]
        let take_ino = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&taken_path).map_err(io_error)?.ino()
        };
        connected
            .laptop_messages
            .serve(&connected.laptop_managed.connections, &connected.main);
        connected
            .main_messages
            .serve(&connected.main_managed.connections, &connected.laptop);
        wait_for(
            &sim2,
            &connected.main_messages.collected,
            1,
            Duration::from_secs(60),
        )
        .await?;
        wait_for_state(
            &sim2,
            &connected.laptop_messages.messages,
            &taken_peer,
            |state| *state == QueueState::Empty,
            Duration::from_secs(60),
        )
        .await?;
        let after_take = std::fs::read(&taken_path).map_err(io_error)?;
        if !after_take[header..].starts_with(&before_take[header..])
            || after_take.len() <= before_take.len()
        {
            return Err("a take rewrote the queue instead of appending its receipt".to_owned());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if std::fs::metadata(&taken_path).map_err(io_error)?.ino() != take_ino {
                return Err("a take replaced the queue file".to_owned());
            }
        }
        Ok(())
    })
}

/// Compaction rewrites the live entries under the next generation, re-basing every body offset so
/// the queue reads the same and later appends continue at the new end.
pub(crate) fn the_queue_compacts_under_the_next_generation() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let messaging = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        let peer = main.fingerprint();
        let path = mahbot_peers::peer::paths::message_queue(laptop.root.path(), &peer);
        for body in [
            b"first".as_slice(),
            b"second".as_slice(),
            b"third".as_slice(),
        ] {
            messages::send(&messaging.messages, &peer, body).map_err(|error| error.to_string())?;
        }
        let before = std::fs::read(&path).map_err(io_error)?;
        let at = QUEUE_MAGIC.len() + 1;
        let generation = u64::from_be_bytes(
            before
                .get(at..at + 8)
                .ok_or("the queue header is shorter than its generation")?
                .try_into()
                .expect("a generation is eight bytes"),
        );
        messages::compact(&messaging.messages, &peer).map_err(|error| error.to_string())?;
        let after = std::fs::read(&path).map_err(io_error)?;
        let found = u64::from_be_bytes(
            after
                .get(at..at + 8)
                .ok_or("the rewritten queue has no generation")?
                .try_into()
                .expect("a generation is eight bytes"),
        );
        if found != generation.wrapping_add(1) {
            return Err(format!(
                "compaction left generation {found}, not {}",
                generation.wrapping_add(1)
            ));
        }
        if !after.starts_with(QUEUE_MAGIC) || after.len() != before.len() {
            return Err(format!(
                "compaction rewrote {} bytes over {}, not the same live entries",
                after.len(),
                before.len()
            ));
        }
        let pending = messaging
            .messages
            .pending(&peer)
            .map_err(|error| error.to_string())?;
        if pending.len() != 3 {
            return Err(format!(
                "compaction left {} queued messages, not three",
                pending.len()
            ));
        }
        for body in [
            b"first".as_slice(),
            b"second".as_slice(),
            b"third".as_slice(),
        ] {
            if !after.windows(body.len()).any(|window| window == body) {
                return Err(format!(
                    "compaction did not copy the body {:?}",
                    String::from_utf8_lossy(body)
                ));
            }
        }
        let head = messages::head(&messaging.messages, &peer)
            .map_err(|error| error.to_string())?
            .ok_or("compaction left the queue without its head")?;
        if head.body() != b"first" {
            return Err(format!(
                "compaction re-based the head body to {:?}, not \"first\"",
                String::from_utf8_lossy(head.body())
            ));
        }
        messages::send(&messaging.messages, &peer, b"fourth").map_err(|error| error.to_string())?;
        let appended = std::fs::read(&path).map_err(io_error)?;
        let header = queue_head(1, 0, 0).len();
        if !appended[header..].starts_with(&after[header..]) || appended.len() <= after.len() {
            return Err("an append after compaction did not continue at its new end".to_owned());
        }
        Ok(())
    })
}

/// A record that would cross the queue ceiling compacts the live entries under the next
/// generation, from either enqueue or a journal commit, without materialising a multi-gigabyte
/// file.
pub(crate) fn the_queue_compacts_at_its_ceiling() -> Result<(), String> {
    block_on(async {
        let ceiling = 150u64;
        let header = queue_head(1, 0, 0).len() as u64;
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let messaging = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        let peer = main.fingerprint();
        let path = mahbot_peers::peer::paths::message_queue(laptop.root.path(), &peer);
        messages::set_limits(&messaging.messages, ceiling, ceiling, u64::MAX);
        let first = messages::send(&messaging.messages, &peer, b"one")
            .map_err(|error| error.to_string())?;
        messages::remove(&messaging.messages, &peer, &first.id())
            .map_err(|error| error.to_string())?;
        let second = messages::send(&messaging.messages, &peer, b"two")
            .map_err(|error| error.to_string())?;
        let after = std::fs::read(&path).map_err(io_error)?;
        let at = QUEUE_MAGIC.len() + 1;
        let generation = u64::from_be_bytes(
            after
                .get(at..at + 8)
                .ok_or("the compacted queue has no generation")?
                .try_into()
                .expect("a generation is eight bytes"),
        );
        let expected = header
            + queued_record(
                second.id().as_bytes(),
                second.count(),
                second.composed_at(),
                b"two",
            )
            .len() as u64;
        if generation != 2 || after.len() as u64 != expected {
            return Err(format!(
                "the ceiling enqueue left generation {generation} and {} bytes, not generation 2 and the one compacted record ({expected} bytes)",
                after.len()
            ));
        }
        let head = messages::head(&messaging.messages, &peer)
            .map_err(|error| error.to_string())?
            .ok_or("the ceiling enqueue left no head")?;
        if head.body() != b"two" {
            return Err("the ceiling enqueue did not keep the new body".to_owned());
        }

        let sim2 = Sim::new().map_err(io_error)?;
        let (main2, laptop2) = paired_machines(&sim2)?;
        let messaging2 = Messaging::open(&sim2, &laptop2, Arc::new(NoFloor))?;
        let peer2 = main2.fingerprint();
        let path2 = mahbot_peers::peer::paths::message_queue(laptop2.root.path(), &peer2);
        messages::set_limits(&messaging2.messages, ceiling, ceiling, u64::MAX);
        let first2 = messages::send(&messaging2.messages, &peer2, b"one")
            .map_err(|error| error.to_string())?;
        let second2 = messages::send(&messaging2.messages, &peer2, b"two")
            .map_err(|error| error.to_string())?;
        messages::remove(&messaging2.messages, &peer2, &first2.id())
            .map_err(|error| error.to_string())?;
        let after2 = std::fs::read(&path2).map_err(io_error)?;
        let generation2 = u64::from_be_bytes(
            after2
                .get(at..at + 8)
                .ok_or("the compacted queue has no generation")?
                .try_into()
                .expect("a generation is eight bytes"),
        );
        let expected2 = header
            + queued_record(
                second2.id().as_bytes(),
                second2.count(),
                second2.composed_at(),
                b"two",
            )
            .len() as u64;
        if generation2 != 2 || after2.len() as u64 != expected2 {
            return Err(format!(
                "the ceiling commit left generation {generation2} and {} bytes, not generation 2 and the one compacted record ({expected2} bytes)",
                after2.len()
            ));
        }
        let pending = messaging2
            .messages
            .pending(&peer2)
            .map_err(|error| error.to_string())?;
        if pending.len() != 1 || pending[0].id() != second2.id() {
            return Err(format!(
                "the ceiling commit left {} messages, not the one that survived",
                pending.len()
            ));
        }
        Ok(())
    })
}

/// A full queue churns above its live ceiling within the file's churn room without rewriting on
/// every take and enqueue, and compacts once the file bound is crossed.
pub(crate) fn a_full_queue_churns_without_rewriting_every_message() -> Result<(), String> {
    block_on(async {
        let header = queue_head(1, 0, 0).len() as u64;
        let queued = queued_record(&[0u8; 16], 1, NOW, b"x").len() as u64;
        let removed = queue_record(0x04, &[0u8; 16]).len() as u64;
        let live_ceiling = header + MAX_QUEUE as u64 * queued;
        let cycles = 5u64;
        let file_ceiling = live_ceiling + cycles * (queued + removed);
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let messaging = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        let peer = main.fingerprint();
        let path = mahbot_peers::peer::paths::message_queue(laptop.root.path(), &peer);
        messages::set_limits(&messaging.messages, live_ceiling, file_ceiling, u64::MAX);
        let mut planted = queue_head(MAX_QUEUE as u64 + 1, 0, MAX_QUEUE as u64);
        for index in 0..MAX_QUEUE {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(index as u64 + 1).to_be_bytes());
            planted.extend_from_slice(&queued_record(&id, index as u64 + 1, NOW, b"x"));
        }
        laptop
            .storage()
            .write_message(&peer, &planted)
            .map_err(io_error)?;
        for _ in 0..cycles {
            let pending = messaging
                .messages
                .pending(&peer)
                .map_err(|error| error.to_string())?;
            let id = pending
                .first()
                .ok_or("the planted full queue holds no message")?
                .id();
            messages::remove(&messaging.messages, &peer, &id).map_err(|error| error.to_string())?;
            messages::send(&messaging.messages, &peer, b"x").map_err(|error| error.to_string())?;
        }
        let at = QUEUE_MAGIC.len() + 1;
        let after = std::fs::read(&path).map_err(io_error)?;
        let generation = u64::from_be_bytes(
            after
                .get(at..at + 8)
                .ok_or("the churned queue has no generation")?
                .try_into()
                .expect("a generation is eight bytes"),
        );
        if generation != 1 || after.len() as u64 != file_ceiling {
            return Err(format!(
                "full-queue churn left generation {generation} and {} bytes, not generation 1 \
                 and the {file_ceiling}-byte file bound",
                after.len()
            ));
        }
        let pending = messaging
            .messages
            .pending(&peer)
            .map_err(|error| error.to_string())?;
        let id = pending
            .first()
            .ok_or("the churned full queue holds no message")?
            .id();
        messages::remove(&messaging.messages, &peer, &id).map_err(|error| error.to_string())?;
        let after = std::fs::read(&path).map_err(io_error)?;
        let generation = u64::from_be_bytes(
            after
                .get(at..at + 8)
                .ok_or("the compacted churn queue has no generation")?
                .try_into()
                .expect("a generation is eight bytes"),
        );
        let expected = live_ceiling - queued;
        if generation != 2 || after.len() as u64 != expected {
            return Err(format!(
                "churn past the file bound left generation {generation} and {} bytes, not \
                 generation 2 and the {expected} live bytes",
                after.len()
            ));
        }
        Ok(())
    })
}

/// A tombstone tail past the compaction threshold is compacted on the next write, from either
/// enqueue or a journal commit.
pub(crate) fn the_queue_compacts_its_tombstones() -> Result<(), String> {
    block_on(async {
        let header = queue_head(1, 0, 0).len() as u64;
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let messaging = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        let peer = main.fingerprint();
        let path = mahbot_peers::peer::paths::message_queue(laptop.root.path(), &peer);
        messages::set_limits(
            &messaging.messages,
            MAX_MESSAGES_BYTES,
            MAX_MESSAGES_BYTES,
            1,
        );
        let first = messages::send(&messaging.messages, &peer, b"one")
            .map_err(|error| error.to_string())?;
        messages::remove(&messaging.messages, &peer, &first.id())
            .map_err(|error| error.to_string())?;
        messages::send(&messaging.messages, &peer, b"two").map_err(|error| error.to_string())?;
        let after = std::fs::read(&path).map_err(io_error)?;
        let at = QUEUE_MAGIC.len() + 1;
        let generation = u64::from_be_bytes(
            after
                .get(at..at + 8)
                .ok_or("the compacted queue has no generation")?
                .try_into()
                .expect("a generation is eight bytes"),
        );
        if generation != 2 || after.len() as u64 <= header {
            return Err(format!(
                "the tombstone enqueue left generation {generation} and {} bytes, not a compacted \
                 journal with the new message",
                after.len()
            ));
        }

        let sim2 = Sim::new().map_err(io_error)?;
        let (main2, laptop2) = paired_machines(&sim2)?;
        let messaging2 = Messaging::open(&sim2, &laptop2, Arc::new(NoFloor))?;
        let peer2 = main2.fingerprint();
        let path2 = mahbot_peers::peer::paths::message_queue(laptop2.root.path(), &peer2);
        messages::set_limits(
            &messaging2.messages,
            MAX_MESSAGES_BYTES,
            MAX_MESSAGES_BYTES,
            0,
        );
        let first2 = messages::send(&messaging2.messages, &peer2, b"one")
            .map_err(|error| error.to_string())?;
        messages::remove(&messaging2.messages, &peer2, &first2.id())
            .map_err(|error| error.to_string())?;
        let after2 = std::fs::read(&path2).map_err(io_error)?;
        let generation2 = u64::from_be_bytes(
            after2
                .get(at..at + 8)
                .ok_or("the compacted queue has no generation")?
                .try_into()
                .expect("a generation is eight bytes"),
        );
        if generation2 != 2 || after2.len() as u64 != header {
            return Err(format!(
                "the tombstone commit left generation {generation2} and {} bytes, not generation \
                 2 and the bare header ({header} bytes)",
                after2.len()
            ));
        }
        Ok(())
    })
}
