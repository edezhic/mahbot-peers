//! Message-layer cases: the queue, its format, the offer, the receiver's answers and
//! the rights around them.
//!
//! Every case runs over the simulated link and the injected clock, and every delivery
//! is read from the sink the layer was built with. Nothing here opens a socket or
//! starts a process; the messages travel over the pair's own direct connection.
//!
//! # What a case may not assume
//!
//! The layer reads no clock: the moment a case composes at is [`NOW`] plus the virtual
//! time it has moved, and a retention or a window is measured in that same time. A
//! case that advances the clock advances it for both machines, because the simulation
//! has one.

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

/// Offer one message by hand, as the sender's own service would.
async fn offer_raw(connection: &Connection, message: &Message) -> Result<Answer, String> {
    let bytes = message.encode().map_err(|error| error.to_string())?;
    offer_bytes(connection, &bytes).await
}

/// Offer one frame's bytes and read the answer, so a case can send a frame the typed
/// messages would not produce.
async fn offer_bytes(connection: &Connection, bytes: &[u8]) -> Result<Answer, String> {
    messages::decode_answer(&offer_frame(connection, bytes, ANSWER_BYTES).await?)
        .map_err(|error| error.to_string())
}

/// How many bytes of an answer a case reads. Comfortably more than the longest answer this
/// build writes — a magic, a form, a status and one four-byte delay — so a longer answer
/// does not turn the rig's read into a failure of its own.
const ANSWER_BYTES: usize = 256;

/// How many bytes of an offer a case reads: the frame this build writes is a body at its cap
/// plus its envelope, with room to spare.
const OFFER_BYTES: usize = MAX_BODY_BYTES + 256;

/// How long a service may take to end when the case is showing *which* path met the refusal:
/// a round is `MESSAGE_POLL` and the service's own sweep is `SWEEP_EVERY`, so a few seconds
/// cannot be the sweep.
const PROMPT: Duration = Duration::from_secs(5);

/// How long a case waits for a service to end when it only cares that it did.
const LONG: Duration = Duration::from_secs(120);

/// The bytes a message frame opens with: the offset of its form byte is this length.
const MESSAGE_MAGIC: &[u8] = b"mahbot-peer-message";

/// The bytes a queue file opens with: the offset of its version byte is this length.
const QUEUE_MAGIC: &[u8] = b"mahbot-peer-messages";

/// The bytes an answer frame opens with.
const ANSWER_MAGIC: &[u8] = b"mahbot-peer-answer";

/// A queue file's header: the magic, the version, the next count and the high-water count.
fn queue_head(next: u64, last: u64) -> Vec<u8> {
    let mut bytes = QUEUE_MAGIC.to_vec();
    bytes.push(1);
    bytes.extend_from_slice(&field(0x01, &next.to_be_bytes()));
    bytes.extend_from_slice(&field(0x02, &last.to_be_bytes()));
    bytes
}

/// The frame with the body of its first `tag` field replaced by `with`'s answer, keeping
/// its magic, the byte after it and every other field as they are.
///
/// One walk for the two shapes a case has to produce: a queue file whose queued message carries
/// a field this build does not write, and a message frame whose count a sender renumbered.
/// `head` is the magic and the byte after it, which are copied and never walked. A frame with no such
/// field is a mistake in the case, not a frame the format allows, so it is an error.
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

/// Two machines a person paired, each remembering the other's address.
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

// ---------------------------------------------------------------------------
// The queue
// ---------------------------------------------------------------------------

/// A message is durable in the sender's queue before any connection, named once and
/// counted within the pair, and its body is stored exactly as it was composed.
pub(crate) fn a_message_is_queued_and_stored_as_written() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let messaging = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        // A body a rendering would change: a newline, a tab and a non-ASCII byte.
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
        // The escaped spelling of the newline is two bytes, and neither is in the body.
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

/// A body is bounded: one of exactly the cap is queued, one byte more is refused, and the
/// refusal writes nothing.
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

/// A pair's queue is bounded, and a full queue refuses the next message instead of
/// dropping an older one.
pub(crate) fn a_full_queue_is_refused() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        let messaging = Messaging::open(&sim, &laptop, Arc::new(NoFloor))?;
        for index in 0..MAX_QUEUE {
            messages::send(
                &messaging.messages,
                &main.fingerprint(),
                format!("message {index}").as_bytes(),
            )
            .map_err(|error| error.to_string())?;
        }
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

/// A sender's queue survives the sender's restart: the machine closes its endpoint, comes
/// back over the same root, and a layer opened afresh on it reads the same messages, in the
/// same order, with their bodies and counts.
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
        // The sending machine restarts, as the receiving one does in its own case: its
        // endpoint closes, its identity and records are read from the root again, and it
        // comes back at a fresh address. Nothing re-pairs it — the pairing is in the root,
        // and this case is about the queue — so the address is not needed.
        let _moved = laptop.restart().await?;
        laptop.reopen_records()?;
        // A new layer, a new sink: everything it knows is the root.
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

/// A queue that cannot grow is refused: a file filled with the identifiers this machine took,
/// to just under the cap, takes no further message, and the refusal leaves the file exactly as
/// it was.
///
/// The cap is the module's own `MAX_MESSAGES_BYTES`, and one queued message is tens of bytes, so
/// the planted file leaves less than one message's room. A taken identifier is the field to pad
/// with: it is the one the format repeats without a bound of its own on read, and the write path
/// never sheds it — a receipt would be shed to make the room.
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

/// A message untaken after the retention is dropped, and the drop is recorded once.
///
/// The pair has no binding and no claim, so nothing ever names it: the queue waits for a pair that
/// never comes, and the message expires with the sender's own drop entry rather than being offered.
/// This is the sweep a machine's cadence runs, driven here at the layer.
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
        // The layer reads one clock, so the case moves that clock rather than passing a
        // second moment beside it: nothing is expired before its own retention.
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

/// Withdrawing trust drops that pair's queue, records why, and refuses the next message.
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

/// A running service sweeps its own queue: a trust withdrawn while the service runs drops
/// the queue and records it, without the caller ever sweeping by hand.
///
/// This is what a product that runs only the services relies on, and it is the difference
/// between `serve`'s own sweep and the explicit [`Messages::sweep`] a case calls.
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
        // One `SWEEP_EVERY` and a second: the service's own round sweeps its peer, and the
        // case never calls `sweep`.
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

/// A message for a pair closed by three failed comparisons is refused before it is
/// written, and a withdrawn trust is still answered as withdrawn.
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
        // A closed pair a person then untrusts is answered as withdrawn: the withdrawal is
        // checked first, so the answer names the act that removed the rights.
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

// ---------------------------------------------------------------------------
// The offer and the answer
// ---------------------------------------------------------------------------

/// The same envelope offered three times reaches the receiver's caller once and the two later
/// offers are answered `already taken`; a fresh identifier under a count already delivered is
/// taken, with the rewind declared.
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
        let connection = laptop_managed
            .connections
            .connect(&laptop_managed.endpoint, &main.fingerprint())
            .await
            .map_err(|error| error.to_string())?;
        wait_live(&sim, &main_managed.connections, &laptop.fingerprint()).await?;
        wait_live(&sim, &laptop_managed.connections, &main.fingerprint()).await?;
        // Only the receiving machine's service runs: the sender's queue would offer the
        // same envelope itself, and the case could no longer count the answers.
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
        // The identifier is what catches a sender that renumbered a message it had already
        // sent: the count is above the one taken, and the answer is still "already taken".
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
        // A fresh identifier under a count this machine remembers taking is delivered: only a
        // remembered identifier suppresses a message, and the count is declared, not obeyed.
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

/// The receiver's memory of taken identifiers is in its root: a layer reopened over the
/// same root still answers `already taken` for an identifier it holds, and a fresh one under
/// a count it has delivered is taken with the rewind declared.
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
        let connection = laptop_managed
            .connections
            .connect(&laptop_managed.endpoint, &main.fingerprint())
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
        // The receiving machine restarts: its endpoint closes, its identity and records
        // are read from the root again, and it comes back at the address the sender
        // remembers. What it remembers about the message is the file, not a value that
        // answered the first offer.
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
        let connection = laptop_managed
            .connections
            .connect(&laptop_managed.endpoint, &main.fingerprint())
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
        // The offer above is answered on its identifier alone, which the restart had to read
        // back. The next one keeps that identifier under a higher count, so the identifier
        // answers it too; the last carries a fresh identifier under a count already
        // delivered, so it is taken and the rewind is declared.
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
        // A fresh identifier under a count the restarted machine remembers delivering is
        // taken, and the count it read back is what declares the rewind.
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

/// A message the receiver took is never recorded as a drop.
///
/// A sender's queue can hold a message the receiver already took: a removal that met another
/// writer leaves it, and a root restored from a backup brings it back. Offered again, it is
/// answered `already taken` — the receiver's own record says it reached a caller — so the
/// sender drops its copy and writes no drop entry. A drop entry here would be a record of
/// something that did not happen, in the one file a person reads to learn what did.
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
        // The queue as it stands before the offer: a copy of it is what a backup holds, and
        // what the case puts back once the message has been taken.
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
        // The taken message is back in the sender's queue, as a restore leaves it.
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

/// A sender whose queue was lost counts again from one, and the count neither destroys its
/// message nor goes unmentioned: the message is delivered with the rewind declared.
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
        // The sender's queue is lost, as a root restored from an older backup is, and its
        // count starts again at one with a fresh identifier.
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
        // Only a remembered identifier suppresses a message: a fresh one under a count this
        // machine has already delivered arrives, with the rewind declared and nothing missing.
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
        // Nothing was lost, so the sender writes no drop entry: one here would be a record of a
        // message that reached a caller.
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

/// A queue composed while the peer was away waits for the pair and arrives when the peer returns,
/// in order.
pub(crate) fn the_queue_waits_for_the_pair_and_a_message_composed_while_away_arrives()
-> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (main, laptop) = paired_machines(&sim)?;
        // The main decides; the laptop has neither a binding nor a claim yet.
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
        // Nothing has connected, so there is no pair to name: the queue says so.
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

/// Messages from one machine arrive in the order of the sender's count, and two peers'
/// counts are independent.
pub(crate) fn order_is_kept_within_a_pair_and_two_peers_do_not_share_it() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let receiver = sim.machine().map_err(io_error)?;
        let first = sim.machine().map_err(io_error)?;
        let second = sim.machine().map_err(io_error)?;
        pair_up(&receiver, &first)?;
        pair_up(&receiver, &second)?;
        // The receiver decides for both, so both senders are shown a claim.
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
        // Interleaved, so a shared counter would show up as one run of six.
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

/// A count that jumps is declared as a gap instead of being renumbered or continued
/// silently.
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
        // The sender's service never runs: the envelopes are minted, and the case offers
        // the first and the third by hand.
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
        let connection = laptop_managed
            .connections
            .connect(&laptop_managed.endpoint, &main.fingerprint())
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

/// A queue that cannot be read ends the service: a queue file replaced by bytes that are
/// not a queue is not a queue with nothing in it, so the service stops and hands back the
/// refusal instead of answering nothing. Both services are shown — the receiver's, whose
/// sweep meets the file before it offers anything, and the sender's, whose own offer round
/// meets the same file.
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

        // The receiver's queue for the sender — the file that remembers what it has taken —
        // is replaced by bytes that are not a queue, as a damaged file or a lost restore
        // leaves it. Only the receiver's service is started: `endings` waits for every task
        // a case started, and this half has one ending to read.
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
        // An offer by hand, as the sender's own service would make it: the receiver's
        // service is already ending on the file, so the offer is answered nothing. The case
        // reads the ending rather than the answer.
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
        // The receiver answers nothing it could not record, so the offer is expected to go
        // unanswered: the case waits a bounded time for it and reads the service's ending
        // instead.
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

        // The sender's own queue is replaced the same way: its next round meets the file
        // before it offers anything.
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

/// A far side the case drives by hand: `peer`'s identity and trust, a fresh socket on the
/// simulated link, dialing `at`. `window`, when given, is the stream window it advertises — one
/// no transport this crate builds would, for a case about a peer that will not read. `version` is
/// the number it speaks on the version exchange, or `None` for a peer that opens no stream and
/// says nothing at all.
///
/// The endpoint is handed back beside the connection because dropping it closes the
/// connection. The identity is `peer`'s, so this machine sees the pair's own peer dialing;
/// the socket is a fresh address on the simulated link, so nothing is shared with the
/// machine's own endpoint.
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
    // The manager reads the version before it adopts a connection, so a raw dialer speaks it
    // first: the number the caller asked for and no fact, which is a peer that holds none.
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

/// The offer the sender's service makes next over `connection`, read and discarded: the stream
/// its answer goes back on.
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

/// The status byte of `taken`: the answer a receiver gives a frame it read and kept.
const ANSWER_TAKEN: u8 = 1;

/// One answer's bytes, as a receiver that answered `status` writes them.
fn answer_bytes(status: u8) -> Vec<u8> {
    let mut bytes = ANSWER_MAGIC.to_vec();
    bytes.push(1);
    bytes.extend_from_slice(&field(0x01, &[status]));
    bytes
}

/// A laptop serving one queued message to a far side the case drives by hand: paired and bound to
/// it, its service running, and the offer that message made waiting for its answer.
struct HandDriven {
    laptop: Machine,
    managed: Managed,
    messages: Messaging,
    peer: Fingerprint,
    envelope: Envelope,
    offer: quinn::SendStream,
}

impl HandDriven {
    /// Answer the waiting offer with `status`, as a receiver that read the frame would.
    async fn answer(&mut self, status: u8) -> Result<(), String> {
        self.offer
            .write_all(&answer_bytes(status))
            .await
            .map_err(|error| error.to_string())?;
        self.offer.finish().map_err(|error| error.to_string())
    }
}

/// The pieces of [`HandDriven`], set up in the order a product sets them up.
///
/// The far side's endpoint is handed back beside them because dropping it closes the connection.
async fn hand_driven_sender(
    sim: &Sim,
    beacon: &TestBeacon,
    body: &[u8],
) -> Result<(HandDriven, quinn::Endpoint), String> {
    let (main, laptop) = paired_machines(sim)?;
    // The laptop's own binding names the pair: the far side is driven by hand and sends no fact,
    // so no claim arrives to name it instead.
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

/// Another writer holding a queue is not a fault, and does not make the service spin.
///
/// The second process of a self-update holds the lock file for the span of its write. While it
/// does, a round that answered `taken` cannot remove the message and a round that was refused
/// cannot either, so both keep it, wait a round, and try again: the service stays up, the
/// taken message leaves when the writer lets go and the caller has it exactly once, and a
/// refusal repeated while the queue is held is written once a second rather than once an
/// offer.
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
        // Five seconds of the layer's own time: long enough for a round to offer the message,
        // be answered, and fail to remove it.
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
        // The writer holds the queue for three more seconds, so the take can only land on a round
        // whose clock is past the first answer's arrival.
        sim.clock().advance(Duration::from_secs(3)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        held.unlock().map_err(io_error)?;
        // The writer let go: the next round removes the message, and the caller still has it
        // once.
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
        // The receipt is stamped at the round that could write it, later than the first answer's
        // arrival (NOW+5), which the queue it could not write turned away.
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
        // The second half: the receiver refuses, and the queue is held again. The refusal is
        // written before the removal, as every act is, so the round that cannot remove the
        // message writes it again next round — which is why the round must wait one a second
        // and not one an offer.
        let admin = label("admin")?;
        let bound = pair(&connected.laptop, &admin);
        let owner = person("owner")?;
        connected
            .main
            .rights()?
            .withdraw(&bound, Capability::WRITE, owner.clone())
            .map_err(|error| error.to_string())?;
        // Queued before the lock is taken: the service cannot run between these two calls,
        // because neither awaits.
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

/// A queue this machine cannot write is a fault of the moment, and a record it cannot read is a
/// decision.
///
/// Two halves, one per path the loop reaches. The queue is one it cannot remove a taken message
/// from (a directory with no write permission, as a read-only root or a full disk leaves it):
/// the operating system refused the write, so the service keeps the message, waits a round and
/// tries again, and once the directory is writable the message leaves — a service that ended on
/// this would be a pair nothing serves over a fault a mount or a freed disk passes. The record
/// is one whose bytes are not a record: no retry makes it readable, so the service ends with it
/// named rather than looking like a pair with nothing to say.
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
        // The queue is published by a rename inside `messages/`, so a directory without
        // write permission is a queue that cannot lose a message it has taken.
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
        // The receiver took the message; the sender cannot record that, and the refusal is a
        // fault of the moment, so several rounds of it pass without ending the service.
        sim.clock().advance(PROMPT).await;
        if !connected.laptop_messages.running() {
            return Err(
                "a queue the operating system will not write ended the sender's service instead \
                 of being retried"
                    .to_owned(),
            );
        }
        // Nothing was lost while the fault lasted: the message the queue could not remove is
        // still there.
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
        // The fault passes: the same service offers the message again, the receiver answers that
        // it took it, and the queue lets it go.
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

        // The record half: a record that is not a record, read by the round that decides
        // whether the pair may be spoken to. The service runs one round first, so its own
        // sweep has read the record and will not run again for `SWEEP_EVERY`: what meets the
        // refusal from here is the gate.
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

// ---------------------------------------------------------------------------
// The rights around an offer
// ---------------------------------------------------------------------------

/// The machine's floor can refuse a message a right gives: the host's policy is what it asks behind
/// the machine's own, the sender is told the class, the host's words stay on the receiver, and the
/// right is untouched.
pub(crate) fn the_hosts_floor_refuses_a_message_and_its_words_stay_local() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        // The host's own say, in its own words: it takes no message from anyone.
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
        // The sender's own words about the refusal are this crate's, never the host's: the log
        // holds a class, and the class is not the host's sentence. The host's words are on the
        // receiver, at the floor's step.
        super::support::floor_refused(
            &sim,
            &connected.laptop.audit()?,
            &connected.main.audit()?,
            connected.main.fingerprint(),
            Capability::WRITE,
            words,
        )
        .await?;
        // A floor refusal is not a withdrawal: with no floor at all the right still allows.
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

/// A refusal is final: the receiver records it, the sender records it and drops its copy,
/// the queue moves on, and a later message is delivered with the gap the refusals left.
pub(crate) fn a_refusal_is_final_and_the_queue_moves_on() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let connected = ready(&sim, &beacon, false, Arc::new(NoFloor)).await?;
        let admin = label("admin")?;
        let pair = pair(&connected.laptop, &admin);
        let owner = person("owner")?;
        // The receiver's decision refuses from here on; the sender's own right is its
        // claim and stays live, so the queue is offered and the answer is the receiver's.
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
        // A refusal is not a retry: the queue stays empty and nothing arrives.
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
        // The next message is delivered, and the two refused counts are declared missing.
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

/// A flood is throttled, the sender is told how long to wait, and a throttle is not a
/// refusal: nothing is recorded against the pair and every message arrives once the
/// window turns.
pub(crate) fn a_flood_is_throttled_and_the_sender_is_told() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let connected = ready(&sim, &beacon, false, Arc::new(NoFloor)).await?;
        let admin = label("admin")?;
        let bound = pair(&connected.laptop, &admin);
        let rights = connected.main.rights()?;
        let before = rights.rights(&bound).map_err(|error| error.to_string())?;
        for index in 0..MAX_QUEUE {
            messages::send(
                &connected.laptop_messages.messages,
                &connected.main.fingerprint(),
                format!("flood {index}").as_bytes(),
            )
            .map_err(|error| error.to_string())?;
        }
        connected
            .laptop_messages
            .serve(&connected.laptop_managed.connections, &connected.main);
        connected
            .main_messages
            .serve(&connected.main_managed.connections, &connected.laptop);
        let state = wait_for_state(
            &sim,
            &connected.laptop_messages.messages,
            &connected.main.fingerprint(),
            |state| matches!(state, QueueState::Throttled { .. }),
            Duration::from_secs(120),
        )
        .await?;
        let QueueState::Throttled { until } = state else {
            return Err(format!("the queue reports `{state:?}`, not a throttle"));
        };
        let pending = connected
            .laptop_messages
            .messages
            .pending(&connected.main.fingerprint())
            .map_err(|error| error.to_string())?;
        let taken = MAX_QUEUE - pending.len();
        if taken < MAX_OFFERS_PER_WINDOW as usize {
            return Err(format!(
                "the receiver throttled after {taken} offers, fewer than the {MAX_OFFERS_PER_WINDOW} \
                 its window allows"
            ));
        }
        let now = NOW.plus(sim.clock().elapsed());
        if until > now.plus(MESSAGE_WINDOW) {
            return Err(format!(
                "the sender was told to wait until {until}, past one {MESSAGE_WINDOW:?} window"
            ));
        }
        if pending.is_empty() {
            return Err("the queue emptied while the sender was throttled".to_owned());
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
        // The decision itself is untouched: the same rights the pair held before the flood.
        let after = rights.rights(&bound).map_err(|error| error.to_string())?;
        if after != before {
            return Err(format!(
                "a throttle changed the pair's rights: {before:?} became {after:?}"
            ));
        }
        // The window turns on its own, and every message arrives, once, in order: the
        // receiver's decision did not change, it only asked the sender to wait.
        let delivered = wait_for(
            &sim,
            &connected.main_messages.collected,
            MAX_QUEUE,
            Duration::from_secs(300),
        )
        .await?;
        for (index, delivery) in delivered.iter().enumerate() {
            if delivery.envelope.count() != index as u64 + 1 {
                return Err(format!(
                    "the deliveries are out of order: count {} arrived at place {index}",
                    delivery.envelope.count()
                ));
            }
            if delivery.gap.is_some() {
                return Err(format!(
                    "a throttled message was declared missing before count {}",
                    delivery.envelope.count()
                ));
            }
        }
        Ok(())
    })
}

/// A message the peer took is the pair's traffic: a connection that carried one and then
/// died is a link failure, so the keeper dials again however often that happens.
///
/// The round's own measurement ends after the answer arrived, so by the frames alone this
/// connection carried nothing but its binding and one answer; only the take the sender
/// records when it reads the answer tells the keeper otherwise. The death happens inside the
/// keeper's settle window, which is the only time a dial that carried nothing is judged.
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
        // One more drop than the keeper tolerates of dials that carried nothing: each of
        // these connections carried a message the peer took.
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
            // The answer is what makes the connection the pair's use on this side: wait
            // until the sender's own service has taken it and dropped its copy, or the
            // connection would die carrying only an unanswered offer.
            wait_for_state(
                &sim,
                &connected.laptop_messages.messages,
                &connected.main.fingerprint(),
                |state| *state == QueueState::Empty,
                Duration::from_secs(120),
            )
            .await?;

            // The pair's connection goes from the other side, after the message landed, and
            // before the keeper's settle window has passed: the frames it exchanged are all
            // counted up to the end of the round, so only a message the peer took tells the
            // keeper this connection carried anything.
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

/// A message file is private to the account the product runs as: a directory another
/// account can write, a linked directory and a queue file another account can read are
/// each refused, and putting the mode back opens the same queue.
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
        // A queue another account can read is refused, and the repair reaches it: naming
        // the file is not opening the queue.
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
        // A messages directory that is a symbolic link is refused as a link, as a
        // records directory is: a queue must not be made to land outside the root.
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

/// A queue file of another version is refused, naming the file and both versions, and so is one
/// carrying a field this build does not write — at the top of the file and nested inside a queued
/// message, a taken identifier and a receipt. The file is never rewritten. A queue this build cannot
/// read is a person's to clear or repair, whichever fault it is, as a record's is.
///
/// There is no additivity and no forward compatibility in a queue: a file a later build wrote is
/// refused rather than read as this build's prefix and written back. One level per round, and
/// each round asks the layer to rewrite the file by queueing one more message.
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
        // A version this build does not write. The answer a record or a key file of another version
        // gives is read from the same refusal that names the path and the words.
        let mut newer = bytes.clone();
        newer[QUEUE_MAGIC.len()] = 2;
        let refused = refused_and_kept(
            &laptop,
            &messaging,
            &peer,
            &newer,
            "the version byte is 2; this build writes 1",
            &path,
        )?;
        if !refused.person_can_help() {
            return Err("a queue of another version is not a person's to mend".to_owned());
        }
        // One field of another build, after everything this build knows.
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
        // The same nested inside the queue's own `0x03`: a build that grew one queued message
        // appends there.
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
        // And inside a taken identifier and a receipt: a queue file is a file, so no delivery is
        // needed to put an entry there.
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
        no_high_water.push(1);
        no_high_water.extend_from_slice(&field(0x01, &1u64.to_be_bytes()));
        refused_and_kept(
            &laptop,
            &messaging,
            &peer,
            &no_high_water,
            "its field 0x02 is missing",
            &path,
        )?;
        // A scalar the queue writes once, written twice: the next count appears a second time.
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
        // The same inside a queued message: its own count appears a second time.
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
        // Bytes that are not a queue are refused, not read as an empty one.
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

/// Publish `planted` as `peer`'s queue, ask the layer to rewrite it by queueing one more message,
/// and check the refusal names `path` and says `named` — and that the file is byte for byte what
/// was planted. The refusal is handed back, so a case that is about the answer itself asks it
/// rather than planting the same bytes a second time.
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

// ---------------------------------------------------------------------------
// The receipt
// ---------------------------------------------------------------------------

/// Both message layers serving over one ready pair, with the far side's identifier.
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

/// Send one message and wait until the receiver's caller has it and the sender's queue is empty.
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

/// One taken identifier's or receipt's outer field, with `unknown` — a field this build does not
/// write — at the end of its body.
fn entry_field(tag: u8, id: &[u8; 16], at: Timestamp, unknown: &[u8]) -> Vec<u8> {
    let mut entry = field(0x01, id);
    entry.extend_from_slice(&field(0x02, &at.unix_seconds().to_be_bytes()));
    entry.extend_from_slice(unknown);
    field(tag, &entry)
}

/// A receipt is written when the far side takes the message: its identifier, and the moment this
/// machine recorded the take, in the same write that takes the message off the queue. The log
/// gains nothing, and a message nobody has answered has no receipt.
pub(crate) fn a_taken_message_leaves_a_receipt() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (connected, peer) = serving(&sim, &beacon).await?;
        let log = connected.laptop.audit()?;
        let before = log.entries().map_err(|error| error.to_string())?.len();
        let envelope = messages::send(&connected.laptop_messages.messages, &peer, b"taken")
            .map_err(|error| error.to_string())?;
        // A message nobody has answered is the queue's, and no receipt names it.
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
        // Delivery is observed on the receiver; the receipt is written by the sender's own
        // settle, a scheduler turn later, so the queue's emptiness is what says it landed.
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

/// A message the far side refused, one dropped at the end of its life, and one never answered
/// leave no receipt: only a take writes one.
///
/// An answer this build cannot read takes the same path as a refusal.
pub(crate) fn a_refused_or_dropped_message_leaves_no_receipt() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let connected = ready(&sim, &beacon, false, Arc::new(NoFloor)).await?;
        let peer = connected.main.fingerprint();
        // The receiver's right is withdrawn, so its decision refuses and the sender drops the
        // message; a refusal is not a take.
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
        // A message nobody answered before its retention ran out is dropped, and a drop is not
        // a take either.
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

/// A take for a message this machine no longer holds writes nothing.
///
/// The offer is in flight when another writer publishes the queue without the message — the drop
/// a second process's sweep records — and the answer still arrives `taken`. The receipt belongs to
/// the removal, and this round removed nothing.
pub(crate) fn a_take_for_a_message_already_gone_leaves_no_receipt() -> Result<(), String> {
    block_on(async {
        let sim = Sim::new().map_err(io_error)?;
        let beacon = TestBeacon::start(&sim).map_err(io_error)?;
        let (mut sending, _endpoint) =
            hand_driven_sender(&sim, &beacon, b"gone before the answer").await?;
        // The queue another writer publishes without the message: one message was minted, so the
        // next count is one past it and nothing has been delivered.
        sending
            .laptop
            .storage()
            .write_message(&sending.peer, &queue_head(sending.envelope.count() + 1, 0))
            .map_err(io_error)?;
        sending.answer(ANSWER_TAKEN).await?;
        // The round applied its take once the connection counted it: the count is taken before the
        // queue is written, so a receipt this case must not find would be there by now.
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

/// A receipt survives a restart over the same root: it is the queue file's, not the layer's.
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
        // The restart: the layer that recorded the take goes, and a fresh one reads the root.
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

/// A receipt is kept for the taken identifiers' seven days and no longer, and a withdrawn peer's
/// receipts are bounded too: its conversation is the one a product still reads.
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

/// The receipt list keeps the newest [`MAX_RECEIPTS`] and forgets the oldest beyond them.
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
