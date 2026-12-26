//! The stream half every peer service shares: read a frame's kind, read the rest under a cap, send
//! one request and read its answer, and write an answer back under a bound. Exactly one place
//! accepts a stream after the binding exchange — `crate::peer::inbox` — and classifies it by its
//! magic.

use std::future::Future;
use std::panic::{self, AssertUnwindSafe};
use std::time::{Duration, Instant};

use quinn::{Connection, RecvStream, Runtime, SendStream, VarInt};

use crate::beacon::timeout;
use crate::peer::budget::Charge;
use crate::peer::file::{Digest, Read, Settled, Stored};

/// The longest magic is `mahbot-peer-folder-request`; a whole prefix tells a message from
/// an action, a folder request, a byte-stream request or the rights push.
pub(crate) const PREFIX_BYTES: usize = 32;

/// One that writes a byte and stalls spends this bound; the layer that owns the frame spends its
/// own budget on the rest.
const PREFIX_BUDGET: Duration = Duration::from_secs(10);

/// A stalled stream must not pin its task for the time the work it asks for is allowed to take.
pub(crate) const REQUEST_BUDGET: Duration = Duration::from_secs(10);

/// The form byte and four length bytes a length-carrying peer frame header has after its magic.
pub(crate) const FRAME_HEADER_BYTES: usize = 1 + 4;

/// Why a frame could not be read whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FrameFault {
    Malformed,
    Lost,
    NotReached,
}

/// Whether `bytes` still agrees with the frame's opening `magic`, as far as it goes.
pub(crate) fn is_open_magic(magic: &[u8], bytes: &[u8]) -> bool {
    let open = magic.len().min(bytes.len());
    magic.get(..open) == bytes.get(..open)
}

/// The body length a frame header states; `header` is the magic plus `FRAME_HEADER_BYTES` (the
/// form and the four length bytes).
pub(crate) fn body_length(bytes: &[u8], header: usize) -> Option<usize> {
    if header < FRAME_HEADER_BYTES {
        return None;
    }
    let form = *bytes.get(header - FRAME_HEADER_BYTES)?;
    if form != crate::peer::FORM {
        return None;
    }
    let rest = bytes.get(header - 4..header)?;
    usize::try_from(u32::from_be_bytes(<[u8; 4]>::try_from(rest).ok()?)).ok()
}

/// One frame's magic and header, with the declared total length of the whole frame.
pub(crate) struct FrameHead {
    pub(crate) bytes: Vec<u8>,
    pub(crate) total: usize,
}

/// Read one frame's magic and header without taking a byte past its declared total; `bytes` holds
/// what an earlier look left. A caller charges the budget for `total` before calling
/// [`read_frame_body`].
pub(crate) async fn read_frame_head(
    runtime: &dyn Runtime,
    recv: &mut RecvStream,
    magic: &[u8],
    cap: usize,
    mut bytes: Vec<u8>,
    deadline: Instant,
) -> Result<FrameHead, FrameFault> {
    let header = magic.len() + FRAME_HEADER_BYTES;
    if bytes.len() > cap {
        return Err(FrameFault::Malformed);
    }
    reach(runtime, recv, &mut bytes, magic.len(), deadline).await?;
    if !is_open_magic(magic, &bytes) {
        return Err(FrameFault::Malformed);
    }
    reach(runtime, recv, &mut bytes, header, deadline).await?;
    let Some(length) = body_length(&bytes, header) else {
        return Err(FrameFault::Malformed);
    };
    let Some(total) = header.checked_add(length) else {
        return Err(FrameFault::Malformed);
    };
    if total > cap || bytes.len() > total {
        return Err(FrameFault::Malformed);
    }
    Ok(FrameHead { bytes, total })
}

/// Read a frame's body after its head, to its declared total.
pub(crate) async fn read_frame_body(
    runtime: &dyn Runtime,
    recv: &mut RecvStream,
    mut bytes: Vec<u8>,
    total: usize,
    deadline: Instant,
) -> Result<Vec<u8>, FrameFault> {
    reach(runtime, recv, &mut bytes, total, deadline).await?;
    bytes.truncate(total);
    Ok(bytes)
}

/// Read one whole frame, its magic and header included, without taking a byte past its declared
/// total; `bytes` holds what an earlier look left.
pub(crate) async fn read_frame(
    runtime: &dyn Runtime,
    recv: &mut RecvStream,
    magic: &[u8],
    cap: usize,
    bytes: Vec<u8>,
    deadline: Instant,
) -> Result<Vec<u8>, FrameFault> {
    let head = read_frame_head(runtime, recv, magic, cap, bytes, deadline).await?;
    read_frame_body(runtime, recv, head.bytes, head.total, deadline).await
}

/// Read until `bytes` holds `want` bytes or the stream ends, telling a lost stream from a stalled
/// one.
async fn reach(
    runtime: &dyn Runtime,
    recv: &mut RecvStream,
    bytes: &mut Vec<u8>,
    want: usize,
    deadline: Instant,
) -> Result<(), FrameFault> {
    if bytes.len() >= want {
        return Ok(());
    }
    let left = deadline.saturating_duration_since(runtime.now());
    let ended = read_upto(runtime, recv, bytes, want, left).await;
    if bytes.len() < want {
        return Err(if ended {
            FrameFault::Lost
        } else {
            FrameFault::NotReached
        });
    }
    Ok(())
}

/// Give up a stream without answering, resetting both halves with the layer's code.
pub(crate) fn abandon(mut send: SendStream, mut recv: RecvStream, code: u32) {
    let _ = send.reset(VarInt::from_u32(code));
    let _ = recv.stop(VarInt::from_u32(code));
}

/// Give up a stream without answering and return `error`.
pub(crate) fn abandoned<T, E>(
    send: SendStream,
    recv: RecvStream,
    code: u32,
    error: E,
) -> Result<T, E> {
    abandon(send, recv, code);
    Err(error)
}

/// Run one product call with a panic answered as `fallback`.
pub(crate) fn caught<T>(call: impl FnOnce() -> T, fallback: T) -> T {
    panic::catch_unwind(AssertUnwindSafe(call)).unwrap_or(fallback)
}

/// Run one product call with a panic answered as `None`.
pub(crate) fn caught_option<T>(call: impl FnOnce() -> T) -> Option<T> {
    panic::catch_unwind(AssertUnwindSafe(call)).ok()
}

/// Store one chunk through a product's folder or fetch sink, with a panic answered as a store
/// failure.
pub(crate) fn stored_of(call: impl FnOnce() -> Stored) -> Stored {
    panic::catch_unwind(AssertUnwindSafe(call)).unwrap_or(Stored::Failed)
}

/// Commit through a product's folder or fetch sink, with a panic answered as no digest.
pub(crate) fn assembled_of(call: impl FnOnce() -> Option<Digest>) -> Option<Digest> {
    panic::catch_unwind(AssertUnwindSafe(call)).ok().flatten()
}

/// Read from a product's folder or fetch source, with a panic answered as failed.
pub(crate) fn read_of(call: impl FnOnce() -> Read) -> Read {
    panic::catch_unwind(AssertUnwindSafe(call)).unwrap_or(Read::Failed)
}

/// Settle a product's folder or fetch sink, with a panic answered as failed.
pub(crate) fn settled_of(call: impl FnOnce() -> Settled) -> Settled {
    panic::catch_unwind(AssertUnwindSafe(call)).unwrap_or(Settled::Failed)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReadFault {
    TooLong,
    Stalled,
}

pub(crate) async fn read_prefix(runtime: &dyn Runtime, recv: &mut RecvStream) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(PREFIX_BYTES);
    let _ = read_upto(runtime, recv, &mut bytes, PREFIX_BYTES, PREFIX_BUDGET).await;
    bytes
}

/// The budget covers the whole read, not one call of `read`: a peer that dribbles a byte at a time
/// spends at most the budget rather than re-arming the bound on every byte.
pub(crate) async fn read_upto(
    runtime: &dyn Runtime,
    recv: &mut RecvStream,
    bytes: &mut Vec<u8>,
    want: usize,
    budget: Duration,
) -> bool {
    // One read per chunk rather than per byte: a frame of picture is megabytes.
    let mut buffer = [0u8; 4096];
    let ended = timeout(runtime, budget, async {
        while bytes.len() < want {
            let room = (want - bytes.len()).min(buffer.len());
            match recv.read(&mut buffer[..room]).await {
                Ok(Some(count)) if count > 0 => bytes.extend_from_slice(&buffer[..count]),
                _ => return true,
            }
        }
        false
    })
    .await;
    ended.unwrap_or(false)
}

pub(crate) async fn read_rest(
    runtime: &dyn Runtime,
    recv: &mut RecvStream,
    mut prefix: Vec<u8>,
    cap: usize,
    budget: Duration,
) -> Result<Vec<u8>, ReadFault> {
    if prefix.len() > cap {
        return Err(ReadFault::TooLong);
    }
    let room = cap - prefix.len();
    let rest = timeout(runtime, budget, recv.read_to_end(room)).await;
    match rest {
        Some(Ok(bytes)) => {
            prefix.extend_from_slice(&bytes);
            Ok(prefix)
        }
        Some(Err(quinn::ReadToEndError::TooLong)) => Err(ReadFault::TooLong),
        Some(Err(quinn::ReadToEndError::Read(_))) | None => Err(ReadFault::Stalled),
    }
}

pub(crate) async fn write_whole(
    runtime: &dyn Runtime,
    send: &mut SendStream,
    bytes: &[u8],
    budget: Duration,
) -> bool {
    matches!(
        timeout(runtime, budget, send.write_all(bytes)).await,
        Some(Ok(()))
    )
}

pub(crate) enum Exchange {
    NotSent,
    Throttled,
    Sent { answer: Option<Vec<u8>> },
    Answered(Vec<u8>),
}

/// The one shape an action's exchange uses: open, write, finish, read. A write that does not
/// finish still gets one courtesy read, because the receiver may have answered the opening it saw.
/// The answer frame's declared total is charged before its body is read.
pub(crate) async fn exchange(
    runtime: &dyn Runtime,
    connection: &Connection,
    request: &[u8],
    answer_magic: &[u8],
    answer_cap: usize,
    deadline: Instant,
    charge: &mut Charge,
) -> Exchange {
    let left = || deadline.saturating_duration_since(runtime.now());
    let Some(Ok((mut send, mut recv))) = timeout(runtime, left(), connection.open_bi()).await
    else {
        return Exchange::NotSent;
    };
    if !write_whole(runtime, &mut send, request, left()).await {
        let read_deadline = runtime.now() + left().min(REQUEST_BUDGET);
        return match read_answer(
            runtime,
            &mut recv,
            answer_magic,
            answer_cap,
            read_deadline,
            charge,
        )
        .await
        {
            AnswerRead::Frame(answer) => Exchange::Answered(answer),
            AnswerRead::Unfit => Exchange::Throttled,
            AnswerRead::None => Exchange::NotSent,
        };
    }
    if send.finish().is_err() {
        return Exchange::Sent { answer: None };
    }
    match read_answer(
        runtime,
        &mut recv,
        answer_magic,
        answer_cap,
        runtime.now() + left(),
        charge,
    )
    .await
    {
        AnswerRead::Frame(answer) => Exchange::Sent {
            answer: Some(answer),
        },
        AnswerRead::Unfit => Exchange::Throttled,
        AnswerRead::None => Exchange::Sent { answer: None },
    }
}

enum AnswerRead {
    Frame(Vec<u8>),
    Unfit,
    None,
}

async fn read_answer(
    runtime: &dyn Runtime,
    recv: &mut RecvStream,
    magic: &[u8],
    cap: usize,
    deadline: Instant,
    charge: &mut Charge,
) -> AnswerRead {
    let Ok(head) = read_frame_head(runtime, recv, magic, cap, Vec::new(), deadline).await else {
        return AnswerRead::None;
    };
    if !charge.resize(head.total) {
        return AnswerRead::Unfit;
    }
    match read_frame_body(runtime, recv, head.bytes, head.total, deadline).await {
        Ok(bytes) => AnswerRead::Frame(bytes),
        Err(_) => AnswerRead::None,
    }
}

pub(crate) async fn write_reply(
    runtime: &dyn Runtime,
    send: SendStream,
    bytes: &[u8],
    budget: Duration,
) {
    let _ = write_reply_sent(runtime, send, bytes, budget).await;
}

/// Write one reply frame and finish the stream; answers whether both succeeded.
#[must_use]
pub(crate) async fn write_reply_sent(
    runtime: &dyn Runtime,
    mut send: SendStream,
    bytes: &[u8],
    budget: Duration,
) -> bool {
    write_whole(runtime, &mut send, bytes, budget).await && send.finish().is_ok()
}

/// One ending reaches whoever started them: the tunnel's watcher joins two finite futures the same
/// way, so whichever comes first is the answer.
pub(crate) async fn either<F, S, T>(first: F, second: S) -> T
where
    F: Future<Output = T>,
    S: Future<Output = T>,
{
    match crate::peer::traverse::race2(first, second).await {
        crate::peer::traverse::Either::First(value)
        | crate::peer::traverse::Either::Second(value) => value,
    }
}
