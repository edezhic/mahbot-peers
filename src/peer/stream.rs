//! The stream half every peer service shares: read a frame's kind, read the rest under a cap,
//! send one request and read its answer, and write an answer back under a bound.
//!
//! Exactly one place accepts a stream after the binding exchange — [`crate::peer::inbox`] — and it
//! classifies the frame by its magic before handing it to the layer that owns it.

use std::future::Future;
use std::pin::pin;
use std::time::{Duration, Instant};

use quinn::{Connection, RecvStream, Runtime, SendStream};

use crate::beacon::timeout;
use crate::identity::PeerId;
use crate::peer::Timestamp;
use crate::peer::window::Windows;

/// How many bytes of a frame the dispatcher reads before it knows whose frame it is.
///
/// The longest request magic is `mahbot-peer-transfer`; a whole prefix is enough to tell a
/// message from an action, a listing of this machine's tools, a transfer or a screen request, and
/// the layer that owns the frame reads the rest.
pub(crate) const PREFIX_BYTES: usize = 32;

/// How long the dispatcher waits for a frame's first bytes.
///
/// A peer that opens a stream and writes nothing is not visible to `accept_bi` until it
/// writes; one that writes a byte and stalls spends this bound, and the layer that owns the
/// frame spends its own budget on the rest.
const PREFIX_BUDGET: Duration = Duration::from_secs(10);

/// How long one side waits to read a request or write its answer.
///
/// A request and an answer are at most a few datagrams or one bounded frame, so a peer that
/// stalls either half is given this bound rather than a caller's whole budget: a stalled stream
/// must not pin its task for the time the work it asks for is allowed to take.
pub(crate) const REQUEST_BUDGET: Duration = Duration::from_secs(10);

/// How long a receiver drains a request it refused to look at, so the sender's write finishes.
///
/// The rest of a refused request is at most the layer's frame cap, so a sender that cannot
/// deliver it within this bound is stalled: the stream is dropped rather than pinning the task
/// for the time a request it *would* read is allowed.
pub(crate) const REQUEST_DRAIN: Duration = Duration::from_secs(2);

/// What became of a frame's bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReadFault {
    /// The stream carried more than the layer's cap.
    TooLong,
    /// The stream was reset, or the budget passed before the frame was whole.
    Stalled,
}

/// What one bounded request read found before its layer decoded the frame.
pub(crate) enum Request {
    /// The frame is whole: the layer decodes it.
    Frame(Vec<u8>),
    /// The peer is past its window: answer this delay, and the request is done.
    SlowDown(Duration),
    /// The frame is longer than the layer's cap: nothing past the cap was read.
    TooLong,
    /// The sender stopped before the frame was whole: nothing to answer.
    Stopped,
}

/// Read one request after its prefix, admitting it to `peer`'s window first.
///
/// The bounded read the action and tools layers make, each with its own window and cap. A peer
/// past its window is not read: the request is drained for [`REQUEST_DRAIN`] so the sender's
/// write completes, and the caller answers the delay. A frame past `cap` is refused without being
/// read whole, and a sender that stops is answered nothing.
#[expect(
    clippy::too_many_arguments,
    reason = "the runtime, the window, the peer and the frame are each the caller's own, and no \
              two share a type"
)]
pub(crate) async fn read_request(
    runtime: &dyn Runtime,
    windows: &Windows,
    peer: &PeerId,
    now: Timestamp,
    window: Duration,
    limit: u32,
    recv: &mut RecvStream,
    prefix: Vec<u8>,
    cap: usize,
) -> Request {
    if let Some(retry_after) = windows.admit(peer, now, window, limit) {
        // Drain so the sender's write completes: a reset here would turn the receiver's answer
        // into a failed request on the sender's side.
        let _ = read_rest(runtime, recv, prefix, cap, REQUEST_DRAIN).await;
        return Request::SlowDown(retry_after);
    }
    match read_rest(runtime, recv, prefix, cap, REQUEST_BUDGET).await {
        Ok(bytes) => Request::Frame(bytes),
        Err(ReadFault::TooLong) => Request::TooLong,
        Err(ReadFault::Stalled) => Request::Stopped,
    }
}

/// Read a frame's first bytes, bounded by [`PREFIX_BUDGET`] as a whole: whatever arrived is the
/// answer, and the layer that owns the frame tells a slow frame from one that will never arrive.
pub(crate) async fn read_prefix(runtime: &dyn Runtime, recv: &mut RecvStream) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(PREFIX_BYTES);
    let _ = read_upto(runtime, recv, &mut bytes, PREFIX_BYTES, PREFIX_BUDGET).await;
    bytes
}

/// Read up to `want` bytes of a frame into `bytes`, bounded by `budget` as a whole.
///
/// The budget covers the whole read, not one call of `read`: a peer that dribbles a byte at a
/// time spends at most the budget rather than re-arming the bound on every byte. `read` is
/// cancel-safe, so a budget that passes leaves the stream where it was and what arrived so far
/// in `bytes`; the caller decides whether a frame it has not finished is worth waiting for.
/// The flag says the stream ended or was reset before `want` was reached.
pub(crate) async fn read_upto(
    runtime: &dyn Runtime,
    recv: &mut RecvStream,
    bytes: &mut Vec<u8>,
    want: usize,
    budget: Duration,
) -> bool {
    // One read per chunk rather than per byte: a frame of picture is megabytes, and a 256-byte
    // buffer would cost thousands of reads for one frame.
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

/// Read the rest of a frame after `prefix`, refusing one longer than `cap`.
///
/// The whole frame is returned — the prefix and what followed it — because every decoder in
/// this crate reads its magic from the first byte. A frame longer than `cap` is refused
/// without being read whole; what the caller answers its sender is the caller's own decision.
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

/// Write `bytes` whole, bounded; `false` when the stream took less than all of them.
///
/// A budget that passes cancels `write_all` where it stands, so a caller that gets `false` may have
/// a fragment on the stream and must treat the stream as broken rather than writing after it.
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

/// What became of one request on the wire.
pub(crate) enum Exchange {
    /// The request did not leave this machine whole and the receiver answered nothing: no stream
    /// was opened, or the write did not finish. Nothing ran.
    NotSent,
    /// The whole frame went out. `answer` is `None` when no answer came back within the bound;
    /// whether these bytes are an answer this build reads is the caller's own question.
    Sent { answer: Option<Vec<u8>> },
    /// The write did not finish, and the receiver answered the opening it saw before the stream
    /// broke. A slow-down is written from the opening alone, and an action's unreadable-frame
    /// answer from the first bytes it reads; a refusal needs the whole frame. The frame may not
    /// have been whole, so a caller that cannot read the answer treats the request as unsent.
    Answered(Vec<u8>),
}

/// Send one request on a new stream of `connection` and read its answer, bounded by `deadline`.
///
/// The one shape an action and a listing share: open, write, finish, read. A write that does not
/// finish still gets one courtesy read: the receiver may have answered the opening it saw before
/// the stream broke, and that answer is the request's. It is not a second try — an answer that had
/// not already arrived never will — so the read gets at most [`REQUEST_BUDGET`] and, when the write
/// itself timed out, the one poll the remaining budget allows.
pub(crate) async fn exchange(
    runtime: &dyn Runtime,
    connection: &Connection,
    request: &[u8],
    answer_cap: usize,
    deadline: Instant,
) -> Exchange {
    let left = || deadline.saturating_duration_since(runtime.now());
    let Some(Ok((mut send, mut recv))) = timeout(runtime, left(), connection.open_bi()).await
    else {
        return Exchange::NotSent;
    };
    if !matches!(
        timeout(runtime, left(), send.write_all(request)).await,
        Some(Ok(()))
    ) {
        return match read_answer(runtime, &mut recv, answer_cap, left().min(REQUEST_BUDGET)).await {
            Some(answer) => Exchange::Answered(answer),
            None => Exchange::NotSent,
        };
    }
    if send.finish().is_err() {
        return Exchange::Sent { answer: None };
    }
    Exchange::Sent {
        answer: read_answer(runtime, &mut recv, answer_cap, left()).await,
    }
}

/// Read one answer's bytes, or `None` when none came within `budget`.
async fn read_answer(
    runtime: &dyn Runtime,
    recv: &mut RecvStream,
    cap: usize,
    budget: Duration,
) -> Option<Vec<u8>> {
    let reply = timeout(runtime, budget, recv.read_to_end(cap)).await?;
    reply.ok()
}

/// Write one answer back, bounded like every other wait this crate makes.
///
/// A peer that stops reading — or advertises a stream window smaller than the answer — would
/// otherwise park the answering task for good, while keep-alives kept the connection looking
/// healthy. On a timeout the stream is dropped, which ends it after whatever part of the
/// answer the window took, so the sender reads a partial answer or an error rather than
/// waiting for a stream this machine never finishes.
pub(crate) async fn write_reply(
    runtime: &dyn Runtime,
    mut send: SendStream,
    bytes: &[u8],
    budget: Duration,
) {
    if write_whole(runtime, &mut send, bytes, budget).await {
        let _ = send.finish();
    }
}

/// Poll `first` and `second` together, returning the first value either produces.
///
/// The two halves of a pair's runner — the keeper and the stream reader — belong to one task and
/// one caller, so one ending reaches whoever started them; the tunnel's watcher joins two finite
/// futures the same way, the link's end and the connection's close, so whichever comes first is
/// the answer.
pub(crate) async fn either<F, S, T>(first: F, second: S) -> T
where
    F: Future<Output = T>,
    S: Future<Output = T>,
{
    let mut first = pin!(first);
    let mut second = pin!(second);
    std::future::poll_fn(|context| {
        if let std::task::Poll::Ready(result) = first.as_mut().poll(context) {
            return std::task::Poll::Ready(result);
        }
        if let std::task::Poll::Ready(result) = second.as_mut().poll(context) {
            return std::task::Poll::Ready(result);
        }
        std::task::Poll::Pending
    })
    .await
}
