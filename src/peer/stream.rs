//! The stream half every peer service shares: read a frame's kind, read the rest under a cap, send
//! one request and read its answer, and write an answer back under a bound. Exactly one place
//! accepts a stream after the binding exchange — `crate::peer::inbox` — and classifies it by its
//! magic.

use std::future::Future;
use std::pin::pin;
use std::time::{Duration, Instant};

use quinn::{Connection, RecvStream, Runtime, SendStream};

use crate::beacon::timeout;
use crate::identity::PeerId;
use crate::peer::Timestamp;
use crate::peer::window::Windows;

/// The longest request magic is `mahbot-peer-transfer`; a whole prefix tells a message from an
/// action, a listing, a transfer or a screen request.
pub(crate) const PREFIX_BYTES: usize = 32;

/// One that writes a byte and stalls spends this bound; the layer that owns the frame spends its
/// own budget on the rest.
const PREFIX_BUDGET: Duration = Duration::from_secs(10);

/// A stalled stream must not pin its task for the time the work it asks for is allowed to take.
pub(crate) const REQUEST_BUDGET: Duration = Duration::from_secs(10);

pub(crate) const REQUEST_DRAIN: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReadFault {
    TooLong,
    Stalled,
}

pub(crate) enum Request {
    Frame(Vec<u8>),
    SlowDown(Duration),
    TooLong,
    Stopped,
}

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
        let _ = read_rest(runtime, recv, prefix, cap, REQUEST_DRAIN).await;
        return Request::SlowDown(retry_after);
    }
    match read_rest(runtime, recv, prefix, cap, REQUEST_BUDGET).await {
        Ok(bytes) => Request::Frame(bytes),
        Err(ReadFault::TooLong) => Request::TooLong,
        Err(ReadFault::Stalled) => Request::Stopped,
    }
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
    Sent { answer: Option<Vec<u8>> },
    Answered(Vec<u8>),
}

/// The one shape an action and a listing share: open, write, finish, read. A write that does not
/// finish still gets one courtesy read, because the receiver may have answered the opening it saw.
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

async fn read_answer(
    runtime: &dyn Runtime,
    recv: &mut RecvStream,
    cap: usize,
    budget: Duration,
) -> Option<Vec<u8>> {
    let reply = timeout(runtime, budget, recv.read_to_end(cap)).await?;
    reply.ok()
}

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

/// One ending reaches whoever started them: the tunnel's watcher joins two finite futures the same
/// way, so whichever comes first is the answer.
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
