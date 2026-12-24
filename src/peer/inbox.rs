//! The one place a pair's connection is read: accept a stream, decide whose frame it is, and hand
//! it to the layer that owns it. One bidirectional stream per service, so a message is never taken
//! for an action. QUIC hands each stream to one `accept_bi` caller and two callers race, so the
//! inbox owns every stream the connection carries. Every non-message frame opens with a
//! `mahbot-peer-` magic: the reader reads a short prefix, and anything that is not one of those
//! magics is a message.

use std::convert::Infallible;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use quinn::{Endpoint, RecvStream, Runtime, SendStream};

use crate::beacon::{sleep, timeout};
use crate::identity::{Fingerprint, PeerId};
use crate::peer::actions::{ACTION_MAGIC, ActionError, Actions};
use crate::peer::connect::{Connections, Traffic, presented};
use crate::peer::folder::{self, FolderError, Folders};
use crate::peer::held;
use crate::peer::messages::{MessageError, Messages, Offering};
use crate::peer::rights::RightsError;
use crate::peer::screen::{self, Views};
use crate::peer::stream;
use crate::peer::streams::{self, StreamError, Streams};
use crate::peer::sweep::Due;
use crate::peer::tools::{LISTING_MAGIC, Tools};
use crate::peer::transfer::{self, TransferError, Transfers};

const INBOX_POLL: Duration = Duration::from_secs(1);

/// How often a connection's reader wakes with nothing to read, so it can notice that the service
/// that started it has stopped.
const RECEIVER_IDLE: Duration = Duration::from_secs(10);

/// The action layer is built even when the product wants messages alone: its executor is never
/// called unless a peer sends an action.
pub struct Inbox {
    messages: Arc<Messages>,
    actions: Arc<Actions>,
    tools: Arc<Tools>,
    transfers: Option<Arc<Transfers>>,
    screens: Option<Arc<Views>>,
    folders: Option<Arc<Folders>>,
    streams: Option<Arc<Streams>>,
    runtime: Arc<dyn Runtime>,
}

impl fmt::Debug for Inbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Inbox")
            .field("messages", &self.messages)
            .field("actions", &self.actions)
            .finish_non_exhaustive()
    }
}

impl Inbox {
    /// Every layer must be opened with the **same** `Floor` and the same `Moment`: two floors are
    /// two host policies, and two clocks measure one peer's acts against two presents.
    #[must_use]
    pub(crate) fn new(
        messages: Arc<Messages>,
        actions: Arc<Actions>,
        tools: Arc<Tools>,
        runtime: Arc<dyn Runtime>,
    ) -> Self {
        Self {
            messages,
            actions,
            tools,
            transfers: None,
            screens: None,
            folders: None,
            streams: None,
            runtime,
        }
    }

    #[must_use]
    pub fn with_transfers(mut self, transfers: Arc<Transfers>) -> Self {
        self.transfers = Some(transfers);
        self
    }

    #[must_use]
    pub fn with_screens(mut self, screens: Arc<Views>) -> Self {
        self.screens = Some(screens);
        self
    }

    #[must_use]
    pub(crate) fn with_folders(mut self, folders: Arc<Folders>) -> Self {
        self.folders = Some(folders);
        self
    }

    #[must_use]
    pub(crate) fn with_streams(mut self, streams: Arc<Streams>) -> Self {
        self.streams = Some(streams);
        self
    }

    /// One round is one read of the pair's connection and one offer loop over it; a round that
    /// answers a fault of the moment ends, `INBOX_POLL` passes, and a fresh round starts. The
    /// connection's reader belongs to the service, so a round that ends leaves no second caller
    /// inside `accept_bi`. A decision returns and this future is over; the `Ok` arm is
    /// `Infallible`.
    pub async fn serve(
        self: Arc<Self>,
        connections: Arc<Connections>,
        endpoint: Endpoint,
        peer: PeerId,
    ) -> Result<Infallible, InboxError> {
        // One cell for the whole service and not one per round: a decision a reader files after its
        // round ended must still end the service.
        let fault = Fault::default();
        // One reader per connection for its life: a round that ends must not leave a second
        // `accept_bi` caller behind.
        let running = Arc::new(AtomicBool::new(true));
        let _stop = Stopping(Arc::clone(&running));
        let mut watched: Option<Traffic> = None;
        // The cadences belong to the service, or a persistent fault would sweep and dial once a
        // round — the handshake-rate loop the pacing exists to prevent.
        let mut swept = Due::default();
        let mut queue = Offering::default();
        loop {
            let reader = Arc::clone(&self).read(
                Arc::clone(&connections),
                peer,
                Arc::clone(&running),
                fault.clone(),
                &mut watched,
                &mut swept,
            );
            let offer = async {
                Arc::clone(&self.messages)
                    .offer_loop(Arc::clone(&connections), &endpoint, peer, &mut queue)
                    .await
                    .map_err(|error| InboxError::Messages(Box::new(error)))
            };
            match stream::either(reader, offer).await {
                // A fault of the moment: the round is over, one round passes, and a fresh one reads
                // this machine's files again.
                Err(error) if deferrable(&error) => sleep(&*self.runtime, INBOX_POLL).await,
                Err(error) => return Err(error),
                Ok(never) => match never {},
            }
        }
    }

    /// It never answers: a decision ends the service, and a fault of the moment is retried by the
    /// next round.
    async fn read(
        self: Arc<Self>,
        connections: Arc<Connections>,
        peer: PeerId,
        running: Arc<AtomicBool>,
        fault: Fault,
        watched: &mut Option<Traffic>,
        swept: &mut Due,
    ) -> Result<Infallible, InboxError> {
        loop {
            // A person's trust withdrawal is the way out of a full action journal, so the memory
            // goes with the trust. The sweep is here because the inbox is the one reading service a
            // peer's runner runs.
            let now = self.actions.now();
            if swept.due(now) {
                match self.actions.sweep(&peer) {
                    Ok(()) | Err(ActionError::Busy { .. }) => {}
                    Err(error) => return Err(InboxError::Actions(Box::new(error))),
                }
            }
            if let Some(error) = fault.take(&connections, &peer) {
                // A fault of the moment a stream task filed is dropped: this loop is the retry, and
                // a decision ends it.
                if !deferrable(&error) {
                    return Err(error);
                }
            }
            let Some(traffic) = connections.traffic(&peer) else {
                sleep(&*self.runtime, INBOX_POLL).await;
                continue;
            };
            if !watched.as_ref().is_some_and(|seen| seen.same(&traffic)) {
                *watched = Some(traffic.clone());
                self.runtime.spawn(Box::pin(reader(
                    Arc::clone(&self),
                    Arc::clone(&connections),
                    peer,
                    traffic,
                    Arc::clone(&running),
                    fault.clone(),
                )));
            }
            sleep(&*self.runtime, INBOX_POLL).await;
        }
    }

    async fn answer_stream(
        self: Arc<Self>,
        connections: Arc<Connections>,
        peer: PeerId,
        traffic: Traffic,
        send: SendStream,
        mut recv: RecvStream,
        fault: Fault,
    ) {
        // The connection this task belongs to, kept to tell a stale filing from the live pair's.
        let origin = traffic.clone();
        let prefix = stream::read_prefix(&*self.runtime, &mut recv).await;
        let result = if prefix.starts_with(held::PUSH_MAGIC) {
            receive_push(
                &connections,
                &peer,
                &traffic,
                &*self.runtime,
                send,
                recv,
                prefix,
            )
            .await;
            Ok(())
        } else if prefix.starts_with(ACTION_MAGIC) {
            self.actions
                .receive(peer, send, recv, prefix)
                .await
                .map_err(|error| InboxError::Actions(Box::new(error)))
        } else if prefix.starts_with(LISTING_MAGIC) {
            self.tools
                .receive(peer, send, recv, prefix)
                .await
                .map_err(|error| InboxError::Rights(Box::new(error)))
        } else if prefix.starts_with(screen::REQUEST_MAGIC) {
            match &self.screens {
                Some(screens) => screens
                    .receive(peer, traffic, send, recv, prefix)
                    .await
                    .map_err(|error| InboxError::Rights(Box::new(error))),
                None => Ok(()),
            }
        } else if prefix.starts_with(transfer::OFFER_MAGIC) {
            match &self.transfers {
                Some(transfers) => transfers
                    .receive(peer, send, recv, prefix)
                    .await
                    .map_err(|error| InboxError::Transfers(Box::new(error))),
                None => Ok(()),
            }
        } else if prefix.starts_with(folder::REQUEST_MAGIC) {
            match &self.folders {
                Some(folders) => folders
                    .receive(peer, traffic, send, recv, prefix)
                    .await
                    .map_err(|error| InboxError::Folders(Box::new(error))),
                None => Ok(()),
            }
        } else if prefix.starts_with(streams::REQUEST_MAGIC) {
            match &self.streams {
                Some(streams) => streams
                    .receive(peer, traffic, send, recv, prefix)
                    .await
                    .map_err(|error| InboxError::Streams(Box::new(error))),
                None => Ok(()),
            }
        } else {
            self.messages
                .receive(peer, send, recv, prefix)
                .await
                .map_err(|error| InboxError::Messages(Box::new(error)))
        };
        if let Err(error) = result {
            fault.set(&connections, &peer, &origin, error);
        }
    }
}

/// A push is unsolicited: the peer opens one stream with the complete current projection and
/// this side replaces what it holds with the newest one. A frame this layer cannot read is
/// answered nothing and changes nothing.
async fn receive_push(
    connections: &Connections,
    peer: &PeerId,
    traffic: &Traffic,
    runtime: &dyn Runtime,
    mut send: SendStream,
    mut recv: RecvStream,
    prefix: Vec<u8>,
) {
    let frame = stream::read_rest(
        runtime,
        &mut recv,
        prefix,
        held::PUSH_FRAME_BYTES,
        stream::REQUEST_BUDGET,
    )
    .await;
    if let Ok(bytes) = frame
        && let Some(projection) = held::decode_push(&bytes)
    {
        connections.receive_projection(peer, traffic, projection);
    }
    let _ = send.finish();
}

async fn reader(
    inbox: Arc<Inbox>,
    connections: Arc<Connections>,
    peer: PeerId,
    traffic: Traffic,
    running: Arc<AtomicBool>,
    fault: Fault,
) {
    let connection = traffic.connection().clone();
    let presented = presented(&connection).map(|key| key.fingerprint());
    if presented != Some(peer) {
        let address = (traffic.route() == crate::peer::connect::Route::Direct)
            .then(|| connection.remote_address());
        fault.set(
            &connections,
            &peer,
            &traffic,
            InboxError::WrongPeer {
                peer,
                presented,
                address,
            },
        );
        return;
    }
    while running.load(Ordering::SeqCst) {
        let accepted = timeout(&*inbox.runtime, RECEIVER_IDLE, connection.accept_bi()).await;
        let (send, recv) = match accepted {
            None => continue,
            Some(Ok(streams)) => streams,
            Some(Err(_)) => return,
        };
        if !connections.is_live(&peer, &traffic) {
            return;
        }
        inbox.runtime.spawn(Box::pin(inbox.clone().answer_stream(
            Arc::clone(&connections),
            peer,
            traffic.clone(),
            send,
            recv,
            fault.clone(),
        )));
    }
}

/// One cell for the whole service: a task a round started outlives the round, and the decision it
/// files is the answer the product must act on. Each filing carries the connection it came from: a
/// failure from a connection the pair has since replaced is discarded, never filed against the
/// pair or allowed to displace the live connection's own fault.
#[derive(Clone, Default)]
struct Fault(Arc<Mutex<Option<Filed>>>);

struct Filed {
    traffic: Traffic,
    error: InboxError,
}

impl Fault {
    fn take(&self, connections: &Connections, peer: &PeerId) -> Option<InboxError> {
        let filed = self
            .0
            .lock()
            .expect("the inbox's fault is not poisoned")
            .take()?;
        connections
            .is_live(peer, &filed.traffic)
            .then_some(filed.error)
    }

    fn set(&self, connections: &Connections, peer: &PeerId, traffic: &Traffic, error: InboxError) {
        // A failure from a connection the pair no longer holds is not the pair's.
        if !connections.is_live(peer, traffic) {
            return;
        }
        let mut slot = self.0.lock().expect("the inbox's fault is not poisoned");
        if let Some(held) = &*slot
            && connections.is_live(peer, &held.traffic)
            && (!deferrable(&held.error) || deferrable(&error))
        {
            return;
        }
        *slot = Some(Filed {
            traffic: traffic.clone(),
            error,
        });
    }
}

struct Stopping(Arc<AtomicBool>);

impl Drop for Stopping {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Every layer classifies its own faults, so the service's rule is the layers' one word rather than
/// a second table beside theirs. A connection that presents the wrong key belongs to no layer: it
/// is a decision about the pair.
fn deferrable(error: &InboxError) -> bool {
    match error {
        InboxError::Messages(error) => error.deferrable(),
        InboxError::Actions(error) => error.deferrable(),
        InboxError::Transfers(error) => error.deferrable(),
        InboxError::Folders(error) => error.deferrable(),
        InboxError::Streams(error) => error.deferrable(),
        InboxError::Rights(error) => error.deferrable(),
        InboxError::WrongPeer { .. } => false,
    }
}

/// Every answer this type gives is a decision: a fault of the moment is retried inside `serve` and
/// never surfaces here, so the product acts on it rather than trying again.
#[derive(Debug)]
#[non_exhaustive]
pub enum InboxError {
    Messages(Box<MessageError>),
    Actions(Box<ActionError>),
    Transfers(Box<TransferError>),
    Folders(Box<FolderError>),
    Streams(Box<StreamError>),
    /// A layer whose only decision is the rights question — the screen layer serving a view, the
    /// tools layer answering a listing. Their own answers are answers on their streams.
    Rights(Box<RightsError>),
    WrongPeer {
        peer: PeerId,
        presented: Option<Fingerprint>,
        address: Option<std::net::SocketAddr>,
    },
}

impl fmt::Display for InboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Messages(error) => error.fmt(f),
            Self::Actions(error) => error.fmt(f),
            Self::Transfers(error) => error.fmt(f),
            Self::Folders(error) => error.fmt(f),
            Self::Streams(error) => error.fmt(f),
            Self::Rights(error) => error.fmt(f),
            Self::WrongPeer {
                peer,
                presented,
                address,
            } => {
                let presented =
                    presented.map_or_else(|| "no key".to_owned(), |key| key.to_string());
                let at = address.map_or_else(String::new, |address| format!(" at {address}"));
                write!(
                    f,
                    "the connection for {peer}{at} presents {presented}, not the peer"
                )
            }
        }
    }
}

impl std::error::Error for InboxError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Messages(error) => Some(&**error),
            Self::Actions(error) => Some(&**error),
            Self::Transfers(error) => Some(&**error),
            Self::Folders(error) => Some(&**error),
            Self::Streams(error) => Some(&**error),
            Self::Rights(error) => Some(&**error),
            Self::WrongPeer { .. } => None,
        }
    }
}
