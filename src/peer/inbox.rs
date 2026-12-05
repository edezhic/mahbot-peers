//! The one place a pair's connection is read: accept a stream, decide whose frame it is, and
//! hand it to the layer that owns it.
//!
//! A pair's connection carries one bidirectional stream per message offer, one per action
//! request, one per listing of this machine's tools, one per file transfer, one per view of
//! either machine's screen, and the binding exchange's first stream. A message is therefore
//! never taken for an action, nor an action for a message, nor either for a listing, a transfer
//! or a view, in either direction, and no service can starve or misread another.
//!
//! The same task also runs the message layer's offer loop, so one service per peer answers for
//! every layer it was opened with, and a decision that ends it reaches whoever started it. A
//! fault of the moment is retried inside the service and a decision ends it. A queue, memory,
//! record or log this machine cannot read or write this instant — an operating system refusing a
//! path, another writer holding the file, a directory that is not there — is the first kind: the
//! service waits one round and starts again, because a mount, a lock or a killed second process
//! passes. A file whose privacy is wrong, bytes this build cannot read, and a pair that is not
//! paired or is withdrawn or closed are the second: no attempt changes them, so the service
//! returns them and the product acts — fixes the file's privacy, clears the closed pair,
//! restores the trust, looks at what the connection presented. A connection that does not
//! present the peer's key is a decision too, and ends the service rather than receiving nothing
//! under the pair's name. The crate itself restarts nothing: a runner that ended with a decision
//! is started again by the product, through [`Machine::peer`](crate::peer::Machine::peer) and
//! [`Peer::run`](crate::peer::Peer::run).
//!
//! # Why one reader
//!
//! QUIC hands each incoming stream to one `accept_bi` caller, and two callers race: a stream
//! could be accepted by the wrong service. The binding exchange owns the first stream a kept
//! connection carries — the inbox waits for [`Traffic::exchange_done`] before accepting — and
//! this module owns every stream after it. The source invariants `peer.one_stream_acceptor` and
//! `peer.one_acceptor_per_file` keep a third caller, and a second one in either file, from
//! appearing.
//!
//! # What a stream's first bytes decide
//!
//! Every request magic starts with `mahbot-peer-`, so the reader reads a short prefix before
//! it knows the frame. A prefix that starts with the action magic is an action, one that starts
//! with the tools' request magic is a listing, one that starts with the screen's request magic is
//! a view when this machine has a screen layer, one that starts with the transfer's offer magic is
//! a transfer when this machine has a transfer layer, and everything else is a message — which is
//! also what a frame this build cannot read is answered as, and what a screen request or a
//! transfer offer meets on a peer that has no such layer. The prefix read is bounded as a whole,
//! and the layer that owns the frame reads the rest under its own budget. A stream that never
//! completes its prefix spends that one bound and a task, bounded again by the transport's
//! concurrent-stream limit; the bytes it did carry classify it — a message unless they are the
//! action magic, the tools' request magic, the screen's request or the transfer's — and it is
//! counted against that service's window at the point that service reads its own frame:
//! `peer::window` says which point that is, and why a transfer's is later than a message's. A
//! window is a service's own, so a flood of actions cannot throttle the same peer's messages, and
//! a flood of transfers, listings or view starts cannot throttle either.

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
use crate::peer::messages::{MessageError, Messages, Offering};
use crate::peer::rights::RightsError;
use crate::peer::screen::{self, Views};
use crate::peer::stream;
use crate::peer::sweep::Due;
use crate::peer::tools::{LISTING_MAGIC, Tools};
use crate::peer::transfer::{self, TransferError, Transfers};

/// How often the inbox looks at the pair's connection for a change.
const INBOX_POLL: Duration = Duration::from_secs(1);

/// How often a connection's reader wakes with nothing to read, so it can notice that the
/// service that started it has stopped.
const RECEIVER_IDLE: Duration = Duration::from_secs(10);

/// The receiving half of one machine's peer layer.
///
/// The machine runner builds it once per storage root, beside the layers it reads, and each peer's
/// runner serves it for that peer. The action layer is built even when the product wants messages
/// alone: its executor is never called unless a peer sends an action.
pub struct Inbox {
    messages: Arc<Messages>,
    actions: Arc<Actions>,
    tools: Arc<Tools>,
    /// The transfer layer, when the machine was built with a sink. Without one the inbox answers
    /// an offer the way an older peer does: a frame nobody recognises is a message the layer
    /// cannot read.
    transfers: Option<Arc<Transfers>>,
    /// The screen layer, when the machine runner built one. It is built even on a machine with no
    /// capture supply, which is a state the layer answers rather than a reason to leave it out.
    screens: Option<Arc<Views>>,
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
    /// Build the inbox over the message, action and tools layers and the runtime they answer on.
    ///
    /// Every layer must be opened with the **same** [`Floor`](crate::peer::Floor) and the same
    /// [`Moment`](crate::peer::Moment): a machine that wires a different floor into one gets two
    /// host policies, and one that wires two clocks measures a single peer's acts against two
    /// different presents. That holds for the tools layer and for the layers
    /// [`Self::with_transfers`] and [`Self::with_screens`] add as much as for the first two.
    /// The one exception is a layer's refusal for what this machine was not supplied: it wraps the
    /// caller's floor rather than replacing its policy, so the machine still has one host policy.
    /// `runtime` must be the one every layer was opened with, so the inbox's prefix and stream
    /// waits and each layer's own timeouts are measured by the same executor. The machine runner
    /// opens every layer, and the inbox itself, that way; the inbox is given neither the floor nor
    /// the moment and no layer hands them back, so the obligation stays with the caller.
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
            runtime,
        }
    }

    /// The same inbox, answering whole-file transfers as well.
    ///
    /// The transfer layer must be opened over the same records and log as the message, action and
    /// tools layers, and its floor and moment must be the same: a floor that differs from another
    /// layer's would let messages through and refuse files in one place and not the other.
    #[must_use]
    pub fn with_transfers(mut self, transfers: Arc<Transfers>) -> Self {
        self.transfers = Some(transfers);
        self
    }

    /// The same inbox, serving views of this machine's screen as well.
    ///
    /// The screen layer must be opened over the same records, log, floor and moment as the other
    /// layers, for the reason [`Self::with_transfers`] gives. It is added even on a machine with
    /// no capture supply: what that machine answers is the layer's to state.
    #[must_use]
    pub fn with_screens(mut self, screens: Arc<Views>) -> Self {
        self.screens = Some(screens);
        self
    }

    /// Serve one peer: offer its queued messages and answer every service on the connection.
    ///
    /// Dropping this future stops the reader it started: every wait the crate makes in it is
    /// bounded, so it reaches the top of its loop and finds the service gone. A supplied trait
    /// answers in its own time, and how long a lock waits is the business of the layer that takes
    /// it. A stream's own task runs on the injected runtime, so a slow action holds its stream and
    /// no other.
    ///
    /// `endpoint` is the one the pair's connections run over: the offer loop dials with it
    /// when a message is waiting and the pair has no connection, through the same retry
    /// policy the keeper uses, so a queued message is a reason to dial and not a reason to
    /// dial once a second.
    ///
    /// # A fault of the moment is retried here
    ///
    /// One round is one read of the pair's connection and one offer loop over it. A round that
    /// answers a fault of the moment — [`MessageError::deferrable`],
    /// [`ActionError::deferrable`], [`TransferError::deferrable`],
    /// [`RightsError::deferrable`](crate::peer::rights::RightsError::deferrable): a file this
    /// machine could not reach this instant, another writer holding one, a directory that is not
    /// there — does not end the service. The round ends, `INBOX_POLL` passes, and a fresh round
    /// starts; the layer re-reads its own file on the next attempt, so a mount that comes back, a
    /// lock that is let go or a second process that is killed is picked up without anyone
    /// restarting anything.
    ///
    /// One round between attempts is the bound on that: a fault that passes costs a round's wait
    /// and one read, and a fault that never passes costs the same one read a round rather than a
    /// spin through this machine's files. The connection's reader belongs to the service and not
    /// to the round, so a round that ends and starts again does not leave a second caller inside
    /// `accept_bi` on the same connection.
    ///
    /// A round that answers a decision returns it and this future is over. Nothing here restarts
    /// a service that ended, and nothing supervises one: the peer runner starts it, and
    /// [`InboxError`] says what it should do first. The cell that carries a reader's answer belongs
    /// to the whole service and not to the round that started the reader, so a decision filed after
    /// its round ended still ends the service instead of being retried for ever.
    ///
    /// # Errors
    ///
    /// The first decision any service met, in its own words. A fault of the moment is never
    /// returned, because it is retried here, and the loop answers nothing else: the `Ok` arm is
    /// [`Infallible`].
    pub async fn serve(
        self: Arc<Self>,
        connections: Arc<Connections>,
        endpoint: Endpoint,
        peer: PeerId,
    ) -> Result<Infallible, InboxError> {
        // One cell for the whole service and not one per round: a reader or a stream task a round
        // started outlives the round, and a decision it files after the round ended must still end
        // the service. A per-round cell would drop it, and the service would retry a decision for
        // ever.
        let fault = Fault::default();
        // One flag for the whole service, and one reader per connection for its life: a round
        // that ends must not leave a second `accept_bi` caller behind on the same connection, and
        // the reader of a connection that is still the pair's is the one already running.
        let running = Arc::new(AtomicBool::new(true));
        let _stop = Stopping(Arc::clone(&running));
        let mut watched: Option<Traffic> = None;
        // The two cadences belong to the service and not to a round: the action memory's sweep
        // and the queue's sweep with the one dial a waiting message asks for. A round that ends
        // on a fault of the moment must not restart them, or a persistent fault would sweep and
        // dial once a round — the handshake-rate loop the pacing exists to prevent.
        let mut swept = Due::default();
        let mut queue = Offering::default();
        loop {
            // One round: the reader watching the pair's connection, and the offer loop over it.
            // The round ends with whichever half answers; the reader it watches with is the
            // service's, and outlives the round.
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
                // A fault of the moment: the round is over, one round passes, and a fresh one
                // reads this machine's files again.
                Err(error) if deferrable(&error) => sleep(&*self.runtime, INBOX_POLL).await,
                // A decision: this future is over, and the product acts on what it names.
                Err(error) => return Err(error),
                // Neither half of a round answers `Ok`; the type says so, and there is nothing
                // to answer if it ever did.
                Ok(never) => match never {},
            }
        }
    }

    /// Watch the pair's connection and start one reader per connection.
    ///
    /// It never answers: a decision ends the service, and a fault of the moment is retried by the
    /// next round, so this future runs until the round ends around it. `watched` belongs to the
    /// service, so a round that ends does not start a second reader on a connection the last round
    /// already had one on.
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
            // A person's trust withdrawal is the way out of a full action journal, so the
            // memory goes with the trust. The sweep is here, not in the action layer's own
            // service, because the inbox is the one reading service a peer's runner runs.
            let now = self.actions.now();
            if swept.due(now) {
                // A memory another writer holds this instant is compacted on a later round;
                // it must not end the service the peer is served by.
                match self.actions.sweep(&peer) {
                    Ok(()) | Err(ActionError::Busy { .. }) => {}
                    Err(error) => return Err(InboxError::Actions(Box::new(error))),
                }
            }
            if let Some(error) = fault.take() {
                // A fault of the moment a stream task or a reader filed is dropped: this loop is
                // the retry, and the layer re-reads its own file on the next turn, so a stream
                // that met a lock or a mount that was gone does not end the pair's service. A
                // decision ends it.
                if !deferrable(&error) {
                    return Err(error);
                }
            }
            let Some(traffic) = connections.traffic(&peer) else {
                sleep(&*self.runtime, INBOX_POLL).await;
                continue;
            };
            // The binding exchange owns the first stream a kept connection carries: a reader
            // that started before it would take the exchange's stream for a message.
            if !traffic.exchange_done() {
                sleep(&*self.runtime, INBOX_POLL).await;
                continue;
            }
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

    /// Read one stream's prefix and hand the frame to the layer that owns it.
    async fn answer_stream(
        self: Arc<Self>,
        peer: PeerId,
        traffic: Traffic,
        send: SendStream,
        mut recv: RecvStream,
        fault: Fault,
    ) {
        let prefix = stream::read_prefix(&*self.runtime, &mut recv).await;
        let result = if prefix.starts_with(ACTION_MAGIC) {
            self.actions
                .receive(peer, send, recv, prefix)
                .await
                .map_err(|error| InboxError::Actions(Box::new(error)))
        } else if prefix.starts_with(LISTING_MAGIC) {
            self.tools
                .receive(peer, send, recv, prefix)
                .await
                .map_err(|error| InboxError::Rights(Box::new(error)))
        } else if prefix.starts_with(screen::REQUEST_MAGIC)
            && let Some(screens) = &self.screens
        {
            screens
                .receive(peer, traffic, send, recv, prefix)
                .await
                .map_err(|error| InboxError::Rights(Box::new(error)))
        } else if prefix.starts_with(transfer::OFFER_MAGIC)
            && let Some(transfers) = &self.transfers
        {
            transfers
                .receive(peer, send, recv, prefix)
                .await
                .map_err(|error| InboxError::Transfers(Box::new(error)))
        } else {
            // Everything else is a message, including a frame this build does not know —
            // which is exactly how an older peer answers a transfer offer.
            self.messages
                .receive(peer, send, recv, prefix)
                .await
                .map_err(|error| InboxError::Messages(Box::new(error)))
        };
        if let Err(error) = result {
            fault.set(error);
        }
    }
}

/// One connection's reader: accept a stream, start its task, repeat.
async fn reader(
    inbox: Arc<Inbox>,
    connections: Arc<Connections>,
    peer: PeerId,
    traffic: Traffic,
    running: Arc<AtomicBool>,
    fault: Fault,
) {
    let connection = traffic.connection().clone();
    let presented = presented(&connection);
    if presented != Some(peer.fingerprint()) {
        // Nothing read on this connection could be attributed to the pair, so the service ends
        // with that refusal rather than receiving nothing for the connection's life. A tunnelled
        // connection has no address a product may act on — the one it reports is a placeholder —
        // so only a direct one names where the wrong key answered.
        let address = (traffic.route() == crate::peer::connect::Route::Direct)
            .then(|| connection.remote_address());
        fault.set(InboxError::WrongPeer {
            peer,
            presented,
            address,
        });
        return;
    }
    while running.load(Ordering::SeqCst) {
        let accepted = timeout(&*inbox.runtime, RECEIVER_IDLE, connection.accept_bi()).await;
        let (send, recv) = match accepted {
            // The idle wait passed with nothing to read: check whether the service is still
            // there and wait again.
            None => continue,
            Some(Ok(streams)) => streams,
            // The connection is closed: there is nothing left to read on it.
            Some(Err(_)) => return,
        };
        if !connections.is_live(&peer, &traffic) {
            return;
        }
        // One stream, one task: a slow action or a caller's slow sink holds its own stream, and
        // a repeat that arrives while the first execution is still running is answered by its
        // own task rather than waiting behind it.
        inbox.runtime.spawn(Box::pin(inbox.clone().answer_stream(
            peer,
            traffic.clone(),
            send,
            recv,
            fault.clone(),
        )));
    }
}

/// The first fault a reader or a stream task met, for the service to return.
///
/// One cell for the whole service: a task a round started outlives the round, and the decision it
/// files is the answer the product must act on. A decision replaces a fault of the moment already
/// in the cell, because the fault is retried by the next round anyway.
#[derive(Clone, Default)]
struct Fault(Arc<Mutex<Option<InboxError>>>);

impl Fault {
    fn take(&self) -> Option<InboxError> {
        self.0
            .lock()
            .expect("the inbox's fault is not poisoned")
            .take()
    }

    fn set(&self, error: InboxError) {
        let mut slot = self.0.lock().expect("the inbox's fault is not poisoned");
        match &*slot {
            // A decision outranks a fault of the moment: the fault is retried anyway, and the
            // decision is the one thing the product has to act on.
            Some(held) if deferrable(held) && !deferrable(&error) => *slot = Some(error),
            Some(_) => {}
            None => *slot = Some(error),
        }
    }
}

/// Flips the readers' flag when the service that started them is dropped.
struct Stopping(Arc<AtomicBool>);

impl Drop for Stopping {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Whether `error` is a fault of the moment the service retries, rather than a decision it
/// returns.
///
/// Every layer classifies its own faults — [`MessageError::deferrable`],
/// [`ActionError::deferrable`], [`TransferError::deferrable`], and the record's own
/// [`RightsError::deferrable`](crate::peer::rights::RightsError::deferrable) — and this asks them,
/// so the service's rule is the layers' one word rather than a second table beside theirs. A
/// connection that presents the wrong key belongs to no layer: it is a decision about the pair,
/// so it is not deferrable.
fn deferrable(error: &InboxError) -> bool {
    match error {
        InboxError::Messages(error) => error.deferrable(),
        InboxError::Actions(error) => error.deferrable(),
        InboxError::Transfers(error) => error.deferrable(),
        InboxError::Rights(error) => error.deferrable(),
        InboxError::WrongPeer { .. } => false,
    }
}

/// Why the inbox stopped serving a pair.
///
/// Every answer this type gives is a decision. A fault of the moment is retried inside
/// [`Inbox::serve`] and never surfaces here, so a service that returned one of these is over
/// until a runner is started for the pair again, and the product's answer is to act on it rather
/// than to try again: fix the privacy of the file the layer named, clear the closed pair, restore
/// the trust a person withdrew, look at the key the connection presented, replace a file this
/// build cannot read. The layer's own words in the [`Display`](fmt::Display) of each variant say
/// which of those it is.
#[derive(Debug)]
pub enum InboxError {
    /// The message layer answered a decision, in its own words: a queue whose privacy or bytes a
    /// person must fix, a pair that is not paired, withdrawn or closed, a full queue, a caller's
    /// delivery that panicked. A fault of the moment never arrives here.
    Messages(Box<MessageError>),
    /// The action layer answered a decision, in its own words: a memory whose privacy or bytes a
    /// person must fix, a pair this machine may not act for, an execution the machine's own code
    /// panicked in. A fault of the moment never arrives here.
    Actions(Box<ActionError>),
    /// The transfer layer answered a decision, in its own words: a pair this machine may not
    /// receive a file from, a file that is empty, and the running-transfer limit. A fault of the
    /// moment never arrives here.
    Transfers(Box<TransferError>),
    /// A layer whose only decision is the rights question met a fault while it answered: the
    /// screen layer serving a view and the tools layer answering a listing ask the rights layer
    /// and nothing else. A record another writer held, a log it could not read this instant, or a
    /// record whose privacy or bytes a person must fix. A fault of the moment is retried by the
    /// service like every other; a non-deferrable one ends the pair's service, as it does for
    /// every layer, and reaches the caller as the refusal the layer's own error names. A view's
    /// and a listing's own answers are answers on their streams, so no such failure is a decision
    /// about the pair.
    Rights(Box<RightsError>),
    /// The pair's connection presents a key that is not the peer's, or none at all. Nothing
    /// read on it could be attributed to the pair, so the service ends instead of receiving
    /// nothing for the connection's life.
    WrongPeer {
        /// The peer the service was started for.
        peer: PeerId,
        /// The key the connection presented, if any.
        presented: Option<Fingerprint>,
        /// The address the connection is at, when it is a direct one: a tunnel has none a
        /// product may act on.
        address: Option<std::net::SocketAddr>,
    },
}

impl fmt::Display for InboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Messages(error) => error.fmt(f),
            Self::Actions(error) => error.fmt(f),
            Self::Transfers(error) => error.fmt(f),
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
                    "the connection for {}{at} presents {presented}, not the peer",
                    peer.fingerprint()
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
            Self::Rights(error) => Some(&**error),
            Self::WrongPeer { .. } => None,
        }
    }
}
