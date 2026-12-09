//! The workspace's own reach into what the published crate closes.
//!
//! One mechanism, enabled by a non-default feature. The harness, the beacon library and the
//! beacon server use it; a consumer of the published crate does not see it. Nothing here is
//! a product surface: the published surface is what the consumer-view gate builds.

/// The beacon's wire set, client and server halves.
pub mod beacon {
    pub use crate::beacon::*;

    /// The beacon's answer when it closed a connection instead of serving it, read from the
    /// transport's error: the fact a case can pin without a live close.
    pub use crate::beacon::client::closed_for_full;
}
/// The identity the published crate closes, and the measures a rig case needs beside it.
pub mod identity {
    pub use crate::identity::{Identity, PeerId, PublicKey};

    /// The access rule's machinery — the objects, accounts, entries and access lists it judges —
    /// which the published crate keeps to itself and a rig case decides as data on every host.
    pub mod access {
        pub use crate::identity::access::*;

        /// The refusal a symbolic link at the key's slot is answered with.
        #[must_use]
        pub fn symbolic_link() -> crate::identity::access::Insecurity {
            crate::identity::access::Insecurity::of(&crate::identity::access::Cause::Link)
        }

        /// The refusal a key's slot that holds something other than a regular file is answered
        /// with.
        #[must_use]
        pub fn not_a_regular_file() -> crate::identity::access::Insecurity {
            crate::identity::access::Insecurity::of(&crate::identity::access::Cause::NotRegularFile)
        }

        /// The refusal a directory's slot that holds something other than a directory is answered
        /// with.
        #[must_use]
        pub fn not_a_directory() -> crate::identity::access::Insecurity {
            crate::identity::access::Insecurity::of(&crate::identity::access::Cause::NotDirectory)
        }

        /// The refusal an access list the platform refused to read is answered with: the one cause
        /// that is not a privacy fault.
        #[must_use]
        pub fn unreadable_access(error: std::io::Error) -> crate::identity::access::Insecurity {
            crate::identity::access::Insecurity::of(
                &crate::identity::access::Cause::UnreadableAccess { error },
            )
        }

        /// A root refusal about `path`, with the fact and no repair of its own.
        #[must_use]
        pub fn root_refusal(
            path: std::path::PathBuf,
            holder: bool,
            reason: crate::identity::access::Insecurity,
        ) -> crate::identity::access::RootRefusal {
            crate::identity::access::RootRefusal::new(path, holder, reason)
        }
    }

    /// The length of the public key a machine presents.
    pub const PUBLIC_KEY_LEN: usize = crate::identity::PUBLIC_KEY_LEN;

    /// The length of the signature an identity writes.
    pub const SIGNATURE_LEN: usize = crate::identity::SIGNATURE_LEN;
}
/// The key file under a storage root, and the one create a product does not call.
pub mod keyfile {
    pub use crate::identity::keyfile::*;

    /// Load the identity under `root`, creating it if nothing is there.
    ///
    /// The rig and the beacon binary start from a root they were given, and this is the
    /// crate's own create: a product reaches the same key through its machine.
    ///
    /// # Errors
    ///
    /// Any [`KeyFileError`]: the root is missing, the file is reachable by another
    /// account, or it holds something that is not a key.
    pub fn load_or_create(
        root: &std::path::Path,
    ) -> Result<crate::identity::Identity, crate::identity::keyfile::KeyFileError> {
        crate::identity::keyfile::load_or_create(root)
    }
}
/// The transport, its errors and the refusal text.
pub mod net {
    pub use crate::net::*;

    /// Build an endpoint that both accepts and initiates connections, pinned to `policy`.
    ///
    /// The transport's own method takes the identity and the policy a product cannot name,
    /// so it is crate-visible and this is how the rig reaches it.
    ///
    /// # Errors
    ///
    /// Any [`TransportError`]: the idle timeout the transport carries is not one QUIC can
    /// express, or the TLS configuration could not be built.
    pub fn endpoint(
        transport: &crate::net::Transport,
        socket: std::sync::Arc<dyn quinn::AsyncUdpSocket>,
        runtime: std::sync::Arc<dyn quinn::Runtime>,
        me: &crate::identity::Identity,
        policy: std::sync::Arc<dyn crate::tls::PeerPolicy>,
    ) -> Result<quinn::Endpoint, crate::net::TransportError> {
        transport.endpoint(socket, runtime, me, policy)
    }
}
/// The TLS pinning.
pub mod tls {
    pub use crate::tls::*;
}

/// The peer layer as the workspace's rig names it: the public seam plus what it closes.
///
/// A closed name is re-exported where the rig uses it: at this module's root, or in the submodule
/// that gathers one part of the layer.
pub mod peer {
    /// The wire's step for a refusal, for the rig that asserts the step a refusal reaches.
    ///
    /// A product never asks this: it asks
    /// [`Refusal::person_can_help`](crate::peer::Refusal::person_can_help) for a refusal it holds,
    /// or [`Step::person_can_help`](crate::peer::Step::person_can_help) for the step an answer
    /// carries.
    #[must_use]
    pub fn refusal_step(refusal: &crate::peer::Refusal) -> crate::peer::Step {
        refusal.wire_step()
    }
    pub use crate::peer::access::MAX_LABEL_BYTES;
    pub use crate::peer::actions::{
        ACTION_BUDGET, ACTION_MEMORY_RETENTION, ACTION_WINDOW, EXECUTION_BUDGET, MAX_ACTIONS_BYTES,
        MAX_ACTIONS_PER_WINDOW,
    };
    pub use crate::peer::binding::{MAX_EXCHANGE_BYTES, PROTOCOL_VERSION};
    pub use crate::peer::connect::{
        ADDRESS_FRESH, Connections, DIAL_BUDGET, KEEPER_SETTLE, RECOVERY_FORGET, Started,
        TRUST_POLL, VANISH_BOUND, Vanish,
    };
    pub use crate::peer::inbox::{Inbox, InboxError};
    pub use crate::peer::messages::{
        Answer, MAX_MESSAGES_BYTES, MAX_OFFERS_PER_WINDOW, MAX_RECEIPTS, MESSAGE_BUDGET,
        MESSAGE_RETENTION, MESSAGE_WINDOW, Message, TAKEN_RETENTION,
    };
    pub use crate::peer::presence::{MAX_HELD, MAX_PENDING, Presence};
    pub use crate::peer::record::{
        Attempt, MAX_HELD_PEERS, MAX_RECORD_BYTES, MAX_REMEMBERED_ADDRESSES, RecordStore,
    };
    pub use crate::peer::recovery::{
        ConnectFailure, NotTrustedCause, RECOVERY_DIALS, RECOVERY_FIRST_GAP, RECOVERY_RECHECK,
        Recovery, StopCause,
    };
    pub use crate::peer::rights::decision::{Decision, Question, Speaker};
    pub use crate::peer::screen::{
        MAX_SCREEN_STARTS, SCREEN_SILENCE, SCREEN_STALL, SCREEN_START_BUDGET, SCREEN_START_WINDOW,
    };
    pub use crate::peer::tools::{LISTING_BUDGET, LISTING_WINDOW, MAX_LISTINGS_PER_WINDOW};
    pub use crate::peer::transfer::{
        MAX_PUBLISHED_NAMES, MAX_TRANSFER_RESUMES, MAX_TRANSFER_STARTS, Offering, TRANSFER_CHUNK,
        TRANSFER_STALL, TRANSFER_START_WINDOW, TRANSFER_THROTTLE_CAP, TRANSFER_WAIT,
        UNFINISHED_DIR,
    };
    pub use crate::peer::traverse::{MAX_CANDIDATES, PUNCH_REARM};
    /// The public seam as well, so a rig case names a peer type once: the glob is what a consumer
    /// gets, and the explicit names above are the ones it does not.
    pub use crate::peer::*;

    /// A presence the rig keeps findable on its own, without a machine runner.
    pub mod presence {
        use crate::beacon::Beacon;
        use crate::peer::presence::Presence;

        /// Build a presence and start it registering at once.
        ///
        /// The machine runner builds one and starts it from its run future; the rig's
        /// connection-level cases keep a machine findable directly.
        #[must_use]
        pub fn open(beacon: Beacon) -> Presence {
            let presence = Presence::build(beacon);
            Presence::start(&presence);
            presence
        }
    }

    /// What the pair's recovery last met, as the keeper recorded it.
    ///
    /// The reading is crate-internal because the product reads it as `PeerState::last`; the rig
    /// asks the manager directly when it drives a pair without a runner.
    #[must_use]
    pub fn last_failure(
        connections: &Connections,
        peer: &crate::identity::PeerId,
    ) -> Option<ConnectFailure> {
        connections.last_failure(peer)
    }

    /// The decision moment a fact carries, for a case that reads one outside a claim.
    ///
    /// A product reads it on the claim it receives ([`crate::peer::Claim::decided_at`]); the
    /// binding it built has no decision moment of its own until the machine stamps it.
    #[must_use]
    pub fn fact_decided_at(fact: &crate::peer::access::Fact) -> crate::peer::Timestamp {
        fact.decided_at()
    }

    /// A comparison's six symbol bytes, which no product reads: the rig compares them against a
    /// flight it built itself.
    #[must_use]
    pub fn comparison_bytes(
        comparison: &crate::peer::Comparison,
    ) -> [u8; crate::peer::COMPARISON_SYMBOLS] {
        *comparison.bytes()
    }

    /// A withdrawal written through the record's locked writer, as a person's act writes it.
    ///
    /// The rights layer reads the record first and answers its own refusal there, so this is the
    /// one way a case reaches the store's [`crate::peer::RecordError::Unpaired`].
    pub fn withdraw_trust(
        store: &RecordStore,
        peer: &crate::identity::PeerId,
        at: crate::peer::Timestamp,
    ) -> Result<(), crate::peer::RecordError> {
        store
            .locked(peer, crate::peer::store::Locking::Bounded)?
            .withdraw_trust(at)
    }

    /// The tunnel's synthetic far end, which a case asserts is never dialled and never written to a
    /// record, the three causes a tunnel closes the pair's connection with, which a case compares
    /// against to prove the pair blames the beacon only for what the beacon did, and the stage
    /// itself, which a case drives from the peer's own end to answer a version of its choosing and
    /// to prove that a beacon with no room reaches the product as a capacity fact.
    pub mod tunnel {
        pub use crate::peer::tunnel::{
            TUNNEL_EXPIRED_CAUSE, TUNNEL_GONE_CAUSE, TUNNEL_LIMIT_CAUSE, TUNNEL_PEER, Unavailable,
            open,
        };
    }

    /// The ceremony's internal half, which the rig drives turn by turn.
    pub mod pair {
        pub use crate::peer::pair::*;
    }

    /// The action layer's constructor, over a root the rig owns.
    pub mod actions {
        use std::path::Path;
        use std::sync::Arc;

        use quinn::Runtime;

        use crate::peer::actions::{ActionAnswer, ActionError, Actions, Executor};
        use crate::peer::audit::AuditLog;
        use crate::peer::moment::Moment;
        use crate::peer::record::RecordStore;
        use crate::peer::rights::Floor;
        use crate::peer::tools::Catalogue;

        /// The most an action's answer may carry, as the crate bounds it: what a case reads at
        /// most.
        pub const ANSWER_BYTES: usize = crate::peer::actions::ACTION_ANSWER_BYTES;

        /// One action answer, from the bytes a reply carried: the rig reads a raw frame where a
        /// product receives the answer from `Machine::request` and never decodes one.
        ///
        /// # Errors
        ///
        /// [`ActionError::Frame`]: a frame this build cannot read, a missing status, or one it
        /// does not know.
        pub fn decode_answer(bytes: &[u8]) -> Result<ActionAnswer, ActionError> {
            ActionAnswer::decode(bytes)
        }

        /// Open the action layer over `root`.
        ///
        /// # Errors
        ///
        /// Any [`ActionError`]: a gone root, or a memory that cannot be read or is not
        /// private.
        #[expect(
            clippy::too_many_arguments,
            reason = "the rig wires one supply per product surface, as the machine runner does"
        )]
        pub fn open(
            root: &Path,
            records: RecordStore,
            audit: AuditLog,
            floor: Arc<dyn Floor>,
            moment: Arc<dyn Moment>,
            executor: Arc<dyn Executor>,
            catalogue: Arc<Catalogue>,
            runtime: Arc<dyn Runtime>,
        ) -> Result<Actions, ActionError> {
            Actions::open(
                root,
                records,
                audit,
                floor,
                moment,
                Some(executor),
                catalogue,
                runtime,
            )
        }

        /// Ask `peer` to run one action, exactly as the machine runner's verb does.
        ///
        /// The method takes the connection manager a product cannot name, so the product's
        /// spelling is `Machine::request` and this is the rig's.
        ///
        /// # Errors
        ///
        /// Any [`ActionError`]: the record's or the log's refusal, the dial's failure, or a
        /// request that may not have left.
        pub async fn request(
            actions: &Actions,
            connections: &crate::peer::connect::Connections,
            endpoint: &quinn::Endpoint,
            peer: &crate::identity::Fingerprint,
            id: crate::peer::actions::ActionId,
            body: &[u8],
        ) -> Result<crate::peer::actions::ActionAnswer, crate::peer::actions::ActionError> {
            actions.request(connections, endpoint, peer, id, body).await
        }

        /// Ask `peer` to run one of its declared tools, exactly as the machine runner's verb
        /// does.
        ///
        /// The product's spelling is `Machine::invoke`; this is the rig's.
        ///
        /// # Errors
        ///
        /// Any [`ActionError`]: the record's or the log's refusal, the dial's failure, a request
        /// that may not have left, or a name that cannot name a tool.
        pub async fn invoke(
            actions: &Actions,
            connections: &crate::peer::connect::Connections,
            endpoint: &quinn::Endpoint,
            peer: &crate::identity::Fingerprint,
            id: crate::peer::actions::ActionId,
            name: &str,
            body: &[u8],
        ) -> Result<crate::peer::actions::ActionAnswer, crate::peer::actions::ActionError> {
            actions
                .invoke(connections, endpoint, peer, id, name, body)
                .await
        }
    }

    /// The tools layer, as the rig holds it: a layer no product holds, built over a machine's
    /// records and log, handed to the inbox that answers its listings and asked through the
    /// handle it builds.
    pub mod tools {
        use std::sync::Arc;

        use quinn::{Endpoint, Runtime};

        use crate::peer::Refusal;
        use crate::peer::actions::Actions;
        use crate::peer::audit::AuditLog;
        use crate::peer::connect::Connections;
        use crate::peer::inbox::Inbox;
        use crate::peer::messages::Messages;
        use crate::peer::moment::Moment;
        use crate::peer::record::RecordStore;
        use crate::peer::rights::Floor;
        use crate::peer::tools::{Catalogue, Listing, ToolError, Tools};

        /// The most a listing answer may carry, as the crate bounds it: what a case reads at most.
        pub const ANSWER_BYTES: usize = crate::peer::tools::LISTING_ANSWER_BYTES;

        /// A machine's tools layer, as the rig holds it.
        ///
        /// The layer itself is the crate's own: a product declares a catalogue in
        /// [`MachineConfig::tools`](crate::peer::MachineConfig::tools) and reaches it through
        /// [`Machine::list_tools`](crate::peer::Machine::list_tools) and
        /// [`Machine::invoke`](crate::peer::Machine::invoke), and never holds the layer. The rig
        /// builds one, hands it to the inbox that answers its listings, and asks the other
        /// machine through it.
        #[derive(Clone)]
        pub struct Layer(Arc<Tools>);

        impl Layer {
            /// Build the layer over a catalogue, the records and the log it decides from, and the
            /// runtime it answers on.
            ///
            /// # Errors
            ///
            /// [`ToolError`] naming what is wrong with the catalogue.
            pub fn open(
                records: RecordStore,
                audit: AuditLog,
                floor: Arc<dyn Floor>,
                moment: Arc<dyn Moment>,
                work: bool,
                catalogue: Arc<Catalogue>,
                runtime: Arc<dyn Runtime>,
            ) -> Result<Self, ToolError> {
                Tools::open(records, audit, floor, moment, work, catalogue, runtime)
                    .map(|tools| Self(Arc::new(tools)))
            }

            /// The one reader that answers this layer's listings beside `messages` and `actions`.
            #[must_use]
            pub fn inbox(
                &self,
                messages: Arc<Messages>,
                actions: Arc<Actions>,
                runtime: Arc<dyn Runtime>,
            ) -> Inbox {
                Inbox::new(messages, actions, Arc::clone(&self.0), runtime)
            }

            /// Ask `peer` for its catalogue, exactly as the machine runner's verb does.
            ///
            /// # Errors
            ///
            /// The record's refusals and the dial's named failures, as
            /// [`Machine::list_tools`](crate::peer::Machine::list_tools) answers them.
            pub async fn list(
                &self,
                connections: &Connections,
                endpoint: &Endpoint,
                peer: &crate::identity::Fingerprint,
            ) -> Result<Listing, Refusal> {
                self.0.list(connections, endpoint, peer).await
            }
        }
    }

    /// The audit log's constructor, over a root the rig owns.
    pub mod audit {
        pub use crate::peer::audit::{MAX_FILE_BYTES, PEER_BUDGET, PERSON_BUDGET, Removed};

        /// The bytes of a log's header, before its first frame: the same number the crate's own
        /// `HEADER_BYTES` states in file units.
        pub const HEADER_LEN: usize = crate::peer::audit::HEADER_LEN;

        /// The largest entry the log writes, and with its length word the least a part may
        /// budget.
        pub const MAX_ENTRY_BYTES: u32 = crate::peer::audit::MAX_ENTRY_BYTES;

        use crate::peer::audit::{AuditError, AuditLog, Budgets};

        /// The bytes of a log this build creates with parts of `person` and `peer` bytes, and no
        /// entry: what a case writes to hand a running machine an empty log.
        ///
        /// The header is the crate's own, so a case cannot drift from the layout it is testing.
        #[must_use]
        pub fn empty(person: u64, peer: u64) -> Vec<u8> {
            crate::peer::audit::empty(Budgets { person, peer })
        }

        /// Open the log under `root`, creating it if nothing is there.
        ///
        /// # Errors
        ///
        /// Any [`AuditError`]: a gone root, or a log that is not private or not readable.
        pub fn open(root: &std::path::Path) -> Result<AuditLog, AuditError> {
            AuditLog::open(root)
        }

        /// Open the log under `root` with parts small enough to fill inside one case, creating
        /// it with those budgets when nothing is there.
        ///
        /// # Errors
        ///
        /// Any [`AuditError`], as [`open`] answers them.
        pub fn open_with(
            root: &std::path::Path,
            person: u64,
            peer: u64,
        ) -> Result<AuditLog, AuditError> {
            AuditLog::open_with(root, Budgets { person, peer })
        }
    }

    /// The connection manager's module path.
    pub mod connect {
        use crate::peer::connect::Connections;

        /// Attach the rights the manager issues the default through, exactly as the machine
        /// attaches its own, so the rig's manager behaves like the product's.
        pub fn attach_rights(
            connections: &Connections,
            rights: std::sync::Arc<crate::peer::rights::Rights>,
        ) {
            connections.attach_rights(rights);
        }
    }

    /// The message layer's constructor, over a root the rig owns.
    pub mod messages {
        use std::path::Path;
        use std::sync::Arc;

        use quinn::Runtime;

        use crate::peer::audit::AuditLog;
        use crate::peer::messages::{Answer, Deliveries, MessageError, Messages};
        use crate::peer::moment::Moment;
        use crate::peer::record::RecordStore;
        use crate::peer::rights::Floor;

        /// Open the message layer over `root`: `deliveries` is the sink a product declared, or
        /// `None` for a machine that takes no message.
        ///
        /// # Errors
        ///
        /// Any [`MessageError`]: a gone root, or a queue that cannot be read or is not
        /// private.
        pub fn open(
            root: &Path,
            records: RecordStore,
            audit: AuditLog,
            floor: Arc<dyn Floor>,
            moment: Arc<dyn Moment>,
            deliveries: Option<Arc<dyn Deliveries>>,
            runtime: Arc<dyn Runtime>,
        ) -> Result<Messages, MessageError> {
            Messages::open(root, records, audit, floor, moment, deliveries, runtime)
        }

        /// Enqueue one message for `peer`, exactly as the machine runner's verb does.
        ///
        /// The product's spelling is `Machine::send`; this is the rig's.
        ///
        /// # Errors
        ///
        /// Any [`MessageError`]: the record's refusal, a body past its cap, or a full queue.
        pub fn send(
            messages: &Messages,
            peer: &crate::identity::Fingerprint,
            body: &[u8],
        ) -> Result<crate::peer::messages::Envelope, MessageError> {
            messages.send(peer, body)
        }

        /// One answer, from the bytes a reply carried: the rig reads a raw frame where this
        /// crate's own offer loop does.
        ///
        /// # Errors
        ///
        /// [`MessageError::Frame`]: a frame this build cannot read, a missing status, or one it
        /// does not know.
        pub fn decode_answer(bytes: &[u8]) -> Result<Answer, MessageError> {
            Answer::decode(bytes)
        }
    }

    /// The one vocabulary's readings of the closed dial and service failures.
    pub mod refusal {
        use crate::peer::refusal::Refusal;

        /// A dial's own failure, in the one vocabulary.
        #[must_use]
        pub fn from_connect(failure: crate::peer::recovery::ConnectFailure) -> Refusal {
            crate::peer::refusal::from_connect(failure)
        }
    }

    /// The per-peer token window every service throttles with, so the rig can observe the delay a
    /// service names without a peer reading it back.
    pub mod window {
        use std::time::Duration;

        use crate::identity::PeerId;
        use crate::peer::Timestamp;

        /// One service's windows, in memory only.
        pub struct Windows(crate::peer::window::Windows);

        impl Windows {
            /// An empty set of windows.
            #[must_use]
            pub const fn new() -> Self {
                Self(crate::peer::window::Windows::new())
            }

            /// Count one request against `peer`'s window, answering the delay when it is over
            /// `limit`.
            pub fn admit(
                &self,
                peer: &PeerId,
                now: Timestamp,
                span: Duration,
                limit: u32,
            ) -> Option<Duration> {
                self.0.admit(peer, now, span, limit)
            }
        }

        impl Default for Windows {
            fn default() -> Self {
                Self::new()
            }
        }
    }

    /// The decision's constructor, over a store and a log the rig owns.
    pub mod rights {
        use crate::peer::audit::AuditLog;
        use crate::peer::record::RecordStore;

        use crate::peer::rights::decision::{Decision, Question};
        use crate::peer::rights::{Rights, Supplies};

        /// Decide one question, in the order a decision takes.
        ///
        /// The product asks no question itself; the rig drives the decision to witness it.
        ///
        /// # Errors
        ///
        /// The record's or the log's own refusal.
        pub fn decide(
            rights: &Rights,
            question: &Question,
            floor: &dyn crate::peer::rights::Floor,
            now: crate::peer::record::Timestamp,
        ) -> Result<Decision, crate::peer::rights::RightsError> {
            rights.decide(question, floor, now)
        }

        /// Issue the default for a pair that has just come into being.
        ///
        /// The machine runner makes the act; the rig drives it to witness what a product's
        /// ceremony leaves behind.
        ///
        /// # Errors
        ///
        /// The record's or the log's own refusal.
        pub fn on_acquaintance(
            rights: &Rights,
            pair: &crate::peer::access::Pair,
            now: crate::peer::record::Timestamp,
        ) -> Result<Option<crate::peer::access::Right>, crate::peer::rights::RightsError> {
            rights.on_acquaintance(pair, now)
        }

        /// Record every right whose term has passed, answering how many rows ended.
        ///
        /// The machine runner sweeps on its own cadence; the rig drives one sweep to witness
        /// that a term passing with no question asked still leaves a record.
        ///
        /// # Errors
        ///
        /// The record's or the log's own refusal.
        pub fn end_expired(
            rights: &Rights,
            now: crate::peer::record::Timestamp,
        ) -> Result<usize, crate::peer::rights::RightsError> {
            rights.end_expired(now)
        }

        /// The decision over `records` and `audit`, serving every capability.
        #[must_use]
        pub fn new(
            records: RecordStore,
            audit: AuditLog,
            moment: std::sync::Arc<dyn crate::peer::moment::Moment>,
        ) -> Rights {
            Rights::new(records, audit, Supplies::ALL, moment)
        }

        /// The decision over `records` and `audit`, serving none of the four capabilities that
        /// need a product surface.
        #[must_use]
        pub fn unserved(
            records: RecordStore,
            audit: AuditLog,
            moment: std::sync::Arc<dyn crate::peer::moment::Moment>,
        ) -> Rights {
            Rights::new(records, audit, Supplies::NONE, moment)
        }

        /// Where one row stands at `now`, as the crate decides it.
        ///
        /// The product's spelling is [`Rights::standing`], which reads the machine's own clock;
        /// this is the rig's, which states the moment a case means.
        #[must_use]
        pub fn right_standing(
            right: &crate::peer::access::Right,
            now: crate::peer::record::Timestamp,
        ) -> crate::peer::access::Standing {
            right.standing(now)
        }

        /// The log this decision writes to, exactly as the machine runner's verb does.
        ///
        /// The product's spelling is `Machine::audit`; this is the rig's.
        #[must_use]
        pub const fn audit(rights: &Rights) -> &AuditLog {
            rights.audit()
        }
    }

    /// The transfer layer's constructor, over a root the rig owns.
    pub mod transfer {
        use std::sync::Arc;

        use quinn::Runtime;

        use crate::peer::audit::AuditLog;
        use crate::peer::moment::Moment;
        use crate::peer::record::RecordStore;
        use crate::peer::rights::Floor;
        use crate::peer::transfer::{Sink, Transfers};

        /// The transfer layer over `records` and `audit`, serving `sink`.
        #[must_use]
        pub fn open(
            records: RecordStore,
            audit: AuditLog,
            floor: Arc<dyn Floor>,
            moment: Arc<dyn Moment>,
            sink: Option<Arc<dyn Sink>>,
            runtime: Arc<dyn Runtime>,
        ) -> Transfers {
            Transfers::open(records, audit, floor, moment, sink, runtime)
        }

        /// Offer one whole file to `peer`, exactly as the machine runner's verb does.
        ///
        /// The method takes the connection manager a product cannot name, so the product's
        /// spelling is `Machine::offer` and this is the rig's.
        ///
        /// # Errors
        ///
        /// Any [`crate::peer::TransferError`]: an empty file, the record's refusal, or a limit this machine
        /// has already reached with the peer.
        pub fn send(
            transfers: &Arc<Transfers>,
            connections: &Arc<crate::peer::connect::Connections>,
            endpoint: &quinn::Endpoint,
            peer: &crate::identity::Fingerprint,
            offering: crate::peer::transfer::Offering,
        ) -> Result<crate::peer::transfer::Transfer, crate::peer::transfer::TransferError> {
            transfers.send(connections, endpoint, peer, offering)
        }
    }

    /// The screen layer's constructor and its viewer's verb, over a root the rig owns.
    pub mod screen {
        use std::sync::Arc;

        use quinn::Runtime;

        use crate::peer::audit::AuditLog;
        use crate::peer::moment::Moment;
        use crate::peer::record::RecordStore;
        use crate::peer::rights::Floor;
        use crate::peer::screen::{Capture, Frames, ViewRefusal, Views, Want, Watcher};

        /// The screen layer over `records` and `audit`, serving `capture`.
        #[must_use]
        #[expect(
            clippy::too_many_arguments,
            reason = "the rig wires one supply per product surface, as the machine runner does"
        )]
        pub fn open(
            records: RecordStore,
            audit: AuditLog,
            floor: Arc<dyn Floor>,
            moment: Arc<dyn Moment>,
            capture: Option<Arc<dyn Capture>>,
            frames: Option<Arc<dyn Frames>>,
            watcher: Option<Arc<dyn Watcher>>,
            runtime: Arc<dyn Runtime>,
        ) -> Views {
            Views::open(
                records, audit, floor, moment, capture, frames, watcher, runtime,
            )
        }

        /// Start one view of `peer`'s screen, exactly as the machine runner's verb does.
        ///
        /// The method takes the connection manager a product cannot name, so the product's
        /// spelling is `Machine::view` and this is the rig's.
        ///
        /// # Errors
        ///
        /// Any [`crate::peer::ViewRefusal`].
        pub async fn start(
            views: &Arc<Views>,
            connections: &Arc<crate::peer::connect::Connections>,
            peer: &crate::identity::Fingerprint,
            want: Want,
        ) -> Result<crate::peer::screen::ViewStart, ViewRefusal> {
            views.start(connections, peer, want).await
        }
    }
}
