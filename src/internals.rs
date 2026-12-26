//! The workspace's own reach into what the published crate closes, behind the non-default
//! `internals` feature. A product never names this module: every wrapper below exists because the
//! rig, the beacon or its server calls an item the published surface does not carry.

pub mod beacon {
    pub use crate::beacon::*;
}
/// The rate-limit machinery the peer and beacon share.
pub mod rate {
    pub use crate::peer::rate::{Bounded, Rate};
}
/// The access rule's machinery, which a rig case decides as data on every host.
pub mod identity {
    pub use crate::identity::{Identity, PeerId, PublicKey};

    pub mod access {
        pub use crate::identity::access::*;

        #[must_use]
        pub fn symbolic_link() -> crate::identity::access::Insecurity {
            crate::identity::access::Insecurity::of(&crate::identity::access::Cause::Link)
        }

        #[must_use]
        pub fn unreadable_access(error: std::io::Error) -> crate::identity::access::Insecurity {
            crate::identity::access::Insecurity::of(
                &crate::identity::access::Cause::UnreadableAccess { error },
            )
        }
    }

    pub const PUBLIC_KEY_LEN: usize = crate::identity::PUBLIC_KEY_LEN;

    pub const SIGNING_KEY_LEN: usize = crate::identity::key::SIGNING_KEY_LEN;

    pub const SEED_LEN: usize = crate::identity::key::SEED_LEN;

    pub const ENCRYPTION_SECRET_LEN: usize = crate::identity::key::ENCRYPTION_SECRET_LEN;

    /// The key material a registration carries, sealed under the fingerprint it names.
    #[must_use]
    pub fn sealed_key(
        fingerprint: &crate::identity::Fingerprint,
        public: &crate::identity::PublicKey,
    ) -> Option<Vec<u8>> {
        crate::identity::seal::seal_public(fingerprint, public)
    }

    /// Open a registration's key material and check it names the fingerprint.
    #[must_use]
    pub fn open_sealed_key(
        fingerprint: &crate::identity::Fingerprint,
        blob: &[u8],
    ) -> Option<crate::identity::PublicKey> {
        crate::identity::seal::open_public(fingerprint, blob)
    }

    pub const SIGNATURE_LEN: usize = crate::identity::SIGNATURE_LEN;
}
pub mod keyfile {
    pub use crate::identity::keyfile::*;

    /// The crate's own create; a product reaches the same key through its machine.
    pub fn load_or_create(
        root: &std::path::Path,
    ) -> Result<crate::identity::Identity, crate::identity::keyfile::KeyFileError> {
        crate::identity::keyfile::load_or_create(root)
    }

    /// The same load-or-create, with the leftover temporaries the sweep could not remove.
    pub fn load_or_create_reporting(
        root: &std::path::Path,
    ) -> Result<(crate::identity::Identity, Vec<String>), crate::identity::keyfile::KeyFileError>
    {
        crate::identity::keyfile::load_or_create_with_sweep(root).map(|(identity, failures)| {
            (
                identity,
                failures
                    .into_iter()
                    .map(|failure| failure.to_string())
                    .collect(),
            )
        })
    }
}
/// The transport's builder takes an identity and a policy a product cannot name.
pub mod net {
    pub use crate::net::*;

    pub fn endpoint(
        transport: &crate::net::Transport,
        socket: std::sync::Arc<dyn quinn::AsyncUdpSocket>,
        runtime: std::sync::Arc<dyn quinn::Runtime>,
        me: &crate::identity::Identity,
        policy: std::sync::Arc<dyn crate::tls::PeerPolicy>,
    ) -> Result<quinn::Endpoint, crate::net::TransportError> {
        transport.endpoint(socket, runtime, me, policy)
    }

    pub fn server_config(
        transport: &crate::net::Transport,
        me: &crate::identity::Identity,
        policy: std::sync::Arc<dyn crate::tls::PeerPolicy>,
    ) -> Result<quinn::ServerConfig, crate::net::TransportError> {
        transport.server_config(me, policy)
    }
}
pub mod tls {
    pub use crate::tls::*;
}

pub mod peer {
    /// The token a configured temporary directory uses to tell one root's staged temporaries from
    /// another's; `root` must be the resolved storage root.
    #[must_use]
    pub fn staging_scope(root: &std::path::Path) -> String {
        crate::private::staging_scope(root)
    }

    /// A product asks `Refusal::person_can_help` and `Refusal::retry`; the rig asserts the step an
    /// answer carries.
    #[must_use]
    pub fn refusal_step(refusal: &crate::peer::Refusal) -> crate::peer::Step {
        refusal.wire_step()
    }
    pub use crate::peer::access::FACT_VERSION;
    pub use crate::peer::actions::{
        ACTION_BUDGET, ACTION_MEMORY_RETENTION, ACTION_WINDOW, EXECUTION_BUDGET, MAX_ACTIONS_BYTES,
        MAX_ACTIONS_PER_WINDOW, MAX_EXECUTED, MAX_UNKNOWN, Remembered,
    };
    pub use crate::peer::binding::{MAX_EXCHANGE_BYTES, PROTOCOL_VERSION};
    pub use crate::peer::connect::{
        ACCEPT_IN_FLIGHT, Connections, HANDSHAKE_BURST, HANDSHAKE_SOURCE_BURST, KEEPER_SETTLE,
        REACH_BUDGET, RECOVERY_FORGET, REQUEST_RECORD_READ, Started, TRUST_POLL, VANISH_BOUND,
        handshake_rate,
    };
    pub use crate::peer::inbox::{Inbox, InboxError};
    pub use crate::peer::messages::{
        Answer, MAX_MESSAGES_BYTES, MAX_OFFERS_PER_WINDOW, MESSAGE_RETENTION, MESSAGE_WINDOW,
        Message, TAKEN_RETENTION,
    };
    pub use crate::peer::presence::{
        MAX_PUSH_SENDERS, MAX_STRANGER_HELD, PUSH_FLOOR, Presence, READ_BURST, SENDER_PUSH_BURST,
        STRANGER_PUSH_BURST,
    };
    pub use crate::peer::record::{MAX_DURATION, MAX_RECORD_BYTES, RecordStore};
    pub use crate::peer::recovery::{
        ConnectFailure, NotTrustedCause, RECOVERY_DIALS, RECOVERY_FIRST_GAP, RECOVERY_RECHECK,
        Recovery, StopCause,
    };
    pub use crate::peer::rights::decision::{Decision, Question, Speaker};
    pub use crate::peer::transfer::{
        MAX_PUBLISHED_NAMES, MAX_TRANSFER_RESUMES, Offering, TRANSFER_CHUNK, TRANSFER_STALL,
        TRANSFER_START_WINDOW, TRANSFER_THROTTLE_CAP, TRANSFER_WAIT, UNFINISHED_DIR,
    };
    pub const SILENT_OFFERS: u32 = crate::peer::transfer::SILENT_OFFERS;
    pub const TRANSFER_ANSWER_BUDGET: std::time::Duration =
        crate::peer::transfer::TRANSFER_ANSWER_BUDGET;
    pub use crate::peer::*;

    /// `.record` files whose name is not a peer id, as the store's listing reports them.
    pub fn record_malformed(
        store: &RecordStore,
    ) -> Result<Vec<crate::peer::record::RecordError>, crate::peer::record::RecordError> {
        store.listing().map(|listing| listing.malformed)
    }

    /// The machine runner starts presence from its run future; a case starts it directly.
    pub mod presence {
        use crate::beacon::{Beacon, Introduction};
        use crate::identity::PeerId;
        use crate::peer::moment::Moment;
        use crate::peer::presence::Presence;
        use crate::peer::record::RecordStore;

        /// The store is the presence's trust source, so a peer with a trusted record is known.
        #[must_use]
        pub fn open(
            beacon: Beacon,
            store: RecordStore,
            moment: std::sync::Arc<dyn Moment>,
        ) -> Presence {
            let presence = Presence::build(beacon, store, moment);
            Presence::start(&presence);
            presence
        }

        /// Route one signed introduction as if the beacon had pushed it.
        pub fn route(presence: &Presence, introduction: Introduction) {
            presence.route_push(introduction);
        }

        /// The generation of the last coordination accepted from `peer`, or `None` when none is
        /// held.
        #[must_use]
        pub fn coordination_generation(presence: &Presence, peer: &PeerId) -> Option<u64> {
            presence.candidates(peer).map(|(_, generation)| generation)
        }

        /// The lookup walk the dial uses, bounded as the dial bounds it.
        pub async fn lookup_on(
            session: &crate::beacon::Session,
            id: &PeerId,
            now: u64,
        ) -> Result<
            Option<(std::net::SocketAddr, crate::identity::PublicKey)>,
            crate::beacon::BeaconError,
        > {
            crate::peer::presence::lookup_on(session, id, now)
                .await
                .map(|looked| looked.map(|found| (found.address, found.public_key)))
        }
    }

    /// The product reads this as `PeerState::last`.
    #[must_use]
    pub fn last_failure(
        connections: &Connections,
        peer: &crate::identity::PeerId,
    ) -> Option<ConnectFailure> {
        connections.last_failure(peer)
    }

    /// When a coordination payload last re-armed the pair's next dial.
    #[must_use]
    pub fn rearmed_at(
        connections: &Connections,
        peer: &crate::identity::PeerId,
    ) -> Option<std::time::Instant> {
        connections.rearmed_at(peer)
    }

    /// How many connections of this machine are in the binding exchange now.
    #[must_use]
    pub fn exchanging(machine: &crate::peer::Machine) -> usize {
        machine.exchanging()
    }

    /// How many projection pushes this machine has prepared.
    #[must_use]
    pub fn projection_sends(machine: &crate::peer::Machine) -> usize {
        machine.projection_sends()
    }

    #[must_use]
    pub fn fact_decided_at(fact: &crate::peer::access::Fact) -> crate::peer::Timestamp {
        fact.decided_at()
    }

    /// Six symbol bytes, which no product reads.
    #[must_use]
    pub fn comparison_bytes(
        comparison: &crate::peer::Comparison,
    ) -> [u8; crate::peer::COMPARISON_SYMBOLS] {
        *comparison.bytes()
    }

    /// A signed coordination payload a case sends by hand.
    #[must_use]
    pub fn coordination_payload(addresses: &[std::net::SocketAddr]) -> Option<Vec<u8>> {
        crate::peer::traverse::Candidates::new(addresses.iter().copied()).encode()
    }

    /// The candidate addresses a presence currently holds for `peer`.
    #[must_use]
    pub fn held_candidates(
        presence: &Presence,
        peer: &crate::identity::PeerId,
    ) -> Option<Vec<std::net::SocketAddr>> {
        presence
            .candidates(peer)
            .map(|(candidates, _)| candidates.addresses().to_vec())
    }

    /// The synthetic far end a case asserts is never dialled, the three causes a tunnel closes the
    /// pair with, and the stage.
    pub mod tunnel {
        pub use crate::peer::tunnel::{
            TUNNEL_EXPIRED_CAUSE, TUNNEL_GONE_CAUSE, TUNNEL_LIMIT_CAUSE, TUNNEL_PEER, Unavailable,
            open,
        };
    }

    pub mod pair {
        pub use crate::peer::pair::*;
    }

    pub mod actions {
        use std::path::Path;
        use std::sync::Arc;

        use quinn::Runtime;

        use crate::peer::actions::{ActionAnswer, ActionError, Actions, Executor, Remembered};
        use crate::peer::audit::AuditLog;
        use crate::peer::moment::Moment;
        use crate::peer::record::{RecordStore, Timestamp};
        use crate::peer::rights::Floor;
        use crate::peer::tools::Catalogue;

        pub const ANSWER_BYTES: usize = crate::peer::actions::ACTION_ANSWER_BYTES;

        /// The rig reads a raw frame where a product receives the answer and never decodes one.
        pub fn decode_answer(bytes: &[u8]) -> Result<ActionAnswer, ActionError> {
            ActionAnswer::decode(bytes)
        }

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
                Arc::new(crate::peer::budget::Budget::new()),
            )
        }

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

        /// Spend `count` places of the peer's action window at `now`, answering the delay once
        /// the window is over.
        #[must_use]
        pub fn spend_window(
            actions: &Actions,
            peer: &crate::identity::Fingerprint,
            now: Timestamp,
            count: u32,
        ) -> Option<std::time::Duration> {
            let mut refused = None;
            for _ in 0..count {
                refused = actions.admit_action(peer, now);
                if refused.is_some() {
                    break;
                }
            }
            refused
        }

        /// Remember one identifier as the receiver's decision does.
        pub fn remember(
            actions: &Actions,
            peer: &crate::identity::Fingerprint,
            id: crate::peer::actions::ActionId,
            now: Timestamp,
            since: Option<Timestamp>,
        ) -> Result<Remembered, ActionError> {
            actions.remember(peer, id, now, since)
        }

        /// Mark one identifier unknown as the sender's trace does.
        pub fn mark_unknown(
            actions: &Actions,
            peer: &crate::identity::Fingerprint,
            id: crate::peer::actions::ActionId,
            now: Timestamp,
            since: Option<Timestamp>,
        ) -> Result<(), ActionError> {
            actions.mark_unknown(peer, id, now, since)
        }
    }

    pub mod tools {
        use std::sync::Arc;

        use quinn::Runtime;

        use crate::peer::actions::Actions;
        use crate::peer::audit::AuditLog;
        use crate::peer::inbox::Inbox;
        use crate::peer::messages::Messages;
        use crate::peer::moment::Moment;
        use crate::peer::record::RecordStore;
        use crate::peer::rights::Floor;
        use crate::peer::tools::{Catalogue, ToolError, Tools};

        /// The layer a product never holds: it declares a catalogue and reaches it through
        /// `Machine`.
        #[derive(Clone)]
        pub struct Layer(Arc<Tools>);

        impl Layer {
            pub fn open(
                records: RecordStore,
                audit: AuditLog,
                floor: Arc<dyn Floor>,
                moment: Arc<dyn Moment>,
                work: bool,
                catalogue: Arc<Catalogue>,
                runtime: Arc<dyn Runtime>,
            ) -> Result<Self, ToolError> {
                Tools::open(
                    records,
                    audit,
                    floor,
                    moment,
                    work,
                    catalogue,
                    None,
                    runtime,
                    Arc::new(crate::peer::budget::Budget::new()),
                )
                .map(|tools| Self(Arc::new(tools)))
            }

            #[must_use]
            pub fn inbox(
                &self,
                messages: Arc<Messages>,
                actions: Arc<Actions>,
                runtime: Arc<dyn Runtime>,
            ) -> Inbox {
                Inbox::new(messages, actions, Arc::clone(&self.0), runtime)
            }
        }
    }

    pub mod audit {
        pub use crate::peer::audit::{MAX_FILE_BYTES, PEER_BUDGET, PERSON_BUDGET, Removed};

        pub const HEADER_LEN: usize = crate::peer::audit::HEADER_LEN;

        pub const MAX_ENTRY_BYTES: u32 = crate::peer::audit::MAX_ENTRY_BYTES;

        use crate::peer::audit::{AuditError, AuditLog, Budgets};

        /// The crate's own header, so a case cannot drift from the layout it is testing.
        #[must_use]
        pub fn empty(person: u64, peer: u64) -> Vec<u8> {
            crate::peer::audit::empty(Budgets { person, peer })
        }

        pub fn open(root: &std::path::Path) -> Result<AuditLog, AuditError> {
            AuditLog::open(root)
        }

        pub fn open_with(
            root: &std::path::Path,
            person: u64,
            peer: u64,
        ) -> Result<AuditLog, AuditError> {
            AuditLog::open_with(root, Budgets { person, peer })
        }

        /// The faults the open handle holds for the log's own files, as the machine's report sees
        /// them.
        #[must_use]
        pub fn damage(log: &AuditLog) -> Vec<AuditError> {
            log.damage()
        }
    }

    /// Attach the rights the manager issues the default through, as the machine does.
    pub mod connect {
        use crate::peer::connect::{Connections, Traffic};

        pub fn attach_rights(
            connections: &std::sync::Arc<Connections>,
            rights: std::sync::Arc<crate::peer::rights::Rights>,
        ) {
            connections.attach_rights(rights);
        }

        pub fn exchanging(connections: &Connections) -> usize {
            connections.exchanging()
        }

        pub async fn reach(
            connections: &Connections,
            endpoint: &quinn::Endpoint,
            peer: &crate::identity::PeerId,
            deadline: std::time::Instant,
        ) -> Result<Traffic, Option<crate::peer::Refusal>> {
            connections
                .reach(endpoint, peer, deadline)
                .await
                .map_err(crate::peer::connect::Unreached::refusal)
        }
    }

    pub mod messages {
        use std::path::Path;
        use std::sync::Arc;

        use quinn::Runtime;

        use crate::peer::audit::AuditLog;
        use crate::peer::messages::{Answer, Deliveries, MessageError, Messages};
        use crate::peer::moment::Moment;
        use crate::peer::record::RecordStore;
        use crate::peer::rights::Floor;

        pub fn open(
            root: &Path,
            records: RecordStore,
            audit: AuditLog,
            floor: Arc<dyn Floor>,
            moment: Arc<dyn Moment>,
            deliveries: Option<Arc<dyn Deliveries>>,
            runtime: Arc<dyn Runtime>,
        ) -> Result<Messages, MessageError> {
            Messages::open(
                root,
                records,
                audit,
                floor,
                moment,
                deliveries,
                runtime,
                Arc::new(crate::peer::budget::Budget::new()),
            )
        }

        pub fn send(
            messages: &Messages,
            peer: &crate::identity::Fingerprint,
            body: &[u8],
        ) -> Result<crate::peer::messages::Envelope, MessageError> {
            messages.send(peer, body)
        }

        pub fn compact(
            messages: &Messages,
            peer: &crate::identity::Fingerprint,
        ) -> Result<(), MessageError> {
            messages.compact(peer)
        }

        pub fn set_limits(
            messages: &Messages,
            live_ceiling: u64,
            file_ceiling: u64,
            tombstone_records: u64,
        ) {
            messages.set_limits(live_ceiling, file_ceiling, tombstone_records);
        }

        pub fn taken(
            messages: &Messages,
            peer: &crate::identity::Fingerprint,
        ) -> Result<Vec<crate::peer::messages::EnvelopeId>, MessageError> {
            messages.taken(peer)
        }

        pub fn head(
            messages: &Messages,
            peer: &crate::identity::Fingerprint,
        ) -> Result<Option<crate::peer::messages::Message>, MessageError> {
            messages.head(peer)
        }

        pub fn remove(
            messages: &Messages,
            peer: &crate::identity::Fingerprint,
            id: &crate::peer::messages::EnvelopeId,
        ) -> Result<(), MessageError> {
            messages.remove(peer, id)
        }

        pub fn decode_answer(bytes: &[u8]) -> Result<Answer, MessageError> {
            Answer::decode(bytes)
        }
    }

    pub mod refusal {
        use crate::peer::refusal::Refusal;

        #[must_use]
        pub fn from_connect(failure: crate::peer::recovery::ConnectFailure) -> Refusal {
            crate::peer::refusal::from_connect(failure)
        }
    }

    /// A product asks no question itself; the rig drives the decision to witness it.
    pub mod rights {
        use crate::peer::audit::AuditLog;
        use crate::peer::record::RecordStore;

        use crate::peer::rights::decision::{Decision, Question};
        use crate::peer::rights::{Rights, Supplies};

        pub fn decide(
            rights: &Rights,
            question: &Question,
            floor: &dyn crate::peer::rights::Floor,
            now: crate::peer::record::Timestamp,
        ) -> Result<Decision, crate::peer::rights::RightsError> {
            rights.decide(question, floor, now)
        }

        pub fn on_acquaintance(
            rights: &Rights,
            pair: &crate::peer::access::Pair,
            now: crate::peer::record::Timestamp,
        ) -> Result<Option<crate::peer::access::Right>, crate::peer::rights::RightsError> {
            rights.on_acquaintance(pair, now)
        }

        pub fn end_expired(
            rights: &Rights,
            now: crate::peer::record::Timestamp,
        ) -> Result<usize, crate::peer::rights::RightsError> {
            rights.end_expired(now)
        }

        #[must_use]
        pub fn new(
            records: RecordStore,
            audit: AuditLog,
            moment: std::sync::Arc<dyn crate::peer::moment::Moment>,
        ) -> Rights {
            Rights::new(records, audit, Supplies::ALL, moment)
        }

        #[must_use]
        pub fn right_standing(
            right: &crate::peer::access::Right,
            now: crate::peer::record::Timestamp,
        ) -> crate::peer::access::Standing {
            right.standing(now)
        }

        #[must_use]
        pub const fn audit(rights: &Rights) -> &AuditLog {
            rights.audit()
        }
    }

    pub mod transfer {
        use std::sync::Arc;

        use quinn::Runtime;

        use crate::peer::audit::AuditLog;
        use crate::peer::moment::Moment;
        use crate::peer::record::RecordStore;
        use crate::peer::rights::Floor;
        use crate::peer::transfer::{Sink, Transfers};

        #[must_use]
        pub fn open(
            records: RecordStore,
            audit: AuditLog,
            floor: Arc<dyn Floor>,
            moment: Arc<dyn Moment>,
            sink: Option<Arc<dyn Sink>>,
            runtime: Arc<dyn Runtime>,
        ) -> Transfers {
            Transfers::open(
                records,
                audit,
                floor,
                moment,
                sink,
                runtime,
                Arc::new(crate::peer::budget::Budget::new()),
            )
        }

        pub fn send(
            transfers: &Arc<Transfers>,
            connections: &Arc<crate::peer::connect::Connections>,
            endpoint: &quinn::Endpoint,
            peer: &crate::identity::Fingerprint,
            offering: crate::peer::transfer::Offering,
        ) -> Result<crate::peer::transfer::Transfer, crate::peer::transfer::TransferError> {
            transfers.send(connections, endpoint, peer, offering)
        }

        #[expect(
            clippy::too_many_arguments,
            reason = "one argument per fact a seeded transfer holds"
        )]
        pub fn seed_running(
            transfers: &Arc<Transfers>,
            peer: crate::identity::Fingerprint,
            name: crate::peer::transfer::TransferName,
            pair: &crate::peer::access::Pair,
            right: &crate::peer::access::Right,
            length: u64,
            digest: crate::peer::transfer::Digest,
            now: crate::peer::record::Timestamp,
        ) {
            transfers.seed_running(peer, name, pair.clone(), right.clone(), length, digest, now);
        }

        pub fn seed_starts(
            transfers: &Arc<Transfers>,
            peer: &crate::identity::Fingerprint,
            now: crate::peer::record::Timestamp,
        ) {
            transfers.seed_starts(peer, now);
        }

        pub fn seed_resumes(
            transfers: &Arc<Transfers>,
            peer: &crate::identity::Fingerprint,
            now: crate::peer::record::Timestamp,
            used: u32,
        ) {
            transfers.seed_resumes(peer, now, used);
        }

        pub fn seed_outgoing(
            transfers: &Arc<Transfers>,
            peer: crate::identity::Fingerprint,
            names: Vec<crate::peer::transfer::TransferName>,
        ) {
            transfers.seed_outgoing(peer, names);
        }
    }

    pub mod folder {
        use crate::identity::PeerId;
        use crate::peer::access::Pair;
        use crate::peer::folder::FolderName;
        use crate::peer::runner::Machine;

        /// Fill one live watch without a stream; the ceiling witness uses it to reach the bound.
        #[must_use]
        pub fn seed_live_watch(
            machine: &Machine,
            peer: PeerId,
            folder: FolderName,
            pair: Pair,
        ) -> bool {
            machine.folders().seed_live_watch(peer, folder, pair)
        }
    }

    pub mod streams {
        use crate::identity::PeerId;
        use crate::peer::runner::Machine;

        /// Fill one live stream a peer opened on this machine; the ceiling witness uses it to
        /// reach the bound.
        #[must_use]
        pub fn seed_inbound_stream(machine: &Machine, peer: PeerId) -> bool {
            machine.streams().seed_inbound_stream(peer)
        }

        /// Fill one live stream this machine opened on a peer; the ceiling witness uses it to
        /// reach the bound.
        #[must_use]
        pub fn seed_outbound_stream(machine: &Machine, peer: PeerId) -> bool {
            machine.streams().seed_outbound_stream(peer)
        }

        /// Forget every live stream and pending reservation; the ceiling witness uses it to reset
        /// between directions.
        pub fn clear_live_streams(machine: &Machine) {
            machine.streams().clear_live_streams();
        }
    }

    pub mod budget {
        use crate::identity::PeerId;
        use crate::peer::budget::Direction;
        use crate::peer::runner::Machine;

        /// Hold `bytes` and one operation place in this machine's inbound in-flight budget.
        #[must_use]
        pub fn seed_inbound(machine: &Machine, peer: PeerId, bytes: usize) -> bool {
            machine.budget().seed(&peer, Direction::Inbound, bytes)
        }

        /// Hold `bytes` and one operation place in this machine's outbound in-flight budget.
        #[must_use]
        pub fn seed_outbound(machine: &Machine, peer: PeerId, bytes: usize) -> bool {
            machine.budget().seed(&peer, Direction::Outbound, bytes)
        }

        /// Forget every seeded in-flight charge in every direction.
        pub fn clear(machine: &Machine) {
            machine.budget().clear();
        }
    }
}
