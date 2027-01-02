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

        /// The rule's refusal for `path` judged as the attachments directory, for the rig.
        #[must_use]
        pub fn attachments_refusal(path: &std::path::Path) -> Option<crate::identity::RootRefusal> {
            match crate::identity::access::resolve_judged(
                path,
                crate::identity::access::DirectoryKind::Attachments,
            ) {
                Ok(crate::identity::access::ResolvedDirectory::Refused(refusal)) => Some(refusal),
                _ => None,
            }
        }
    }

    pub const PUBLIC_KEY_LEN: usize = crate::identity::PUBLIC_KEY_LEN;

    pub const SIGNING_KEY_LEN: usize = crate::identity::key::SIGNING_KEY_LEN;

    pub const SEED_LEN: usize = crate::identity::key::SEED_LEN;

    pub const ENCRYPTION_SECRET_LEN: usize = crate::identity::key::ENCRYPTION_SECRET_LEN;

    /// The key material a registration carries, sealed under a rendezvous secret's key.
    #[must_use]
    pub fn sealed_key(
        key: &[u8; crate::peer::rendezvous::SECRET_LEN],
        public: &crate::identity::PublicKey,
    ) -> Option<Vec<u8>> {
        crate::identity::seal::seal_public(key, public)
    }

    /// The key a rendezvous secret seals its registration with.
    #[must_use]
    pub fn blob_key(
        secret: &[u8; crate::peer::rendezvous::SECRET_LEN],
    ) -> Option<[u8; crate::peer::rendezvous::SECRET_LEN]> {
        crate::identity::seal::blob_key(secret)
    }

    /// Open a registration's key material and check it names the expected fingerprint.
    #[must_use]
    pub fn open_sealed_key(
        key: &[u8; crate::peer::rendezvous::SECRET_LEN],
        blob: &[u8],
        expected: &crate::identity::Fingerprint,
    ) -> Option<crate::identity::PublicKey> {
        crate::identity::seal::open_public(key, blob, expected)
    }

    pub const SIGNATURE_LEN: usize = crate::identity::SIGNATURE_LEN;
}
pub mod keyfile {
    pub use crate::identity::keyfile::*;

    /// The identity record's key in a storage; the rig names it to copy a key between roots.
    pub const IDENTITY_KEY: &str = crate::peer::keys::IDENTITY;

    /// The beacon's own identity key file name under its root.
    pub const FILE_NAME: &str = crate::identity::keyfile::FILE_NAME;

    /// The crate's own create; a product reaches the same key through its machine.
    pub fn load_or_create(
        storage: &dyn crate::peer::Storage,
    ) -> Result<crate::identity::Identity, crate::identity::keyfile::KeyFileError> {
        crate::identity::keyfile::load_or_create(storage)
    }

    /// Read an identity container; `Err` names the way its bytes are not one.
    pub fn decode(
        bytes: &[u8],
    ) -> Result<crate::identity::Identity, crate::identity::keyfile::Malformed> {
        crate::identity::keyfile::decode_owned(bytes)
    }

    /// The beacon's own key file under `root`: read when present, minted once when absent, and
    /// published by one rename, so an interrupted write leaves no damaged key behind. Refuses a
    /// root that is missing or not private to this account. Returns the sweep failures of
    /// leftover key temporaries for the caller to print.
    pub fn file_load_or_create(
        root: &std::path::Path,
    ) -> Result<(crate::identity::Identity, Vec<String>), String> {
        crate::identity::keyfile::file_load_or_create(root)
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
    /// The pair's live connection handle, for a rig observing the far machine's close cause.
    #[must_use]
    pub fn traffic(
        machine: &crate::peer::Machine,
        peer: &crate::identity::PeerId,
    ) -> Option<Traffic> {
        machine.traffic(peer)
    }

    /// The machine's own record store, for a rig capturing its generation before an act.
    #[must_use]
    pub fn machine_records(machine: &crate::peer::Machine) -> RecordStore {
        machine.records()
    }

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
        ACTION_BUDGET, ACTION_MEMORY_RETENTION, ACTION_WINDOW, EXECUTION_BUDGET,
        MAX_ACTIONS_PER_WINDOW, MAX_EXECUTED, MAX_UNKNOWN, Remembered,
    };
    pub use crate::peer::binding::{MAX_EXCHANGE_BYTES, PROTOCOL_VERSION};
    pub use crate::peer::connect::{
        ACCEPT_IN_FLIGHT, Connections, HANDSHAKE_BURST, HANDSHAKE_SOURCE_BURST, KEEPER_SETTLE,
        REACH_BUDGET, RECOVERY_FORGET, REQUEST_RECORD_READ, Started, TRUST_POLL, Traffic,
        VANISH_BOUND, handshake_rate,
    };
    pub use crate::peer::inbox::{Inbox, InboxError};
    pub use crate::peer::messages::store::Queued;
    pub use crate::peer::messages::{Answer, MAX_OFFERS_PER_WINDOW, MESSAGE_WINDOW, Message};
    pub use crate::peer::presence::{
        MAX_PUSH_SENDERS, MAX_STRANGER_HELD, PUSH_FLOOR, Presence, READ_BURST, SENDER_PUSH_BURST,
        STRANGER_PUSH_BURST,
    };
    pub use crate::peer::record::{MAX_DURATION, MAX_RECORD_BYTES, RecordStore};

    pub use crate::peer::storage::{
        FileStorage, FileStorageError, MAX_RECORD_VALUE_BYTES, Storage, StorageError,
        StorageFinding,
    };
    /// The record-key spellings and the ordered base64 encoding, for a rig that plants or
    /// inspects records through the storage interface.
    pub mod keys {
        pub use crate::peer::keys::*;
    }
    pub use crate::peer::recovery::{
        ConnectFailure, NotTrustedCause, RECOVERY_DIALS, RECOVERY_FIRST_GAP, RECOVERY_RECHECK,
        Recovery, StopCause,
    };
    pub mod rendezvous {
        pub use crate::peer::rendezvous::*;
    }
    pub use crate::peer::rights::decision::{Decision, Question, Speaker};
    pub use crate::peer::*;

    /// Record-value encodings for the rig planting or inspecting records directly.
    pub mod codec {
        #[must_use]
        pub fn message_meta(next_count: u64, last_count: u64) -> Vec<u8> {
            crate::peer::messages::store::codec_meta(next_count, last_count)
        }

        /// A taken bucket's value for `(identifier, moment)` entries.
        #[must_use]
        pub fn message_taken(entries: &[([u8; 16], u64)]) -> Vec<u8> {
            crate::peer::messages::store::codec_taken(entries)
        }

        /// A queued record's value: the product's reference and any recorded decision.
        #[must_use]
        pub fn message_queue(
            reference: &str,
            decision: Option<crate::peer::MessageOutcomeReason>,
        ) -> Vec<u8> {
            crate::peer::messages::store::codec_queue(reference, decision)
        }

        /// An action bucket's value (`unknown` chooses the unknown family) for
        /// `(identifier, moment)` entries.
        #[must_use]
        pub fn action_bucket(unknown: bool, entries: &[([u8; 16], u64)]) -> Vec<u8> {
            crate::peer::actions::store::codec_bucket(unknown, entries)
        }
    }

    /// The machine runner starts presence from its run future; a case starts it directly.
    pub mod presence {
        use crate::beacon::{Beacon, Introduction};
        use crate::identity::PeerId;
        use crate::peer::moment::Moment;
        use crate::peer::pair::{Invitation, PairError};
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

        /// Shows and registers the machine's waiting one-time invitation on `presence`.
        pub async fn invitation(presence: &Presence) -> Result<Invitation, PairError> {
            presence.invitation().await
        }
        /// The expiry moment the waiting machine set on its invitation, in whole Unix seconds.
        #[must_use]
        pub fn invitation_expiry(invitation: &Invitation) -> u64 {
            invitation.expires_at().unix_seconds()
        }

        /// The rendezvous secret the invitation text carries, for a case that sets up a joiner's reply
        /// registration directly.
        #[must_use]
        pub fn invitation_secret(
            invitation: &Invitation,
        ) -> [u8; crate::peer::rendezvous::SECRET_LEN] {
            *invitation.secret()
        }

        /// Route one signed introduction as if the beacon had pushed it.
        pub fn route(presence: &Presence, introduction: Introduction) {
            presence.route_push(introduction);
        }

        /// The rendezvous trouble a per-pair registration or ratchet advance last reported.
        #[must_use]
        pub fn peer_trouble(presence: &Presence, peer: &PeerId) -> Option<crate::peer::Refusal> {
            presence.peer_trouble(peer)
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
            store: &RecordStore,
            me: &crate::identity::Fingerprint,
            id: &PeerId,
            now: u64,
        ) -> Result<
            Option<(std::net::SocketAddr, crate::identity::PublicKey)>,
            crate::beacon::BeaconError,
        > {
            let epoch = store.epoch(id);
            crate::peer::presence::lookup_on(session, store, me, id, now, &epoch)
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

    /// Record one unpaired key's pending pairing attempt in this machine's store, for the rig.
    pub fn begin_attempt(
        machine: &crate::peer::Machine,
        peer: &crate::identity::Fingerprint,
        now: crate::peer::Timestamp,
    ) -> Result<(), crate::peer::RecordError> {
        let store = machine_records(machine);
        store.begin_attempt(now, &store.epoch(peer)).map(drop)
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
        use std::sync::Arc;

        use quinn::Runtime;

        use crate::peer::actions::{ActionAnswer, ActionError, Actions, Executor, Remembered};
        use crate::peer::moment::Moment;
        use crate::peer::record::{RecordStore, Timestamp};
        use crate::peer::rights::Floor;
        use crate::peer::storage::Storage;

        pub const ANSWER_BYTES: usize = crate::peer::actions::ACTION_ANSWER_BYTES;

        /// The rig reads a raw frame where a product receives the answer and never decodes one.
        pub fn decode_answer(bytes: &[u8]) -> Result<ActionAnswer, ActionError> {
            ActionAnswer::decode(bytes)
        }

        pub fn open(
            storage: Arc<dyn Storage>,
            records: RecordStore,
            floor: Arc<dyn Floor>,
            moment: Arc<dyn Moment>,
            executor: Arc<dyn Executor>,
            runtime: Arc<dyn Runtime>,
            config: crate::peer::rights::RightsConfig,
        ) -> Result<Actions, ActionError> {
            Ok(Actions::open(
                storage,
                records,
                floor,
                moment,
                Some(executor),
                runtime,
                Arc::new(crate::peer::budget::Budget::new()),
                config,
            ))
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

    /// The inbox a rig builds over its own layers, without a machine runner.
    pub mod inbox {
        use std::sync::Arc;

        use quinn::Runtime;

        use crate::peer::actions::Actions;
        use crate::peer::inbox::Inbox;
        use crate::peer::messages::Messages;

        #[must_use]
        pub fn open(
            messages: Arc<Messages>,
            actions: Arc<Actions>,
            runtime: Arc<dyn Runtime>,
        ) -> Inbox {
            Inbox::new(messages, actions, runtime)
        }
    }

    /// Attach the rights the binding exchange reads the held-rights projection from, as the machine
    /// does.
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
            let epoch = connections.epoch(peer);
            connections
                .reach(endpoint, deadline, &epoch)
                .await
                .map_err(crate::peer::connect::Unreached::refusal)
        }
    }

    pub mod messages {
        use std::path::Path;
        use std::sync::Arc;

        use quinn::Runtime;

        use crate::peer::messages::{
            Answer, Deliveries, MessageError, MessageProvider, Messages, Outcomes,
        };
        use crate::peer::moment::Moment;
        use crate::peer::record::RecordStore;
        use crate::peer::rights::Floor;
        use crate::peer::storage::Storage;

        #[expect(
            clippy::too_many_arguments,
            reason = "the rig's open passes one supply per product surface, as the machine does"
        )]
        pub fn open(
            storage: Arc<dyn Storage>,
            records: RecordStore,
            floor: Arc<dyn Floor>,
            moment: Arc<dyn Moment>,
            deliveries: Option<Arc<dyn Deliveries>>,
            outcomes: Option<Arc<dyn Outcomes>>,
            provider: Option<Arc<dyn MessageProvider>>,
            attachments_dir: Option<std::path::PathBuf>,
            runtime: Arc<dyn Runtime>,
            config: crate::peer::rights::RightsConfig,
        ) -> Result<Messages, MessageError> {
            Ok(Messages::open(
                storage,
                records,
                floor,
                moment,
                deliveries,
                outcomes,
                provider,
                attachments_dir,
                runtime,
                Arc::new(crate::peer::budget::Budget::new()),
                config,
            ))
        }

        pub fn send(
            messages: &Messages,
            peer: &crate::identity::Fingerprint,
            reference: impl Into<String>,
        ) -> Result<crate::peer::messages::Envelope, MessageError> {
            messages.send(peer, reference)
        }

        pub fn taken(
            messages: &Messages,
            peer: &crate::identity::Fingerprint,
        ) -> Result<Vec<crate::peer::messages::EnvelopeId>, MessageError> {
            messages.taken(peer)
        }
        pub fn record_taken(
            messages: &Messages,
            peer: &crate::identity::Fingerprint,
            id: [u8; 16],
            count: u64,
            now: crate::peer::record::Timestamp,
        ) -> Result<bool, MessageError> {
            messages.record_taken(
                peer,
                crate::peer::messages::EnvelopeId::from_bytes(id),
                count,
                now,
            )
        }

        pub fn head(
            messages: &Messages,
            peer: &crate::identity::Fingerprint,
        ) -> Result<Option<crate::peer::messages::store::Queued>, MessageError> {
            messages.head(peer)
        }

        pub fn decode_answer(bytes: &[u8]) -> Result<Answer, MessageError> {
            Answer::decode(bytes)
        }

        /// The standard lowercase hyphenated UUID text of a wire identifier.
        #[must_use]
        pub fn uuid_text(id: crate::peer::messages::EnvelopeId) -> String {
            crate::peer::messages::document::uuid_text(&id)
        }

        pub use crate::peer::messages::files::AttachmentPlace;

        #[must_use]
        pub fn attachment_place(
            dir: &Path,
            peer: &crate::identity::Fingerprint,
            id: crate::peer::messages::EnvelopeId,
            index: usize,
        ) -> AttachmentPlace {
            crate::peer::messages::files::attachment_place(dir, peer, id, index)
        }

        /// Plant the hidden files an interrupted publish leaves behind: a complete private
        /// partial, its state for `digest`, and a private copy under `destination` with its
        /// publish marker. The harness drives one offer against them to witness crash reuse and
        /// refusal cleanup.
        #[expect(
            clippy::too_many_arguments,
            reason = "one call plants every file field of one attachment attempt"
        )]
        pub fn plant_published_attempt(
            dir: &Path,
            peer: &crate::identity::Fingerprint,
            id: crate::peer::messages::EnvelopeId,
            index: usize,
            digest: &[u8; 32],
            marker_digest: &[u8; 32],
            bytes: &[u8],
            original: &str,
            destination: &str,
        ) -> std::io::Result<()> {
            use crate::durable::{FileIdentity, open_no_follow, ordinary_metadata};
            use crate::peer::file::Digest;
            use crate::peer::messages::document::bare_name;
            use crate::peer::messages::files;

            let digest = Digest::from_slice(digest)
                .ok_or_else(|| std::io::Error::other("a SHA-256 digest is 32 bytes"))?;
            let marker_digest = Digest::from_slice(marker_digest)
                .ok_or_else(|| std::io::Error::other("a SHA-256 digest is 32 bytes"))?;
            if !bare_name(original) || !bare_name(destination) || files::internal_name(destination)
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "a planted attachment name is not a bare ordinary name",
                ));
            }
            let place = files::attachment_place(dir, peer, id, index);
            files::write_private_bytes(&place.partial, bytes)?;
            files::write_state(&place.state, &digest)?;
            let path = dir.join(destination);
            files::write_private_bytes(&path, bytes)?;
            let handle = open_no_follow(&path)?;
            if ordinary_metadata(&handle).is_none() {
                return Err(std::io::Error::other(
                    "the planted copy is not an ordinary file",
                ));
            }
            let file = FileIdentity::of(&handle)
                .ok_or_else(|| std::io::Error::other("the planted copy has no file identity"))?;
            files::write_private_bytes(
                &place.published,
                files::published_record(original, destination, Some(file), &marker_digest)
                    .as_bytes(),
            )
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

        pub fn end_expired(
            rights: &Rights,
            now: crate::peer::record::Timestamp,
        ) -> Result<usize, crate::peer::rights::RightsError> {
            rights.end_expired(now)
        }

        #[must_use]
        pub fn new(
            records: RecordStore,
            config: crate::peer::rights::RightsConfig,
            moment: std::sync::Arc<dyn crate::peer::moment::Moment>,
        ) -> Rights {
            Rights::new(records, Supplies::ALL, config, moment)
        }

        #[must_use]
        pub fn right_standing(
            right: &crate::peer::access::Right,
            now: crate::peer::record::Timestamp,
        ) -> crate::peer::access::Standing {
            right.standing(now)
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

        /// The most operations one peer may have in flight in one direction.
        pub const MAX_IN_FLIGHT_OPERATIONS: usize = crate::peer::budget::MAX_IN_FLIGHT_OPERATIONS;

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
