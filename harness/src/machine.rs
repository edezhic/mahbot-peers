//! One machine: its own root, its own identity, its own address on the link.
//!
//! The handle is a capability, not a directory name: it exposes no filesystem path, no ambient
//! fallback and no operation that reaches another machine's root. Storage belongs to exactly one
//! root, and the root's id is only displayed and compared.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use mahbot_peers::identity::Fingerprint;
use mahbot_peers::internals::identity::{Identity, PeerId};
use mahbot_peers::internals::peer::RecordStore;
use mahbot_peers::internals::peer::tools::Layer;
use mahbot_peers::peer::{
    Actions, AuditError, AuditLog, Catalogue, Executor, Floor, Moment, RecordError, Rights,
};

use crate::connect::Unclaimed;
use crate::link::{Link, LinkedSocket};
use crate::messages::{SimMoment, layer_moment};
use crate::root::Hidden;
use crate::root::Root;

/// The simulation half is a random nonce, so two simulations numbering from zero cannot collide.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RootId {
    simulation: u64,
    machine: u64,
}

impl RootId {
    pub(crate) const fn new(simulation: u64, machine: u64) -> Self {
        Self {
            simulation,
            machine,
        }
    }
}

impl fmt::Debug for RootId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "root#{:04x}.{:04x}", self.simulation, self.machine)
    }
}

impl fmt::Display for RootId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "root#{:04x}.{:04x}", self.simulation, self.machine)
    }
}

/// How long a restart waits for the transport to let go of the old socket.
pub const RESTART_BUDGET: Duration = Duration::from_secs(45);

/// A gone root must refuse loudly, not answer "no such file" for a root that vanished.
pub const GONE_ROOT: &str = "the machine's root is gone";

pub struct Machine {
    pub(crate) identity: Identity,
    pub(crate) root: Root,
    pub(crate) socket: Arc<LinkedSocket>,
    pub(crate) link: Link,
    pub(crate) clock: crate::clock::MockClock,
    pub(crate) transport: mahbot_peers::internals::net::Transport,
    pub(crate) trust: Arc<crate::connect::TrustSet>,
    pub(crate) records: RecordStore,
    pub(crate) unclaimed: Arc<Unclaimed>,
    pub(crate) accepting: Mutex<Option<tokio::task::JoinHandle<()>>>,
    pub(crate) endpoint: Mutex<Option<quinn::Endpoint>>,
}

impl Machine {
    pub(crate) fn new(
        identity: Identity,
        root: Root,
        records: RecordStore,
        socket: Arc<LinkedSocket>,
        link: Link,
        clock: crate::clock::MockClock,
    ) -> Self {
        Self {
            identity,
            root,
            records,
            socket,
            link,
            clock,
            transport: mahbot_peers::internals::net::Transport::default(),
            trust: Arc::new(crate::connect::TrustSet::default()),
            unclaimed: Arc::new(Unclaimed::default()),
            accepting: Mutex::new(None),
            endpoint: Mutex::new(None),
        }
    }

    #[must_use]
    pub fn fingerprint(&self) -> Fingerprint {
        self.identity.fingerprint()
    }

    #[must_use]
    pub fn root_id(&self) -> RootId {
        self.root.id()
    }

    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.socket.addr()
    }

    #[must_use]
    pub fn storage(&self) -> Storage<'_> {
        Storage { root: &self.root }
    }

    /// Every clone shares one map, and the machine's endpoint trusts what it says.
    #[must_use]
    pub fn records(&self) -> RecordStore {
        self.records.clone()
    }

    /// A store opened afresh holds no facts of its own, so what it answers is what the files carry.
    pub fn reopen_records(&self) -> Result<RecordStore, String> {
        self.root.records()
    }

    pub fn records_with(&self, limits: mahbot_peers::peer::Limits) -> Result<RecordStore, String> {
        self.root.records_with(limits)
    }

    pub fn audit(&self) -> Result<mahbot_peers::peer::AuditLog, String> {
        self.root.audit()
    }

    /// The rights handle over this machine's records and log, and the layer clock it reads.
    pub fn rights_with_moment(&self) -> Result<(Rights, Arc<SimMoment>), String> {
        let moment = layer_moment(self.clock.clone());
        let rights = mahbot_peers::internals::peer::rights::new(
            self.records.clone(),
            self.audit()?,
            Arc::clone(&moment) as Arc<dyn Moment>,
        );
        Ok((rights, moment))
    }

    pub fn rights(&self) -> Result<Rights, String> {
        self.rights_with_moment().map(|(rights, _)| rights)
    }

    pub fn messages(
        &self,
        floor: Arc<dyn Floor>,
        moment: Arc<dyn mahbot_peers::peer::Moment>,
        deliveries: Arc<dyn mahbot_peers::peer::Deliveries>,
    ) -> Result<mahbot_peers::peer::Messages, String> {
        self.root.messages(
            self.records.clone(),
            self.audit()?,
            floor,
            moment,
            deliveries,
            self.clock.runtime(),
        )
    }

    pub fn actions(
        &self,
        floor: Arc<dyn Floor>,
        moment: Arc<dyn Moment>,
        executor: Arc<dyn Executor>,
        catalogue: Arc<Catalogue>,
    ) -> Result<Actions, String> {
        self.root.actions(
            self.records.clone(),
            self.audit()?,
            floor,
            moment,
            executor,
            catalogue,
            self.clock.runtime(),
        )
    }

    pub fn tools(
        &self,
        floor: Arc<dyn Floor>,
        moment: Arc<dyn Moment>,
        work: bool,
        catalogue: Arc<Catalogue>,
    ) -> Result<Layer, String> {
        Layer::open(
            self.records.clone(),
            self.audit()?,
            floor,
            moment,
            work,
            catalogue,
            self.clock.runtime(),
        )
        .map_err(|error| error.to_string())
    }

    pub fn transfers(
        &self,
        floor: Arc<dyn Floor>,
        moment: Arc<dyn mahbot_peers::peer::Moment>,
        sink: Option<Arc<dyn mahbot_peers::peer::Sink>>,
    ) -> Result<mahbot_peers::peer::Transfers, String> {
        Ok(mahbot_peers::internals::peer::transfer::open(
            self.records.clone(),
            self.audit()?,
            floor,
            moment,
            sink,
            self.clock.runtime(),
        ))
    }

    /// The endpoint's admission is not the trust decision: the manager still decides from the
    /// record.
    pub fn trust(&self, peer: &Machine) {
        self.trust.insert(peer.fingerprint());
    }

    /// The connection keeps its identity; only the address moves.
    pub fn rebind(&self, addr: SocketAddr) -> Result<(), crate::link::AddressTaken> {
        self.link.rebind(&self.socket, addr)
    }

    pub fn rebind_next(&self) -> SocketAddr {
        self.link.rebind_next(&self.socket)
    }

    #[must_use]
    pub fn with_idle_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.transport = self.transport.with_idle_timeout(timeout);
        self
    }

    #[must_use]
    pub fn with_keep_alive(mut self, keep_alive: Option<std::time::Duration>) -> Self {
        self.transport = self.transport.with_keep_alive(keep_alive);
        self
    }

    /// The endpoint is closed and the accept task stopped; the helper advances the clock, because
    /// nothing else moves time, until the transport lets go of the socket.
    ///
    /// Every endpoint, connection and manager handle a case holds must be dropped before this call:
    /// they keep the old socket alive, and the wait would end in the budget expiring. A record
    /// store holds no socket and may be kept.
    pub async fn restart(&mut self) -> Result<SocketAddr, String> {
        if let Some(endpoint) = self.endpoint_slot().take() {
            endpoint.close(0u32.into(), b"machine restarting");
        }
        if let Some(task) = self.accepting().take() {
            task.abort();
        }
        let mut waited = Duration::ZERO;
        while Arc::strong_count(&self.socket) > 1 {
            if waited >= RESTART_BUDGET {
                return Err(format!(
                    "the transport still holds the socket after {RESTART_BUDGET:?} of virtual time"
                ));
            }
            self.clock.advance(Duration::from_secs(1)).await;
            tokio::task::yield_now().await;
            waited += Duration::from_secs(1);
        }
        // A new address: the remembered one is now stale, which is what the beacon is for.
        self.socket = self.link.attach_next();
        self.identity = self
            .root
            .load_identity()
            .map_err(|error| error.to_string())?;
        self.records = self.root.records()?;
        self.trust = Arc::new(crate::connect::TrustSet::default());
        self.unclaimed = Arc::new(Unclaimed::default());
        Ok(self.socket.addr())
    }

    pub(crate) fn endpoint_slot(&self) -> MutexGuard<'_, Option<quinn::Endpoint>> {
        self.endpoint.lock().expect("endpoint slot is not poisoned")
    }

    pub(crate) fn accepting(&self) -> MutexGuard<'_, Option<tokio::task::JoinHandle<()>>> {
        self.accepting
            .lock()
            .expect("accept task slot is not poisoned")
    }
}

impl fmt::Debug for Machine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Machine")
            .field("peer", &self.fingerprint())
            .field("root", &self.root_id())
            .field("addr", &self.addr())
            .finish_non_exhaustive()
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        // The linked socket is released only when the last holder lets go — the endpoint, the
        // accept task, every `Connection` handle and the drivers they own.
        //
        // A poisoned slot means an earlier panic is already unwinding; a second panic here would
        // abort the process and hide it, so this one is quiet.
        if let Ok(mut slot) = self.endpoint.lock()
            && let Some(endpoint) = slot.take()
        {
            endpoint.close(0u32.into(), b"machine dropped");
        }
    }
}

/// It is `Copy` and borrows the machine, so it cannot outlive it and cannot be built without it.
#[derive(Clone, Copy)]
pub struct Storage<'a> {
    root: &'a Root,
}

impl<'a> Storage<'a> {
    pub fn audit(&self) -> Result<AuditLog, AuditError> {
        self.root.audit_typed()
    }

    pub fn records_typed(&self) -> Result<RecordStore, RecordError> {
        self.root.records_typed()
    }

    pub fn read_audit(&self) -> io::Result<Vec<u8>> {
        self.root.read_audit()
    }

    pub fn write_audit(&self, bytes: &[u8]) -> io::Result<()> {
        self.root.write_audit(bytes)
    }

    /// A hard fault rather than the cap's refusal, so the next append is refused by the filesystem.
    pub fn replace_audit_with_a_directory(&self) -> io::Result<()> {
        self.root.replace_audit_with_a_directory()
    }
    pub fn restore_audit(&self, bytes: &[u8]) -> io::Result<()> {
        self.root.restore_audit(bytes)
    }

    pub fn remove_audit(&self) -> io::Result<()> {
        self.root.remove_audit()
    }

    #[cfg(unix)]
    pub fn set_audit_mode(&self, mode: u32) -> io::Result<()> {
        self.root.set_audit_mode(mode)
    }

    /// The record's own module names the file, so a case never spells a record's path.
    #[cfg(unix)]
    pub fn set_record_mode(&self, peer: &PeerId, mode: u32) -> io::Result<()> {
        self.root.set_record_mode(peer, mode)
    }

    pub fn read_record(&self, peer: &PeerId) -> io::Result<Vec<u8>> {
        self.root.read_record(peer)
    }

    pub fn write_record(&self, peer: &PeerId, bytes: &[u8]) -> io::Result<()> {
        self.root.write_record(peer, bytes)
    }

    pub fn remove_record(&self, peer: &PeerId) -> io::Result<()> {
        self.root.remove_record(peer)
    }

    pub fn record_exists(&self, peer: &PeerId) -> io::Result<bool> {
        self.root.record_exists(peer)
    }

    #[cfg(unix)]
    pub fn records_dir_mode(&self) -> io::Result<u32> {
        self.root.records_dir_mode()
    }

    #[cfg(unix)]
    pub fn set_records_dir_mode(&self, mode: u32) -> io::Result<()> {
        self.root.set_records_dir_mode(mode)
    }

    #[cfg(unix)]
    pub fn replace_records_dir_with_a_link(&self) -> io::Result<()> {
        self.root.replace_records_dir_with_a_link()
    }

    /// Every record read through this root then fails the way an operating-system fault does: the
    /// bytes are not seen at all, rather than a file being refused.
    #[cfg(unix)]
    pub fn hide_records_dir(&self) -> io::Result<Hidden<'a>> {
        self.root.hide_records_dir()
    }

    /// A name, not a path, so a case can compare it with what a refusal says.
    pub fn record_name(&self, peer: &PeerId) -> io::Result<String> {
        self.root.record_name(peer)
    }

    /// A name, not a path, so a case can compare it with what a refusal says.
    pub fn message_name(&self, peer: &PeerId) -> io::Result<String> {
        self.root.message_name(peer)
    }

    pub fn read_message(&self, peer: &PeerId) -> io::Result<Vec<u8>> {
        self.root.read_message(peer)
    }

    pub fn write_message(&self, peer: &PeerId, bytes: &[u8]) -> io::Result<()> {
        self.root.write_message(peer, bytes)
    }

    pub fn remove_message(&self, peer: &PeerId) -> io::Result<()> {
        self.root.remove_message(peer)
    }

    pub fn lock_message(&self, peer: &PeerId) -> io::Result<std::fs::File> {
        self.root.lock_message(peer)
    }

    /// It is one lock for the directory, not one per peer.
    pub fn lock_record(&self) -> io::Result<std::fs::File> {
        self.root.lock_record()
    }

    /// Whether any entry in the records directory has this peer's record file stem: other peers'
    /// records have other stems, and the shared lock file is the one name unrelated to any peer.
    pub fn names_record_file(&self, peer: &PeerId) -> io::Result<bool> {
        self.root.names_record_file(peer)
    }

    pub fn remove_records_dir(&self) -> io::Result<Hidden<'a>> {
        self.root.remove_records_dir()
    }

    #[cfg(unix)]
    pub fn set_message_mode(&self, peer: &PeerId, mode: u32) -> io::Result<()> {
        self.root.set_message_file_mode(peer, mode)
    }

    #[cfg(unix)]
    pub fn message_dir_mode(&self) -> io::Result<u32> {
        self.root.message_dir_mode()
    }

    #[cfg(unix)]
    pub fn set_message_dir_mode(&self, mode: u32) -> io::Result<()> {
        self.root.set_message_dir_mode(mode)
    }

    #[cfg(unix)]
    pub fn replace_message_dir_with_a_link(&self) -> io::Result<()> {
        self.root.replace_message_dir_with_a_link()
    }
}

impl fmt::Debug for Storage<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Storage").field(&self.root.id()).finish()
    }
}
