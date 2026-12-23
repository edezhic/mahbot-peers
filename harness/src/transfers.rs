//! The transfer rig: a source that is a function of the offset, sinks that hash or keep what they
//! are handed, and the wait that drives a transfer to its end.
//!
//! [`Generated`] produces its bytes from the absolute offset, so a resumed transfer reads the same
//! bytes the first attempt did, and a 256 KiB file costs nothing to offer.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use aws_lc_rs::digest::{Context, SHA256};
use mahbot_peers::identity::{Fingerprint, PeerId};
use mahbot_peers::internals::peer::{Offering, UNFINISHED_DIR};
use mahbot_peers::peer::{
    Digest, Directory, Held, Read, Settled, Sink, Source, Stored, Transfer, TransferName,
    TransferOutcome, TransferState, Unfinished,
};

use crate::clock::DRIVE_STEP;
use crate::sim::Sim;

const STEP: u64 = 64 * 1024;

/// A function of the absolute offset alone, so a resumed transfer reads the same bytes.
const fn byte_at(offset: u64) -> u8 {
    (offset.wrapping_mul(31).wrapping_add(7) & 0xff) as u8
}

/// 31 is odd, so the sequence repeats every 256 offsets and the phase is `offset & 0xff`.
const CYCLE: [u8; 256] = {
    let mut cycle = [0u8; 256];
    let mut offset = 0usize;
    while offset < 256 {
        cycle[offset] = byte_at(offset as u64);
        offset += 1;
    }
    cycle
};

pub struct Generated {
    name: TransferName,
    length: u64,
    digest: Digest,
    stalls: AtomicUsize,
    every: AtomicUsize,
    waited: AtomicUsize,
    end_at: AtomicU64,
    fail_at: AtomicU64,
    refuse_at: AtomicU64,
    panic_at: AtomicU64,
}

impl Generated {
    #[must_use]
    pub fn new(name: &str, length: u64) -> Arc<Self> {
        let mut context = Context::new(&SHA256);
        let mut offset = 0;
        while offset < length {
            let step = STEP.min(length - offset);
            context.update(&Self::at(offset, step));
            offset += step;
        }
        Arc::new(Self {
            name: TransferName::new(name).expect("the rig's transfer name is a name"),
            length,
            digest: Digest::from_slice(context.finish().as_ref())
                .expect("a SHA-256 digest is 32 bytes"),
            stalls: AtomicUsize::new(0),
            every: AtomicUsize::new(0),
            waited: AtomicUsize::new(0),
            end_at: AtomicU64::new(u64::MAX),
            fail_at: AtomicU64::new(u64::MAX),
            refuse_at: AtomicU64::new(u64::MAX),
            panic_at: AtomicU64::new(u64::MAX),
        })
    }

    fn at(offset: u64, len: u64) -> Vec<u8> {
        let len = usize::try_from(len).unwrap_or(usize::MAX);
        let mut out = Vec::with_capacity(len);
        let mut phase = usize::try_from(offset & 0xff).expect("a phase below 256");
        while out.len() < len {
            let take = (CYCLE.len() - phase).min(len - out.len());
            out.extend_from_slice(&CYCLE[phase..phase + take]);
            phase = (phase + take) & 0xff;
        }
        out
    }

    #[must_use]
    pub const fn name(&self) -> &TransferName {
        &self.name
    }

    #[must_use]
    pub const fn digest(&self) -> Digest {
        self.digest
    }

    #[must_use]
    pub fn offering(self: &Arc<Self>) -> Offering {
        let source: Arc<dyn Source> = Arc::<Self>::clone(self);
        Offering {
            name: self.name.clone(),
            length: self.length,
            digest: self.digest,
            source,
        }
    }

    #[must_use]
    pub fn bytes(&self, offset: u64, len: usize) -> Vec<u8> {
        Self::at(offset, u64::try_from(len).unwrap_or(u64::MAX))
    }

    pub fn stall_reads(&self, reads: usize) {
        self.stalls.store(reads, Ordering::SeqCst);
    }

    /// The sender asks again once a poll, so `n` is also `n` seconds of virtual time a chunk.
    pub fn stall_every(&self, reads: usize) {
        self.every.store(reads, Ordering::SeqCst);
        self.waited.store(0, Ordering::SeqCst);
    }

    pub fn end_after(&self, offset: u64) {
        self.end_at.store(offset, Ordering::SeqCst);
    }

    pub fn fail_at(&self, offset: u64) {
        self.fail_at.store(offset, Ordering::SeqCst);
    }

    pub fn refuse_at(&self, offset: u64) {
        self.refuse_at.store(offset, Ordering::SeqCst);
    }

    /// The crate catches it and answers the transfer rather than the task taking the service.
    pub fn panic_at(&self, offset: u64) {
        self.panic_at.store(offset, Ordering::SeqCst);
    }
}

impl Source for Generated {
    fn read(&self, _name: &TransferName, offset: u64, into: &mut [u8]) -> Read {
        let stalls = self.stalls.load(Ordering::SeqCst);
        if stalls > 0 {
            self.stalls.store(stalls - 1, Ordering::SeqCst);
            return Read::NotNow;
        }
        let every = self.every.load(Ordering::SeqCst);
        if every > 0 {
            let waited = self.waited.load(Ordering::SeqCst);
            if waited < every {
                self.waited.store(waited + 1, Ordering::SeqCst);
                return Read::NotNow;
            }
            self.waited.store(0, Ordering::SeqCst);
        }
        if offset >= self.panic_at.load(Ordering::SeqCst) {
            panic!("the case's source was told to panic");
        }
        if offset >= self.fail_at.load(Ordering::SeqCst) {
            return Read::Failed;
        }
        if offset >= self.refuse_at.load(Ordering::SeqCst) {
            return Read::Refused;
        }
        if offset >= self.end_at.load(Ordering::SeqCst) || offset >= self.length {
            return Read::Ended;
        }
        let room = usize::try_from(self.length - offset)
            .unwrap_or(into.len())
            .min(into.len());
        into[..room].copy_from_slice(&Self::at(offset, u64::try_from(room).unwrap_or(u64::MAX)));
        Read::Bytes(room)
    }
}

fn digest_of(bytes: &[u8]) -> Digest {
    let mut context = Context::new(&SHA256);
    context.update(bytes);
    digest_of_context(context)
}

fn digest_of_context(context: Context) -> Digest {
    Digest::from_slice(context.finish().as_ref()).expect("a SHA-256 digest is 32 bytes")
}

struct Assembled {
    bytes: Vec<u8>,
    context: Context,
    count: u64,
    toward: Digest,
    asked: bool,
}

/// [`Self::hashing`] folds the bytes into a SHA-256 and keeps only the count, so a large file
/// costs no memory.
pub struct Store {
    keep: bool,
    accepting: AtomicBool,
    refusing: AtomicBool,
    refusing_offer: AtomicBool,
    writes: AtomicUsize,
    burst: AtomicUsize,
    calls: AtomicUsize,
    length: AtomicU64,
    short: AtomicU64,
    every: AtomicUsize,
    held_asks: AtomicUsize,
    forgotten: AtomicBool,
    silent: AtomicBool,
    panics: AtomicBool,
    panic_refuses: AtomicBool,
    files: Mutex<BTreeMap<(PeerId, TransferName), Assembled>>,
    outcomes: Mutex<Vec<(PeerId, TransferName, TransferOutcome)>>,
    unpublishable: AtomicBool,
}

impl Store {
    #[must_use]
    pub fn hashing() -> Arc<Self> {
        Self::new(false)
    }

    #[must_use]
    pub fn holding() -> Arc<Self> {
        Self::new(true)
    }

    fn new(keep: bool) -> Arc<Self> {
        Arc::new(Self {
            keep,
            accepting: AtomicBool::new(true),
            refusing: AtomicBool::new(false),
            refusing_offer: AtomicBool::new(false),
            writes: AtomicUsize::new(0),
            burst: AtomicUsize::new(usize::MAX),
            calls: AtomicUsize::new(0),
            length: AtomicU64::new(0),
            short: AtomicU64::new(0),
            every: AtomicUsize::new(0),
            held_asks: AtomicUsize::new(0),
            forgotten: AtomicBool::new(false),
            silent: AtomicBool::new(false),
            panics: AtomicBool::new(false),
            panic_refuses: AtomicBool::new(false),
            files: Mutex::new(BTreeMap::new()),
            outcomes: Mutex::new(Vec::new()),
            unpublishable: AtomicBool::new(false),
        })
    }

    pub fn accept_burst(&self, writes: usize) {
        self.burst.store(writes, Ordering::SeqCst);
    }

    pub fn stop_accepting(&self) {
        self.accepting.store(false, Ordering::SeqCst);
    }

    pub fn slow(&self, every: usize) {
        self.calls.store(0, Ordering::SeqCst);
        self.every.store(every, Ordering::SeqCst);
    }

    pub fn fill_short_of(&self, length: u64, short: u64) {
        self.length.store(length, Ordering::SeqCst);
        self.short.store(short, Ordering::SeqCst);
    }

    pub fn forget_toward(&self) {
        self.forgotten.store(true, Ordering::SeqCst);
    }

    pub fn start_accepting(&self) {
        self.accepting.store(true, Ordering::SeqCst);
    }

    pub fn panic_on_held(&self) {
        self.panics.store(true, Ordering::SeqCst);
    }

    pub fn refuse(&self) {
        self.refusing.store(true, Ordering::SeqCst);
    }

    pub fn refuse_offer(&self) {
        self.refusing_offer.store(true, Ordering::SeqCst);
    }

    pub fn allow_offer(&self) {
        self.refusing_offer.store(false, Ordering::SeqCst);
    }

    pub fn panic_refuses(&self, panic: bool) {
        self.panic_refuses.store(panic, Ordering::SeqCst);
    }

    #[must_use]
    pub fn held_bytes(&self, peer: &PeerId, name: &TransferName) -> u64 {
        self.lock()
            .get(&(*peer, name.clone()))
            .map_or(0, |held| held.count)
    }

    #[must_use]
    pub fn bytes(&self, peer: &PeerId, name: &TransferName) -> Vec<u8> {
        self.lock()
            .get(&(*peer, name.clone()))
            .map_or_else(Vec::new, |held| held.bytes.clone())
    }

    #[must_use]
    pub fn finished(&self, peer: &PeerId, name: &TransferName) -> bool {
        self.lock()
            .get(&(*peer, name.clone()))
            .is_some_and(|held| held.asked)
    }

    #[must_use]
    pub fn writes(&self) -> usize {
        self.writes.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn held_asks(&self) -> usize {
        self.held_asks.load(Ordering::SeqCst)
    }

    pub fn cannot_answer(&self) {
        self.silent.store(true, Ordering::SeqCst);
    }

    pub fn refuse_publish(&self) {
        self.unpublishable.store(true, Ordering::SeqCst);
    }

    fn outcomes(&self) -> Vec<(PeerId, TransferName, TransferOutcome)> {
        self.outcomes
            .lock()
            .expect("the transfer sink is not poisoned")
            .clone()
    }

    #[must_use]
    pub fn outcome_count(&self, peer: &PeerId, name: &TransferName) -> usize {
        self.outcomes()
            .iter()
            .filter(|(each, called, _)| each == peer && called == name)
            .count()
    }

    #[must_use]
    pub fn outcome(&self, peer: &PeerId, name: &TransferName) -> Option<TransferOutcome> {
        self.outcomes()
            .into_iter()
            .find(|(each, called, _)| each == peer && called == name)
            .map(|(_, _, outcome)| outcome)
    }

    pub fn corrupt(&self, peer: &PeerId, name: &TransferName, at: u64) {
        if let Some(held) = self.lock().get_mut(&(*peer, name.clone()))
            && let Some(byte) = usize::try_from(at)
                .ok()
                .and_then(|at| held.bytes.get_mut(at))
        {
            *byte ^= 0xff;
        }
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<(PeerId, TransferName), Assembled>> {
        self.files
            .lock()
            .expect("the transfer sink is not poisoned")
    }
}

impl Sink for Store {
    fn refuses(&self, _peer: &Fingerprint, _name: &TransferName, _length: u64) -> bool {
        if self.panic_refuses.load(Ordering::SeqCst) {
            panic!("the transfer sink was told to panic in refuses");
        }
        self.refusing_offer.load(Ordering::SeqCst)
    }

    fn held(&self, peer: &PeerId, name: &TransferName, _length: u64) -> Held {
        if self.panics.swap(false, Ordering::SeqCst) {
            panic!("the case's sink was told to panic");
        }
        self.held_asks.fetch_add(1, Ordering::SeqCst);
        self.lock()
            .get(&(*peer, name.clone()))
            .filter(|held| held.count > 0)
            .map_or(
                Held {
                    bytes: 0,
                    toward: None,
                    taken: false,
                    full: false,
                },
                |held| Held {
                    bytes: held.count,
                    toward: (!self.forgotten.load(Ordering::SeqCst)).then_some(held.toward),
                    taken: false,
                    full: false,
                },
            )
    }

    fn write(
        &self,
        peer: &PeerId,
        name: &TransferName,
        toward: &Digest,
        offset: u64,
        bytes: &[u8],
    ) -> Stored {
        let mut files = self.lock();
        let held = files
            .entry((*peer, name.clone()))
            .or_insert_with(|| Assembled {
                bytes: Vec::new(),
                context: Context::new(&SHA256),
                count: 0,
                toward: *toward,
                asked: false,
            });
        assert!(
            offset == held.count,
            "the sink holds {} bytes of `{name}` and was handed offset {offset}",
            held.count
        );
        if !self.accepting.load(Ordering::SeqCst) {
            return Stored::NotNow;
        }
        if self.refusing.load(Ordering::SeqCst) {
            return Stored::Refused;
        }
        let short = self.short.load(Ordering::SeqCst);
        if short > 0
            && held
                .count
                .saturating_add(u64::try_from(bytes.len()).expect("a chunk is far below a u64"))
                .saturating_add(short)
                > self.length.load(Ordering::SeqCst)
        {
            return Stored::NotNow;
        }
        let every = self.every.load(Ordering::SeqCst);
        if every > 0 {
            let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            if !(call - 1).is_multiple_of(every) {
                return Stored::NotNow;
            }
        }
        let burst = self.burst.load(Ordering::SeqCst);
        if burst == 0 {
            return Stored::NotNow;
        }
        if burst != usize::MAX {
            self.burst.store(burst - 1, Ordering::SeqCst);
        }
        held.context.update(bytes);
        held.count += u64::try_from(bytes.len()).expect("a chunk is far below a u64");
        if self.keep {
            held.bytes.extend_from_slice(bytes);
        }
        self.writes.fetch_add(1, Ordering::SeqCst);
        Stored::Accepted
    }

    fn assembled(&self, peer: &PeerId, name: &TransferName) -> Option<Digest> {
        let mut files = self.lock();
        let held = files.get_mut(&(*peer, name.clone()))?;
        if held.count == 0 {
            return None;
        }
        held.asked = true;
        if self.silent.load(Ordering::SeqCst) {
            return None;
        }
        Some(if self.keep {
            digest_of(&held.bytes)
        } else {
            digest_of_context(held.context.clone())
        })
    }

    fn ended(&self, peer: &PeerId, name: &TransferName, outcome: TransferOutcome) -> Settled {
        self.outcomes
            .lock()
            .expect("the transfer sink is not poisoned")
            .push((*peer, name.clone(), outcome));
        if outcome == TransferOutcome::Matched && self.unpublishable.load(Ordering::SeqCst) {
            return Settled::Failed;
        }
        Settled::Done
    }
}

/// The path is the simulation's own, so a case watches the sink create and harden a directory
/// that did not exist.
pub struct Received {
    dir: PathBuf,
    sink: Arc<Directory>,
}

impl Received {
    pub fn open(dir: PathBuf, policy: Unfinished) -> Result<Self, String> {
        let sink = Directory::open(&dir, policy).map_err(|error| error.to_string())?;
        Ok(Self {
            dir,
            sink: Arc::new(sink),
        })
    }

    #[must_use]
    pub fn sink(&self) -> Arc<dyn Sink> {
        self.sink.clone()
    }

    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    #[must_use]
    pub fn names(&self) -> Vec<String> {
        entries(&self.dir)
            .into_iter()
            .filter(|name| name != UNFINISHED_DIR)
            .collect()
    }

    #[must_use]
    pub fn unfinished(&self) -> Vec<String> {
        entries(&self.dir.join(UNFINISHED_DIR))
    }

    #[must_use]
    pub fn read(&self, name: &str) -> Option<Vec<u8>> {
        fs::read(self.dir.join(name)).ok()
    }
}

fn entries(dir: &Path) -> Vec<String> {
    let Ok(listing) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = listing
        .flatten()
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect();
    names.sort();
    names
}

/// The transfer did not end within `budget` of virtual time: the case's budget is the only bound
/// on a transfer that never moves.
pub async fn drive_transfer(
    sim: &Sim,
    budget: Duration,
    transfer: &Transfer,
) -> Result<TransferState, String> {
    drive_transfer_in(sim, budget, DRIVE_STEP, transfer).await
}

/// Moving the clock in `step`-sized jumps, for a case crossing a minute-long bound.
pub async fn drive_transfer_in(
    sim: &Sim,
    budget: Duration,
    step: Duration,
    transfer: &Transfer,
) -> Result<TransferState, String> {
    if !sim
        .clock()
        .advance_until(budget, step, || transfer.state().is_over())
        .await
    {
        return Err(format!(
            "the transfer did not end within {budget:?} of virtual time: it reads `{:?}`",
            transfer.state()
        ));
    }
    Ok(transfer.state())
}
