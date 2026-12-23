//! Folder fixtures: an in-memory folder the product side supplies, a fetch sink that keeps what
//! it is handed, and a source generated from the absolute offset.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use aws_lc_rs::digest::{Context, SHA256};
use mahbot_peers::identity::Fingerprint;
use mahbot_peers::peer::{
    Digest, Folder, FolderDone, FolderEntry, FolderName, FolderPath, FolderRequest, FolderSink,
    FolderSource, Held, Listings, Read, Settled, Stored, TransferOutcome,
};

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

pub fn digest_of(bytes: &[u8]) -> Digest {
    let mut context = Context::new(&SHA256);
    context.update(bytes);
    digest_of_context(context)
}

pub(crate) fn digest_of_context(context: Context) -> Digest {
    Digest::from_slice(context.finish().as_ref()).expect("a SHA-256 digest is 32 bytes")
}

pub fn generated(length: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(usize::try_from(length).unwrap_or(usize::MAX));
    let mut offset = 0u64;
    while offset < length {
        let step = STEP.min(length - offset);
        out.extend_from_slice(&generated_at(offset, step));
        offset += step;
    }
    out
}

pub(crate) fn digest_generated(length: u64) -> Digest {
    let mut context = Context::new(&SHA256);
    let mut offset = 0u64;
    while offset < length {
        let step = STEP.min(length - offset);
        context.update(&generated_at(offset, step));
        offset += step;
    }
    digest_of_context(context)
}

pub(crate) fn generated_at(offset: u64, len: u64) -> Vec<u8> {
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

#[derive(Clone, Debug)]
struct Partial {
    toward: Digest,
    bytes: Vec<u8>,
}

pub struct MemoryFolder {
    files: Mutex<BTreeMap<String, Vec<u8>>>,
    partials: Mutex<BTreeMap<String, Partial>>,
    pub wrong_digest: AtomicUsize,
    refusals: Mutex<Vec<(Fingerprint, FolderRequest)>>,
    refuse_peer: Mutex<Option<Fingerprint>>,
    refuse_request: Mutex<Option<FolderRequest>>,
    refuse_read: AtomicBool,
    refuse_read_after: AtomicU64,
    refuse_write: AtomicBool,
    refuse_done: AtomicBool,
    fail_done: AtomicBool,
    panic_read: AtomicBool,
    panic_write: AtomicBool,
    panic_done: AtomicBool,
    panic_refuses: AtomicBool,
}

impl MemoryFolder {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            files: Mutex::new(BTreeMap::new()),
            partials: Mutex::new(BTreeMap::new()),
            wrong_digest: AtomicUsize::new(0),
            refusals: Mutex::new(Vec::new()),
            refuse_peer: Mutex::new(None),
            refuse_request: Mutex::new(None),
            refuse_read: AtomicBool::new(false),
            refuse_read_after: AtomicU64::new(u64::MAX),
            refuse_write: AtomicBool::new(false),
            refuse_done: AtomicBool::new(false),
            fail_done: AtomicBool::new(false),
            panic_read: AtomicBool::new(false),
            panic_write: AtomicBool::new(false),
            panic_done: AtomicBool::new(false),
            panic_refuses: AtomicBool::new(false),
        })
    }

    pub fn panic_refuses(&self, panic: bool) {
        self.panic_refuses.store(panic, Ordering::SeqCst);
    }

    pub fn refuse(&self, peer: Fingerprint, request: FolderRequest) {
        *self
            .refuse_peer
            .lock()
            .expect("the fixture folder is not poisoned") = Some(peer);
        *self
            .refuse_request
            .lock()
            .expect("the fixture folder is not poisoned") = Some(request);
    }

    pub fn accept(&self) {
        *self
            .refuse_peer
            .lock()
            .expect("the fixture folder is not poisoned") = None;
        *self
            .refuse_request
            .lock()
            .expect("the fixture folder is not poisoned") = None;
    }

    pub fn refuse_operations(&self, read: bool, write: bool, done: bool) {
        self.refuse_read.store(read, Ordering::SeqCst);
        self.refuse_write.store(write, Ordering::SeqCst);
        self.refuse_done.store(done, Ordering::SeqCst);
    }

    pub fn refuse_read_from(&self, offset: u64) {
        self.refuse_read_after.store(offset, Ordering::SeqCst);
    }

    pub fn allow_reads(&self) {
        self.refuse_read_after.store(u64::MAX, Ordering::SeqCst);
    }

    pub fn panic_operations(&self, read: bool, write: bool, done: bool) {
        self.panic_read.store(read, Ordering::SeqCst);
        self.panic_write.store(write, Ordering::SeqCst);
        self.panic_done.store(done, Ordering::SeqCst);
    }

    pub fn fail_done(&self, fail: bool) {
        self.fail_done.store(fail, Ordering::SeqCst);
    }

    pub fn refusals(&self) -> Vec<(Fingerprint, FolderRequest)> {
        self.refusals
            .lock()
            .expect("the fixture folder is not poisoned")
            .clone()
    }

    pub fn put(&self, name: &str, bytes: &[u8]) -> Result<(), String> {
        let name = FolderPath::new(name).map_err(|error| error.to_string())?;
        self.files
            .lock()
            .expect("the fixture folder is not poisoned")
            .insert(name.as_str().to_owned(), bytes.to_vec());
        Ok(())
    }

    pub fn get(&self, name: &str) -> Option<Vec<u8>> {
        self.files
            .lock()
            .expect("the fixture folder is not poisoned")
            .get(name)
            .cloned()
    }

    pub fn has(&self, name: &str) -> bool {
        self.files
            .lock()
            .expect("the fixture folder is not poisoned")
            .contains_key(name)
    }

    pub fn seed_partial(&self, name: &str, toward: Digest, bytes: &[u8]) -> Result<(), String> {
        let name = FolderPath::new(name).map_err(|error| error.to_string())?;
        self.partials
            .lock()
            .expect("the fixture folder is not poisoned")
            .insert(
                name.as_str().to_owned(),
                Partial {
                    toward,
                    bytes: bytes.to_vec(),
                },
            );
        Ok(())
    }

    fn files(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Vec<u8>>> {
        self.files
            .lock()
            .expect("the fixture folder is not poisoned")
    }

    fn partials(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Partial>> {
        self.partials
            .lock()
            .expect("the fixture folder is not poisoned")
    }
}

impl Folder for MemoryFolder {
    fn refuses(&self, peer: &Fingerprint, _folder: &FolderName, request: FolderRequest) -> bool {
        if self.panic_refuses.load(Ordering::SeqCst) {
            panic!("the fixture folder was told to panic in refuses");
        }
        self.refusals
            .lock()
            .expect("the fixture folder is not poisoned")
            .push((*peer, request));
        let peer_refused = *self
            .refuse_peer
            .lock()
            .expect("the fixture folder is not poisoned")
            == Some(*peer);
        let request_refused = *self
            .refuse_request
            .lock()
            .expect("the fixture folder is not poisoned")
            == Some(request);
        peer_refused && request_refused
    }

    fn listing(&self) -> Vec<FolderEntry> {
        let files = self.files();
        files
            .iter()
            .map(|(name, bytes)| FolderEntry {
                name: FolderPath::new(name).expect("the fixture stores valid names"),
                size: bytes.len() as u64,
                digest: digest_of(bytes),
            })
            .collect()
    }

    fn holds(&self, name: &FolderPath) -> bool {
        self.files().contains_key(name.as_str())
    }

    fn read(&self, name: &FolderPath, offset: u64, into: &mut [u8]) -> Read {
        if self.panic_read.load(Ordering::SeqCst) {
            panic!("the fixture folder was told to panic");
        }
        if self.refuse_read.load(Ordering::SeqCst)
            || offset >= self.refuse_read_after.load(Ordering::SeqCst)
        {
            return Read::Refused;
        }
        let files = self.files();
        let Some(bytes) = files.get(name.as_str()) else {
            return Read::Missing;
        };
        let Ok(start) = usize::try_from(offset) else {
            return Read::Ended;
        };
        if start >= bytes.len() || into.is_empty() {
            return Read::Ended;
        }
        let take = into.len().min(bytes.len() - start);
        into[..take].copy_from_slice(&bytes[start..start + take]);
        Read::Bytes(take)
    }

    fn held(&self, name: &FolderPath, _length: u64, replace: bool) -> Held {
        if !replace && self.files().contains_key(name.as_str()) {
            return Held {
                bytes: 0,
                toward: None,
                taken: true,
                full: false,
            };
        }
        if let Some(partial) = self.partials().get(name.as_str()) {
            return Held {
                bytes: partial.bytes.len() as u64,
                toward: Some(partial.toward),
                taken: false,
                full: false,
            };
        }
        Held {
            bytes: 0,
            toward: None,
            taken: false,
            full: false,
        }
    }

    fn write(
        &self,
        name: &FolderPath,
        toward: &Digest,
        _replace: bool,
        offset: u64,
        bytes: &[u8],
    ) -> Stored {
        if self.panic_write.load(Ordering::SeqCst) {
            panic!("the fixture folder was told to panic");
        }
        if self.refuse_write.load(Ordering::SeqCst) {
            return Stored::Refused;
        }
        let mut partials = self.partials();
        let Ok(offset) = usize::try_from(offset) else {
            return Stored::Failed;
        };
        let partial = partials
            .entry(name.as_str().to_owned())
            .or_insert_with(|| Partial {
                toward: *toward,
                bytes: Vec::new(),
            });
        if partial.toward != *toward || partial.bytes.len() != offset {
            return Stored::Failed;
        }
        partial.bytes.extend_from_slice(bytes);
        Stored::Accepted
    }

    fn assembled(&self, name: &FolderPath, replace: bool) -> Option<Digest> {
        if !replace && self.files().contains_key(name.as_str()) {
            return None;
        }
        let partial = self.partials().remove(name.as_str())?;
        let digest = if self.wrong_digest.load(Ordering::SeqCst) > 0 {
            digest_of(b"not the bytes that arrived")
        } else {
            digest_of(&partial.bytes)
        };
        self.files().insert(name.as_str().to_owned(), partial.bytes);
        Some(digest)
    }

    fn ended(&self, name: &FolderPath, outcome: TransferOutcome) -> Settled {
        if outcome != TransferOutcome::Matched {
            self.partials().remove(name.as_str());
        }
        Settled::Done
    }

    fn remove(&self, name: &FolderPath) -> FolderDone {
        if self.panic_done.load(Ordering::SeqCst) {
            panic!("the fixture folder was told to panic");
        }
        if self.refuse_done.load(Ordering::SeqCst) {
            return FolderDone::Refused;
        }
        if self.fail_done.load(Ordering::SeqCst) {
            return FolderDone::Failed;
        }
        if self.files().remove(name.as_str()).is_some() {
            FolderDone::Done
        } else {
            FolderDone::Missing
        }
    }

    fn rename(&self, from: &FolderPath, to: &FolderPath) -> FolderDone {
        if self.panic_done.load(Ordering::SeqCst) {
            panic!("the fixture folder was told to panic");
        }
        if self.refuse_done.load(Ordering::SeqCst) {
            return FolderDone::Refused;
        }
        if self.fail_done.load(Ordering::SeqCst) {
            return FolderDone::Failed;
        }
        let mut files = self.files();
        if from != to && files.contains_key(to.as_str()) {
            return FolderDone::Conflict;
        }
        let Some(bytes) = files.remove(from.as_str()) else {
            return FolderDone::Missing;
        };
        files.insert(to.as_str().to_owned(), bytes);
        FolderDone::Done
    }
}

pub struct BytesSource {
    pub bytes: Vec<u8>,
}

impl BytesSource {
    pub fn new(bytes: Vec<u8>) -> Arc<Self> {
        Arc::new(Self { bytes })
    }
}

impl FolderSource for BytesSource {
    fn read(&self, _name: &FolderPath, offset: u64, into: &mut [u8]) -> Read {
        let Ok(start) = usize::try_from(offset) else {
            return Read::Ended;
        };
        if start >= self.bytes.len() {
            return Read::Ended;
        }
        let take = into.len().min(self.bytes.len() - start);
        into[..take].copy_from_slice(&self.bytes[start..start + take]);
        Read::Bytes(take)
    }
}

pub struct MemorySink {
    files: Mutex<BTreeMap<String, Vec<u8>>>,
    partials: Mutex<BTreeMap<String, Partial>>,
    pub writes: AtomicUsize,
    pub assembled_calls: AtomicUsize,
    pub ended: Mutex<Vec<(String, TransferOutcome)>>,
    pub wrong_digest: AtomicUsize,
    refusing: AtomicBool,
}

impl MemorySink {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            files: Mutex::new(BTreeMap::new()),
            partials: Mutex::new(BTreeMap::new()),
            writes: AtomicUsize::new(0),
            assembled_calls: AtomicUsize::new(0),
            ended: Mutex::new(Vec::new()),
            wrong_digest: AtomicUsize::new(0),
            refusing: AtomicBool::new(false),
        })
    }

    pub fn refuse(&self) {
        self.refusing.store(true, Ordering::SeqCst);
    }

    pub fn accept(&self) {
        self.refusing.store(false, Ordering::SeqCst);
    }

    pub fn seed_partial(&self, name: &str, toward: Digest, bytes: &[u8]) -> Result<(), String> {
        let name = FolderPath::new(name).map_err(|error| error.to_string())?;
        self.partials
            .lock()
            .expect("the fixture sink is not poisoned")
            .insert(
                name.as_str().to_owned(),
                Partial {
                    toward,
                    bytes: bytes.to_vec(),
                },
            );
        Ok(())
    }

    pub fn get(&self, name: &str) -> Option<Vec<u8>> {
        self.files
            .lock()
            .expect("the fixture sink is not poisoned")
            .get(name)
            .cloned()
    }

    pub fn outcomes(&self, name: &str) -> Vec<TransferOutcome> {
        self.ended
            .lock()
            .expect("the fixture sink is not poisoned")
            .iter()
            .filter(|(each, _)| each == name)
            .map(|(_, outcome)| *outcome)
            .collect()
    }

    fn files(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Vec<u8>>> {
        self.files.lock().expect("the fixture sink is not poisoned")
    }

    fn partials(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Partial>> {
        self.partials
            .lock()
            .expect("the fixture sink is not poisoned")
    }
}

impl FolderSink for MemorySink {
    fn held(&self, _peer: &Fingerprint, name: &FolderPath, _length: u64) -> Held {
        if let Some(partial) = self.partials().get(name.as_str()) {
            return Held {
                bytes: partial.bytes.len() as u64,
                toward: Some(partial.toward),
                taken: false,
                full: false,
            };
        }
        Held {
            bytes: 0,
            toward: None,
            taken: false,
            full: false,
        }
    }

    fn write(
        &self,
        _peer: &Fingerprint,
        name: &FolderPath,
        toward: &Digest,
        offset: u64,
        bytes: &[u8],
    ) -> Stored {
        if self.refusing.load(Ordering::SeqCst) {
            return Stored::Refused;
        }
        self.writes.fetch_add(1, Ordering::SeqCst);
        let mut partials = self.partials();
        let Ok(offset) = usize::try_from(offset) else {
            return Stored::Failed;
        };
        let partial = partials
            .entry(name.as_str().to_owned())
            .or_insert_with(|| Partial {
                toward: *toward,
                bytes: Vec::new(),
            });
        if partial.toward != *toward || partial.bytes.len() != offset {
            return Stored::Failed;
        }
        partial.bytes.extend_from_slice(bytes);
        Stored::Accepted
    }

    fn assembled(&self, _peer: &Fingerprint, name: &FolderPath) -> Option<Digest> {
        self.assembled_calls.fetch_add(1, Ordering::SeqCst);
        let partial = self.partials().remove(name.as_str())?;
        let digest = if self.wrong_digest.load(Ordering::SeqCst) > 0 {
            digest_of(b"not the bytes that arrived")
        } else {
            digest_of(&partial.bytes)
        };
        self.files().insert(name.as_str().to_owned(), partial.bytes);
        Some(digest)
    }

    fn ended(&self, _peer: &Fingerprint, name: &FolderPath, outcome: TransferOutcome) -> Settled {
        self.ended
            .lock()
            .expect("the fixture sink is not poisoned")
            .push((name.as_str().to_owned(), outcome));
        if outcome != TransferOutcome::Matched {
            self.partials().remove(name.as_str());
        }
        Settled::Done
    }
}

#[derive(Default)]
pub struct ListingsGate {
    tools: Mutex<Option<Fingerprint>>,
    folders: Mutex<Option<Fingerprint>>,
    seen_tools: Mutex<Vec<Fingerprint>>,
    seen_folders: Mutex<Vec<Fingerprint>>,
    panic_refuses: AtomicBool,
}

impl ListingsGate {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn refuse_tools(&self, peer: Fingerprint) {
        *self
            .tools
            .lock()
            .expect("the listings gate is not poisoned") = Some(peer);
    }

    pub fn refuse_folders(&self, peer: Fingerprint) {
        *self
            .folders
            .lock()
            .expect("the listings gate is not poisoned") = Some(peer);
    }

    pub fn allow(&self) {
        *self
            .tools
            .lock()
            .expect("the listings gate is not poisoned") = None;
        *self
            .folders
            .lock()
            .expect("the listings gate is not poisoned") = None;
    }

    pub fn panic_refuses(&self, panic: bool) {
        self.panic_refuses.store(panic, Ordering::SeqCst);
    }

    pub fn seen_tools(&self) -> Vec<Fingerprint> {
        self.seen_tools
            .lock()
            .expect("the listings gate is not poisoned")
            .clone()
    }

    pub fn seen_folders(&self) -> Vec<Fingerprint> {
        self.seen_folders
            .lock()
            .expect("the listings gate is not poisoned")
            .clone()
    }
}

impl Listings for ListingsGate {
    fn refuses_tools(&self, peer: &Fingerprint) -> bool {
        if self.panic_refuses.load(Ordering::SeqCst) {
            panic!("the listings gate was told to panic in refuses_tools");
        }
        self.seen_tools
            .lock()
            .expect("the listings gate is not poisoned")
            .push(*peer);
        *self
            .tools
            .lock()
            .expect("the listings gate is not poisoned")
            == Some(*peer)
    }

    fn refuses_folders(&self, peer: &Fingerprint) -> bool {
        if self.panic_refuses.load(Ordering::SeqCst) {
            panic!("the listings gate was told to panic in refuses_folders");
        }
        self.seen_folders
            .lock()
            .expect("the listings gate is not poisoned")
            .push(*peer);
        *self
            .folders
            .lock()
            .expect("the listings gate is not poisoned")
            == Some(*peer)
    }
}
