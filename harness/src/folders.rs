//! Folder fixtures: an in-memory folder the product side supplies, a fetch sink that keeps what
//! it is handed, and a source generated from the absolute offset.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use aws_lc_rs::digest::{Context, SHA256};
use mahbot_peers::identity::Fingerprint;
use mahbot_peers::peer::{
    Digest, Folder, FolderDone, FolderEntry, FolderPath, FolderSink, FolderSource, Held, Read,
    Settled, Stored, TransferOutcome,
};

const STEP: u64 = 64 * 1024;

const fn byte_at(offset: u64) -> u8 {
    (offset.wrapping_mul(31).wrapping_add(7) & 0xff) as u8
}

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

fn generated_at(offset: u64, len: u64) -> Vec<u8> {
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
}

impl MemoryFolder {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            files: Mutex::new(BTreeMap::new()),
            partials: Mutex::new(BTreeMap::new()),
            wrong_digest: AtomicUsize::new(0),
        })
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
        let mut partials = self.partials();
        let Ok(offset) = usize::try_from(offset) else {
            return Stored::Refused;
        };
        let partial = partials
            .entry(name.as_str().to_owned())
            .or_insert_with(|| Partial {
                toward: *toward,
                bytes: Vec::new(),
            });
        if partial.toward != *toward || partial.bytes.len() != offset {
            return Stored::Refused;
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
        if self.files().remove(name.as_str()).is_some() {
            FolderDone::Done
        } else {
            FolderDone::Missing
        }
    }

    fn rename(&self, from: &FolderPath, to: &FolderPath) -> FolderDone {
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

#[derive(Clone, Debug)]
struct FetchPartial {
    toward: Digest,
    bytes: Vec<u8>,
}

pub struct MemorySink {
    files: Mutex<BTreeMap<String, Vec<u8>>>,
    partials: Mutex<BTreeMap<String, FetchPartial>>,
    pub writes: AtomicUsize,
    pub assembled_calls: AtomicUsize,
    pub ended: Mutex<Vec<(String, TransferOutcome)>>,
    pub wrong_digest: AtomicUsize,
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
        })
    }

    pub fn seed_partial(&self, name: &str, toward: Digest, bytes: &[u8]) -> Result<(), String> {
        let name = FolderPath::new(name).map_err(|error| error.to_string())?;
        self.partials
            .lock()
            .expect("the fixture sink is not poisoned")
            .insert(
                name.as_str().to_owned(),
                FetchPartial {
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

    fn partials(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, FetchPartial>> {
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
        self.writes.fetch_add(1, Ordering::SeqCst);
        let mut partials = self.partials();
        let Ok(offset) = usize::try_from(offset) else {
            return Stored::Refused;
        };
        let partial = partials
            .entry(name.as_str().to_owned())
            .or_insert_with(|| FetchPartial {
                toward: *toward,
                bytes: Vec::new(),
            });
        if partial.toward != *toward || partial.bytes.len() != offset {
            return Stored::Refused;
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
