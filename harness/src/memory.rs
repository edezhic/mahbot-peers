//! An in-memory [`Storage`] for the rig: durable for as long as the handle lives, and shared by
//! every clone so a restarted machine sees what its predecessor wrote.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use mahbot_peers::peer::{
    MAX_RECORD_VALUE_BYTES, Storage, StorageError, StorageFinding, StorageGuard,
};

/// The whole store behind one lock; clones share the same map and exclusive-section counters.
#[derive(Clone, Default)]
pub struct MemoryStorage {
    inner: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    exclusive_calls: Arc<AtomicUsize>,
    guarded_ops: Arc<AtomicUsize>,
    active_guards: Arc<AtomicUsize>,
}

impl MemoryStorage {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn map(&self) -> MutexGuard<'_, BTreeMap<String, Vec<u8>>> {
        self.inner
            .lock()
            .expect("the memory storage is not poisoned")
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.map().len()
    }

    #[must_use]
    pub fn keys(&self) -> Vec<String> {
        self.map().keys().cloned().collect()
    }

    #[must_use]
    pub fn get(&self, key: &str) -> Option<Vec<u8>> {
        self.map().get(key).cloned()
    }

    pub fn put(&self, key: &str, bytes: &[u8]) {
        self.map().insert(key.to_owned(), bytes.to_vec());
    }

    pub fn remove(&self, key: &str) -> Option<Vec<u8>> {
        self.map().remove(key)
    }

    #[must_use]
    pub fn exclusive_calls(&self) -> usize {
        self.exclusive_calls.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn guarded_ops(&self) -> usize {
        self.guarded_ops.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn active_guards(&self) -> usize {
        self.active_guards.load(Ordering::SeqCst)
    }

    fn note_op(&self) {
        if self.active_guards.load(Ordering::SeqCst) > 0 {
            self.guarded_ops.fetch_add(1, Ordering::SeqCst);
        }
    }
}

struct MemoryGuard {
    active: Arc<AtomicUsize>,
}

impl Drop for MemoryGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
    }
}

impl fmt::Debug for MemoryStorage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryStorage")
            .field("records", &self.len())
            .finish()
    }
}

impl Storage for MemoryStorage {
    fn read(&self, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
        self.note_op();
        let Some(bytes) = self.get(key) else {
            return Ok(None);
        };
        if bytes.len() > MAX_RECORD_VALUE_BYTES {
            return Err(StorageError::new(format!(
                "the record for `{key}` is {} bytes, more than {MAX_RECORD_VALUE_BYTES}",
                bytes.len()
            )));
        }
        Ok(Some(bytes))
    }

    fn write(&self, key: &str, value: &[u8]) -> Result<(), StorageError> {
        self.note_op();
        if value.len() > MAX_RECORD_VALUE_BYTES {
            return Err(StorageError::new(format!(
                "the record for `{key}` is {} bytes, more than {MAX_RECORD_VALUE_BYTES}",
                value.len()
            )));
        }
        self.put(key, value);
        Ok(())
    }

    fn delete(&self, key: &str) -> Result<(), StorageError> {
        self.note_op();
        self.remove(key);
        Ok(())
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, StorageError> {
        self.note_op();
        Ok(self
            .keys()
            .into_iter()
            .filter(|key| key.starts_with(prefix))
            .collect())
    }

    fn findings(&self) -> Vec<StorageFinding> {
        Vec::new()
    }

    fn exclusive(&self) -> Result<StorageGuard, StorageError> {
        self.exclusive_calls.fetch_add(1, Ordering::SeqCst);
        self.active_guards.fetch_add(1, Ordering::SeqCst);
        Ok(StorageGuard::held(Box::new(MemoryGuard {
            active: Arc::clone(&self.active_guards),
        })))
    }
}

const READ: u8 = 1;
const WRITE: u8 = 2;
const DELETE: u8 = 4;
const LIST: u8 = 8;

/// Which storage operations a case makes fail, by key substring, so a case can exercise a store
/// failure without a timeout or a real failing disk.
#[derive(Default)]
pub(crate) struct Faults {
    rules: Mutex<Vec<(u8, String)>>,
    shaped: Mutex<Vec<(u8, String, StorageError)>>,
    findings: Mutex<Vec<StorageFinding>>,
}

impl Faults {
    fn add(&self, operation: u8, pattern: impl Into<String>) {
        self.rules
            .lock()
            .expect("the fault rules are not poisoned")
            .push((operation, pattern.into()));
    }

    pub(crate) fn fail_reads(&self, pattern: impl Into<String>) {
        self.add(READ, pattern);
    }

    pub(crate) fn fail_writes(&self, pattern: impl Into<String>) {
        self.add(WRITE, pattern);
    }

    pub(crate) fn fail_deletes(&self, pattern: impl Into<String>) {
        self.add(DELETE, pattern);
    }

    pub(crate) fn fail_lists(&self, pattern: impl Into<String>) {
        self.add(LIST, pattern);
    }

    pub(crate) fn fail_all(&self, pattern: impl Into<String>) {
        self.add(READ | WRITE | DELETE, pattern);
    }

    /// Make every matching read fail with this host-prepared error, classification and identity.
    pub(crate) fn inject_reads(&self, pattern: impl Into<String>, error: StorageError) {
        self.shaped
            .lock()
            .expect("the shaped fault rules are not poisoned")
            .push((READ, pattern.into(), error));
    }

    /// Make every matching list fail with this host-prepared error, classification and identity.
    pub(crate) fn inject_lists(&self, pattern: impl Into<String>, error: StorageError) {
        self.shaped
            .lock()
            .expect("the shaped fault rules are not poisoned")
            .push((LIST, pattern.into(), error));
    }

    /// Report a host-prepared finding alongside the inner storage's own findings.
    pub(crate) fn report_finding(&self, finding: StorageFinding) {
        self.findings
            .lock()
            .expect("the reported findings are not poisoned")
            .push(finding);
    }

    pub(crate) fn clear_findings(&self) {
        self.findings
            .lock()
            .expect("the reported findings are not poisoned")
            .clear();
    }

    fn reported_findings(&self) -> Vec<StorageFinding> {
        self.findings
            .lock()
            .expect("the reported findings are not poisoned")
            .clone()
    }

    pub(crate) fn allow_all(&self) {
        self.rules
            .lock()
            .expect("the fault rules are not poisoned")
            .clear();
        self.shaped
            .lock()
            .expect("the shaped fault rules are not poisoned")
            .clear();
        self.clear_findings();
    }

    fn allow(&self, operation: u8) {
        self.rules
            .lock()
            .expect("the fault rules are not poisoned")
            .retain(|(ops, _)| ops & operation == 0);
        self.shaped
            .lock()
            .expect("the shaped fault rules are not poisoned")
            .retain(|(ops, _, _)| ops & operation == 0);
    }

    pub(crate) fn allow_reads(&self) {
        self.allow(READ);
    }

    pub(crate) fn allow_writes(&self) {
        self.allow(WRITE);
    }

    pub(crate) fn allow_deletes(&self) {
        self.allow(DELETE);
    }

    pub(crate) fn allow_lists(&self) {
        self.allow(LIST);
    }

    fn failure(&self, operation: u8, what: &str, key: &str) -> Option<StorageError> {
        let shaped = self
            .shaped
            .lock()
            .expect("the shaped fault rules are not poisoned")
            .iter()
            .find(|(ops, pattern, _)| ops & operation != 0 && key.contains(pattern.as_str()))
            .map(|(_, _, error)| error.clone());
        if shaped.is_some() {
            return shaped;
        }
        let failed = self
            .rules
            .lock()
            .expect("the fault rules are not poisoned")
            .iter()
            .any(|(ops, pattern)| ops & operation != 0 && key.contains(pattern.as_str()));
        failed.then(|| StorageError::new(format!("injected {what} failure for `{key}`")))
    }
}

struct Faulted {
    inner: Arc<dyn Storage>,
    faults: Arc<Faults>,
}

impl Storage for Faulted {
    fn read(&self, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
        if let Some(error) = self.faults.failure(READ, "read", key) {
            return Err(error);
        }
        self.inner.read(key)
    }

    fn write(&self, key: &str, value: &[u8]) -> Result<(), StorageError> {
        if let Some(error) = self.faults.failure(WRITE, "write", key) {
            return Err(error);
        }
        self.inner.write(key, value)
    }

    fn delete(&self, key: &str) -> Result<(), StorageError> {
        if let Some(error) = self.faults.failure(DELETE, "delete", key) {
            return Err(error);
        }
        self.inner.delete(key)
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, StorageError> {
        if let Some(error) = self.faults.failure(LIST, "list", prefix) {
            return Err(error);
        }
        self.inner.list(prefix)
    }

    fn findings(&self) -> Vec<StorageFinding> {
        let mut found = self.inner.findings();
        found.extend(self.faults.reported_findings());
        found
    }

    fn exclusive(&self) -> Result<StorageGuard, StorageError> {
        self.inner.exclusive()
    }
}

/// Wrap `inner` so `faults` can make its operations fail.
pub(crate) fn faulted(inner: Arc<dyn Storage>, faults: Arc<Faults>) -> Arc<dyn Storage> {
    Arc::new(Faulted { inner, faults })
}
