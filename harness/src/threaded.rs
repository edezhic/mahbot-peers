//! A [`Storage`] whose every call runs on one dedicated OS thread, for the rig.
//!
//! The caller blocks until the worker replies; no Tokio task, timer or mock clock is involved.
//! Calls are serialized, the worker's exclusive section is handed back to the caller to drop, and
//! `stop` shuts the worker down and joins it deterministically.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{JoinHandle, ThreadId};

use mahbot_peers::peer::{Storage, StorageError, StorageFinding, StorageGuard};

enum Request {
    Read(String),
    Write(String, Vec<u8>),
    Delete(String),
    List(String),
    Exclusive,
    Findings,
}

#[derive(Clone, Copy)]
enum Kind {
    Read,
    Write,
    Delete,
    List,
    Exclusive,
    Findings,
}

impl Request {
    const fn kind(&self) -> Kind {
        match self {
            Self::Read(_) => Kind::Read,
            Self::Write(_, _) => Kind::Write,
            Self::Delete(_) => Kind::Delete,
            Self::List(_) => Kind::List,
            Self::Exclusive => Kind::Exclusive,
            Self::Findings => Kind::Findings,
        }
    }
}

enum Reply {
    Read(Result<Option<Vec<u8>>, StorageError>),
    Write(Result<(), StorageError>),
    Delete(Result<(), StorageError>),
    List(Result<Vec<String>, StorageError>),
    Exclusive(Result<StorageGuard, StorageError>),
    Findings(Vec<StorageFinding>),
}

fn run(inner: &dyn Storage, request: Request) -> Reply {
    match request {
        Request::Read(key) => Reply::Read(inner.read(&key)),
        Request::Write(key, value) => Reply::Write(inner.write(&key, &value)),
        Request::Delete(key) => Reply::Delete(inner.delete(&key)),
        Request::List(prefix) => Reply::List(inner.list(&prefix)),
        Request::Exclusive => Reply::Exclusive(inner.exclusive()),
        Request::Findings => Reply::Findings(inner.findings()),
    }
}

fn error_reply(kind: Kind, detail: &str) -> Reply {
    let error = || StorageError::new(detail.to_owned());
    match kind {
        Kind::Read => Reply::Read(Err(error())),
        Kind::Write => Reply::Write(Err(error())),
        Kind::Delete => Reply::Delete(Err(error())),
        Kind::List => Reply::List(Err(error())),
        Kind::Exclusive => Reply::Exclusive(Err(error())),
        Kind::Findings => Reply::Findings(vec![StorageFinding::new(detail.to_owned())]),
    }
}

struct State {
    request: Option<Request>,
    reply: Option<Reply>,
    shutdown: bool,
}

struct Shared {
    state: Mutex<State>,
    work: Condvar,
    answer: Condvar,
    started: AtomicUsize,
    completed: AtomicUsize,
}

fn worker_loop(inner: Arc<dyn Storage>, shared: Arc<Shared>) {
    loop {
        let request = {
            let mut state = shared.state.lock().unwrap_or_else(PoisonError::into_inner);
            loop {
                if let Some(request) = state.request.take() {
                    break Some(request);
                }
                if state.shutdown {
                    break None;
                }
                state = shared
                    .work
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner);
            }
        };
        let Some(request) = request else {
            break;
        };
        let kind = request.kind();
        let reply = match catch_unwind(AssertUnwindSafe(|| run(&*inner, request))) {
            Ok(reply) => reply,
            Err(_) => error_reply(kind, "the threaded storage worker panicked during the call"),
        };
        shared.completed.fetch_add(1, Ordering::SeqCst);
        let mut state = shared.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.reply = Some(reply);
        shared.answer.notify_all();
    }
}

/// A synchronous [`Storage`] whose calls all run on one worker thread; the caller blocks until the
/// reply returns.
pub(crate) struct ThreadedStorage {
    shared: Arc<Shared>,
    calls: Mutex<()>,
    worker: Mutex<Option<JoinHandle<()>>>,
    worker_id: ThreadId,
    stopped: AtomicBool,
}

impl ThreadedStorage {
    pub(crate) fn new(inner: Arc<dyn Storage>) -> Self {
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                request: None,
                reply: None,
                shutdown: false,
            }),
            work: Condvar::new(),
            answer: Condvar::new(),
            started: AtomicUsize::new(0),
            completed: AtomicUsize::new(0),
        });
        let worker_shared = Arc::clone(&shared);
        let handle = std::thread::Builder::new()
            .name("mahbot-storage-worker".to_owned())
            .spawn(move || worker_loop(inner, worker_shared))
            .expect("the storage worker thread starts");
        let worker_id = handle.thread().id();
        Self {
            shared,
            calls: Mutex::new(()),
            worker: Mutex::new(Some(handle)),
            worker_id,
            stopped: AtomicBool::new(false),
        }
    }

    fn call(&self, request: Request) -> Reply {
        let _serial = self.calls.lock().unwrap_or_else(PoisonError::into_inner);
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if state.shutdown || self.stopped.load(Ordering::SeqCst) {
            return error_reply(request.kind(), "the threaded storage worker has stopped");
        }
        self.shared.started.fetch_add(1, Ordering::SeqCst);
        state.request = Some(request);
        self.shared.work.notify_all();
        loop {
            if let Some(reply) = state.reply.take() {
                return reply;
            }
            state = self
                .shared
                .answer
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    #[must_use]
    pub(crate) fn started(&self) -> usize {
        self.shared.started.load(Ordering::SeqCst)
    }

    #[must_use]
    pub(crate) fn completed(&self) -> usize {
        self.shared.completed.load(Ordering::SeqCst)
    }

    #[must_use]
    pub(crate) fn worker_thread_id(&self) -> ThreadId {
        self.worker_id
    }

    #[must_use]
    pub(crate) fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    /// Signal the worker to finish, wait for it to exit and join it; idempotent.
    pub(crate) fn stop(&self) -> Result<(), String> {
        {
            let mut state = self
                .shared
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state.shutdown = true;
            self.shared.work.notify_all();
        }
        self.stopped.store(true, Ordering::SeqCst);
        let handle = self
            .worker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(handle) = handle {
            handle
                .join()
                .map_err(|_| "the threaded storage worker panicked".to_owned())?;
        }
        Ok(())
    }
}

impl Drop for ThreadedStorage {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

impl Storage for ThreadedStorage {
    fn read(&self, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
        match self.call(Request::Read(key.to_owned())) {
            Reply::Read(reply) => reply,
            _ => Err(StorageError::new("the worker answered a read wrongly")),
        }
    }

    fn write(&self, key: &str, value: &[u8]) -> Result<(), StorageError> {
        match self.call(Request::Write(key.to_owned(), value.to_vec())) {
            Reply::Write(reply) => reply,
            _ => Err(StorageError::new("the worker answered a write wrongly")),
        }
    }

    fn delete(&self, key: &str) -> Result<(), StorageError> {
        match self.call(Request::Delete(key.to_owned())) {
            Reply::Delete(reply) => reply,
            _ => Err(StorageError::new("the worker answered a delete wrongly")),
        }
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, StorageError> {
        match self.call(Request::List(prefix.to_owned())) {
            Reply::List(reply) => reply,
            _ => Err(StorageError::new("the worker answered a list wrongly")),
        }
    }

    fn findings(&self) -> Vec<StorageFinding> {
        match self.call(Request::Findings) {
            Reply::Findings(found) => found,
            _ => Vec::new(),
        }
    }

    fn exclusive(&self) -> Result<StorageGuard, StorageError> {
        match self.call(Request::Exclusive) {
            Reply::Exclusive(reply) => reply,
            _ => Err(StorageError::new(
                "the worker answered an exclusive request wrongly",
            )),
        }
    }
}
