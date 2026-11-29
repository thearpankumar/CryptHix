//! A backend wrapper that injects faults.

use std::ops::ControlFlow;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};

use crypthix_types::backend::{Backend, BackendError, ByteRange, Capabilities, DeleteOutcome};
use crypthix_types::backend::{ListEntry, ObjectMeta, PutMode, PutOutcome, ReadMode};
use crypthix_types::store_key::{StoreKey, StorePrefix};

use crate::fault::{Fault, ReadLie};
use crate::op::{Op, OpKind};

/// Wraps a backend, records every operation and injects one [`Fault`].
///
/// # Examples
///
/// ```
/// use crypthix_testkit::{Fault, FaultBackend, MemoryBackend};
/// use crypthix_types::backend::{Backend, BackendError, PutMode, PutOutcome};
/// use crypthix_types::id::RootSeq;
/// use crypthix_types::store_key::StoreKey;
///
/// let backend = FaultBackend::new(MemoryBackend::new(), Fault::CrashAfter(1));
/// let first = StoreKey::Root(RootSeq::FIRST);
/// let second = StoreKey::Root(RootSeq::FIRST.checked_next().expect("not the maximum"));
/// assert_eq!(backend.put(&first, b"a", PutMode::IfAbsent), Ok(PutOutcome::Created));
/// assert_eq!(backend.put(&second, b"b", PutMode::IfAbsent), Err(BackendError::Unavailable));
/// assert!(backend.crashed());
/// assert_eq!(backend.into_inner().files().len(), 1);
/// ```
#[derive(Debug)]
pub struct FaultBackend<B> {
    inner: B,
    fault: Fault,
    log: Mutex<Vec<Op>>,
    /// Whether the fault changed the outcome of an operation.
    applied: AtomicBool,
    reads: Mutex<Reads>,
}

/// What [`Fault::ReadLieAt`] needs to know about the reads so far.
#[derive(Debug, Default)]
struct Reads {
    /// Calls of `get` so far.
    count: u64,
    /// The previous read's honest answer.
    last: Option<Vec<u8>>,
}

/// What to do with the operation that is about to run.
enum Step {
    Run,
    Fail(BackendError),
    LoseReply,
    Corrupt,
}

impl<B: Backend> FaultBackend<B> {
    /// Wraps `inner`, injecting `fault`.
    #[must_use]
    pub fn new(inner: B, fault: Fault) -> Self {
        Self {
            inner,
            fault,
            log: Mutex::new(Vec::new()),
            applied: AtomicBool::new(false),
            reads: Mutex::new(Reads::default()),
        }
    }

    /// Every operation called so far, including those that failed.
    #[must_use]
    pub fn log(&self) -> Vec<Op> {
        self.lock().clone()
    }

    /// The number of operations called so far.
    #[must_use]
    pub fn ops(&self) -> u64 {
        u64::try_from(self.lock().len()).unwrap_or(u64::MAX)
    }

    /// Whether the fault took effect: an operation failed, lost its reply or returned flipped
    /// bytes. A test that expects a fault should assert this, so a fault placed on the wrong
    /// operation (say, a corruption on a write) cannot pass unnoticed.
    #[must_use]
    pub fn applied(&self) -> bool {
        self.applied.load(Ordering::Relaxed)
    }

    /// Whether a [`Fault::CrashAfter`] has been reached.
    #[must_use]
    pub fn crashed(&self) -> bool {
        matches!(self.fault, Fault::CrashAfter(n) if self.ops() > n)
    }

    /// The wrapped backend, to look at what it holds while the wrapper is still in use.
    #[must_use]
    pub const fn inner(&self) -> &B {
        &self.inner
    }

    /// The number of times `get` was called.
    #[must_use]
    pub fn reads(&self) -> u64 {
        self.read_state().count
    }

    /// The wrapped backend, holding exactly the writes that completed.
    #[must_use]
    pub fn into_inner(self) -> B {
        self.inner
    }

    fn read_state(&self) -> MutexGuard<'_, Reads> {
        self.reads
            .lock()
            .expect("a test thread panicked while holding the read state")
    }

    fn lock(&self) -> MutexGuard<'_, Vec<Op>> {
        self.log
            .lock()
            .expect("a test thread panicked while holding the log")
    }

    /// Records the operation and decides its fate.
    fn begin(&self, kind: OpKind, key: Option<&StoreKey>, len: Option<u64>) -> Step {
        let mut log = self.lock();
        let index = u64::try_from(log.len()).unwrap_or(u64::MAX);
        log.push(Op {
            kind,
            key: key.copied(),
            len,
        });
        match self.fault {
            Fault::CrashAfter(n) if index >= n => Step::Fail(BackendError::Unavailable),
            Fault::ErrorAt(n, error) if index == n => Step::Fail(error),
            Fault::LostReplyAt(n) if index == n => Step::LoseReply,
            Fault::CorruptUncachedReadAt(n) if index == n => Step::Corrupt,
            _ => Step::Run,
        }
    }

    /// Runs one operation under the fault plan.
    fn run<T>(
        &self,
        kind: OpKind,
        key: Option<&StoreKey>,
        len: Option<u64>,
        op: impl FnOnce() -> Result<T, BackendError>,
    ) -> Result<T, BackendError> {
        match self.begin(kind, key, len) {
            // Corruption applies to uncached reads only; see `get`.
            Step::Run | Step::Corrupt => op(),
            Step::Fail(error) => self.fail(error),
            Step::LoseReply => {
                let _ = op()?;
                self.fail(BackendError::Unavailable)
            }
        }
    }

    /// Counts a read and, if it is the one a [`Fault::ReadLieAt`] names, tells its lie.
    fn lie(
        &self,
        key: &StoreKey,
        honest: Result<Vec<u8>, BackendError>,
    ) -> Result<Vec<u8>, BackendError> {
        let mut reads = self.read_state();
        let index = reads.count;
        reads.count += 1;
        let previous = reads.last.take();
        reads.last = honest.as_ref().ok().cloned();
        drop(reads);
        let Fault::ReadLieAt(at, lie) = self.fault else {
            return honest;
        };
        if index != at {
            return honest;
        }
        let mut bytes = honest?;
        self.applied.store(true, Ordering::Relaxed);
        match lie {
            ReadLie::Flip => {
                let middle = bytes.len() / 2;
                if let Some(byte) = bytes.get_mut(middle) {
                    *byte ^= 1;
                }
                Ok(bytes)
            }
            ReadLie::Short => {
                bytes.truncate(bytes.len() / 2);
                Ok(bytes)
            }
            ReadLie::Empty => Ok(Vec::new()),
            ReadLie::Missing => Err(BackendError::NotFound),
            ReadLie::Fail => Err(BackendError::Unavailable),
            ReadLie::Stale => Ok(self
                .other_shard(key, &bytes)
                .unwrap_or_else(|| bytes.iter().map(|b| !b).collect())),
            ReadLie::Replay => Ok(previous
                .filter(|old| *old != bytes)
                .unwrap_or_else(|| bytes.iter().map(|b| !b).collect())),
        }
    }

    /// The bytes of a stored shard other than `key` and different from `not`, if there is one.
    fn other_shard(&self, key: &StoreKey, not: &[u8]) -> Option<Vec<u8>> {
        let mut others = Vec::new();
        self.inner
            .list(StorePrefix::Shards, &mut |entry| {
                if let ListEntry::File { key: other, .. } = entry
                    && other != *key
                {
                    others.push(other);
                }
                ControlFlow::Continue(())
            })
            .ok()?;
        others.into_iter().find_map(|other| {
            let range = ByteRange::prefix(other.max_file_len());
            let bytes = self.inner.get(&other, range, ReadMode::Uncached).ok()?;
            (bytes != not).then_some(bytes)
        })
    }

    fn fail<T>(&self, error: BackendError) -> Result<T, BackendError> {
        self.applied.store(true, Ordering::Relaxed);
        Err(error)
    }
}

impl<B: Backend> Backend for FaultBackend<B> {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    fn get(
        &self,
        key: &StoreKey,
        range: ByteRange,
        read: ReadMode,
    ) -> Result<Vec<u8>, BackendError> {
        match self.begin(OpKind::Get, Some(key), None) {
            Step::Run => self.lie(key, self.inner.get(key, range, read)),
            Step::Fail(error) => self.fail(error),
            Step::LoseReply => {
                let _ = self.inner.get(key, range, read)?;
                self.fail(BackendError::Unavailable)
            }
            Step::Corrupt => {
                let mut bytes = self.inner.get(key, range, read)?;
                if read == ReadMode::Uncached
                    && let Some(first) = bytes.first_mut()
                {
                    *first ^= 1;
                    self.applied.store(true, Ordering::Relaxed);
                }
                Ok(bytes)
            }
        }
    }

    fn stat(&self, key: &StoreKey) -> Result<Option<ObjectMeta>, BackendError> {
        self.run(OpKind::Stat, Some(key), None, || self.inner.stat(key))
    }

    fn put(&self, key: &StoreKey, bytes: &[u8], mode: PutMode) -> Result<PutOutcome, BackendError> {
        let len = u64::try_from(bytes.len()).ok();
        self.run(OpKind::Put, Some(key), len, || {
            self.inner.put(key, bytes, mode)
        })
    }

    fn list(
        &self,
        prefix: StorePrefix,
        visit: &mut dyn FnMut(ListEntry) -> ControlFlow<()>,
    ) -> Result<(), BackendError> {
        self.run(OpKind::List(prefix), None, None, || {
            self.inner.list(prefix, visit)
        })
    }

    fn delete(&self, key: &StoreKey) -> Result<DeleteOutcome, BackendError> {
        self.run(OpKind::Delete, Some(key), None, || self.inner.delete(key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fault::ReadLie;
    use crate::memory_backend::MemoryBackend;
    use crypthix_types::id::RootSeq;

    fn root(n: u64) -> StoreKey {
        let mut seq = RootSeq::FIRST;
        for _ in 1..n {
            seq = seq.checked_next().expect("small");
        }
        StoreKey::Root(seq)
    }

    fn whole(key: &StoreKey) -> ByteRange {
        ByteRange::prefix(key.max_file_len())
    }

    #[test]
    fn crash_after_zero_runs_nothing() {
        let backend = FaultBackend::new(MemoryBackend::new(), Fault::CrashAfter(0));
        assert_eq!(
            backend.put(&root(1), b"a", PutMode::IfAbsent),
            Err(BackendError::Unavailable)
        );
        assert!(backend.crashed(), "the first operation is past the crash");
        assert!(
            backend.into_inner().files().is_empty(),
            "nothing ran before the crash"
        );
    }

    #[test]
    fn error_at_fails_once_without_effect() {
        let fault = Fault::ErrorAt(0, BackendError::RateLimited);
        let backend = FaultBackend::new(MemoryBackend::new(), fault);
        assert_eq!(
            backend.put(&root(1), b"a", PutMode::IfAbsent),
            Err(BackendError::RateLimited)
        );
        assert_eq!(backend.stat(&root(1)), Ok(None));
        assert_eq!(
            backend.put(&root(1), b"a", PutMode::IfAbsent),
            Ok(PutOutcome::Created)
        );
        assert!(!backend.crashed(), "an injected error is not a crash");
        assert!(backend.applied(), "the error was injected");
        assert_eq!(backend.ops(), 3);
    }

    #[test]
    fn lost_reply_keeps_the_write() {
        let backend = FaultBackend::new(MemoryBackend::new(), Fault::LostReplyAt(0));
        assert_eq!(
            backend.put(&root(1), b"a", PutMode::IfAbsent),
            Err(BackendError::Unavailable)
        );
        assert_eq!(
            backend.put(&root(1), b"a", PutMode::IfAbsent),
            Ok(PutOutcome::AlreadyExists)
        );
    }

    #[test]
    fn corruption_hits_uncached_reads_only() {
        let inner = MemoryBackend::new();
        assert_eq!(
            inner.put(&root(1), b"abc", PutMode::IfAbsent),
            Ok(PutOutcome::Created)
        );
        let backend = FaultBackend::new(inner.clone(), Fault::CorruptUncachedReadAt(0));
        assert_eq!(
            backend.get(&root(1), whole(&root(1)), ReadMode::Uncached),
            Ok(b"`bc".to_vec())
        );
        let backend = FaultBackend::new(inner, Fault::CorruptUncachedReadAt(0));
        assert_eq!(
            backend.get(&root(1), whole(&root(1)), ReadMode::Cached),
            Ok(b"abc".to_vec())
        );
        assert!(!backend.applied(), "a cached read is left alone");
    }

    #[test]
    fn a_read_lie_hits_only_the_read_it_names() {
        let inner = MemoryBackend::new();
        for n in 1..=2 {
            assert_eq!(
                inner.put(
                    &root(n),
                    &[u8::try_from(n).expect("small"); 4],
                    PutMode::IfAbsent
                ),
                Ok(PutOutcome::Created)
            );
        }
        let get = |backend: &FaultBackend<MemoryBackend>, n: u64| {
            backend.get(&root(n), whole(&root(n)), ReadMode::Uncached)
        };
        let lie = |lie| FaultBackend::new(inner.clone(), Fault::ReadLieAt(1, lie));
        // Writes do not count: only reads.
        let backend = lie(ReadLie::Flip);
        assert_eq!(get(&backend, 1), Ok(vec![1; 4]));
        assert_eq!(
            backend.put(&root(3), b"x", PutMode::IfAbsent),
            Ok(PutOutcome::Created)
        );
        assert_eq!(get(&backend, 2), Ok(vec![2, 2, 3, 2]));
        assert_eq!(get(&backend, 2), Ok(vec![2; 4]), "once");
        assert!(backend.applied());
        assert_eq!(backend.reads(), 3);
        let at = |lie| {
            let backend = FaultBackend::new(inner.clone(), Fault::ReadLieAt(1, lie));
            let _first = get(&backend, 1);
            get(&backend, 2)
        };
        assert_eq!(at(ReadLie::Short), Ok(vec![2; 2]));
        assert_eq!(at(ReadLie::Empty), Ok(Vec::new()));
        assert_eq!(at(ReadLie::Missing), Err(BackendError::NotFound));
        assert_eq!(at(ReadLie::Fail), Err(BackendError::Unavailable));
        assert_eq!(at(ReadLie::Replay), Ok(vec![1; 4]), "the answer before");
        // A stale answer is another stored shard; with none, the bytes are inverted.
        assert_eq!(at(ReadLie::Stale), Ok(vec![!2; 4]));
    }

    #[test]
    fn records_every_operation() {
        let backend = FaultBackend::new(MemoryBackend::new(), Fault::None);
        let _ = backend.capabilities();
        let _ = backend.stat(&root(1));
        let _ = backend.list(StorePrefix::Roots, &mut |_| ControlFlow::Continue(()));
        let _ = backend.delete(&root(2));
        assert_eq!(
            backend.log(),
            [
                Op {
                    kind: OpKind::Stat,
                    key: Some(root(1)),
                    len: None
                },
                Op {
                    kind: OpKind::List(StorePrefix::Roots),
                    key: None,
                    len: None
                },
                Op {
                    kind: OpKind::Delete,
                    key: Some(root(2)),
                    len: None
                },
            ]
        );
    }
}
