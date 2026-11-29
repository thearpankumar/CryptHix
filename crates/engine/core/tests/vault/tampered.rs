//! A backend that lies on one read, to show what the writer and reader do with each lie: the
//! lies of `crypthix_testkit::FaultBackend` (`Fault::ReadLieAt`), plus a store that answers every
//! shard put `AlreadyExists`.

use std::ops::ControlFlow;

use crypthix_testkit::{Fault, FaultBackend, MemoryBackend, ReadLie};
use crypthix_types::backend::{
    Backend, BackendError, ByteRange, Capabilities, DeleteOutcome, ListEntry, ObjectMeta, PutMode,
    PutOutcome, ReadMode,
};
use crypthix_types::store_key::{StoreKey, StorePrefix};

/// What the one read gets wrong: flipped (corrupted), short, empty, missing, failed, stale (the
/// bytes of another shard) or the answer of the read before (a reordered answer).
pub(crate) use crypthix_testkit::ReadLie as Lie;

pub(crate) const ALL_LIES: [Lie; 7] = [
    ReadLie::Flip,
    ReadLie::Short,
    ReadLie::Empty,
    ReadLie::Missing,
    ReadLie::Fail,
    ReadLie::Stale,
    ReadLie::Replay,
];

pub(crate) struct Tampered {
    backend: FaultBackend<MemoryBackend>,
    /// Answers every put of a shard with `AlreadyExists`; `true` stores the file as well (a
    /// retried put whose first attempt landed), `false` does not (a backend that lies).
    exists: Option<bool>,
}

impl Tampered {
    /// Lies on read number `at` (the first read is 0) with `lie`; `None` never lies.
    pub(crate) fn new(inner: MemoryBackend, at: Option<(u64, Lie)>) -> Self {
        let fault = at.map_or(Fault::None, |(n, lie)| Fault::ReadLieAt(n, lie));
        Self {
            backend: FaultBackend::new(inner, fault),
            exists: None,
        }
    }

    pub(crate) fn answering_already_exists(mut self, stored: bool) -> Self {
        self.exists = Some(stored);
        self
    }

    /// The store behind the lies.
    pub(crate) fn inner(&self) -> &MemoryBackend {
        self.backend.inner()
    }

    pub(crate) fn gets(&self) -> u64 {
        self.backend.reads()
    }

    pub(crate) fn applied(&self) -> bool {
        self.backend.applied()
    }
}

impl Backend for Tampered {
    fn capabilities(&self) -> Capabilities {
        self.backend.capabilities()
    }

    fn get(
        &self,
        key: &StoreKey,
        range: ByteRange,
        read: ReadMode,
    ) -> Result<Vec<u8>, BackendError> {
        self.backend.get(key, range, read)
    }

    fn stat(&self, key: &StoreKey) -> Result<Option<ObjectMeta>, BackendError> {
        self.backend.stat(key)
    }

    fn put(&self, key: &StoreKey, bytes: &[u8], mode: PutMode) -> Result<PutOutcome, BackendError> {
        match (self.exists, key) {
            (Some(stored), StoreKey::Shard(_)) => {
                if stored {
                    let _stored = self.backend.put(key, bytes, mode)?;
                }
                Ok(PutOutcome::AlreadyExists)
            }
            _ => self.backend.put(key, bytes, mode),
        }
    }

    fn list(
        &self,
        prefix: StorePrefix,
        visit: &mut dyn FnMut(ListEntry) -> ControlFlow<()>,
    ) -> Result<(), BackendError> {
        self.backend.list(prefix, visit)
    }

    fn delete(&self, key: &StoreKey) -> Result<DeleteOutcome, BackendError> {
        self.backend.delete(key)
    }
}

/// What a [`ModeLiar`] gets wrong, for shards that were not in the store when it was made.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ModeLie {
    /// Every `Cached` read is flipped; `Uncached` reads are right.
    CachedReads,
    /// For the first shard the commit puts only, the first `Uncached` read is right and every
    /// later one is flipped (a store that gave the pack back once while it was written and then
    /// lost or damaged it): the data pack of a commit with a file, else the meta pack that
    /// holds the new nodes of the index. `Cached` reads, and the location tree and pack table,
    /// which every reader loads, stay right.
    FirstShardAfterFirst,
}

/// A store that is honest about the mode a read asks for only in one direction, so the mode that
/// each read-back asks for is told apart (M-45, FS-88): a check that reads in the wrong mode
/// sees right bytes where the real one sees wrong bytes, or the reverse.
pub(crate) struct ModeLiar {
    inner: MemoryBackend,
    old: std::collections::BTreeSet<StoreKey>,
    lie: ModeLie,
    uncached: std::sync::Mutex<std::collections::BTreeMap<StoreKey, u32>>,
    first_put: std::sync::Mutex<Option<StoreKey>>,
}

impl ModeLiar {
    pub(crate) fn new(inner: MemoryBackend, lie: ModeLie) -> Self {
        let old = inner.files().keys().copied().collect();
        Self {
            inner,
            old,
            lie,
            uncached: std::sync::Mutex::default(),
            first_put: std::sync::Mutex::default(),
        }
    }

    pub(crate) fn inner(&self) -> &MemoryBackend {
        &self.inner
    }

    /// How many uncached reads the first shard that was put has had.
    pub(crate) fn uncached_reads_of_first_put(&self) -> u32 {
        let first = *self.first_put.lock().expect("not poisoned");
        let seen = self.uncached.lock().expect("not poisoned");
        first.and_then(|key| seen.get(&key).copied()).unwrap_or(0)
    }
}

impl Backend for ModeLiar {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    fn get(
        &self,
        key: &StoreKey,
        range: ByteRange,
        read: ReadMode,
    ) -> Result<Vec<u8>, BackendError> {
        let mut bytes = self.inner.get(key, range, read)?;
        if !matches!(key, StoreKey::Shard(_)) || self.old.contains(key) || bytes.is_empty() {
            return Ok(bytes);
        }
        let wrong = match (self.lie, read) {
            (ModeLie::CachedReads, ReadMode::Cached) => true,
            (ModeLie::FirstShardAfterFirst, ReadMode::Uncached)
                if *self.first_put.lock().expect("not poisoned") == Some(*key) =>
            {
                let mut seen = self.uncached.lock().expect("not poisoned");
                let count = seen.entry(*key).or_insert(0);
                *count += 1;
                *count > 1
            }
            _ => false,
        };
        if wrong {
            let middle = bytes.len() / 2;
            bytes[middle] ^= 1;
        }
        Ok(bytes)
    }

    fn stat(&self, key: &StoreKey) -> Result<Option<ObjectMeta>, BackendError> {
        self.inner.stat(key)
    }

    fn put(&self, key: &StoreKey, bytes: &[u8], mode: PutMode) -> Result<PutOutcome, BackendError> {
        if matches!(key, StoreKey::Shard(_)) {
            let mut first = self.first_put.lock().expect("not poisoned");
            first.get_or_insert(*key);
        }
        self.inner.put(key, bytes, mode)
    }

    fn list(
        &self,
        prefix: StorePrefix,
        visit: &mut dyn FnMut(ListEntry) -> ControlFlow<()>,
    ) -> Result<(), BackendError> {
        self.inner.list(prefix, visit)
    }

    fn delete(&self, key: &StoreKey) -> Result<DeleteOutcome, BackendError> {
        self.inner.delete(key)
    }
}
