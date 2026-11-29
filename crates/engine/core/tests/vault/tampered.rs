//! A backend that lies on one read, to show what the writer and reader do with each lie.

use std::ops::ControlFlow;
use std::sync::Mutex;

use crypthix_testkit::MemoryBackend;
use crypthix_types::backend::{
    Backend, BackendError, ByteRange, Capabilities, DeleteOutcome, ListEntry, ObjectMeta, PutMode,
    PutOutcome, ReadMode,
};
use crypthix_types::store_key::{StoreKey, StorePrefix};

/// What the one read gets wrong.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Lie {
    /// One bit of the middle of the file is flipped.
    Flip,
    /// Only the first half arrives.
    Short,
    /// Nothing arrives.
    Empty,
    /// The file is reported missing.
    Missing,
    /// The read fails.
    Fail,
    /// The bytes of another stored shard are served.
    Stale,
    /// The previous read's answer is served again.
    Replay,
}

pub(crate) const ALL_LIES: [Lie; 7] = [
    Lie::Flip,
    Lie::Short,
    Lie::Empty,
    Lie::Missing,
    Lie::Fail,
    Lie::Stale,
    Lie::Replay,
];

struct Counters {
    gets: u64,
    last: Option<Vec<u8>>,
    applied: bool,
}

pub(crate) struct Tampered {
    pub(crate) inner: MemoryBackend,
    at: Option<(u64, Lie)>,
    /// Answers every put of a shard with `AlreadyExists`; `true` stores the file as well (a
    /// retried put whose first attempt landed), `false` does not (a backend that lies).
    exists: Option<bool>,
    state: Mutex<Counters>,
}

impl Tampered {
    /// Lies on read number `at` (the first read is 0) with `lie`; `None` never lies.
    pub(crate) fn new(inner: MemoryBackend, at: Option<(u64, Lie)>) -> Self {
        Self {
            inner,
            at,
            exists: None,
            state: Mutex::new(Counters {
                gets: 0,
                last: None,
                applied: false,
            }),
        }
    }

    pub(crate) fn answering_already_exists(mut self, stored: bool) -> Self {
        self.exists = Some(stored);
        self
    }

    pub(crate) fn gets(&self) -> u64 {
        self.state.lock().expect("not poisoned").gets
    }

    pub(crate) fn applied(&self) -> bool {
        self.state.lock().expect("not poisoned").applied
    }
}

impl Backend for Tampered {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    fn get(
        &self,
        key: &StoreKey,
        range: ByteRange,
        read: ReadMode,
    ) -> Result<Vec<u8>, BackendError> {
        let honest = self.inner.get(key, range, read);
        let mut state = self.state.lock().expect("not poisoned");
        let index = state.gets;
        state.gets += 1;
        let previous = state.last.take();
        state.last = honest.as_ref().ok().cloned();
        let Some((at, lie)) = self.at else {
            return honest;
        };
        if index != at {
            return honest;
        }
        state.applied = true;
        let mut bytes = honest?;
        match lie {
            Lie::Flip => {
                let middle = bytes.len() / 2;
                if let Some(byte) = bytes.get_mut(middle) {
                    *byte ^= 0x01;
                }
                Ok(bytes)
            }
            Lie::Short => {
                bytes.truncate(bytes.len() / 2);
                Ok(bytes)
            }
            Lie::Empty => Ok(Vec::new()),
            Lie::Missing => Err(BackendError::NotFound),
            Lie::Fail => Err(BackendError::Unavailable),
            Lie::Stale => {
                let other = self
                    .inner
                    .files()
                    .into_iter()
                    .find(|(other, file)| {
                        other != key && **file != bytes && matches!(other, StoreKey::Shard(_))
                    })
                    .map(|(_, file)| file);
                Ok(other.unwrap_or_else(|| bytes.iter().map(|b| b ^ 0xff).collect()))
            }
            Lie::Replay => Ok(previous
                .filter(|old| *old != bytes)
                .unwrap_or_else(|| bytes.iter().map(|b| b ^ 0xff).collect())),
        }
    }

    fn stat(&self, key: &StoreKey) -> Result<Option<ObjectMeta>, BackendError> {
        self.inner.stat(key)
    }

    fn put(&self, key: &StoreKey, bytes: &[u8], mode: PutMode) -> Result<PutOutcome, BackendError> {
        match (self.exists, key) {
            (Some(stored), StoreKey::Shard(_)) => {
                if stored {
                    let _stored = self.inner.put(key, bytes, mode)?;
                }
                Ok(PutOutcome::AlreadyExists)
            }
            _ => self.inner.put(key, bytes, mode),
        }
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
