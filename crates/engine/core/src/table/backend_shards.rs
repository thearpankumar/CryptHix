//! Shard files read from a [`Backend`].

use crypthix_types::backend::{Backend, BackendError, ByteRange, ReadMode};
use crypthix_types::id::ShardId;
use crypthix_types::store_key::StoreKey;

use crate::error::ReadError;
use crate::limits::MAX_SHARD_FILE_LEN;
use crate::table::ShardSource;

/// A [`ShardSource`] over a backend: one `get` of the whole file, in the given [`ReadMode`].
///
/// The backend is untrusted: it may return anything, so the file is hashed against its ID by the
/// reader before it is decoded (FS-63). It is asked for one byte more than the largest shard
/// file, so a longer file is seen as longer and fails that hash; an answer longer than what was
/// asked for breaks the backend's contract and is [`BackendError::InvalidResponse`]. A missing
/// file is [`ReadError::NotFound`], apart from every other failure.
#[derive(Clone, Copy)]
pub struct BackendShards<'backend> {
    backend: &'backend dyn Backend,
    mode: ReadMode,
}

impl<'backend> BackendShards<'backend> {
    /// Shards from `backend`, read in `mode`: [`ReadMode::Uncached`] for the read-back of FS-88.
    #[must_use]
    pub const fn new(backend: &'backend dyn Backend, mode: ReadMode) -> Self {
        Self { backend, mode }
    }
}

impl ShardSource for BackendShards<'_> {
    fn shard(&self, id: &ShardId) -> Result<Vec<u8>, ReadError> {
        let range = ByteRange::prefix(MAX_SHARD_FILE_LEN + 1);
        let bytes = self
            .backend
            .get(&StoreKey::Shard(*id), range, self.mode)
            .map_err(ReadError::from)?;
        range
            .check_response(&bytes)
            .map_err(|_: BackendError| ReadError::Backend(BackendError::InvalidResponse))?;
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use crypthix_testkit::{Fault, FaultBackend, MemoryBackend};
    use crypthix_types::backend::{PutMode, PutOutcome};

    use super::*;

    fn id(n: u8) -> ShardId {
        ShardId::try_from_bytes([n; 32]).expect("non-zero")
    }

    #[test]
    fn a_stored_file_is_read_whole_and_a_missing_one_is_not_found() {
        let backend = MemoryBackend::new();
        let created = backend
            .put(&StoreKey::Shard(id(1)), b"shard bytes", PutMode::IfAbsent)
            .expect("puts");
        assert_eq!(created, PutOutcome::Created);
        let shards = BackendShards::new(&backend, ReadMode::Cached);
        assert_eq!(shards.shard(&id(1)), Ok(b"shard bytes".to_vec()));
        assert_eq!(shards.shard(&id(2)), Err(ReadError::NotFound));
    }

    #[test]
    fn other_failures_are_not_a_missing_file() {
        let backend = FaultBackend::new(
            MemoryBackend::new(),
            Fault::ErrorAt(0, BackendError::Unavailable),
        );
        let shards = BackendShards::new(&backend, ReadMode::Cached);
        assert_eq!(
            shards.shard(&id(1)),
            Err(ReadError::Backend(BackendError::Unavailable))
        );
    }

    #[test]
    fn the_mode_is_the_one_asked_for() {
        let backend = MemoryBackend::new();
        let created = backend
            .put(&StoreKey::Shard(id(1)), &[7; 600], PutMode::IfAbsent)
            .expect("puts");
        assert_eq!(created, PutOutcome::Created);
        let faulty = FaultBackend::new(backend, Fault::CorruptUncachedReadAt(0));
        let uncached = BackendShards::new(&faulty, ReadMode::Uncached);
        let read = uncached.shard(&id(1)).expect("reads");
        assert_ne!(read, vec![7; 600], "the uncached read got the fault");
        assert!(faulty.applied());
        let cached = BackendShards::new(&faulty, ReadMode::Cached);
        assert_eq!(cached.shard(&id(1)), Ok(vec![7; 600]));
    }
}
