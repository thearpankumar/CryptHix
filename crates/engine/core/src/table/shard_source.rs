//! Where a reader gets shard files.

use crypthix_types::id::ShardId;

use crate::error::ReadError;

/// A source of shard files by ID: a backend, a cache or, in tests, a map.
///
/// The reader does not trust it: the file is hashed against its ID before anything in it is
/// decoded (FS-63, T-47).
pub trait ShardSource {
    /// The whole shard file.
    ///
    /// # Errors
    ///
    /// [`ReadError::NotFound`] if the source does not hold it.
    fn shard(&self, id: &ShardId) -> Result<Vec<u8>, ReadError>;
}

/// A shard source that borrows another, so a reader can be made over a source held elsewhere.
///
/// The source is behind `dyn`, so a reader made over a borrowed one is of one type however many
/// are made over it: a lookup in the pack table makes a reader that may look up in the table
/// again, which a generic wrapper would nest without end.
pub(crate) struct ByRef<'source>(pub(crate) &'source dyn ShardSource);

impl ShardSource for ByRef<'_> {
    fn shard(&self, id: &ShardId) -> Result<Vec<u8>, ReadError> {
        self.0.shard(id)
    }
}

impl<F> ShardSource for F
where
    F: Fn(&ShardId) -> Result<Vec<u8>, ReadError>,
{
    fn shard(&self, id: &ShardId) -> Result<Vec<u8>, ReadError> {
        self(id)
    }
}
