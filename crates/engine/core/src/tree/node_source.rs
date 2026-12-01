//! Where a reader gets sealed nodes.

use crate::error::ReadError;

/// A source of the sealed bytes of the node a reference names.
///
/// The reader does not trust it: it checks `blob_hash` before it decrypts. The pack-level
/// checks of FS-58 (the pack header against the pack record and the reference) belong to the
/// source that opens packs ([`LocatedSource`](crate::table::LocatedSource),
/// [`IndirectSource`](crate::table::IndirectSource)); tests and the vector runners use a plain
/// closure.
pub trait NodeSource<R> {
    /// The sealed blob.
    ///
    /// # Errors
    ///
    /// [`ReadError::NotFound`] if the source does not hold it, or any error of a failed
    /// pack-level check.
    fn sealed(&mut self, reference: &R) -> Result<Vec<u8>, ReadError>;

    /// The checks of [`sealed`](Self::sealed) that do not depend on the blob's bytes, for a node
    /// answered from a cache of verified nodes: that this reader can find the blob where the
    /// reference says and that the record it carries is the table's. The default checks nothing
    /// (a plain closure has nothing to check).
    ///
    /// # Errors
    ///
    /// The error `sealed` would give for the same fault.
    fn validate(&mut self, reference: &R) -> Result<(), ReadError> {
        let _ = reference;
        Ok(())
    }
}

impl<R, F> NodeSource<R> for F
where
    F: FnMut(&R) -> Result<Vec<u8>, ReadError>,
{
    fn sealed(&mut self, reference: &R) -> Result<Vec<u8>, ReadError> {
        self(reference)
    }
}
