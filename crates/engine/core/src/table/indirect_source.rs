//! Sealed nodes and blobs found through the location tree and the pack table (FS-58).

use crypthix_types::format_error::FormatError;

use crate::blob::MetaKind;
use crate::error::ReadError;
use crate::pack::LocKey;
use crate::table::{BlobRef, LocatedRef, LocationEntry, PackReader, PackTable, ShardSource};
use crate::tree::{NodeSource, TreeReader};

/// A [`NodeSource`] for the key table and the path index, whose nodes are reached by a plain
/// [`BlobRef`]: the blob's `loc_key` goes through the location tree to a pack ID, the pack ID
/// through the pack table to a record, and the record opens the pack, whose header gives the
/// offset (FS-58). [`read`](Self::read) does the same for any `loc_key`, so a data blob or a
/// manifest is found the same way.
///
/// Cost: with a plain [`PackReader`] nothing is kept, so one node read opens one pack (up to
/// 16 MiB fetched and hashed) for the location tree's nodes on the way to its pack ID, plus the
/// node's own pack: a lookup in a key table of depth `d` over a location tree of depth `l` opens
/// about `d × (l + 1)` packs, bounded by the depth limit of 16 for each tree (T-39). A reader
/// made with [`PackReader::with_cache`] keeps each verified pack within a byte bound, so each
/// pack is fetched once while it stays in the cache (F-014).
pub struct IndirectSource<'tree, 'keys, S, L> {
    packs: PackReader<'keys, S>,
    kind: MetaKind,
    locations: &'tree mut TreeReader<'keys, LocationEntry, LocatedRef, L>,
    table: &'tree PackTable,
}

impl<'tree, 'keys, S: ShardSource, L: NodeSource<LocatedRef>> IndirectSource<'tree, 'keys, S, L> {
    /// A source for the nodes of the tree of `kind`.
    pub const fn new(
        packs: PackReader<'keys, S>,
        kind: MetaKind,
        locations: &'tree mut TreeReader<'keys, LocationEntry, LocatedRef, L>,
        table: &'tree PackTable,
    ) -> Self {
        Self {
            packs,
            kind,
            locations,
            table,
        }
    }

    /// The sealed blob `loc_key`: its pack from the location tree, the pack's record from the
    /// pack table, the blob from the pack.
    ///
    /// # Errors
    ///
    /// `MissingKey` if the location tree has no such blob or the pack table no such pack,
    /// `Binding` if the pack's header does not list the blob, and the errors of the tree
    /// reader and of [`PackReader::blob`].
    pub fn read(&mut self, loc_key: &LocKey) -> Result<Vec<u8>, ReadError> {
        let pack_id = self.locations.pack_of(loc_key)?;
        let record = self.table.record(&pack_id).ok_or(FormatError::MissingKey)?;
        self.packs.blob(record, loc_key, None)
    }

    /// Like [`read`](Self::read) for a blob whose sealed length a signed list gives: a pack
    /// entry of another length is `Binding` before the blob is copied out of the pack (F-013).
    ///
    /// # Errors
    ///
    /// Those of [`read`](Self::read).
    pub fn read_of_len(&mut self, loc_key: &LocKey, len: u64) -> Result<Vec<u8>, ReadError> {
        let pack_id = self.locations.pack_of(loc_key)?;
        let record = self.table.record(&pack_id).ok_or(FormatError::MissingKey)?;
        self.packs.blob_of_len(record, loc_key, len)
    }
}

impl<S: ShardSource, L: NodeSource<LocatedRef>> NodeSource<BlobRef>
    for IndirectSource<'_, '_, S, L>
{
    fn sealed(&mut self, reference: &BlobRef) -> Result<Vec<u8>, ReadError> {
        let loc_key = LocKey::meta(self.kind.code(), &reference.blob_id)?;
        self.read(&loc_key)
    }

    fn validate(&mut self, reference: &BlobRef) -> Result<(), ReadError> {
        // The location tree must name a pack for the blob and the table must list it: the same
        // lookups `sealed` makes, without opening the pack.
        let loc_key = LocKey::meta(self.kind.code(), &reference.blob_id)?;
        let pack_id = self.locations.pack_of(&loc_key)?;
        self.table.record(&pack_id).ok_or(FormatError::MissingKey)?;
        Ok(())
    }
}

impl<S: ShardSource, L: NodeSource<LocatedRef>> NodeSource<BlobRef>
    for &mut IndirectSource<'_, '_, S, L>
{
    fn sealed(&mut self, reference: &BlobRef) -> Result<Vec<u8>, ReadError> {
        (**self).sealed(reference)
    }

    fn validate(&mut self, reference: &BlobRef) -> Result<(), ReadError> {
        (**self).validate(reference)
    }
}
