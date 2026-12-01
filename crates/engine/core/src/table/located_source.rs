//! Sealed nodes found through the pack record a located ref carries (FS-58).

use crate::blob::MetaKind;
use crate::error::ReadError;
use crate::pack::LocKey;
use crate::table::{LocatedRef, PackReader, PackTable, ShardSource};
use crate::tree::NodeSource;

/// A [`NodeSource`] for the location tree and the pack table, whose nodes are reached by a
/// [`LocatedRef`] that names its own pack record, offset and length.
///
/// It opens the pack the record names and returns the blob the header lists at that place
/// ([`PackReader::blob`]); the tree reader then checks the blob's hash. With a [`PackTable`]
/// (to read the location tree) it also requires the inline record to equal the table's record
/// of that pack (`Binding`, `MissingKey` for a pack the table does not list). The reference it
/// is given is always the full, resolved form: a child in the short form of FS-58 was resolved
/// against its node's reference by the tree reader, which never passes the short form on.
pub struct LocatedSource<'keys, 'table, S> {
    packs: PackReader<'keys, S>,
    kind: MetaKind,
    table: Option<&'table PackTable>,
}

impl<'keys, 'table, S: ShardSource> LocatedSource<'keys, 'table, S> {
    /// A source for the nodes of one tree of `kind`: [`MetaKind::Location`] or
    /// [`MetaKind::PackTable`].
    pub const fn new(
        packs: PackReader<'keys, S>,
        kind: MetaKind,
        table: Option<&'table PackTable>,
    ) -> Self {
        Self { packs, kind, table }
    }
}

impl<S: ShardSource> NodeSource<LocatedRef> for LocatedSource<'_, '_, S> {
    fn validate(&mut self, reference: &LocatedRef) -> Result<(), ReadError> {
        if let Some(table) = self.table {
            table.check_inline(&reference.record)?;
        }
        Ok(())
    }

    fn sealed(&mut self, reference: &LocatedRef) -> Result<Vec<u8>, ReadError> {
        if let Some(table) = self.table {
            table.check_inline(&reference.record)?;
        }
        let loc_key = LocKey::meta(self.kind.code(), &reference.reference.blob_id)?;
        self.packs.blob(
            &reference.record,
            &loc_key,
            Some((reference.offset, reference.length)),
        )
    }
}
