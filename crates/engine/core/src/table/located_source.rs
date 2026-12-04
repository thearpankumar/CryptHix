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
            table.check_inline(&reference.record, &self.packs)?;
        }
        // A read unwraps the pack key for every blob, so a hit does too.
        self.packs.check_openable(&reference.record)
    }

    fn sealed(&mut self, reference: &LocatedRef) -> Result<Vec<u8>, ReadError> {
        if let Some(table) = self.table {
            table.check_inline(&reference.record, &self.packs)?;
        }
        let loc_key = LocKey::meta(self.kind.code(), &reference.reference.blob_id)?;
        self.packs.blob(
            &reference.record,
            &loc_key,
            Some((reference.offset, reference.length)),
        )
    }
}

#[cfg(test)]
mod tests {
    use crypthix_types::format_error::FormatError;

    use super::*;
    use crate::pack::PackKind;
    use crate::table::test_support::{blob_ref, epoch, make_pack};
    use crate::tree::test_support::ring;

    fn located_of(record: crate::table::PackRecord) -> LocatedRef {
        LocatedRef::new(blob_ref(1), record, 0, 200)
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_hit_is_asked_what_a_read_is_asked_about_the_pack_key() {
        let ring = ring();
        let pack = make_pack(3, 1, PackKind::Meta, &[]);
        let nothing = |_: &crypthix_types::id::ShardId| Err(ReadError::NotFound);
        let mut source =
            LocatedSource::new(PackReader::new(&ring, nothing), MetaKind::Location, None);
        assert_eq!(source.validate(&located_of(pack.record.clone())), Ok(()));
        // A pack whose key is wrapped under an epoch the ring does not hold.
        let mut lost = pack.record.clone();
        lost.wrap_epoch = epoch(9);
        let asked = located_of(lost);
        assert_eq!(
            source.validate(&asked),
            Err(ReadError::Format(FormatError::MissingKey))
        );
        assert_eq!(
            source.sealed(&asked),
            Err(ReadError::Format(FormatError::MissingKey))
        );
        // A wrap that does not open for this pack.
        let mut wrong = pack.record.clone();
        wrong.wrap[0] ^= 1;
        let asked = located_of(wrong);
        assert_eq!(
            source.validate(&asked),
            source.sealed(&asked).map(|_| ()),
            "a bad wrap is the error of a read"
        );
        assert!(source.validate(&asked).is_err());
        // A record that is not k = 1 and m = 0 is `Layout` before the key is asked for.
        let mut shaped = pack.record;
        shaped.k = 2;
        let asked = located_of(shaped);
        assert_eq!(
            source.validate(&asked),
            Err(ReadError::Format(FormatError::Layout))
        );
    }
}
