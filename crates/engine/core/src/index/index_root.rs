//! What the signed vault root holds of the index (FS-72, FS-78).

use crypthix_types::cbor::{Decoder, Document, Encoder, Limits};
use crypthix_types::format_error::FormatError;

use crate::table::BlobRef;
use crate::tree::{MAX_DEPTH, TreeRoot};

/// `{-1 ref, -2 level, -3 leaf_count}`: the root node of the index, its level and the number of
/// entries in the tree. The signed vault root (part 5) holds one in its sealed part (key -1,
/// `index`), so the signature commits to every path, object, version and class (M-40, T-86).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct IndexRoot {
    /// The root node, sealed under an epoch's key.
    pub reference: BlobRef,
    /// The root node's level, 0 for a tree of one leaf; at most 15.
    pub level: u8,
    /// The number of entries in the tree, directories and symlinks included.
    pub leaf_count: u64,
}

impl IndexRoot {
    /// Writes the map.
    ///
    /// # Errors
    ///
    /// [`FormatError::Limit`] if it nests deeper than format 0 allows.
    pub fn write(&self, encoder: &mut Encoder) -> Result<(), FormatError> {
        encoder.map(|map| {
            map.entry(-1, |e| self.reference.write(e))?;
            map.entry(-2, |e| {
                e.uint(u64::from(self.level));
                Ok(())
            })?;
            map.entry(-3, |e| {
                e.uint(self.leaf_count);
                Ok(())
            })
        })
    }

    /// Reads the map: the reference must name a tree node, so it carries an epoch (`Schema`),
    /// and the level is at most 15 (`Limit`, FS-11).
    ///
    /// # Errors
    ///
    /// The [`FormatError`] of the first key in key order that breaks a rule; unknown critical
    /// keys are `UnknownCritical` and unknown non-critical keys are ignored (FS-20).
    pub fn read(item: Decoder<'_>) -> Result<Self, FormatError> {
        let mut map = item.map()?;
        let reference = BlobRef::read(map.required(-1)?)?;
        if reference.epoch.is_none() {
            return Err(FormatError::Schema);
        }
        let level = u8::try_from(map.required(-2)?.uint()?).map_err(|_| FormatError::Limit)?;
        if level >= MAX_DEPTH {
            return Err(FormatError::Limit);
        }
        let leaf_count = map.required(-3)?.uint()?;
        map.finish()?;
        Ok(Self {
            reference,
            level,
            leaf_count,
        })
    }

    /// The root in a document of its own.
    ///
    /// # Errors
    ///
    /// Any error of [`Document::parse`] or [`IndexRoot::read`].
    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        Self::read(Document::parse(bytes, &Limits::FORMAT_0)?.root())
    }
}

impl From<TreeRoot<BlobRef>> for IndexRoot {
    fn from(root: TreeRoot<BlobRef>) -> Self {
        Self {
            reference: root.reference,
            level: root.level,
            leaf_count: root.count,
        }
    }
}

impl From<IndexRoot> for TreeRoot<BlobRef> {
    fn from(root: IndexRoot) -> Self {
        TreeRoot::new(root.reference, root.level, root.leaf_count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::test_support::{blob_ref, bstr, map, uint, with, without};

    fn ref_cbor() -> Vec<u8> {
        map(&[(-1, bstr(&[1; 32])), (-2, bstr(&[1; 32])), (-3, uint(2))])
    }

    fn fields() -> Vec<(i64, Vec<u8>)> {
        vec![(-1, ref_cbor()), (-2, uint(3)), (-3, uint(123_456))]
    }

    #[test]
    fn a_root_round_trips_and_converts_to_a_tree_root() {
        let root = IndexRoot {
            reference: blob_ref(1),
            level: 3,
            leaf_count: 123_456,
        };
        let mut encoder = Encoder::new();
        root.write(&mut encoder).expect("writes");
        let bytes = encoder.finish(&Limits::FORMAT_0).expect("one item");
        assert_eq!(bytes, map(&fields()));
        assert_eq!(IndexRoot::decode(&bytes), Ok(root));
        let tree: TreeRoot<BlobRef> = root.into();
        assert_eq!((tree.level, tree.count), (3, 123_456));
        assert_eq!(IndexRoot::from(tree), root);
    }

    #[test]
    fn every_rule_of_the_map_is_checked() {
        let read = |fields: &[(i64, Vec<u8>)]| IndexRoot::decode(&map(fields));
        assert_eq!(read(&with(&fields(), -2, uint(0))).map(|r| r.level), Ok(0));
        assert_eq!(
            read(&with(&fields(), -2, uint(15))).map(|r| r.level),
            Ok(15)
        );
        assert_eq!(
            read(&with(&fields(), -2, uint(16))),
            Err(FormatError::Limit)
        );
        assert_eq!(
            read(&with(&fields(), -2, uint(256))),
            Err(FormatError::Limit)
        );
        assert_eq!(
            read(&with(&fields(), -3, uint(0))).map(|r| r.leaf_count),
            Ok(0)
        );
        assert_eq!(
            read(&with(&fields(), -3, uint(u64::MAX))).map(|r| r.leaf_count),
            Ok(u64::MAX)
        );
        for key in [-1, -2, -3] {
            assert_eq!(
                read(&without(&fields(), key)),
                Err(FormatError::Schema),
                "{key}"
            );
        }
        let no_epoch = map(&[(-1, bstr(&[1; 32])), (-2, bstr(&[1; 32]))]);
        assert_eq!(
            read(&with(&fields(), -1, no_epoch)),
            Err(FormatError::Schema)
        );
        assert_eq!(
            read(&with(&fields(), -3, bstr(b"1"))),
            Err(FormatError::Schema)
        );
        assert_eq!(
            read(&with(&fields(), -4, uint(1))),
            Err(FormatError::UnknownCritical)
        );
        assert_eq!(read(&with(&fields(), 7, uint(1))).map(|_| ()), Ok(()));
    }
}
