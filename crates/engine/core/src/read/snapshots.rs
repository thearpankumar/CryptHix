//! Reading the snapshot set of a root (format spec 14.1, v0.53): the tree of `snapshot_set`
//! through the real tree code and its checks.

use crypthix_types::format_error::FormatError;

use crate::blob::MetaKind;
use crate::error::ReadError;
use crate::read::VaultReader;
use crate::root::MAX_SNAPSHOTS;
use crate::table::{BlobRef, IndirectSource, SnapshotEntry};
use crate::tree::{TreeReader, TreeRoot};

impl VaultReader<'_> {
    /// The snapshots the tree `root` names, in sequence order. No tree is no snapshot and reads
    /// nothing. Every node goes through the checks of every tree (hash before decryption, kind
    /// 0x07 and the epoch's key, level, first keys, counts, strictly increasing sequence
    /// numbers, the depth), found through this reader's location tree and pack table. A count
    /// over [`MAX_SNAPSHOTS`] is `Limit` before anything is read, and a count that is not the
    /// entries' is `Merkle`.
    ///
    /// # Errors
    ///
    /// `Limit`, `Merkle`, or the first failed check of the tree, the location tree and the pack
    /// table, or the backend's error.
    pub fn snapshot_entries(
        &self,
        root: Option<&TreeRoot<BlobRef>>,
    ) -> Result<Vec<SnapshotEntry>, ReadError> {
        let Some(root) = root else {
            return Ok(Vec::new());
        };
        if usize::try_from(root.count).map_or(true, |count| count > MAX_SNAPSHOTS) {
            return Err(FormatError::Limit.into());
        }
        if root.count == 0 {
            return Err(FormatError::ZeroValue.into());
        }
        let mut locations = self.location_tree()?;
        let source = IndirectSource::new(
            self.packs(),
            MetaKind::Snapshot,
            &mut locations,
            &self.table,
        );
        let mut tree = TreeReader::<SnapshotEntry, _, _>::new(root.clone(), self.ring, source)?
            .with_nodes(self.node_cache());
        let mut entries = Vec::new();
        for entry in tree.iter() {
            entries.push(entry?);
            if entries.len() > MAX_SNAPSHOTS {
                return Err(FormatError::Limit.into());
            }
        }
        if u64::try_from(entries.len()).ok() != Some(root.count) {
            return Err(FormatError::Merkle.into());
        }
        Ok(entries)
    }
}
