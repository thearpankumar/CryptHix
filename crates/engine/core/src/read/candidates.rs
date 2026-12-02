//! Reading the garbage-collection candidates of a root (FS-91, 14.1): the tree of
//! `gc_candidates`, through the real tree code and its checks.

use std::collections::HashSet;

use crypthix_types::format_error::FormatError;
use crypthix_types::id::ShardId;

use crate::blob::MetaKind;
use crate::error::ReadError;
use crate::read::VaultReader;
use crate::table::{BlobRef, CandidateEntry, IndirectSource};
use crate::tree::{TreeReader, TreeRoot};

/// The shards a root marks, as read from its verified candidate tree.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct CandidateSet {
    shards: HashSet<ShardId>,
}

impl CandidateSet {
    /// Lists `shard`, for the tests of the reuse rule.
    #[cfg(test)]
    pub(crate) fn insert_for_test(&mut self, shard: ShardId) {
        self.shards.insert(shard);
    }

    /// Whether `shard` is a candidate.
    #[must_use]
    pub fn contains(&self, shard: &ShardId) -> bool {
        self.shards.contains(shard)
    }

    /// How many shards are candidates.
    #[must_use]
    pub fn len(&self) -> usize {
        self.shards.len()
    }

    /// Whether no shard is a candidate.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.shards.is_empty()
    }
}

impl VaultReader<'_> {
    /// The entries of the candidate tree `root` names, in shard ID order, with the sequence and
    /// time each was marked at: what the sweep needs to know when a shard may go (FS-91). The
    /// same checks and bounds as [`candidates`](Self::candidates); no tree and a count of 0 are
    /// no entries.
    ///
    /// # Errors
    ///
    /// As [`candidates`](Self::candidates).
    pub fn candidate_entries(
        &self,
        root: Option<&TreeRoot<BlobRef>>,
        max_entries: u64,
    ) -> Result<Vec<CandidateEntry>, ReadError> {
        let Some(root) = root.filter(|tree| tree.count > 0) else {
            return Ok(Vec::new());
        };
        if root.count > max_entries {
            return Err(FormatError::Limit.into());
        }
        let mut locations = self.location_tree()?;
        let source = IndirectSource::new(
            self.packs(),
            MetaKind::GcCandidate,
            &mut locations,
            &self.table,
        );
        let mut tree = TreeReader::<CandidateEntry, _, _>::new(root.clone(), self.ring, source)?
            .with_nodes(self.node_cache());
        let mut entries = Vec::new();
        for entry in tree.iter() {
            entries.push(entry?);
            if u64::try_from(entries.len()).map_or(true, |len| len > max_entries) {
                return Err(FormatError::Limit.into());
            }
        }
        if u64::try_from(entries.len()).ok() != Some(root.count) {
            return Err(FormatError::Merkle.into());
        }
        Ok(entries)
    }

    /// Reads the candidate tree `root` names (`None` or a count of 0: no candidates, nothing is read), every node
    /// through the checks of every tree (hash before decryption, kind 0x08 and the epoch's key,
    /// level, first keys, counts, strictly increasing shard IDs, the depth), found through this
    /// reader's location tree and pack table. No entry is used before its node verified, and the
    /// set is returned only when every node did.
    ///
    /// The work is bounded before it starts: a root that names more than `max_entries` is
    /// `Limit`, so the tree read is at most `max_entries × 53` bytes of leaf CBOR (an entry is
    /// at most 53 bytes) and about a tenth as much of inner nodes; the count is also checked
    /// while reading, and against the root's own at the end (`Merkle`).
    ///
    /// # Errors
    ///
    /// `Limit` for a root over `max_entries`, `Merkle` for a count that is not the root's, and
    /// the first failed check of the tree, the location tree and the pack table, or the
    /// backend's error.
    pub fn candidates(
        &self,
        root: Option<&TreeRoot<BlobRef>>,
        max_entries: u64,
    ) -> Result<CandidateSet, ReadError> {
        // No tree, and a tree of no entries (the signed root commits to the count): no candidate,
        // and the tree is not read, whatever it names.
        let Some(root) = root.filter(|tree| tree.count > 0) else {
            return Ok(CandidateSet::default());
        };
        if root.count > max_entries {
            return Err(FormatError::Limit.into());
        }
        let mut locations = self.location_tree()?;
        let source = IndirectSource::new(
            self.packs(),
            MetaKind::GcCandidate,
            &mut locations,
            &self.table,
        );
        let mut tree = TreeReader::<CandidateEntry, _, _>::new(root.clone(), self.ring, source)?
            .with_nodes(self.node_cache());
        let mut shards = HashSet::new();
        for entry in tree.iter() {
            shards.insert(entry?.shard_id);
            if u64::try_from(shards.len()).map_or(true, |len| len > max_entries) {
                return Err(FormatError::Limit.into());
            }
        }
        if u64::try_from(shards.len()).ok() != Some(root.count) {
            return Err(FormatError::Merkle.into());
        }
        Ok(CandidateSet { shards })
    }
}
