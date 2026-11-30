//! The garbage-collection candidate tree read from a backend that changes what it stores
//! (FS-91, FS-95, T-39, T-86).
//!
//! The vault of `vault_read` is written again with a root that names a candidate tree of 40
//! entries (kind 0x08 nodes, found through the location tree and the pack table). The input is
//! the same list of edits of four bytes. The edited store is read as a writer reads the list of
//! the root it builds on, through `VaultReader::candidates`: the result is an error, or exactly
//! the 40 shards that were written, never another set; an untouched store always reads.

use std::collections::BTreeSet;

use crypthix_core::read::{TreeRoots, VaultReader};
use crypthix_types::backend::ReadMode;
use crypthix_types::id::ShardId;

use crate::vault_read::{CANDIDATES, Files, candidate_world, candidates, edit_shards};

/// Applies the edits of `data` to the stored shards and reads the candidate list.
///
/// # Panics
///
/// If the list reads as anything but the one that was written, an untouched store does not read,
/// or a reader panics.
pub fn candidate_read(data: &[u8]) {
    let world = candidate_world();
    let (stored, edited) = edit_shards(world, data);
    let backend = Files(std::sync::Mutex::new(stored));
    let result = VaultReader::open(
        &backend,
        &world.ring,
        TreeRoots::from(&world.root),
        ReadMode::Uncached,
        None,
    )
    .and_then(|reader| reader.candidates(world.root.gc_candidates(), 1 << 20));
    let wanted: BTreeSet<ShardId> = candidates().iter().map(|entry| entry.shard_id).collect();
    assert_eq!(wanted.len(), usize::from(CANDIDATES));
    match result {
        Ok(set) => {
            let found: BTreeSet<ShardId> = wanted
                .iter()
                .filter(|shard| set.contains(shard))
                .copied()
                .collect();
            assert_eq!(found, wanted, "a candidate is missing from the list read");
            assert_eq!(
                set.len(),
                usize::from(CANDIDATES),
                "the list read holds another shard"
            );
        }
        Err(error) => assert!(
            edited,
            "an untouched store did not read the candidates: {error:?}"
        ),
    }
}
