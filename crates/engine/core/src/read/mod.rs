//! The read path: from the trees of a verified root to the plaintext of a file (FS-93).

mod batch_files;
mod candidates;
mod chunk_limits;
mod object_read;
mod read_ahead;
mod referenced;
mod reseal;
mod snapshots;
mod tree_roots;
mod vault_reader;
mod verify_changes;
mod verify_new;

/// The blob kind of a manifest in a `loc_key` (FS-57, section 10.4).
pub(crate) const MANIFEST_LOC_KIND: u8 = 0x02;

pub use candidates::CandidateSet;
pub use chunk_limits::{MAX_SEALED_CHUNK_LEN, MIN_SEALED_CHUNK_LEN, check_chunk_lengths};
pub use object_read::{ChunkPlaintext, ObjectRead, ReadComplete};
pub use read_ahead::ParallelStop;
pub use referenced::{WalkLimits, referenced_shards};
pub use snapshots::checked_snapshot_count;
pub use tree_roots::TreeRoots;
pub use vault_reader::{TreeCounts, VaultReader};
pub(crate) use verify_new::{IndexChangeset, Written};
