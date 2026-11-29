//! What the pack record says about a shard (FS-62).

use crypthix_crypto::hash::Hash32;
use crypthix_types::id::ShardId;

/// The fields of a pack record a shard is checked against: its ID (and so its file name), its
/// index, the erasure parameters, the size class and the hash of the whole pack.
///
/// It stands for a pack record (10.5), whose fields grow with the format, so it is built with
/// [`ShardExpect::new`] and its fields are set one by one.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ShardExpect {
    /// The shard's ID, `shard_ids[shard_index]` of the record.
    pub shard_id: ShardId,
    /// Position in the record's `shard_ids`.
    pub shard_index: u8,
    /// Data shards.
    pub k: u8,
    /// Parity shards.
    pub m: u8,
    /// `log2` of the pack length.
    pub size_class: u8,
    /// `H(hash/pack, pack)`.
    pub pack_hash: Hash32,
}

impl ShardExpect {
    /// The expectation of the record that names a shard.
    #[must_use]
    pub const fn new(
        shard_id: ShardId,
        shard_index: u8,
        k: u8,
        m: u8,
        size_class: u8,
        pack_hash: Hash32,
    ) -> Self {
        Self {
            shard_id,
            shard_index,
            k,
            m,
            size_class,
            pack_hash,
        }
    }
}
