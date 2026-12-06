//! The bounds of a write: what is held in memory while a commit runs.

use crate::limits::{MAX_SIZE_CLASS, MIN_SIZE_CLASS};

/// The longest body of a manifest envelope: the largest sealed manifest less the seal's 72 bytes
/// and the envelope's 106 (16,772,938, format spec 2.2).
const MANIFEST_BODY_MAX: usize =
    crate::manifest::MAX_MANIFEST_LEN - crypthix_crypto::cx_aead::OVERHEAD - 106;

/// The bytes of a manifest's CBOR other than its chunk list, at their smallest (version 1,
/// sequence numbers and times of one byte): a test measures it.
const MANIFEST_FIXED_MIN: usize = 156;

/// The chunk list of the largest manifest, at its loosest: the body less the smallest fixed part
/// and the five-byte head of an array of 65,536 or more items. It never refuses a list that
/// fits, so a writer stops only past the point where the exact check of `seal_manifest` would
/// refuse too, and an object of 212,313 chunks of 79 bytes passes (format spec 2.2).
pub(crate) const MANIFEST_CHUNK_LIST_BUDGET: usize = MANIFEST_BODY_MAX - MANIFEST_FIXED_MIN - 5;

/// What a writer holds in memory, by counted bytes, so that memory follows the size of a chunk
/// and of a pack and never the size of a file. A manifest and the changed tree nodes are the only
/// things that grow with the content, and the manifests of one commit are bounded here too.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct WriterLimits {
    /// `log2` of the data pack length a writer fills (18 to 24); a blob that does not fit the
    /// current pack goes to the next one, and one that fits no pack of this class gets the
    /// smallest class that holds it.
    pub data_pack_class: u8,
    /// `log2` of the meta pack length a writer fills for manifests and tree nodes.
    pub meta_pack_class: u8,
    /// Bytes of chunk plaintext held, in one `SecretBuf`, until the pack that holds its blobs is
    /// written and read back. A chunk is at most 1 MiB, so this is at least that.
    pub held_plaintext: usize,
    /// Objects whose keys one data pack keeps for its read-back.
    pub objects_per_pack: usize,
    /// Bytes of sealed manifests a commit may hold until the last data pack is written and read
    /// back, after which they and the tree nodes are written as meta packs fill (FS-87): past
    /// it the commit fails with `Limit`, before it stores more.
    pub pending_meta_bytes: usize,
    /// Bytes of chunk list one manifest may reach before the object is refused with `Limit`:
    /// the manifest of one version must fit one blob in one pack (format spec 2.2), about
    /// 212,000 chunks. A writer stops at the first chunk past it, before it stores more.
    pub manifest_budget: usize,
    /// Candidates a root may name for this commit to read them (FS-91): a commit reads the whole
    /// candidate tree of its base root before it writes a shard, at most `count × 53` bytes of
    /// leaf CBOR and about a tenth as much above (an entry is at most 53 bytes, a child 130),
    /// 17 MB at the default; a root that names more is refused with `Limit` before anything is
    /// read.
    pub candidate_entries: u64,
    /// Bytes of verified tree nodes each of a commit's caches keeps, the overheads counted as an
    /// estimate. A commit makes up to three, each empty when it starts and none used by another:
    /// one for its lookups (the only one that decides reuse), one for the final check of the base
    /// trees and one for the check of the new roots, so it holds up to three times this much
    /// (48 MiB at the default). 0 turns them off. A node is held in a locked buffer between guard
    /// pages, charged to the one share of the lock limit that all node caches of the process draw
    /// on together (`crypthix_crypto::secure_mem::WORKING_RESERVE` of the buffers' share stays
    /// free for plaintext, the chunker window, zstd and passphrases, and a larger working buffer
    /// such as Argon2id's makes the caches give back the nodes no reader holds), and a node that cannot be
    /// locked within it is read and not cached, so under a small lock limit these caches hold
    /// little or nothing, whatever this number is. A limit above what 2,048 of the smallest
    /// entries weigh (about 26 MB) is clamped to it, since each entry is three memory areas of the
    /// process's `vm.max_map_count`.
    pub node_cache_bytes: usize,
    /// Changes one commit may hold: a commit keeps its changes, the entries and key-table
    /// entries they make, their locations and the lists of its final check in memory until it
    /// ends, a measured few KiB for each object (the backlog has the figures). The limit counts
    /// the changes given and the folders the commit makes for their paths (an ancestor that does not
    /// exist yet), each counted before it is kept. A commit with more is refused with
    /// [`TooManyChanges`](crate::error::WriteError::TooManyChanges): when only the changes given
    /// are too many, before anything is stored; a folder made is found as its change is applied,
    /// so earlier changes of the commit may have stored data packs that no root names (the
    /// caller splits the commit; a commit is atomic, so the writer never does). What a removal
    /// or rename of a directory covers is not counted and not limited, and not held either: the
    /// commit keeps a segment or a hole for it, and the index entries it removes or moves are read
    /// from the base as a stream when the tree is edited and again when it is checked, so the
    /// memory of such a change follows the nodes it writes and not the entries in the directory
    /// (the backlog has the measured figures).
    pub max_changes: usize,
    /// Packs the pack table may list after a commit: a reader holds 24 bytes of index for each
    /// pack and a cache of records of 2 MiB, and the table a writer builds holds its records
    /// (about 270 bytes a record with one shard ID, measured), so a commit that would list more stops with
    /// [`PackTableFull`](crate::error::WriteError::PackTableFull) before the pack that would
    /// pass the limit is stored (the packs stored before it stay, named by no root, until garbage
    /// collection; the volume of a commit is known only as its sources are read, so no limit can
    /// be exact before the first pack), and one on a root that already lists this many is refused
    /// before anything is stored. At most
    /// [`MAX_PACK_RECORDS`](crate::table::MAX_PACK_RECORDS), which is what a reader accepts.
    pub pack_records: u64,
    /// The bytes the records of the pack table may take after a commit, each counted as encoded
    /// ([`PackRecord::encoded_len`](crate::table::PackRecord::encoded_len)): the rule a reader
    /// applies to a table it loads (FS-87), so a commit never writes a table a reader refuses.
    /// A commit that would pass it stops before the pack that would pass it is stored, and a root
    /// that already takes this much is refused before anything is stored
    /// ([`PackTableFull`](crate::error::WriteError::PackTableFull)). At most
    /// [`MAX_PACK_TABLE_BYTES`](crate::table::MAX_PACK_TABLE_BYTES).
    pub pack_table_bytes: u64,
    /// The bytes of the inline records the located refs of the new pack table carry, one for each
    /// pack that holds a node of the table (the reader's `PackLimits::inline_bytes`, FS-87): the
    /// packs of the table's own nodes are counted against it as they are stored, and with a base
    /// the inline records its table carries are counted as if all were kept, so a commit never
    /// writes a table a reader with the same limit refuses (it may stop one the reader would
    /// accept, never the other way). At most
    /// [`MAX_PACK_INLINE_BYTES`](crate::table::MAX_PACK_INLINE_BYTES).
    pub pack_inline_bytes: u64,
    /// Bytes of verified packs each of a commit's three pack caches keeps (its lookups, the
    /// final check's reads of the base and the check of the new roots), 16 MiB at the default: a
    /// commit that streams a folder of any size reads more packs than that and holds this much.
    /// A pack over the bound is read and not kept; 0 keeps none, which is correct and slower.
    pub pack_cache_bytes: usize,
}

impl WriterLimits {
    /// The defaults: 4 MiB packs, 4 MiB of plaintext held (one pack's worth, mapped at the first
    /// chunk), 64 objects a pack, 128 MiB of manifests.
    pub const DEFAULT: Self = Self {
        data_pack_class: 22,
        meta_pack_class: 22,
        held_plaintext: 4 * 1024 * 1024,
        objects_per_pack: 64,
        pending_meta_bytes: 128 * 1024 * 1024,
        manifest_budget: MANIFEST_CHUNK_LIST_BUDGET,
        candidate_entries: 262_144,
        node_cache_bytes: crate::tree::DEFAULT_NODE_CACHE_BYTES,
        max_changes: 131_072,
        pack_records: crate::table::MAX_PACK_RECORDS,
        pack_table_bytes: crate::table::MAX_PACK_TABLE_BYTES,
        pack_inline_bytes: crate::table::MAX_PACK_INLINE_BYTES,
        pack_cache_bytes: 16 * 1024 * 1024,
    };

    /// These limits with `data_pack_class` replaced.
    #[must_use]
    pub const fn with_data_pack_class(mut self, data_pack_class: u8) -> Self {
        self.data_pack_class = data_pack_class;
        self
    }

    /// These limits with `meta_pack_class` replaced.
    #[must_use]
    pub const fn with_meta_pack_class(mut self, meta_pack_class: u8) -> Self {
        self.meta_pack_class = meta_pack_class;
        self
    }

    /// These limits with `held_plaintext` replaced.
    #[must_use]
    pub const fn with_held_plaintext(mut self, held_plaintext: usize) -> Self {
        self.held_plaintext = held_plaintext;
        self
    }

    /// These limits with `objects_per_pack` replaced.
    #[must_use]
    pub const fn with_objects_per_pack(mut self, objects_per_pack: usize) -> Self {
        self.objects_per_pack = objects_per_pack;
        self
    }

    /// These limits with `pending_meta_bytes` replaced.
    #[must_use]
    pub const fn with_pending_meta_bytes(mut self, pending_meta_bytes: usize) -> Self {
        self.pending_meta_bytes = pending_meta_bytes;
        self
    }

    /// These limits with `manifest_budget` replaced.
    #[must_use]
    pub const fn with_manifest_budget(mut self, manifest_budget: usize) -> Self {
        self.manifest_budget = manifest_budget;
        self
    }

    /// These limits with `node_cache_bytes` replaced.
    #[must_use]
    pub const fn with_node_cache_bytes(mut self, node_cache_bytes: usize) -> Self {
        self.node_cache_bytes = node_cache_bytes;
        self
    }

    /// These limits with `max_changes` replaced.
    #[must_use]
    pub const fn with_max_changes(mut self, max_changes: usize) -> Self {
        self.max_changes = max_changes;
        self
    }

    /// These limits with `pack_inline_bytes` replaced.
    #[must_use]
    pub const fn with_pack_inline_bytes(mut self, pack_inline_bytes: u64) -> Self {
        self.pack_inline_bytes = pack_inline_bytes;
        self
    }

    /// These limits with `pack_records` replaced.
    #[must_use]
    pub const fn with_pack_records(mut self, pack_records: u64) -> Self {
        self.pack_records = pack_records;
        self
    }

    /// These limits with `pack_table_bytes` replaced.
    #[must_use]
    pub const fn with_pack_table_bytes(mut self, pack_table_bytes: u64) -> Self {
        self.pack_table_bytes = pack_table_bytes;
        self
    }

    /// Whether the limits are usable: classes in range, room for one largest chunk.
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.data_pack_class >= MIN_SIZE_CLASS
            && self.data_pack_class <= MAX_SIZE_CLASS
            && self.meta_pack_class >= MIN_SIZE_CLASS
            && self.meta_pack_class <= MAX_SIZE_CLASS
            && self.held_plaintext >= crate::limits::MAX_CHUNK
            && self.objects_per_pack >= 1
            && self.manifest_budget >= 1
            && self.max_changes >= 1
            && self.pack_records >= 1
            && self.pack_records <= crate::table::MAX_PACK_RECORDS
            && self.pack_table_bytes >= 1
            && self.pack_table_bytes <= crate::table::MAX_PACK_TABLE_BYTES
            && self.pack_inline_bytes >= 1
            && self.pack_inline_bytes <= crate::table::MAX_PACK_INLINE_BYTES
    }
}

impl Default for WriterLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Whether one more blob of `blob_len` bytes fits a pack of class `class` that holds `count`
/// blobs of `bytes` bytes, counting a header sized by an upper bound of its entries (about 64
/// bytes of CBOR each) and the trailer. A blob alone in a pack always "fits": the pack then gets
/// the smallest class that holds it.
pub(crate) fn fits(class: u8, count: usize, bytes: usize, blob_len: usize) -> bool {
    if count == 0 {
        return true;
    }
    let entries = (count + 1) * 64 + 64;
    let header = (entries + crypthix_crypto::cx_aead::OVERHEAD)
        .next_power_of_two()
        .max(4096);
    bytes + blob_len + header + 4 <= 1usize << class
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_manifest_budget_is_exact_for_the_largest_object() {
        use crypthix_crypto::hash::Hash32;
        use crypthix_types::id::{DekId, DeviceId, ObjectId, VaultId};

        use crate::blob::ObjectClass;
        use crate::manifest::Manifest;

        let id = |n: u8| [n; 16];
        let smallest = Manifest {
            vault_id: VaultId::try_from_bytes(id(1)).expect("non-zero"),
            object_id: ObjectId::try_from_bytes(id(2)).expect("non-zero"),
            object_version: 1,
            prev_manifest_hash: None,
            class: ObjectClass::Ordinary,
            dek_id: DekId::try_from_bytes(id(3)).expect("non-zero"),
            plaintext_len: 0,
            plaintext_mac: Hash32::try_from_bytes([4; 32]).expect("non-zero"),
            chunks: Vec::new(),
            author_device_id: DeviceId::try_from_bytes(id(5)).expect("non-zero"),
            created_at: 0,
            fs_attrs: None,
        };
        // The array head of no chunks is one byte.
        let fixed = smallest.encode().expect("encodes").len() - 1;
        assert_eq!(MANIFEST_FIXED_MIN, fixed, "the smallest fixed part");
        let budget = WriterLimits::DEFAULT.manifest_budget;
        // 212,313 chunk references of 79 bytes (a chunk of 64 KiB or more) pass, one more does
        // not; the object is refused after the first chunk past the cap.
        assert!(212_313 * 79 <= budget, "212,313 chunks pass");
        assert!(212_314 * 79 > budget, "212,314 chunks do not");
        assert_eq!(MANIFEST_BODY_MAX, 16_772_938);
    }

    #[test]
    fn defaults_are_valid_and_each_bound_is_checked() {
        assert!(WriterLimits::DEFAULT.is_valid());
        for bad in [
            WriterLimits {
                data_pack_class: 17,
                ..WriterLimits::DEFAULT
            },
            WriterLimits {
                meta_pack_class: 25,
                ..WriterLimits::DEFAULT
            },
            WriterLimits {
                held_plaintext: 1024,
                ..WriterLimits::DEFAULT
            },
            WriterLimits {
                objects_per_pack: 0,
                ..WriterLimits::DEFAULT
            },
        ] {
            assert!(!bad.is_valid());
        }
    }

    #[test]
    fn a_blob_fits_while_the_pack_with_its_header_stays_in_the_class() {
        let class = 18; // 256 KiB
        assert!(fits(class, 0, 0, 10_000_000), "alone it always goes in");
        assert!(fits(class, 1, 100_000, 100_000));
        assert!(!fits(class, 1, 100_000, 160_000));
        // The header of many small blobs counts: 3,000 blobs of 72 bytes fit by size, not with
        // a header of 3,000 entries.
        assert!(fits(class, 10, 720, 72));
        assert!(!fits(class, 3000, 3000 * 72, 72));
    }
}
