//! The bounds of a write: what is held in memory while a commit runs.

use crate::limits::{MAX_SIZE_CLASS, MIN_SIZE_CLASS};

/// What a writer holds in memory, by counted bytes, so that memory follows the size of a chunk
/// and of a pack and never the size of a file. A manifest and the changed tree nodes are the only
/// things that grow with the content, and the manifests of one commit are bounded here too.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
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
    /// Bytes of sealed manifests and tree nodes a commit may hold before the first meta pack is
    /// written, which is after every data pack (FS-87): past it the commit fails with `Limit`,
    /// before it stores more.
    pub pending_meta_bytes: usize,
    /// Bytes of chunk list one manifest may reach before the object is refused with `Limit`:
    /// the manifest of one version must fit one blob in one pack (format spec 2.2, F-010), about
    /// 212,000 chunks. A writer stops at the first chunk past it, before it stores more.
    pub manifest_budget: usize,
}

impl WriterLimits {
    /// The defaults: 4 MiB packs, 8 MiB of plaintext held, 64 objects a pack, 128 MiB of
    /// manifests and nodes.
    pub const DEFAULT: Self = Self {
        data_pack_class: 22,
        meta_pack_class: 22,
        held_plaintext: 8 * 1024 * 1024,
        objects_per_pack: 64,
        pending_meta_bytes: 128 * 1024 * 1024,
        manifest_budget: crate::manifest::MAX_MANIFEST_LEN - 1024,
    };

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
