//! The limits of a tree (format spec 5.2, 10.5, FS-11).

/// Most entries (or children) in one node, FS-11.
pub const MAX_FANOUT: usize = 4096;
/// Deepest tree: the root's level is at most 15, FS-11.
pub const MAX_DEPTH: u8 = 16;
/// Most bytes in the CBOR plaintext of one node, for every tree (section 10.5): 2^21, 2 MiB.
pub const MAX_NODE_BYTES: usize = 1 << 21;

/// Fewest items between two natural boundaries, and in any node that one closes, so every level
/// above the leaves has at least this many times fewer nodes than the one below (FS-95): 16
/// levels of 16 hold 2^64.
pub const MIN_NODE_ITEMS: usize = 16;
/// An item is a candidate for a natural boundary with probability 2^-`TARGET_SHIFT`: one in 32.
pub const TARGET_SHIFT: u32 = 5;

/// The bounds and the rule parameters of a node. The format's values are
/// [`NodeLimits::FORMAT_0`]; tests use smaller ones to reach deep trees and size splits fast.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct NodeLimits {
    /// Most entries or children (a hard bound, read by every reader).
    pub(crate) fanout: usize,
    /// Most bytes of the node's CBOR (a hard bound, read by every reader).
    pub(crate) max_bytes: usize,
    /// Fewest items between two natural boundaries (a writer rule).
    pub(crate) min_items: usize,
    /// An item is a candidate for a natural boundary with probability 2^-`target_shift` (a
    /// writer rule).
    pub(crate) target_shift: u32,
}

#[cfg(test)]
thread_local! {
    static WRITING: std::cell::Cell<Option<NodeLimits>> = const { std::cell::Cell::new(None) };
}

impl NodeLimits {
    /// The limits of format 0.
    pub(crate) const FORMAT_0: Self = Self {
        fanout: MAX_FANOUT,
        max_bytes: MAX_NODE_BYTES,
        min_items: MIN_NODE_ITEMS,
        target_shift: TARGET_SHIFT,
    };

    /// The limits a writer cuts nodes with: the format's, and in unit tests the ones
    /// [`writing_with`](Self::writing_with) set for this thread, so a whole commit can run with
    /// small nodes and make deep trees without millions of files. Production code cannot reach the
    /// override. Readers keep checking the format's hard bounds, which small nodes never pass.
    #[cfg(not(test))]
    pub(crate) const fn for_writing() -> Self {
        Self::FORMAT_0
    }

    /// See the production form.
    #[cfg(test)]
    pub(crate) fn for_writing() -> Self {
        WRITING.with(std::cell::Cell::get).unwrap_or(Self::FORMAT_0)
    }

    /// Runs `body` with the limits of every writer on this thread set to `limits`.
    #[cfg(test)]
    pub(crate) fn writing_with<T>(limits: Self, body: impl FnOnce() -> T) -> T {
        let before = WRITING.with(|cell| cell.replace(Some(limits)));
        let result = body();
        WRITING.with(|cell| cell.set(before));
        result
    }

    /// Both hard bounds given, and no natural boundary before the node is full, to test size
    /// splits with small nodes.
    #[cfg(test)]
    pub(crate) const fn sized(fanout: usize, max_bytes: usize) -> Self {
        Self {
            fanout,
            max_bytes,
            min_items: usize::MAX,
            target_shift: TARGET_SHIFT,
        }
    }

    /// The format's size bound with a narrower fan-out, and no natural boundary before the
    /// node is full: nodes fill to `fanout`, which tests of the reader and of deep trees want.
    #[cfg(test)]
    pub(crate) const fn with_fanout(fanout: usize) -> Self {
        Self {
            fanout,
            max_bytes: MAX_NODE_BYTES,
            min_items: usize::MAX,
            target_shift: TARGET_SHIFT,
        }
    }
}

#[cfg(test)]
mod tests {
    use crypthix_types::id::{DekId, ObjectId};

    use super::*;
    use crate::blob::ObjectClass;
    use crate::index::{FileEntry, IndexEntry, IndexPath, MAX_UNKNOWN_BYTES};
    use crate::pack::LocKey;
    use crate::table::test_support::{bstr, epoch, hash, map, record, uint};
    use crate::table::{BlobRef, KeyEntry, LocatedRef, LocationEntry, ManifestRef, PackRecord};
    use crate::tree::TreeEntry;
    use crate::tree::node::{Child, child_len, entry_len, node_len};

    /// The largest bytes of a node's items below which the node still holds `count` of them.
    const OVERHEAD_OF_TWO: usize = 4 + 1;

    fn max_blob_ref() -> BlobRef {
        BlobRef::new(
            crate::table::test_support::blob_id(1),
            hash(2),
            Some(epoch(u32::MAX)),
        )
    }

    /// The largest pack record the CDDL allows: 255 shard IDs and the widest numbers.
    fn max_record() -> PackRecord {
        let mut record = record(3, u64::MAX);
        record.size_class = 24;
        record.k = 255;
        record.shard_ids = vec![record.shard_ids[0]; 255];
        record.wrap_epoch = epoch(u32::MAX);
        record
    }

    fn max_located() -> LocatedRef {
        LocatedRef::new(
            max_blob_ref(),
            max_record(),
            (1 << 24) - 8200,
            (1 << 24) - 8200,
        )
    }

    fn path_of(len: usize) -> IndexPath {
        // 16 components of 240 bytes and a last one that makes `len` bytes in all.
        let mut path = vec![vec![b'a'; 240]; 16].join(&b'/');
        path.push(b'/');
        path.extend(std::iter::repeat_n(b'a', len - path.len()));
        IndexPath::try_new(&path).expect("valid path")
    }

    /// The largest symlink: a path and a target of 4,096 bytes and 1,024 bytes of unknown keys
    /// in as many keys as fit, so the map head takes 3 bytes.
    fn max_index_entry() -> IndexEntry {
        let mut fields: Vec<(i64, Vec<u8>)> = vec![
            (-1, bstr(path_of(4096).as_bytes())),
            (-2, uint(3)),
            (-7, bstr(&[b't'; 4096])),
        ];
        // Keys 0 to 23 take 2 bytes with a one-byte value, 24 to 255 three, 256 up four.
        let mut used = 0;
        let mut key = 0i64;
        while used
            + if key < 24 {
                2
            } else if key < 256 {
                3
            } else {
                4
            }
            <= MAX_UNKNOWN_BYTES
        {
            used += if key < 24 {
                2
            } else if key < 256 {
                3
            } else {
                4
            };
            fields.push((key, uint(0)));
            key += 1;
        }
        assert_eq!(used, MAX_UNKNOWN_BYTES);
        IndexEntry::decode(&map(&fields)).expect("the largest valid entry reads")
    }

    fn entry_bytes<E: TreeEntry>(entry: &E) -> usize {
        entry_len(entry).expect("encodes")
    }

    fn child_of<R: crate::tree::TreeRef>(key_len: usize, reference: R) -> usize {
        let child = Child {
            first_key: vec![0xAA; key_len],
            reference,
            count: u64::MAX,
        };
        child_len(&child).expect("encodes")
    }

    #[test]
    fn the_largest_entry_and_child_of_every_tree_are_what_the_spec_says() {
        // Leaf entries.
        let index = max_index_entry();
        assert_eq!(entry_bytes(&index), 9229);
        let key = KeyEntry {
            object_id: ObjectId::try_from_bytes([1; 16]).expect("non-zero"),
            dek_id: DekId::try_from_bytes([2; 16]).expect("non-zero"),
            dek_salt: [3; 32],
            wrap_epoch: epoch(u32::MAX),
            wrap: [4; 104],
        };
        assert_eq!(entry_bytes(&key), 185);
        let location = LocationEntry {
            loc_key: LocKey::data(
                &ObjectId::try_from_bytes([1; 16]).expect("non-zero"),
                &crate::table::test_support::blob_id(1),
            ),
            pack_id: crate::table::test_support::pack_id(1),
        };
        assert_eq!(entry_bytes(&location), 71);
        assert_eq!(entry_bytes(&max_record()), 8860);
        // Children: a first key (4,096 bytes in the index, 32 in the key table, 49 in the
        // location tree, 8 in the pack table), a reference and a count of 9 bytes.
        assert_eq!(child_of(4096, max_blob_ref()), 4189);
        assert_eq!(child_of(32, max_blob_ref()), 124);
        assert_eq!(child_of(49, max_located()), 9016);
        assert_eq!(child_of(8, max_located()), 8974);
    }

    #[test]
    fn two_of_the_largest_always_fit_and_sixteen_levels_hold_far_more_than_a_vault_needs() {
        let largest: usize = 9229;
        // A node that holds two of the largest items (the map, level and array head included).
        assert!(OVERHEAD_OF_TWO + 2 * largest <= MAX_NODE_BYTES);
        // A node that did not take the next item holds more than `closed` of the largest.
        let closed = (MAX_NODE_BYTES - node_len(4096, 0) - largest) / largest;
        assert_eq!(closed, 226);
        // So a node that closed holds at least 227 items (or 4,096, if the count closed it), and
        // each level has at least 227 times fewer nodes than the one below it: 2^64 entries need
        // 9 levels, so 16 levels hold more than any count.
        let per_node = u128::try_from(closed + 1).expect("small");
        let mut capacity: u128 = 1;
        let mut levels = 0;
        while capacity < u128::from(u64::MAX) {
            capacity = capacity.saturating_mul(per_node);
            levels += 1;
        }
        assert_eq!(levels, 9);
        assert!(levels <= usize::from(MAX_DEPTH));
    }

    #[test]
    fn four_thousand_ninety_six_ordinary_entries_and_children_of_every_tree_fit_a_node() {
        let ordinary_file = IndexEntry::file(
            IndexPath::try_new(&[b'a'; 255]).expect("valid path"),
            FileEntry::new(
                ObjectId::try_from_bytes([1; 16]).expect("non-zero"),
                u64::from(u32::MAX),
                ManifestRef::new(
                    crate::table::test_support::blob_id(1),
                    hash(1),
                    DekId::try_from_bytes([1; 16]).expect("non-zero"),
                ),
                ObjectClass::Ordinary,
            )
            .expect("valid"),
        );
        let mut ordinary_record = record(1, u64::from(u32::MAX));
        ordinary_record.wrap_epoch = epoch(1000);
        let located = LocatedRef::new(max_blob_ref(), ordinary_record.clone(), 1 << 20, 1 << 20);
        let sizes = [
            ("index file, path of 255 bytes", entry_bytes(&ordinary_file)),
            ("pack record, one shard", entry_bytes(&ordinary_record)),
            (
                "index child, path of 255 bytes",
                child_of(255, max_blob_ref()),
            ),
            ("location child, one shard", child_of(49, located.clone())),
            ("pack-table child, one shard", child_of(8, located)),
        ];
        for (what, len) in sizes {
            assert!(
                node_len(4096, 4096 * len) <= MAX_NODE_BYTES,
                "{what}: {len} bytes each"
            );
        }
    }
}
