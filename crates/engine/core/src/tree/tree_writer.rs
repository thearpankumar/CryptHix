//! Building a tree.

use std::marker::PhantomData;

use crypthix_types::format_error::FormatError;

use crate::blob::{MetaKey, SealedMeta, seal_meta_blob};
use crate::error::WriteError;
use crate::table::BlobRef;
use crate::tree::node::{Child, Node, child_len, encode_inner, encode_leaf, entry_len, node_len};
use crate::tree::{MAX_DEPTH, NodeLimits, TreeEntry, TreeRef, TreeRoot};

/// The pending items of one node and the bytes they take.
struct Pending<T> {
    items: Vec<T>,
    bytes: usize,
}

impl<T> Pending<T> {
    const fn new() -> Self {
        Self {
            items: Vec::new(),
            bytes: 0,
        }
    }

    /// Whether an item of `len` bytes still fits: the node would not pass `limits.fanout` items
    /// or `limits.max_bytes`, counted exactly with the array head that grows with the count.
    fn fits(&self, len: usize, limits: NodeLimits) -> bool {
        self.items.len() < limits.fanout
            && node_len(self.items.len() + 1, self.bytes + len) <= limits.max_bytes
    }

    fn add(&mut self, item: T, len: usize) {
        self.items.push(item);
        self.bytes += len;
    }

    fn take(&mut self) -> Vec<T> {
        self.bytes = 0;
        std::mem::take(&mut self.items)
    }
}

/// Builds a tree from entries pushed in strictly increasing key order, one level at a time:
/// entries are taken in order, and a node takes the next one unless it would then pass 4,096
/// entries or [`MAX_NODE_BYTES`](crate::tree::MAX_NODE_BYTES) bytes of CBOR, the array head
/// included. The same rule fills the inner nodes from the children below. It looks at the
/// content in front of it only, so the same content gives the same nodes (section 10.5).
///
/// Memory is one pending node per level (at most 16 of at most 2 MiB, FS-95), whatever the number of
/// entries. Every node is read back with the reader's own checks before it is handed to
/// `place`, so a writer refuses what a reader would reject.
///
/// `place` stores one finished node, given its level and its CBOR, and returns the reference to
/// it: for the key table and the path index, a [`BlobRef`] to a sealed blob
/// ([`write_sealed_tree`]); for the location tree and the pack table, a `LocatedRef` once the
/// node is packed, since a parent needs its children's locations.
pub struct TreeWriter<E, R, P> {
    place: P,
    limits: NodeLimits,
    /// The pending entries of level 0.
    leaf: Pending<E>,
    /// `inner[i]` holds the pending children of nodes at level `i + 1`.
    inner: Vec<Pending<Child<R>>>,
    /// The last key pushed.
    previous: Option<Vec<u8>>,
    marker: PhantomData<R>,
}

impl<E: TreeEntry, R: TreeRef, P> TreeWriter<E, R, P>
where
    P: FnMut(u8, &[u8]) -> Result<R, WriteError>,
{
    /// A writer that hands each finished node to `place`.
    pub const fn new(place: P) -> Self {
        Self::with_limits(place, NodeLimits::FORMAT_0)
    }

    /// A writer with a narrower fan-out, to test deep trees without millions of entries.
    #[cfg(test)]
    pub(crate) const fn with_fanout(place: P, fanout: usize) -> Self {
        Self::with_limits(place, NodeLimits::with_fanout(fanout))
    }

    /// A writer with both bounds of a node given, to test size splits with small nodes.
    pub(crate) const fn with_limits(place: P, limits: NodeLimits) -> Self {
        Self {
            place,
            limits,
            leaf: Pending::new(),
            inner: Vec::new(),
            previous: None,
            marker: PhantomData,
        }
    }

    /// Adds the next entry.
    ///
    /// # Errors
    ///
    /// - [`WriteError::Format`] with `Merkle` if its key does not follow the last one's, with
    ///   `Limit` if the tree would pass 16 levels or the entry alone does not fit a node, or
    ///   the error a reader would give for a node that includes the entry.
    /// - Any error of `place`.
    pub fn push(&mut self, entry: E) -> Result<(), WriteError> {
        let key: Vec<u8> = entry.key().into_owned();
        if self.previous.as_ref().is_some_and(|last| *last >= key) {
            return Err(FormatError::Merkle.into());
        }
        let len = entry_len(&entry)?;
        if !self.leaf.fits(len, self.limits) {
            // Nothing to flush: the entry does not fit a node even alone.
            if self.leaf.items.is_empty() {
                return Err(FormatError::Limit.into());
            }
            self.flush_leaf()?;
            if !self.leaf.fits(len, self.limits) {
                return Err(FormatError::Limit.into());
            }
        }
        self.previous = Some(key);
        self.leaf.add(entry, len);
        Ok(())
    }

    /// Finishes the tree and returns what commits to it.
    ///
    /// # Errors
    ///
    /// The errors of [`push`](Self::push).
    pub fn finish(mut self) -> Result<TreeRoot<R>, WriteError> {
        if self.inner.is_empty() {
            let count = self.leaf.items.len() as u64;
            let bytes = encode_leaf(&self.leaf.items)?;
            Node::<E, R>::decode_with(&bytes, 0, self.limits)?;
            let reference = (self.place)(0, &bytes)?;
            return Ok(TreeRoot::new(reference, 0, count));
        }
        self.flush_leaf()?;
        // Push each level up into the next until one level is left: that level is the root. A
        // level is only ever made by an overflow, so the root has at least two children.
        let mut index = 0;
        while index + 1 < self.inner.len() {
            self.flush_inner(index)?;
            index += 1;
        }
        let children = self.inner[index].take();
        let level = u8::try_from(index + 1).map_err(|_| FormatError::Limit)?;
        let (reference, count) = self.place_inner(level, &children)?;
        Ok(TreeRoot::new(reference, level, count))
    }

    fn flush_leaf(&mut self) -> Result<(), WriteError> {
        let entries = self.leaf.take();
        let bytes = encode_leaf(&entries)?;
        Node::<E, R>::decode_with(&bytes, 0, self.limits)?;
        let first_key = entries
            .first()
            .map_or_else(Vec::new, |entry| entry.key().into_owned());
        let reference = (self.place)(0, &bytes)?;
        let count = entries.len() as u64;
        self.add_child(
            0,
            Child {
                first_key,
                reference,
                count,
            },
        )
    }

    fn flush_inner(&mut self, index: usize) -> Result<(), WriteError> {
        let children = self.inner[index].take();
        let level = u8::try_from(index + 1).map_err(|_| FormatError::Limit)?;
        let first_key = children
            .first()
            .map_or_else(Vec::new, |child| child.first_key.clone());
        let (reference, count) = self.place_inner(level, &children)?;
        self.add_child(
            index + 1,
            Child {
                first_key,
                reference,
                count,
            },
        )
    }

    /// Checks and places an inner node, and returns its reference and leaf count.
    fn place_inner(&mut self, level: u8, children: &[Child<R>]) -> Result<(R, u64), WriteError> {
        if level >= MAX_DEPTH {
            return Err(FormatError::Limit.into());
        }
        let bytes = encode_inner(level, children)?;
        let node = Node::<E, R>::decode_with(&bytes, level, self.limits)?;
        Ok(((self.place)(level, &bytes)?, node.count))
    }

    fn add_child(&mut self, index: usize, child: Child<R>) -> Result<(), WriteError> {
        if self.inner.len() == index {
            self.inner.push(Pending::new());
        }
        let len = child_len(&child)?;
        if !self.inner[index].fits(len, self.limits) {
            if self.inner[index].items.is_empty() {
                return Err(FormatError::Limit.into());
            }
            self.flush_inner(index)?;
            if !self.inner[index].fits(len, self.limits) {
                return Err(FormatError::Limit.into());
            }
        }
        self.inner[index].add(child, len);
        Ok(())
    }
}

/// The shape of a tree a writer made: the number of items in each node of each level (leaves
/// first, nodes in key order), the root's level and the number of entries.
#[cfg(feature = "vectors")]
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TreeShape {
    /// Items per node, by level.
    pub widths: Vec<Vec<usize>>,
    /// The root's level.
    pub level: u8,
    /// The entries below the root.
    pub count: u64,
}

/// Builds a tree of `entries` with the given bounds of a node, every node referred to by
/// `reference`, and returns its shape. Public only with the `vectors` feature, for the
/// vector runners, which test the split rule at the format's bounds and at small ones.
///
/// # Errors
///
/// The errors of [`TreeWriter::push`] and [`TreeWriter::finish`].
#[cfg(feature = "vectors")]
pub fn tree_shape<E: TreeEntry, R: TreeRef>(
    entries: impl IntoIterator<Item = E>,
    reference: &R,
    fanout: usize,
    max_bytes: usize,
) -> Result<TreeShape, WriteError> {
    let limits = NodeLimits { fanout, max_bytes };
    let mut widths: Vec<Vec<usize>> = Vec::new();
    let mut writer = TreeWriter::<E, R, _>::with_limits(
        |level: u8, bytes: &[u8]| {
            let node = Node::<E, R>::decode_with(bytes, level, limits)?;
            let width = match node.body {
                crate::tree::node::Body::Leaf(items) => items.len(),
                crate::tree::node::Body::Inner(items) => items.len(),
            };
            let level = usize::from(level);
            if widths.len() <= level {
                widths.resize(level + 1, Vec::new());
            }
            widths[level].push(width);
            Ok(reference.clone())
        },
        limits,
    );
    for entry in entries {
        writer.push(entry)?;
    }
    let root = writer.finish()?;
    Ok(TreeShape {
        widths,
        level: root.level,
        count: root.count,
    })
}

/// Builds a tree of `entries` (in strictly increasing key order) with every node sealed as a
/// meta blob under `key`, and returns the blobs and the root. The references are [`BlobRef`]s
/// carrying the key's epoch; storing the blobs and finding them again is the caller's work.
///
/// # Errors
///
/// - [`WriteError::Format`] with `Binding` if `key` is not the key of `E`'s kind, and the
///   errors of [`TreeWriter::push`].
/// - [`WriteError::Random`] or [`WriteError::Seal`] as for any seal.
///
/// # Panics
///
/// On Linux, in a child forked without `exec` after `key` was made.
pub fn write_sealed_tree<E: TreeEntry>(
    entries: impl IntoIterator<Item = E>,
    key: &MetaKey,
) -> Result<(Vec<SealedMeta>, TreeRoot<BlobRef>), WriteError> {
    if key.context().kind() != E::KIND {
        return Err(FormatError::Binding.into());
    }
    let epoch = key.context().epoch();
    let mut blobs: Vec<SealedMeta> = Vec::new();
    let mut writer = TreeWriter::new(|_level: u8, cbor: &[u8]| {
        let sealed = seal_meta_blob(key, cbor)?;
        let reference = BlobRef::to_sealed(*sealed.blob_id(), sealed.sealed(), Some(epoch));
        blobs.push(sealed);
        Ok(reference)
    });
    for entry in entries {
        writer.push(entry)?;
    }
    let root = writer.finish()?;
    Ok((blobs, root))
}

#[cfg(test)]
mod tests {
    use crypthix_types::format_error::FormatError;
    use crypthix_types::id::BlobId;

    use super::*;
    use crate::blob::{MetaContext, MetaKey, MetaKind};
    use crate::table::epoch_keys_tests::{kek, vault};
    use crate::table::test_support::{epoch, hash};
    use crate::tree::node::{Body, Node};
    use crate::tree::test_support::{Item, inner_cbor, item, key_bytes, leaf_cbor, node_key};

    type Placed = Vec<(u8, Vec<u8>)>;

    /// A reference that depends only on the order nodes were placed in.
    fn fake(n: u32) -> BlobRef {
        let mut id = [1u8; 32];
        id[..4].copy_from_slice(&n.to_be_bytes());
        BlobRef::new(
            BlobId::try_from_bytes(id).expect("non-zero"),
            hash(1),
            Some(epoch(2)),
        )
    }

    fn write(keys: &[u32], fanout: usize) -> Result<(Placed, TreeRoot<BlobRef>), WriteError> {
        let mut placed: Placed = Vec::new();
        let mut writer = TreeWriter::with_fanout(
            |level: u8, bytes: &[u8]| {
                placed.push((level, bytes.to_vec()));
                Ok(fake(u32::try_from(placed.len()).expect("small")))
            },
            fanout,
        );
        for key in keys {
            writer.push(item(*key))?;
        }
        let root = writer.finish()?;
        Ok((placed, root))
    }

    /// The nodes per level of a tree of `n` entries.
    fn shape(mut n: usize, fanout: usize) -> Vec<usize> {
        let mut levels = Vec::new();
        loop {
            let nodes = n.div_ceil(fanout).max(1);
            levels.push(nodes);
            if nodes == 1 {
                return levels;
            }
            n = nodes;
        }
    }

    #[test]
    fn an_empty_tree_is_one_empty_leaf() {
        let (placed, root) = write(&[], 4096).expect("writes");
        assert_eq!(placed, vec![(0, leaf_cbor(&[]))]);
        assert_eq!((root.level, root.count, root.reference), (0, 0, fake(1)));
    }

    #[test]
    fn nodes_are_filled_left_to_right_and_the_last_takes_the_remainder() {
        for fanout in [2usize, 3, 4] {
            for n in 0..=70usize {
                let keys: Vec<u32> = (1..=u32::try_from(n).expect("small")).collect();
                let (placed, root) = write(&keys, fanout).expect("writes");
                let levels = shape(n, fanout);
                assert_eq!(
                    root.level as usize,
                    levels.len() - 1,
                    "{n} entries, fanout {fanout}"
                );
                assert_eq!(root.count, n as u64);
                assert_eq!(placed.len(), levels.iter().sum::<usize>(), "{n} entries");
                for (level, nodes) in levels.iter().enumerate() {
                    let widths: Vec<u64> = placed
                        .iter()
                        .filter(|(l, _)| usize::from(*l) == level)
                        .map(|(l, bytes)| {
                            let node = Node::<Item, BlobRef>::decode(bytes, *l, fanout)
                                .expect("every placed node reads back");
                            match node.body {
                                Body::Leaf(entries) => entries.len() as u64,
                                Body::Inner(children) => children.len() as u64,
                            }
                        })
                        .collect();
                    assert_eq!(widths.len(), *nodes);
                    let (last, full) = widths.split_last().expect("a node");
                    assert!(full.iter().all(|w| *w == fanout as u64), "{widths:?}");
                    assert!((1..=fanout as u64).contains(last) || n == 0, "{widths:?}");
                }
            }
        }
    }

    #[test]
    fn four_thousand_ninety_six_entries_fit_one_node_and_one_more_makes_a_second() {
        let keys: Vec<u32> = (1..=4096).collect();
        let (placed, root) = write(&keys, 4096).expect("writes");
        assert_eq!(placed.len(), 1);
        assert_eq!((root.level, root.count), (0, 4096));
        let keys: Vec<u32> = (1..=4097).collect();
        let (placed, root) = write(&keys, 4096).expect("writes");
        assert_eq!(placed.len(), 3);
        assert_eq!((root.level, root.count), (1, 4097));
        assert_eq!(placed[0], (0, leaf_cbor(&(1..=4096).collect::<Vec<u32>>())));
        assert_eq!(placed[1], (0, leaf_cbor(&[4097])));
        let specs = vec![(key_bytes(1), fake(1), 4096), (key_bytes(4097), fake(2), 1)];
        assert_eq!(placed[2], (1, inner_cbor(1, &specs)));
    }

    #[test]
    fn the_same_content_gives_the_same_nodes() {
        let keys: Vec<u32> = (0..500).map(|i| i * 3 + 1).collect();
        let first = write(&keys, 7).expect("writes");
        let second = write(&keys, 7).expect("writes");
        assert_eq!(first, second);
        let mut changed = keys.clone();
        changed[250] += 1;
        assert_ne!(write(&changed, 7).expect("writes").0, first.0);
    }

    #[test]
    fn a_tree_is_at_most_sixteen_levels_deep() {
        // With a fan-out of 2, 2^16 entries make a root at level 15 (16 levels deep), and one
        // more needs a 17th level.
        let n = 1u32 << 16;
        let keys: Vec<u32> = (1..=n).collect();
        let (_, root) = write(&keys, 2).expect("sixteen levels are allowed");
        assert_eq!(root.level, 15);
        let keys: Vec<u32> = (1..=n + 1).collect();
        assert_eq!(
            write(&keys, 2).map(|_| ()),
            Err(WriteError::Format(FormatError::Limit))
        );
    }

    #[test]
    fn keys_must_strictly_increase() {
        let merkle = Err(WriteError::Format(FormatError::Merkle));
        assert_eq!(write(&[1, 1], 4).map(|_| ()), merkle);
        assert_eq!(write(&[2, 1], 4).map(|_| ()), merkle);
        assert_eq!(write(&[1, 2, 3, 4, 5, 5], 4).map(|_| ()), merkle);
        assert_eq!(
            write(&[1, 2, 3, 4, 5, 4], 4).map(|_| ()),
            merkle,
            "across a node boundary"
        );
    }

    mod size {
        use super::*;
        use crate::table::LocatedRef;
        use crate::table::test_support::{blob_ref, record};
        use crate::tree::test_support::{Fat, head_len, model_widths, ref_cbor};

        fn fat_write(
            entries: &[Fat],
            limits: NodeLimits,
        ) -> Result<(Placed, TreeRoot<BlobRef>), WriteError> {
            let mut placed: Placed = Vec::new();
            let mut writer = TreeWriter::with_limits(
                |level: u8, bytes: &[u8]| {
                    placed.push((level, bytes.to_vec()));
                    Ok(fake(u32::try_from(placed.len()).expect("small")))
                },
                limits,
            );
            for entry in entries {
                writer.push(entry.clone())?;
            }
            let root = writer.finish()?;
            Ok((placed, root))
        }

        fn widths_of(placed: &Placed, limits: NodeLimits) -> Vec<Vec<usize>> {
            let top = placed.iter().map(|(level, _)| *level).max().unwrap_or(0);
            (0..=top)
                .map(|level| {
                    placed
                        .iter()
                        .filter(|(l, _)| *l == level)
                        .map(|(l, bytes)| {
                            assert!(bytes.len() <= limits.max_bytes, "{} bytes", bytes.len());
                            let node = Node::<Fat, BlobRef>::decode_with(bytes, *l, limits)
                                .expect("every placed node reads back");
                            match node.body {
                                Body::Leaf(entries) => entries.len(),
                                Body::Inner(children) => children.len(),
                            }
                        })
                        .collect()
                })
                .collect()
        }

        fn ref_len() -> usize {
            ref_cbor(&fake(1)).len()
        }

        fn fats(n: u32, key_len: usize, pad: usize) -> Vec<Fat> {
            (1..=n).map(|i| Fat::new(i, key_len, pad)).collect()
        }

        #[test]
        fn a_leaf_is_split_by_size_when_the_count_is_far_from_the_limit() {
            let limits = NodeLimits {
                fanout: 4096,
                max_bytes: 1000,
            };
            let entries = fats(50, 8, 100);
            let (placed, _) = fat_write(&entries, limits).expect("writes");
            let widths = widths_of(&placed, limits);
            assert_eq!(widths, model_widths(&entries, ref_len(), 4096, 1000));
            assert!(widths[0].len() > 1 && widths[0][0] < 50);
        }

        #[test]
        fn a_node_of_exactly_the_size_is_one_node_and_one_byte_less_makes_two() {
            // Counts that change the array head (23 and 24, 255 and 256) and some that do not.
            for n in [2u32, 5, 23, 24, 25, 255, 256, 257] {
                let entries = fats(n, 4, 100);
                let exact =
                    4 + head_len(n as usize) + entries.iter().map(Fat::encoded_len).sum::<usize>();
                let at = |max_bytes| NodeLimits {
                    fanout: 4096,
                    max_bytes,
                };
                let (placed, _) = fat_write(&entries, at(exact)).expect("writes");
                assert_eq!(placed.len(), 1, "{n} entries in {exact} bytes");
                assert_eq!(placed[0].1.len(), exact);
                let (placed, root) = fat_write(&entries, at(exact - 1)).expect("writes");
                assert!(placed.len() > 1, "{n} entries in {} bytes", exact - 1);
                assert!(root.level >= 1);
            }
        }

        #[test]
        fn an_entry_that_cannot_fit_a_node_alone_is_refused() {
            let limits = NodeLimits {
                fanout: 4096,
                max_bytes: 100,
            };
            let big = [Fat::new(1, 4, 200)];
            assert_eq!(
                fat_write(&big, limits).map(|_| ()),
                Err(WriteError::Format(FormatError::Limit))
            );
        }

        #[test]
        fn inner_nodes_are_split_by_size_too() {
            // Long first keys: a child is about 200 bytes, a leaf holds 3 entries.
            let limits = NodeLimits {
                fanout: 4096,
                max_bytes: 700,
            };
            let entries = fats(200, 120, 10);
            let (placed, root) = fat_write(&entries, limits).expect("writes");
            let widths = widths_of(&placed, limits);
            assert_eq!(widths, model_widths(&entries, ref_len(), 4096, 700));
            assert!(widths.len() >= 3, "{widths:?}");
            assert_eq!(root.count, 200);
        }

        #[test]
        fn a_node_over_the_size_is_limit_before_anything_is_read() {
            let limits = NodeLimits {
                fanout: 4096,
                max_bytes: 100,
            };
            let node = leaf_cbor(&(1..=20).collect::<Vec<u32>>());
            assert!(node.len() > 100);
            assert_eq!(
                Node::<Item, BlobRef>::decode_with(&node, 0, limits).map(|n| n.count),
                Err(FormatError::Limit)
            );
            // Junk of that length is Limit, not a CBOR error.
            assert_eq!(
                Node::<Item, BlobRef>::decode_with(&[0xff; 101], 0, limits).map(|n| n.count),
                Err(FormatError::Limit)
            );
            let exact = leaf_cbor(&[1, 2, 3, 4, 5, 6, 7, 8]);
            let limits = NodeLimits {
                fanout: 4096,
                max_bytes: exact.len(),
            };
            assert!(Node::<Item, BlobRef>::decode_with(&exact, 0, limits).is_ok());
            let limits = NodeLimits {
                max_bytes: exact.len() - 1,
                ..limits
            };
            assert_eq!(
                Node::<Item, BlobRef>::decode_with(&exact, 0, limits).map(|n| n.count),
                Err(FormatError::Limit)
            );
        }

        /// The largest located ref the CDDL allows: 255 shard IDs, the widest numbers.
        fn largest_located() -> LocatedRef {
            let mut record = record(9, u64::MAX);
            record.size_class = 24;
            record.k = 255;
            record.m = 0;
            record.shard_ids = vec![record.shard_ids[0]; 255];
            record.wrap_epoch = crate::table::test_support::epoch(u32::MAX);
            let mut reference = blob_ref(9);
            reference.epoch = Some(crate::table::test_support::epoch(u32::MAX));
            LocatedRef::new(reference, record, 8_000_000, 8_000_000)
        }

        #[test]
        fn four_thousand_ninety_six_longest_first_keys_with_the_largest_located_refs_write() {
            // The inner node of the location tree and pack table at its worst: 4,096 children,
            // each with a first key of 4,096 bytes and a located ref of 255 shard IDs, which
            // before the size bound made one node of about 36 MiB.
            let mut placed: Vec<(u8, Vec<u8>)> = Vec::new();
            let mut writer: TreeWriter<Fat, LocatedRef, _> =
                TreeWriter::new(|level, bytes: &[u8]| {
                    placed.push((level, bytes.to_vec()));
                    Ok(largest_located())
                });
            for n in 0..4096u32 {
                let first = Fat::new(n, 4096, 0);
                writer
                    .add_child(
                        0,
                        Child {
                            first_key: first.key,
                            reference: largest_located(),
                            count: 4096,
                        },
                    )
                    .expect("adds");
            }
            writer.previous = Some(Fat::new(4095, 4096, 0).key);
            writer.push(Fat::new(5000, 4096, 0)).expect("pushes");
            let root = writer
                .finish()
                .expect("a tree of the largest children writes");
            assert!(root.level >= 2);
            assert_ne!(placed.len(), 0);
            for (level, bytes) in &placed {
                assert!(bytes.len() <= crate::tree::MAX_NODE_BYTES, "level {level}");
                if *level > 0 {
                    Node::<Fat, LocatedRef>::decode_with(bytes, *level, NodeLimits::FORMAT_0)
                        .expect("reads back");
                }
            }
        }

        #[test]
        fn sixteen_levels_hold_two_of_the_largest_entries_per_node() {
            // The smallest bound that holds two entries of 20 bytes each: every node of a full
            // tree holds exactly two, so 2^16 entries need 16 levels and one more needs 17.
            // An entry at least as large as any child (a 4-byte key, the reference and a count
            // of up to 2^15), so no node holds a third of either.
            let pad = ref_len() + 8;
            let entry = Fat::new(1, 4, pad);
            let child = 1 + (1 + 5) + (1 + ref_len()) + 1 + head_len(1 << 15);
            assert!(entry.encoded_len() >= child && 3 * child > 2 * entry.encoded_len());
            let limits = NodeLimits {
                fanout: 4096,
                max_bytes: 4 + 1 + 2 * entry.encoded_len(),
            };
            let n = 1u32 << 16;
            let (_, root) = fat_write(&fats(n, 4, pad), limits).expect("16 levels hold 2^16");
            assert_eq!(root.level, 15);
            assert_eq!(
                fat_write(&fats(n + 1, 4, pad), limits).map(|_| ()),
                Err(WriteError::Format(FormatError::Limit))
            );
        }
    }

    #[test]
    fn an_error_of_the_place_function_stops_the_tree() {
        let mut calls = 0;
        let mut writer = TreeWriter::with_fanout(
            |_: u8, _: &[u8]| -> Result<BlobRef, WriteError> {
                calls += 1;
                Err(WriteError::Sequence)
            },
            2,
        );
        writer.push(item(1)).expect("buffered");
        writer.push(item(2)).expect("buffered");
        assert_eq!(writer.push(item(3)), Err(WriteError::Sequence));
        assert_eq!(calls, 1);
    }

    #[test]
    fn a_sealed_tree_holds_blobs_whose_references_match_them() {
        let items: Vec<Item> = (1..=10).map(item).collect();
        let (blobs, root) = write_sealed_tree(items, &node_key()).expect("builds");
        assert_eq!(blobs.len(), 1);
        assert_eq!(root.reference.blob_id, *blobs[0].blob_id());
        assert_eq!(root.reference.epoch, Some(epoch(2)));
        assert!(root.reference.matches(blobs[0].sealed()));
        assert_eq!((root.level, root.count), (0, 10));
        // Sealed under the wrong kind of key, the tree is refused rather than sealed.
        let index = MetaKey::derive(
            &kek(5),
            MetaContext::new(vault(), MetaKind::Index, epoch(2)),
        )
        .expect("derives");
        assert_eq!(
            write_sealed_tree([item(1)], &index).map(|_| ()),
            Err(WriteError::Format(FormatError::Binding))
        );
    }
}
