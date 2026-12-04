//! Building a tree.

use std::marker::PhantomData;

use crypthix_types::format_error::FormatError;

use crate::blob::{MetaKey, SealedMeta, SplitKey, seal_meta_blob};
use crate::error::WriteError;
use crate::table::BlobRef;
use crate::tree::node::{Child, Node, child_len_with, encode_leaf, entry_len};
use crate::tree::open_node::OpenNode;
use crate::tree::{MAX_DEPTH, NodeLimits, NodePlacer, TreeEntry, TreeRef, TreeRoot};

/// Builds a tree from entries pushed in strictly increasing key order, one level at a time. Each
/// level is cut into nodes by the rule of FS-95 (`split_rule`): a node ends at a natural cut,
/// the item whose keyed word makes it a candidate, if at least 16 items have passed since the
/// previous candidate, and at the bounds of 4,096 items and
/// [`MAX_NODE_BYTES`](crate::tree::MAX_NODE_BYTES) bytes of CBOR, the array head included,
/// whatever the keys are. The same rule cuts the inner nodes from the children below, by each
/// child's first key. A node's start carries no state except one number, the count of items
/// since the last candidate, which is 0 at the start of a level and after a natural cut and
/// otherwise follows from the 15 items before (FS-95 item 9), so the cuts are a function of the
/// sorted content and the key and no history shows in the nodes (section 10.5). A child counts
/// at the size its placer gives ([`NodePlacer::cut_len`]), which never depends on where the
/// child was stored.
///
/// Memory is one pending node per level (at most 16 of at most 2 MiB, FS-95), whatever the
/// number of entries, and what the placer holds. Every node is read back with the reader's own
/// checks before it is handed to the placer, so a writer refuses what a reader would reject.
///
/// The `placer` stores one finished node and says what a parent keeps of it. A plain function
/// from a node's level and CBOR to a [`BlobRef`] is one ([`write_sealed_tree`]): the key table
/// and the path index. For the location tree and the pack table the placer decides where a
/// parent lies before the parent is encoded, since a child that shares its parent's pack is
/// written in the short form, and returns the full reference to the root (`NodePlacer`).
pub struct TreeWriter<'key, E, R, P: NodePlacer> {
    placer: P,
    split: &'key SplitKey,
    limits: NodeLimits,
    /// The pending entries of level 0.
    leaf: OpenNode<E>,
    /// `inner[i]` holds the pending children of nodes at level `i + 1`.
    inner: Vec<OpenNode<Child<P::Handle>>>,
    /// The last key pushed.
    previous: Option<Vec<u8>>,
    marker: PhantomData<R>,
}

impl<'key, E: TreeEntry, R: TreeRef, P> TreeWriter<'key, E, R, P>
where
    P: NodePlacer<Ref = R>,
{
    /// A writer that hands each finished node to `placer` and cuts nodes with `split`, which must
    /// be the key of the entries' tree (`Binding` at the first push otherwise).
    pub fn new(placer: P, split: &'key SplitKey) -> Self {
        Self::with_limits(placer, split, NodeLimits::for_writing())
    }

    /// A writer with a narrower fan-out, to test deep trees without millions of entries.
    #[cfg(test)]
    pub(crate) const fn with_fanout(placer: P, split: &'key SplitKey, fanout: usize) -> Self {
        Self::with_limits(placer, split, NodeLimits::with_fanout(fanout))
    }

    /// A writer with the bounds and parameters of a node given, to test with small nodes.
    pub(crate) const fn with_limits(placer: P, split: &'key SplitKey, limits: NodeLimits) -> Self {
        Self {
            placer,
            split,
            limits,
            leaf: OpenNode::new(),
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
    ///   `Binding` if the split key is that of another kind of tree, with `Limit` if the tree
    ///   would pass 16 levels or the entry alone does not fit a node, or the error a reader
    ///   would give for a node that includes the entry.
    /// - Any error of the placer.
    pub fn push(&mut self, entry: E) -> Result<(), WriteError> {
        self.check_kind()?;
        let key = entry.key();
        if self
            .previous
            .as_ref()
            .is_some_and(|last| last.as_slice() >= key.as_ref())
        {
            return Err(FormatError::Merkle.into());
        }
        let len = entry_len(&entry)?;
        if self.leaf.cut_before(len, self.limits) {
            self.flush_leaf()?;
        }
        // An entry that does not fit an empty node does not fit at all.
        if !self.leaf.fits(len, self.limits) {
            return Err(FormatError::Limit.into());
        }
        let word = self.split.word(0, &key);
        // One buffer for the last key, reused for every entry.
        match &mut self.previous {
            Some(last) => {
                last.clear();
                last.extend_from_slice(&key);
            }
            None => self.previous = Some(key.to_vec()),
        }
        drop(key);
        self.leaf.add(entry, len, word, self.limits);
        Ok(())
    }

    fn check_kind(&self) -> Result<(), WriteError> {
        if self.split.kind() == E::KIND {
            Ok(())
        } else {
            Err(FormatError::Binding.into())
        }
    }

    /// Finishes the tree and returns what commits to it.
    ///
    /// # Errors
    ///
    /// The errors of [`push`](Self::push).
    pub fn finish(mut self) -> Result<TreeRoot<R>, WriteError> {
        self.check_kind()?;
        if self.inner.is_empty() {
            let count = self.leaf.len() as u64;
            let bytes = encode_leaf(self.leaf.items())?;
            Node::<E, R>::decode_with(&bytes, 0, self.limits)?;
            let handle = self.placer.place_leaf(&bytes)?;
            let reference = self.placer.finish_root(handle)?;
            return Ok(TreeRoot::new(reference, 0, count));
        }
        self.flush_leaf()?;
        // Push each level up into the next until one level is left: that level is the root. A
        // level is only ever made by a node of the level below closing, and the last node of the
        // level below is pushed up here too, so the root has at least two children.
        let mut index = 0;
        while index + 1 < self.inner.len() {
            self.flush_inner(index)?;
            index += 1;
        }
        let children = self.inner[index].take();
        let level = u8::try_from(index + 1).map_err(|_| FormatError::Limit)?;
        let (handle, count) = self.place_inner(level, &children)?;
        let reference = self.placer.finish_root(handle)?;
        Ok(TreeRoot::new(reference, level, count))
    }

    fn flush_leaf(&mut self) -> Result<(), WriteError> {
        let entries = self.leaf.take();
        let bytes = encode_leaf(&entries)?;
        Node::<E, R>::decode_with(&bytes, 0, self.limits)?;
        let first_key = entries
            .first()
            .map_or_else(Vec::new, |entry| entry.key().into_owned());
        let reference = self.placer.place_leaf(&bytes)?;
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

    /// Encodes, checks and places an inner node, and returns its handle and leaf count. The
    /// placer encodes it, since where the node lies decides the form of its children's
    /// references; the bytes are checked as a reader of the node at that place would check
    /// them, and stored exactly as checked.
    fn place_inner(
        &mut self,
        level: u8,
        children: &[Child<P::Handle>],
    ) -> Result<(P::Handle, u64), WriteError> {
        if level >= MAX_DEPTH {
            return Err(FormatError::Limit.into());
        }
        let bytes = self.placer.encode_inner(level, children)?;
        let stub = self.placer.parent_stub();
        let node = Node::<E, R>::decode_under(&bytes, level, self.limits, stub.as_ref())?;
        Ok((self.placer.place_inner(level, &bytes)?, node.count))
    }

    /// Adds a child of a node at level `index` to the pending node at level `index + 1`.
    fn add_child(&mut self, index: usize, child: Child<P::Handle>) -> Result<(), WriteError> {
        if self.inner.len() == index {
            self.inner.push(OpenNode::new());
        }
        let len = child_len_with(
            child.first_key.len(),
            child.count,
            self.placer.cut_len(&child.reference)?,
        )?;
        if self.inner[index].cut_before(len, self.limits) {
            self.flush_inner(index)?;
        }
        if !self.inner[index].fits(len, self.limits) {
            return Err(FormatError::Limit.into());
        }
        let level = u8::try_from(index + 1).map_err(|_| FormatError::Limit)?;
        let word = self.split.word(level, &child.first_key);
        self.inner[index].add(child, len, word, self.limits);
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

/// The bounds and parameters of a node for [`tree_shape`]: the format's are 4,096, 2,097,152, 16
/// and 5 ([`MAX_FANOUT`](crate::tree::MAX_FANOUT) and the constants beside it).
#[cfg(feature = "vectors")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ShapeLimits {
    /// Most items in a node.
    pub fanout: usize,
    /// Most bytes of CBOR in a node.
    pub max_bytes: usize,
    /// Fewest items between two natural boundaries.
    pub min_items: usize,
    /// An item is a candidate for a natural boundary with probability 2^-`target_shift`.
    pub target_shift: u32,
}

/// Builds a tree of `entries` with the given bounds of a node, cut by `split`, every node
/// referred to by `reference`, and returns its shape. Public only with the `vectors` feature, for the
/// vector runners, which test the split rule at the format's bounds and at small ones.
///
/// # Errors
///
/// The errors of [`TreeWriter::push`] and [`TreeWriter::finish`].
#[cfg(feature = "vectors")]
pub fn tree_shape<E: TreeEntry, R: TreeRef>(
    entries: impl IntoIterator<Item = E>,
    reference: &R,
    split: &SplitKey,
    shape: ShapeLimits,
) -> Result<TreeShape, WriteError> {
    let limits = NodeLimits {
        fanout: shape.fanout,
        max_bytes: shape.max_bytes,
        min_items: shape.min_items,
        target_shift: shape.target_shift,
    };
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
        split,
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
    write_sealed(entries, key, NodeLimits::for_writing())
}

/// [`write_sealed_tree`] with the bounds and parameters of a node given. Public only with the
/// `vectors` feature, for the fuzz fixtures that need a tree split by size or by count, which the
/// keyed cuts of the format's own parameters almost never give.
///
/// # Errors
///
/// As [`write_sealed_tree`].
///
/// # Panics
///
/// As [`write_sealed_tree`].
#[cfg(feature = "vectors")]
pub fn write_sealed_tree_with<E: TreeEntry>(
    entries: impl IntoIterator<Item = E>,
    key: &MetaKey,
    shape: ShapeLimits,
) -> Result<(Vec<SealedMeta>, TreeRoot<BlobRef>), WriteError> {
    write_sealed(
        entries,
        key,
        NodeLimits {
            fanout: shape.fanout,
            max_bytes: shape.max_bytes,
            min_items: shape.min_items,
            target_shift: shape.target_shift,
        },
    )
}

fn write_sealed<E: TreeEntry>(
    entries: impl IntoIterator<Item = E>,
    key: &MetaKey,
    limits: NodeLimits,
) -> Result<(Vec<SealedMeta>, TreeRoot<BlobRef>), WriteError> {
    if key.context().kind() != E::KIND {
        return Err(FormatError::Binding.into());
    }
    let epoch = key.context().epoch();
    let mut blobs: Vec<SealedMeta> = Vec::new();
    let mut writer = TreeWriter::with_limits(
        |_level: u8, cbor: &[u8]| {
            let sealed = seal_meta_blob(key, cbor)?;
            let reference = BlobRef::to_sealed(*sealed.blob_id(), sealed.sealed(), Some(epoch));
            blobs.push(sealed);
            Ok(reference)
        },
        key.split_key(),
        limits,
    );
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
    use crate::tree::test_support::{
        Item, inner_cbor, item, key_bytes, leaf_cbor, node_key, split,
    };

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
            split(),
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
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
        // A key that goes back across a node boundary, above the first key of the
        // previous node and not above its last, passes the check inside each node and the
        // order of the children above, so only `push`'s own check refuses it.
        for keys in [&[1u32, 2, 3, 4, 3][..], &[1, 2, 3, 4, 2], &[1, 2, 3, 4, 1]] {
            let mut writer =
                TreeWriter::with_fanout(|_level: u8, _bytes: &[u8]| Ok(fake(1)), split(), 4);
            let mut result = Ok(());
            for key in keys {
                result = result.and(writer.push(item(*key)));
            }
            assert_eq!(result, merkle, "{keys:?} refused at the push");
        }
    }

    /// An entry that writes what its own reader refuses (the leaf is read back through
    /// the reader's checks before it is placed).
    #[derive(Clone, PartialEq, Eq, Debug)]
    struct Odd(u32);

    impl crate::tree::TreeEntry for Odd {
        const KIND: crate::blob::MetaKind = crate::blob::MetaKind::KeyTable;

        fn key(&self) -> std::borrow::Cow<'_, [u8]> {
            std::borrow::Cow::Owned(self.0.to_be_bytes().to_vec())
        }

        fn write(&self, encoder: &mut crypthix_types::cbor::Encoder) -> Result<(), FormatError> {
            encoder.map(|map| {
                map.entry(-1, |e| {
                    e.bytes(&self.0.to_be_bytes());
                    Ok(())
                })?;
                map.entry(-2, |e| {
                    e.uint(300);
                    Ok(())
                })
            })
        }

        fn read(item: crypthix_types::cbor::Decoder<'_>) -> Result<Self, FormatError> {
            let mut map = item.map()?;
            let key = u32::from_be_bytes(map.required(-1)?.bytes_exact()?);
            if map.required(-2)?.uint()? > 255 {
                return Err(FormatError::Schema);
            }
            map.finish()?;
            Ok(Self(key))
        }
    }

    #[test]
    fn a_leaf_the_reader_would_refuse_is_never_placed() {
        for many in [1u32, 40] {
            let mut placed = 0usize;
            let mut writer = TreeWriter::with_fanout(
                |_level: u8, _bytes: &[u8]| {
                    placed += 1;
                    Ok(fake(1))
                },
                split(),
                4,
            );
            let mut result = Ok(());
            for key in 1..=many {
                result = result.and(writer.push(Odd(key)));
            }
            let result = result.and_then(|()| writer.finish().map(|_| ()));
            assert_eq!(
                result,
                Err(WriteError::Format(FormatError::Schema)),
                "{many}"
            );
            assert_eq!(placed, 0, "{many} entries: nothing placed");
        }
    }

    mod size {
        use super::*;
        use crate::table::LocatedRef;
        use crate::table::test_support::{blob_ref, record};
        use crate::tree::test_support::{Fat, head_len, model_widths, ref_cbor, split};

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
                split(),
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
            let limits = NodeLimits::sized(4096, 1000);
            let entries = fats(50, 8, 100);
            let (placed, _) = fat_write(&entries, limits).expect("writes");
            let widths = widths_of(&placed, limits);
            assert_eq!(widths, model_widths(&entries, ref_len(), limits, split()));
            assert!(widths[0].len() > 1 && widths[0][0] < 50);
        }

        #[test]
        #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
        fn a_node_of_exactly_the_size_is_one_node_and_one_byte_less_makes_two() {
            // Counts that change the array head (23 and 24, 255 and 256) and some that do not.
            for n in [2u32, 5, 23, 24, 25, 255, 256, 257] {
                let entries = fats(n, 4, 100);
                let exact =
                    4 + head_len(n as usize) + entries.iter().map(Fat::encoded_len).sum::<usize>();
                let at = |max_bytes| NodeLimits::sized(4096, max_bytes);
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
            let limits = NodeLimits::sized(4096, 100);
            let big = [Fat::new(1, 4, 200)];
            assert_eq!(
                fat_write(&big, limits).map(|_| ()),
                Err(WriteError::Format(FormatError::Limit))
            );
        }

        #[test]
        fn a_child_that_does_not_fit_an_empty_inner_node_is_refused_when_it_is_added() {
            // A leaf of these entries fits 60 bytes, a child (a key and a reference of about 80
            // bytes) does not: the refusal comes at the push that closes the first leaf, not
            // later at finish (FS-95 item 1 says a valid child always fits, so this is the
            // guard for a limit that is too small for the references it is given).
            let limits = NodeLimits::sized(4096, 60);
            let mut writer =
                TreeWriter::with_limits(|_level: u8, _bytes: &[u8]| Ok(fake(1)), split(), limits);
            let mut failed_at = None;
            for key in 1..=12u32 {
                if let Err(error) = writer.push(item(key)) {
                    assert_eq!(error, WriteError::Format(FormatError::Limit));
                    failed_at = Some(key);
                    break;
                }
            }
            assert!(failed_at.is_some(), "refused while pushing, before finish");
        }

        #[test]
        #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
        fn inner_nodes_are_split_by_size_too() {
            // Long first keys: a child is about 200 bytes, a leaf holds 3 entries.
            let limits = NodeLimits::sized(4096, 700);
            let entries = fats(200, 120, 10);
            let (placed, root) = fat_write(&entries, limits).expect("writes");
            let widths = widths_of(&placed, limits);
            assert_eq!(widths, model_widths(&entries, ref_len(), limits, split()));
            assert!(widths.len() >= 3, "{widths:?}");
            assert_eq!(root.count, 200);
        }

        #[test]
        fn a_node_over_the_size_is_limit_before_anything_is_read() {
            let limits = NodeLimits::sized(4096, 100);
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
            let limits = NodeLimits::sized(4096, exact.len());
            assert!(Node::<Item, BlobRef>::decode_with(&exact, 0, limits).is_ok());
            let limits = NodeLimits::sized(4096, exact.len() - 1);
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
        #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
        fn four_thousand_ninety_six_longest_first_keys_with_the_largest_located_refs_write() {
            // The inner node of the location tree and pack table at its worst: 4,096 children,
            // each with a first key of 4,096 bytes and a located ref of 255 shard IDs, which
            // before the size bound made one node of about 36 MiB.
            let mut placed: Vec<(u8, Vec<u8>)> = Vec::new();
            let mut writer: TreeWriter<'_, Fat, LocatedRef, _> = TreeWriter::new(
                |level, bytes: &[u8]| {
                    placed.push((level, bytes.to_vec()));
                    Ok(largest_located())
                },
                split(),
            );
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
        #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
        fn sixteen_levels_hold_two_of_the_largest_entries_per_node() {
            // The smallest bound that holds two entries of 20 bytes each: every node of a full
            // tree holds exactly two, so 2^16 entries need 16 levels and one more needs 17.
            // An entry at least as large as any child (a 4-byte key, the reference and a count
            // of up to 2^15), so no node holds a third of either.
            let pad = ref_len() + 8;
            let entry = Fat::new(1, 4, pad);
            let child = 1 + (1 + 5) + (1 + ref_len()) + 1 + head_len(1 << 15);
            assert!(entry.encoded_len() >= child && 3 * child > 2 * entry.encoded_len());
            let limits = NodeLimits::sized(4096, 4 + 1 + 2 * entry.encoded_len());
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
    fn a_split_key_of_another_kind_of_tree_is_refused_at_the_first_push_and_at_finish() {
        let index = MetaKey::derive(
            &kek(5),
            MetaContext::new(vault(), MetaKind::Index, epoch(2)),
        )
        .expect("derives");
        let place = |_: u8, _: &[u8]| -> Result<BlobRef, WriteError> { Ok(fake(1)) };
        let mut writer = TreeWriter::new(place, index.split_key());
        assert_eq!(
            writer.push(item(1)),
            Err(WriteError::Format(FormatError::Binding))
        );
        let writer = TreeWriter::<Item, BlobRef, _>::new(place, index.split_key());
        assert_eq!(
            writer.finish().map(|_| ()),
            Err(WriteError::Format(FormatError::Binding))
        );
    }

    #[test]
    fn the_format_parameters_are_the_documented_ones() {
        let format = NodeLimits::FORMAT_0;
        assert_eq!(
            (
                format.fanout,
                format.max_bytes,
                format.min_items,
                format.target_shift
            ),
            (4096, 2_097_152, 16, 5)
        );
    }

    #[test]
    fn an_error_of_the_place_function_stops_the_tree() {
        let mut calls = 0;
        let mut writer = TreeWriter::with_fanout(
            |_: u8, _: &[u8]| -> Result<BlobRef, WriteError> {
                calls += 1;
                Err(WriteError::Sequence)
            },
            split(),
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
