//! One node of a tree: its CBOR form and every check a reader makes on it.

use std::borrow::Cow;
use std::fmt;

use crypthix_types::cbor::{Document, Encoder, Limits};
use crypthix_types::format_error::FormatError;

use crate::tree::{NodeLimits, TreeEntry, TreeRef};

/// A child entry of an inner node: `{-1 first key, -2 reference, -3 leaf count}`. Its `Debug`
/// leaves the first key out, which in the path index is a path (M-39).
#[derive(Clone)]
pub struct Child<R> {
    /// The first key of the child node.
    pub(crate) first_key: Vec<u8>,
    /// The child node: a reference, or what a [`NodePlacer`](crate::tree::NodePlacer) keeps
    /// of one.
    pub(crate) reference: R,
    /// The number of entries below it.
    pub(crate) count: u64,
}

impl<R: fmt::Debug> fmt::Debug for Child<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Child")
            .field("reference", &self.reference)
            .field("count", &self.count)
            .finish_non_exhaustive()
    }
}

/// What a node holds.
#[derive(Debug)]
pub(crate) enum Body<E, R> {
    /// Entries, at level 0.
    Leaf(Vec<E>),
    /// Children, at any other level.
    Inner(Vec<Child<R>>),
}

/// A node that passed every check that needs no other node.
#[derive(Debug)]
pub(crate) struct Node<E, R> {
    pub(crate) body: Body<E, R>,
    /// The entries below it.
    pub(crate) count: u64,
    /// The bytes of the node's CBOR, which a cache of decoded nodes counts (the decoded form is
    /// of the same order, a few times at most).
    pub(crate) plain_len: usize,
}

/// The most entries a node at `level` can hold below it: `fanout^(level + 1)`, or `u64::MAX`
/// where that overflows.
pub(crate) fn capacity(fanout: usize, level: u8) -> u64 {
    let fanout = u64::try_from(fanout).unwrap_or(u64::MAX);
    (0..=level)
        .try_fold(1u64, |total, _| total.checked_mul(fanout))
        .unwrap_or(u64::MAX)
}

/// The CBOR of a leaf node.
pub(crate) fn encode_leaf<E: TreeEntry>(entries: &[E]) -> Result<Vec<u8>, FormatError> {
    encode_node(0, |e| {
        for entry in entries {
            entry.write(e)?;
        }
        Ok(())
    })
}

/// Writes one child of an inner node.
#[cfg(test)]
fn write_child<R: TreeRef>(e: &mut Encoder, child: &Child<R>) -> Result<(), FormatError> {
    e.map(|map| {
        map.entry(-1, |e| {
            e.bytes(&child.first_key);
            Ok(())
        })?;
        map.entry(-2, |e| child.reference.write(e))?;
        map.entry(-3, |e| {
            e.uint(child.count);
            Ok(())
        })
    })
}

/// The CBOR of an inner node.
pub(crate) fn encode_inner<R: TreeRef>(
    level: u8,
    children: &[Child<R>],
) -> Result<Vec<u8>, FormatError> {
    encode_inner_by(level, children, |e, _, child| child.reference.write(e))
}

/// The CBOR of an inner node whose children's references `write` writes, given each child and
/// its position: a placer that writes a child in the short or the full form by where its
/// parent lies.
pub(crate) fn encode_inner_by<H>(
    level: u8,
    children: &[Child<H>],
    mut write: impl FnMut(&mut Encoder, usize, &Child<H>) -> Result<(), FormatError>,
) -> Result<Vec<u8>, FormatError> {
    encode_node(level, |e| {
        for (index, child) in children.iter().enumerate() {
            e.map(|map| {
                map.entry(-1, |e| {
                    e.bytes(&child.first_key);
                    Ok(())
                })?;
                map.entry(-2, |e| write(e, index, child))?;
                map.entry(-3, |e| {
                    e.uint(child.count);
                    Ok(())
                })
            })?;
        }
        Ok(())
    })
}

/// The bytes of one entry's CBOR, which is the same wherever it sits in a node.
pub(crate) fn entry_len<E: TreeEntry>(entry: &E) -> Result<usize, FormatError> {
    let mut encoder = Encoder::new();
    entry.write(&mut encoder)?;
    Ok(encoder.finish(&Limits::FORMAT_0)?.len())
}

/// The bytes of one child's CBOR.
#[cfg(test)]
pub(crate) fn child_len<R: TreeRef>(child: &Child<R>) -> Result<usize, FormatError> {
    child_len_with(
        child.first_key.len(),
        child.count,
        child.reference.cut_len()?,
    )
}

/// The bytes of a child whose key has `key_len` bytes, whose count is `count` and whose
/// reference takes `reference_len`: the map head, the three keys and their values.
pub(crate) fn child_len_with(
    key_len: usize,
    count: u64,
    reference_len: usize,
) -> Result<usize, FormatError> {
    let mut encoder = Encoder::new();
    encoder.map(|map| {
        map.entry(-1, |e| {
            e.bytes(&vec![0; key_len]);
            Ok(())
        })?;
        map.entry(-2, |e| {
            e.bytes(&vec![0; reference_len]);
            Ok(())
        })?;
        map.entry(-3, |e| {
            e.uint(count);
            Ok(())
        })
    })?;
    let framed = encoder.finish(&Limits::FORMAT_0)?.len();
    // The reference was written as a byte string: swap its head for the bare item.
    Ok(framed - head_len(reference_len))
}

/// The bytes of the head of a byte string of `len` bytes.
const fn head_len(len: usize) -> usize {
    match len {
        0..=23 => 1,
        24..=255 => 2,
        256..=65_535 => 3,
        _ => 5,
    }
}

/// The bytes of a node of `count` items that take `items` bytes together: the map head, key -1
/// and the level (one byte each, since a level is at most 15), key -2, and the array head,
/// which grows with `count` (1 byte up to 23 items, 2 up to 255, 3 up to 65,535).
pub(crate) const fn node_len(count: usize, items: usize) -> usize {
    let head = match count {
        0..=23 => 1,
        24..=255 => 2,
        _ => 3,
    };
    4 + head + items
}

/// `{-1 level, -2 [items]}`.
fn encode_node(
    level: u8,
    items: impl FnOnce(&mut Encoder) -> Result<(), FormatError>,
) -> Result<Vec<u8>, FormatError> {
    let mut encoder = Encoder::new();
    encoder.map(|map| {
        map.entry(-1, |e| {
            e.uint(u64::from(level));
            Ok(())
        })?;
        map.entry(-2, |e| e.array(items))
    })?;
    encoder.finish(&Limits::FORMAT_0)
}

impl<E: TreeEntry, R: TreeRef> Node<E, R> {
    /// Reads a node that must be at `level`, with at most `fanout` entries. The checks run in
    /// this order and the first failure is the error (FS-93): the length against the size
    /// bound (`Limit`), the CBOR and the schema of
    /// `{-1 level, -2 items}`, the level (`Merkle`), the width before any item is read
    /// (`Limit`), then each item in turn and the order of keys (`Merkle`), the child counts
    /// (`Merkle`).
    ///
    /// # Errors
    ///
    /// The [`FormatError`] of the first failing check above.
    #[cfg(test)]
    pub(crate) fn decode(bytes: &[u8], level: u8, fanout: usize) -> Result<Self, FormatError> {
        Self::decode_with(bytes, level, NodeLimits::with_fanout(fanout))
    }

    /// [`decode`](Self::decode) with both bounds of a node given. A child written in the short
    /// form of a located ref (FS-58) is `Schema`: nothing says which pack it lies in.
    pub(crate) fn decode_with(
        bytes: &[u8],
        level: u8,
        limits: NodeLimits,
    ) -> Result<Self, FormatError> {
        Self::decode_under(bytes, level, limits, None)
    }

    /// [`decode_with`](Self::decode_with) for a node read through `parent`, its own resolved
    /// reference: a child in the short form lies in the parent's pack and comes out as the full
    /// reference with the parent's record, never as the short form.
    pub(crate) fn decode_under(
        bytes: &[u8],
        level: u8,
        limits: NodeLimits,
        parent: Option<&R>,
    ) -> Result<Self, FormatError> {
        // The size comes first, from the length alone, before anything is parsed or allocated.
        if bytes.len() > limits.max_bytes {
            return Err(FormatError::Limit);
        }
        let fanout = limits.fanout;
        let document = Document::parse(bytes, &Limits::FORMAT_0)?;
        let mut map = document.root().map()?;
        let declared = map.required(-1)?.uint()?;
        let items = map.required(-2)?.array()?;
        map.finish()?;
        if declared != u64::from(level) {
            return Err(FormatError::Merkle);
        }
        // The width comes from the array's head: nothing is read or allocated for a node that
        // is too wide.
        if items.len() > fanout {
            return Err(FormatError::Limit);
        }
        if level == 0 {
            let mut entries: Vec<E> = Vec::with_capacity(items.len());
            for item in items {
                let entry = E::read(item?)?;
                if entries.last().is_some_and(|last| last.key() >= entry.key()) {
                    return Err(FormatError::Merkle);
                }
                entries.push(entry);
            }
            let count = entries.len() as u64;
            return Ok(Self {
                body: Body::Leaf(entries),
                count,
                plain_len: bytes.len(),
            });
        }
        let most = capacity(fanout, level - 1);
        let mut children: Vec<Child<R>> = Vec::with_capacity(items.len());
        let mut total = 0u64;
        for item in items {
            let mut fields = item?.map()?;
            let first_key = fields.required(-1)?.bytes()?.to_vec();
            E::check_child_key(&first_key)?;
            let reference = R::read_child(fields.required(-2)?, parent)?;
            let count = fields.required(-3)?.uint()?;
            fields.finish()?;
            let ordered = children
                .last()
                .is_none_or(|last| last.first_key < first_key);
            if !ordered || count == 0 || count > most {
                return Err(FormatError::Merkle);
            }
            total = total.checked_add(count).ok_or(FormatError::Merkle)?;
            children.push(Child {
                first_key,
                reference,
                count,
            });
        }
        if children.is_empty() {
            return Err(FormatError::Merkle);
        }
        Ok(Self {
            body: Body::Inner(children),
            count: total,
            plain_len: bytes.len(),
        })
    }

    /// The first key of the node, or `None` for an empty leaf.
    pub(crate) fn first_key(&self) -> Option<Cow<'_, [u8]>> {
        match &self.body {
            Body::Leaf(entries) => entries.first().map(TreeEntry::key),
            Body::Inner(children) => children
                .first()
                .map(|child| Cow::Borrowed(child.first_key.as_slice())),
        }
    }

    /// The last key of a leaf, or the first key of the last child of an inner node: the
    /// largest key the node shows without reading a child.
    pub(crate) fn last_key(&self) -> Option<Cow<'_, [u8]>> {
        match &self.body {
            Body::Leaf(entries) => entries.last().map(TreeEntry::key),
            Body::Inner(children) => children
                .last()
                .map(|child| Cow::Borrowed(child.first_key.as_slice())),
        }
    }
}

/// Reads one node on its own and returns the number of entries below it: the node checks of
/// `Node::decode` with the format's fan-out, for the TV-10 runner and the fuzz targets. `parent`
/// is the reference the node was read through, which resolves a short child (FS-58).
/// Public only with the `vectors` feature.
///
/// # Errors
///
/// The [`FormatError`] of the first failing check.
#[cfg(feature = "vectors")]
pub fn node_count<E: TreeEntry, R: TreeRef>(
    bytes: &[u8],
    level: u8,
    parent: Option<&R>,
) -> Result<u64, FormatError> {
    Ok(Node::<E, R>::decode_under(bytes, level, NodeLimits::FORMAT_0, parent)?.count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::BlobRef;
    use crate::table::test_support::{array, blob_ref, bstr, map, uint};
    use crate::tree::test_support::{ChildSpec, Item, inner_cbor, item, key_bytes, leaf_cbor};

    type N = Node<Item, BlobRef>;

    fn children(n: u32) -> Vec<ChildSpec> {
        (1..=n)
            .map(|i| {
                (
                    key_bytes(i * 10),
                    blob_ref(u8::try_from(i).expect("small")),
                    5,
                )
            })
            .collect()
    }

    #[test]
    fn a_child_length_counts_the_reference_at_its_cut_length() {
        use crate::table::test_support::{blob_ref, located};
        let child = Child {
            first_key: key_bytes(7),
            reference: located(3),
            count: 9,
        };
        let mut encoder = Encoder::new();
        write_child(&mut encoder, &child).expect("writes");
        let written = encoder.finish(&Limits::FORMAT_0).expect("one item").len();
        // The counted length is the widest full form: at least what this one takes.
        let counted = child_len(&child).expect("counts");
        assert!(counted >= written, "{counted} < {written}");
        assert_eq!(
            counted - written,
            located(3).cut_len().expect("cut") - {
                let mut e = Encoder::new();
                located(3).write(&mut e).expect("writes");
                e.finish(&Limits::FORMAT_0).expect("one item").len()
            }
        );
        // A blob ref has no placement: its cut length is the bytes it takes.
        let plain = Child {
            first_key: key_bytes(7),
            reference: blob_ref(1),
            count: 9,
        };
        let mut encoder = Encoder::new();
        write_child(&mut encoder, &plain).expect("writes");
        assert_eq!(
            child_len(&plain),
            Ok(encoder.finish(&Limits::FORMAT_0).expect("one item").len())
        );
    }

    #[test]
    fn a_short_child_resolves_against_the_parent_and_nowhere_else() {
        use crate::table::LocatedRef;
        use crate::table::test_support::{blob_ref, bstr, located, map, record, uint};
        let parent = LocatedRef::new(blob_ref(9), record(5, 5), 1_000, 300);
        let short = |offset: u64| {
            map(&[
                (-1, blob_ref_cbor(&blob_ref(3))),
                (-3, uint(offset)),
                (-4, uint(200)),
            ])
        };
        let child =
            |reference: Vec<u8>| map(&[(-1, bstr(&key_bytes(1))), (-2, reference), (-3, uint(4))]);
        let node = |reference: Vec<u8>| {
            map(&[
                (-1, uint(1)),
                (-2, crate::table::test_support::array(&[child(reference)])),
            ])
        };
        let limits = NodeLimits::FORMAT_0;
        let bytes = node(short(0));
        let read = L::decode_under(&bytes, 1, limits, Some(&parent)).expect("decodes");
        match read.body {
            Body::Inner(children) => {
                assert_eq!(children[0].reference.record, parent.record);
                assert_eq!(children[0].reference.offset, 0);
            }
            Body::Leaf(_) => panic!("inner"),
        }
        // No parent: the short form has no meaning.
        assert_eq!(
            L::decode_with(&bytes, 1, limits).map(|n| n.count),
            Err(FormatError::Schema)
        );
        // After the parent: Layout.
        assert_eq!(
            L::decode_under(&node(short(1_000)), 1, limits, Some(&parent)).map(|n| n.count),
            Err(FormatError::Layout)
        );
        // A full child in the same node keeps its own record.
        let mut full = Vec::new();
        {
            let mut e = Encoder::new();
            located(3).write(&mut e).expect("writes");
            full.extend(e.finish(&Limits::FORMAT_0).expect("one item"));
        }
        let read = L::decode_under(&node(full), 1, limits, Some(&parent)).expect("decodes");
        if let Body::Inner(children) = read.body {
            assert_eq!(children[0].reference.record, record(3, 3));
        }
        // A tree of blob refs never has the short form: its child is a map, not a bstr.
        let blob_node = N::decode_with(&node(short(0)), 1, limits);
        assert_eq!(blob_node.map(|n| n.count), Err(FormatError::Schema));
    }

    type L = Node<crate::table::LocationEntry, crate::table::LocatedRef>;

    fn blob_ref_cbor(reference: &crate::table::BlobRef) -> Vec<u8> {
        let mut e = Encoder::new();
        reference.write(&mut e).expect("writes");
        e.finish(&Limits::FORMAT_0).expect("one item")
    }

    #[test]
    fn capacity_is_fanout_to_the_level_plus_one_and_saturates() {
        assert_eq!(capacity(4096, 0), 4096);
        assert_eq!(capacity(4096, 1), 4096 * 4096);
        assert_eq!(capacity(4096, 4), 1 << 60);
        assert_eq!(capacity(4096, 5), u64::MAX);
        assert_eq!(capacity(4096, 15), u64::MAX);
        assert_eq!(capacity(4, 2), 64);
    }

    #[test]
    fn a_leaf_round_trips_and_reports_its_keys() {
        let entries: Vec<Item> = [3, 9, 20].map(item).to_vec();
        let bytes = encode_leaf(&entries).expect("encodes");
        assert_eq!(bytes, leaf_cbor(&[3, 9, 20]));
        let node = N::decode(&bytes, 0, 4096).expect("decodes");
        assert_eq!(node.count, 3);
        assert_eq!(node.first_key().as_deref(), Some(key_bytes(3).as_slice()));
        assert_eq!(node.last_key().as_deref(), Some(key_bytes(20).as_slice()));
        match node.body {
            Body::Leaf(read) => assert_eq!(read, entries),
            Body::Inner(_) => panic!("a level-0 node is a leaf"),
        }
        let empty = N::decode(&leaf_cbor(&[]), 0, 4096).expect("an empty leaf decodes");
        assert_eq!((empty.count, empty.first_key().is_none()), (0, true));
    }

    #[test]
    fn an_inner_node_round_trips_and_sums_its_counts() {
        let specs = children(3);
        let list: Vec<Child<BlobRef>> = specs
            .iter()
            .map(|(key, reference, count)| Child {
                first_key: key.clone(),
                reference: *reference,
                count: *count,
            })
            .collect();
        let bytes = encode_inner(1, &list).expect("encodes");
        assert_eq!(bytes, inner_cbor(1, &specs));
        let node = N::decode(&bytes, 1, 4096).expect("decodes");
        assert_eq!(node.count, 15);
        assert_eq!(node.first_key().as_deref(), Some(key_bytes(10).as_slice()));
        assert_eq!(node.last_key().as_deref(), Some(key_bytes(30).as_slice()));
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn the_width_limit_holds_at_its_exact_value() {
        let keys: Vec<u32> = (1..=4096).collect();
        assert_eq!(
            N::decode(&leaf_cbor(&keys), 0, 4096).map(|n| n.count),
            Ok(4096)
        );
        let keys: Vec<u32> = (1..=4097).collect();
        assert_eq!(
            N::decode(&leaf_cbor(&keys), 0, 4096).map(|n| n.count),
            Err(FormatError::Limit)
        );
        let small = |n: u32| -> Vec<ChildSpec> {
            children(n).into_iter().map(|(k, r, _)| (k, r, 1)).collect()
        };
        assert_eq!(
            N::decode(&inner_cbor(1, &small(4)), 1, 4).map(|n| n.count),
            Ok(4)
        );
        assert_eq!(
            N::decode(&inner_cbor(1, &small(5)), 1, 4).map(|n| n.count),
            Err(FormatError::Limit)
        );
        // The width is decided from the array's head, before an item is read: items that are
        // not entries at all are still `Limit` when there are too many.
        let junk = map(&[(-1, uint(0)), (-2, array(&vec![uint(0); 4097]))]);
        assert_eq!(
            N::decode(&junk, 0, 4096).map(|n| n.count),
            Err(FormatError::Limit)
        );
        let junk = map(&[(-1, uint(0)), (-2, array(&vec![uint(0); 4096]))]);
        assert_eq!(
            N::decode(&junk, 0, 4096).map(|n| n.count),
            Err(FormatError::Schema)
        );
    }

    #[test]
    fn the_level_must_be_the_expected_one() {
        let merkle = Err(FormatError::Merkle);
        assert_eq!(
            N::decode(&leaf_cbor(&[1]), 1, 4096).map(|n| n.count),
            merkle
        );
        assert_eq!(
            N::decode(&inner_cbor(1, &children(2)), 0, 4096).map(|n| n.count),
            merkle
        );
        assert_eq!(
            N::decode(&inner_cbor(1, &children(2)), 2, 4096).map(|n| n.count),
            merkle
        );
        // A level that is not a small integer is wrong, not a panic.
        assert_eq!(
            N::decode(&inner_cbor(u64::MAX, &children(2)), 1, 4096).map(|n| n.count),
            merkle
        );
    }

    #[test]
    fn keys_must_strictly_increase() {
        let merkle = Err(FormatError::Merkle);
        assert_eq!(
            N::decode(&leaf_cbor(&[1, 1]), 0, 4096).map(|n| n.count),
            merkle
        );
        assert_eq!(
            N::decode(&leaf_cbor(&[2, 1]), 0, 4096).map(|n| n.count),
            merkle
        );
        assert_eq!(
            N::decode(&leaf_cbor(&[1, 2, 3, 3]), 0, 4096).map(|n| n.count),
            merkle
        );
        let mut specs = children(3);
        specs[1].0 = specs[0].0.clone();
        assert_eq!(
            N::decode(&inner_cbor(1, &specs), 1, 4096).map(|n| n.count),
            merkle
        );
        let mut specs = children(3);
        specs.swap(0, 2);
        assert_eq!(
            N::decode(&inner_cbor(1, &specs), 1, 4096).map(|n| n.count),
            merkle
        );
    }

    #[test]
    fn child_counts_are_checked_with_checked_arithmetic() {
        let merkle = Err(FormatError::Merkle);
        let with_count = |level: u64, counts: &[u64]| {
            let specs: Vec<ChildSpec> = counts
                .iter()
                .enumerate()
                .map(|(i, count)| {
                    (
                        key_bytes(u32::try_from(i).expect("small")),
                        blob_ref(1),
                        *count,
                    )
                })
                .collect();
            N::decode(
                &inner_cbor(level, &specs),
                u8::try_from(level).expect("small"),
                4096,
            )
            .map(|n| n.count)
        };
        assert_eq!(with_count(1, &[1, 4096]), Ok(4097));
        assert_eq!(
            with_count(1, &[0, 3]),
            merkle,
            "a child holds at least one entry"
        );
        assert_eq!(with_count(1, &[4097]), merkle, "a leaf holds at most 4,096");
        assert_eq!(with_count(2, &[4096 * 4096]), Ok(4096 * 4096));
        assert_eq!(with_count(2, &[4096 * 4096 + 1]), merkle);
        assert_eq!(with_count(1, &[u64::MAX]), merkle);
        assert_eq!(
            with_count(6, &[u64::MAX, u64::MAX]),
            merkle,
            "the sum overflows"
        );
        assert_eq!(with_count(6, &[u64::MAX - 1, 1]), Ok(u64::MAX));
        let none: &[u64] = &[];
        assert_eq!(with_count(1, none), merkle, "an inner node has children");
    }

    #[test]
    fn schema_errors_unknown_keys_and_garbage() {
        let schema = Err(FormatError::Schema);
        let good = leaf_cbor(&[1]);
        assert_eq!(
            N::decode(&map(&[(-1, uint(0))]), 0, 4096).map(|n| n.count),
            schema
        );
        assert_eq!(
            N::decode(&map(&[(-2, array(&[]))]), 0, 4096).map(|n| n.count),
            schema
        );
        assert_eq!(
            N::decode(&map(&[(-1, bstr(b"x")), (-2, array(&[]))]), 0, 4096).map(|n| n.count),
            schema
        );
        assert_eq!(
            N::decode(&map(&[(-1, uint(0)), (-2, uint(1))]), 0, 4096).map(|n| n.count),
            schema
        );
        let critical = map(&[(-1, uint(0)), (-2, array(&[])), (-3, uint(0))]);
        assert_eq!(
            N::decode(&critical, 0, 4096).map(|n| n.count),
            Err(FormatError::UnknownCritical)
        );
        let extra = map(&[
            (-1, uint(0)),
            (-2, array(&[])),
            (1, uint(0)),
            (4096, uint(0)),
        ]);
        assert_eq!(N::decode(&extra, 0, 4096).map(|n| n.count), Ok(0));
        assert_eq!(
            N::decode(&[], 0, 4096).map(|n| n.count),
            Err(FormatError::Truncated)
        );
        let mut trailing = good.clone();
        trailing.push(0);
        assert_eq!(
            N::decode(&trailing, 0, 4096).map(|n| n.count),
            Err(FormatError::TrailingBytes)
        );
        // An inner node whose child has a wrong key type.
        let bad_child = map(&[
            (-1, uint(1)),
            (
                -2,
                array(&[map(&[(-1, uint(1)), (-2, uint(1)), (-3, uint(1))])]),
            ),
        ]);
        assert_eq!(N::decode(&bad_child, 1, 4096).map(|n| n.count), schema);
    }

    #[test]
    fn a_child_first_key_is_checked_by_the_entry_type() {
        use crate::index::IndexEntry;

        let child = |first: &[u8]| inner_cbor(1, &[(first.to_vec(), blob_ref(1), 5)]);
        let read = |first: &[u8]| {
            Node::<IndexEntry, BlobRef>::decode(&child(first), 1, 4096).map(|node| node.count)
        };
        assert_eq!(read(b"a/b"), Ok(5));
        for bad in [&b""[..], b"/a", b"a/", b"a//b", b"a/../b", b"a\0b"] {
            assert_eq!(read(bad), Err(FormatError::Path), "{bad:?}");
        }
        assert_eq!(read(&[b'a'; 255]), Ok(5));
        assert_eq!(read(&[b'a'; 256]), Err(FormatError::Path));
        // The whole path at 4,096 bytes and one above: 40 components of 100 bytes, then the rest.
        let long = |len: usize| {
            let mut path = vec![vec![b'a'; 100]; 40].join(&b'/');
            path.push(b'/');
            path.extend(std::iter::repeat_n(b'a', len - path.len()));
            path
        };
        assert_eq!(read(&long(4096)), Ok(5));
        assert_eq!(read(&long(4097)), Err(FormatError::Path));
        // Other trees accept any first key.
        assert!(N::decode(&child(b""), 1, 4096).is_ok());
    }

    #[test]
    fn debug_of_a_node_leaves_out_the_first_keys() {
        let node = N::decode(
            &inner_cbor(1, &[(b"SECRET".to_vec(), blob_ref(1), 5)]),
            1,
            4096,
        )
        .expect("decodes");
        let text = format!("{node:?}");
        assert!(
            !text.contains("SECRET") && !text.contains("83, 69"),
            "{text}"
        );
    }
}
