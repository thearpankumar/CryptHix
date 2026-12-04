//! The Merkle root over a manifest's chunk list (FS-66, RFC 9162).

use std::fmt;

use crypthix_crypto::hash::{Hash32, Hasher};
use crypthix_crypto::label::HashLabel;
use crypthix_types::id::BlobId;

/// What the Merkle tree commits to for one chunk: `blob_id ‖ ct_hash ‖ u32be(plain_len)`. The
/// three fields are FS-66's and fixed for format 0.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ChunkLeaf {
    /// The chunk's blob ID.
    pub blob_id: BlobId,
    /// `H(hash/blob, sealed blob)`.
    pub ct_hash: Hash32,
    /// The chunk's length before compression and padding.
    pub plain_len: u32,
}

fn hasher(prefix: u8) -> Hasher {
    let mut hasher = Hasher::new(HashLabel::MerkleManifest);
    hasher.update(&[prefix]);
    hasher
}

/// Prints only the length: the blob ID is a MAC of the chunk's content (FS-55).
impl fmt::Debug for ChunkLeaf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChunkLeaf")
            .field("plain_len", &self.plain_len)
            .finish_non_exhaustive()
    }
}

/// `leaf_i = H(hash/merkle-manifest, 0x00 ‖ u64be(i) ‖ blob_id ‖ ct_hash ‖ u32be(plain_len))`.
pub(crate) fn leaf_hash(index: u64, leaf: &ChunkLeaf) -> Hash32 {
    hasher(0x00)
        .update(&index.to_be_bytes())
        .update(leaf.blob_id.as_bytes())
        .update(leaf.ct_hash.as_bytes())
        .update(&leaf.plain_len.to_be_bytes())
        .finalize()
}

pub(crate) fn node_hash(left: &Hash32, right: &Hash32) -> Hash32 {
    hasher(0x01)
        .update(left.as_bytes())
        .update(right.as_bytes())
        .finalize()
}

/// The tree over leaf hashes, split at the largest power of two below `n` (RFC 9162 2.1.1).
fn tree_root(leaves: &[Hash32]) -> Hash32 {
    match leaves {
        [] => Hasher::new(HashLabel::MerkleManifest).finalize(),
        [only] => *only,
        _ => {
            let split = 1usize << (usize::BITS - 1 - (leaves.len() - 1).leading_zeros());
            let (left, right) = leaves.split_at(split);
            node_hash(&tree_root(left), &tree_root(right))
        }
    }
}

/// `merkle_root = H(hash/merkle-manifest, 0x02 ‖ u64be(chunk_count) ‖ tree_root)` (FS-66). The
/// count is committed, so a tree cannot pass for a longer or shorter list; an empty object has
/// `tree_root = H(hash/merkle-manifest, "")`.
#[must_use]
pub fn merkle_root(chunks: &[ChunkLeaf]) -> Hash32 {
    let leaves: Vec<Hash32> = (0u64..)
        .zip(chunks)
        .map(|(index, leaf)| leaf_hash(index, leaf))
        .collect();
    root_from(chunks.len() as u64, &tree_root(&leaves))
}

/// The root wrapper `H(hash/merkle-manifest, 0x02 ‖ u64be(chunk_count) ‖ tree_root)`.
pub(crate) fn root_from(chunk_count: u64, tree_root: &Hash32) -> Hash32 {
    hasher(0x02)
        .update(&chunk_count.to_be_bytes())
        .update(tree_root.as_bytes())
        .finalize()
}

#[cfg(test)]
mod tests {
    use crypthix_crypto::hash;

    use super::*;

    fn leaf(n: u8) -> ChunkLeaf {
        ChunkLeaf {
            blob_id: BlobId::try_from_bytes([n; 32]).expect("non-zero"),
            ct_hash: Hash32::try_from_bytes([n.wrapping_add(100); 32]).expect("non-zero"),
            plain_len: u32::from(n) * 1000,
        }
    }

    fn h(parts: &[&[u8]]) -> Hash32 {
        hash::hash(HashLabel::MerkleManifest, &parts.concat())
    }

    /// FS-66 written out again, over bytes, as its own recursion on the leaf list.
    fn oracle(chunks: &[ChunkLeaf]) -> Hash32 {
        fn mth(items: &[Vec<u8>]) -> Vec<u8> {
            match items.len() {
                0 => h(&[]).as_bytes().to_vec(),
                1 => items[0].clone(),
                n => {
                    let mut k = 1;
                    while k * 2 < n {
                        k *= 2;
                    }
                    let (a, b) = (mth(&items[..k]), mth(&items[k..]));
                    h(&[&[1], &a, &b]).as_bytes().to_vec()
                }
            }
        }
        let leaves: Vec<Vec<u8>> = chunks
            .iter()
            .enumerate()
            .map(|(i, c)| {
                h(&[
                    &[0],
                    &(i as u64).to_be_bytes(),
                    c.blob_id.as_bytes(),
                    c.ct_hash.as_bytes(),
                    &c.plain_len.to_be_bytes(),
                ])
                .as_bytes()
                .to_vec()
            })
            .collect();
        h(&[&[2], &(chunks.len() as u64).to_be_bytes(), &mth(&leaves)])
    }

    #[test]
    fn matches_the_rfc_9162_recursion_for_every_small_count() {
        for n in 0..=20u8 {
            let chunks: Vec<ChunkLeaf> = (1..=n).map(leaf).collect();
            assert_eq!(merkle_root(&chunks), oracle(&chunks), "{n} leaves");
        }
    }

    #[test]
    fn the_empty_tree_is_the_hash_of_nothing_under_the_count() {
        let expected = h(&[&[2], &0u64.to_be_bytes(), h(&[]).as_bytes()]);
        assert_eq!(merkle_root(&[]), expected);
    }

    #[test]
    fn any_change_to_the_list_changes_the_root() {
        let base: Vec<ChunkLeaf> = (1..=5).map(leaf).collect();
        let root = merkle_root(&base);
        let mut dropped = base.clone();
        dropped.remove(2);
        let mut last_dropped = base.clone();
        last_dropped.pop();
        let mut duplicated = base.clone();
        duplicated.push(base[4]);
        let mut reordered = base.clone();
        reordered.swap(1, 2);
        let mut changed = base.clone();
        changed[3].plain_len += 1;
        let mut other_blob = base.clone();
        other_blob[0].blob_id = BlobId::try_from_bytes([99; 32]).expect("non-zero");
        let mut other_hash = base.clone();
        other_hash[0].ct_hash = Hash32::try_from_bytes([98; 32]).expect("non-zero");
        for (name, list) in [
            ("dropped", dropped),
            ("last dropped", last_dropped),
            ("duplicated", duplicated),
            ("reordered", reordered),
            ("plain_len", changed),
            ("blob_id", other_blob),
            ("ct_hash", other_hash),
        ] {
            assert_ne!(merkle_root(&list), root, "{name}");
        }
    }

    #[test]
    fn the_tree_has_the_shape_of_rfc_9162_for_three_to_nine_leaves() {
        // Written out by hand: the left subtree is the largest power of two below n.
        let leaves = |n: u8| -> Vec<ChunkLeaf> { (1..=n).map(leaf).collect() };
        let l = |chunks: &[ChunkLeaf], i: usize| leaf_hash(i as u64, &chunks[i]);
        let n = node_hash;
        let c = leaves(3);
        let want = n(&n(&l(&c, 0), &l(&c, 1)), &l(&c, 2));
        assert_eq!(merkle_root(&c), root_from(3, &want));
        let c = leaves(5);
        let four = n(&n(&l(&c, 0), &l(&c, 1)), &n(&l(&c, 2), &l(&c, 3)));
        assert_eq!(merkle_root(&c), root_from(5, &n(&four, &l(&c, 4))));
        let c = leaves(6);
        let four = n(&n(&l(&c, 0), &l(&c, 1)), &n(&l(&c, 2), &l(&c, 3)));
        let rest = n(&l(&c, 4), &l(&c, 5));
        assert_eq!(merkle_root(&c), root_from(6, &n(&four, &rest)));
        let c = leaves(9);
        let eight = n(
            &n(&n(&l(&c, 0), &l(&c, 1)), &n(&l(&c, 2), &l(&c, 3))),
            &n(&n(&l(&c, 4), &l(&c, 5)), &n(&l(&c, 6), &l(&c, 7))),
        );
        assert_eq!(merkle_root(&c), root_from(9, &n(&eight, &l(&c, 8))));
    }

    #[test]
    fn a_leaf_hash_has_its_prefix_and_index_and_a_node_its_own_prefix() {
        let one = leaf(3);
        let expected = h(&[
            &[0],
            &7u64.to_be_bytes(),
            one.blob_id.as_bytes(),
            one.ct_hash.as_bytes(),
            &3000u32.to_be_bytes(),
        ]);
        assert_eq!(leaf_hash(7, &one), expected);
        // The same chunk at another place is another leaf.
        assert_ne!(leaf_hash(7, &one), leaf_hash(8, &one));
        // plain_len is four bytes, big-endian.
        assert_eq!(
            leaf_hash(
                0,
                &ChunkLeaf {
                    plain_len: 1,
                    ..one
                }
            ),
            h(&[
                &[0],
                &0u64.to_be_bytes(),
                one.blob_id.as_bytes(),
                one.ct_hash.as_bytes(),
                &[0, 0, 0, 1],
            ])
        );
        let (a, b) = (leaf_hash(0, &one), leaf_hash(1, &one));
        assert_eq!(node_hash(&a, &b), h(&[&[1], a.as_bytes(), b.as_bytes()]));
        // Order matters in a node.
        assert_ne!(node_hash(&a, &b), node_hash(&b, &a));
        // A node and the leaf-shaped hash of the same bytes differ: the prefixes separate them.
        assert_ne!(node_hash(&a, &b), h(&[&[0], a.as_bytes(), b.as_bytes()]));
    }

    #[test]
    fn a_leaf_cannot_pass_as_a_node_or_as_the_tree() {
        let pair: Vec<ChunkLeaf> = (1..=2).map(leaf).collect();
        let root = merkle_root(&pair);
        let (a, b) = (leaf_hash(0, &pair[0]), leaf_hash(1, &pair[1]));
        // A leaf hash in the place of the tree root, with the true count or another.
        for planted in [a, b] {
            assert_ne!(root_from(2, &planted), root);
            assert_ne!(root_from(1, &planted), root);
        }
        // The tree root passed as a root without its count wrapper, or wrapped for another count.
        let tree = node_hash(&a, &b);
        assert_ne!(tree, root);
        for count in [0u64, 1, 3, u64::MAX] {
            assert_ne!(root_from(count, &tree), root, "count {count}");
        }
        // Odd sizes do not duplicate the last leaf (the CVE-2012-2459 shape).
        let odd: Vec<ChunkLeaf> = (1..=3).map(leaf).collect();
        let mut padded = odd.clone();
        padded.push(odd[2]);
        assert_ne!(merkle_root(&odd), merkle_root(&padded));
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_big_tree_matches_the_oracle() {
        for n in [31u8, 32, 33, 63, 64, 65, 100] {
            let chunks: Vec<ChunkLeaf> = (1..=n).map(leaf).collect();
            assert_eq!(merkle_root(&chunks), oracle(&chunks), "{n} leaves");
        }
    }
}
