//! The Merkle root over a manifest's chunk list (FS-66, RFC 9162).

use crypthix_crypto::hash::{Hash32, Hasher};
use crypthix_crypto::label::HashLabel;
use crypthix_types::id::BlobId;

/// What the Merkle tree commits to for one chunk: `blob_id ‖ ct_hash ‖ u32be(plain_len)`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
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

/// `leaf_i = H(hash/merkle-manifest, 0x00 ‖ u64be(i) ‖ blob_id ‖ ct_hash ‖ u32be(plain_len))`.
fn leaf_hash(index: u64, leaf: &ChunkLeaf) -> Hash32 {
    hasher(0x00)
        .update(&index.to_be_bytes())
        .update(leaf.blob_id.as_bytes())
        .update(leaf.ct_hash.as_bytes())
        .update(&leaf.plain_len.to_be_bytes())
        .finalize()
}

fn node_hash(left: &Hash32, right: &Hash32) -> Hash32 {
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
    hasher(0x02)
        .update(&(chunks.len() as u64).to_be_bytes())
        .update(tree_root(&leaves).as_bytes())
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
    fn a_leaf_cannot_pass_as_a_node_and_the_count_is_committed() {
        // The inner node of a two-leaf tree is not the leaf hash of anything.
        let pair: Vec<ChunkLeaf> = (1..=2).map(leaf).collect();
        assert_ne!(oracle(&pair), merkle_root(&pair[..1]));
        // Odd sizes do not duplicate the last leaf (the CVE-2012-2459 shape).
        let odd: Vec<ChunkLeaf> = (1..=3).map(leaf).collect();
        let mut padded = odd.clone();
        padded.push(odd[2]);
        assert_ne!(merkle_root(&odd), merkle_root(&padded));
    }
}
