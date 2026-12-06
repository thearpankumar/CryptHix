//! One tree node on hostile bytes, alone and as the root of a tree (FS-72, FS-11).

use crypthix_core::blob::seal_meta_blob;
use crypthix_core::error::ReadError;
use crypthix_core::table::{
    BlobRef, CandidateEntry, EpochKeyring, EpochKeys, LocatedRef, LocationEntry, PackRecord,
};
use crypthix_core::tree::{MAX_NODE_BYTES, TreeEntry, TreeReader, TreeRef, TreeRoot, node_count};
use crypthix_crypto::hash::Hash32;
use crypthix_crypto::key::KdfKey;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{BlobId, Epoch, VaultId};

use crate::oracle::{OracleLimits, accepts};

/// The most entries below a node of level 0: the format's fan-out.
const FANOUT: u64 = 4096;

/// Reads `data` as a node: its first byte picks the kind (key table, location, pack table, path
/// index, candidate, snapshot), its
/// second the level, modulo 17, and the rest is the node's CBOR. A node that reads is also made
/// the root of a tree, with the right count and with one more.
///
/// # Panics
///
/// If a node over 2 MiB is not `Limit`, a node that reads is not a document the oracle accepts,
/// has more entries than its level allows, a leaf does not iterate exactly its count of strictly
/// increasing keys, a wrong count does not give `Merkle`, or any failure is not what a reader
/// gives.
pub fn tree_node(data: &[u8]) {
    let [kind, level, rest @ ..] = data else {
        return;
    };
    let level = level % 17;
    match kind % 6 {
        0 => run::<crypthix_core::table::KeyEntry, BlobRef>(rest, level),
        1 => run::<LocationEntry, LocatedRef>(rest, level),
        2 => run::<PackRecord, LocatedRef>(rest, level),
        3 => run::<crypthix_core::index::IndexEntry, BlobRef>(rest, level),
        4 => run::<CandidateEntry, BlobRef>(rest, level),
        _ => run::<crypthix_core::table::SnapshotEntry, BlobRef>(rest, level),
    }
}

fn run<E: TreeEntry, R: TreeRef + FromBlob>(cbor: &[u8], level: u8) {
    // A parent in a pack at offset 1,000, which a short child (FS-58) resolves against; a node
    // read with no parent has no meaning for a short child, so a node that reads without one
    // has none and reads the same with one.
    let parent = R::from_blob(BlobRef::new(
        BlobId::try_from_bytes([9; 32]).expect("non-zero"),
        Hash32::try_from_bytes([9; 32]).expect("non-zero"),
        Some(Epoch::try_new(1).expect("non-zero")),
    ));
    let alone = node_count::<E, R>(cbor, level, None);
    let result = node_count::<E, R>(cbor, level, Some(&parent));
    if let Ok(count) = alone {
        assert_eq!(
            result,
            Ok(count),
            "a node with no short child reads the same under a parent"
        );
    }
    // The size bound is decided from the length, before anything is read (FS-11, 10.5).
    if cbor.len() > MAX_NODE_BYTES {
        assert_eq!(result, Err(FormatError::Limit), "a node over 2 MiB");
        return;
    }
    let Ok(count) = result else {
        return;
    };
    assert!(
        accepts(cbor, &OracleLimits::FS_11),
        "a node from a document the oracle refuses"
    );
    let capacity = (0..=u32::from(level)).try_fold(1u64, |total, _| total.checked_mul(FANOUT));
    assert!(
        capacity.is_none_or(|most| count <= most),
        "{count} entries below level {level}"
    );

    let kek = KdfKey::from_bytes([5; 32]).expect("non-zero key");
    let vault = VaultId::try_from_bytes([1; 16]).expect("non-zero ID");
    let epoch = Epoch::try_new(1).expect("non-zero");
    let mut ring = EpochKeyring::new(vault);
    ring.insert(EpochKeys::derive(&kek, vault, epoch).expect("derives"))
        .expect("inserts");
    let key = ring
        .get(epoch)
        .expect("held")
        .meta_key(E::KIND)
        .expect("a tree kind");
    let sealed = seal_meta_blob(key, cbor).expect("seals");
    let reference = R::from_blob(BlobRef::to_sealed(
        *sealed.blob_id(),
        sealed.sealed(),
        Some(epoch),
    ));
    let bytes = sealed.sealed().to_vec();

    for (declared, right) in [(count, true), (count.wrapping_add(1), false)] {
        let root = TreeRoot::new(reference.clone(), level, declared);
        let source = |_: &R| Ok::<Vec<u8>, ReadError>(bytes.clone());
        let Ok(mut tree) = TreeReader::<E, R, _>::new(root, &ring, source) else {
            // A root of level 16 is over the depth limit and refused before anything is read.
            assert_eq!(level, 16);
            continue;
        };
        let mut previous: Option<Vec<u8>> = None;
        let mut seen = 0u64;
        let mut failure = None;
        for entry in tree.iter() {
            match entry {
                Ok(entry) => {
                    let key = entry.key().into_owned();
                    assert!(
                        previous.as_ref().is_none_or(|last| *last < key),
                        "keys out of order"
                    );
                    previous = Some(key);
                    seen += 1;
                }
                Err(error) => failure = Some(error),
            }
        }
        match (level, right, failure) {
            (0, true, None) => assert_eq!(seen, count, "a leaf iterates its count"),
            (0, true, Some(error)) => panic!("a leaf that reads failed to iterate: {error:?}"),
            (_, false, failure) => assert_eq!(
                failure,
                Some(ReadError::Format(FormatError::Merkle)),
                "a wrong root count"
            ),
            // An inner node's children are not in the source: the walk ends at the first one.
            (_, true, failure) => assert!(
                matches!(
                    failure,
                    Some(ReadError::Format(_) | ReadError::NotFound) | None
                ),
                "{failure:?}"
            ),
        }
    }
}

/// A reference of either kind, made from a blob reference, for the fuzz target alone.
trait FromBlob {
    fn from_blob(reference: BlobRef) -> Self;
}

impl FromBlob for BlobRef {
    fn from_blob(reference: BlobRef) -> Self {
        reference
    }
}

impl FromBlob for LocatedRef {
    fn from_blob(reference: BlobRef) -> Self {
        // The record and the place are not read by the closure source.
        let record = PackRecord {
            pack_id: crypthix_types::id::PackId::try_from_bytes([1; 16]).expect("non-zero"),
            pack_seq: 1,
            size_class: 18,
            k: 1,
            m: 0,
            shard_ids: vec![
                crypthix_types::id::ShardId::try_from_bytes([1; 32]).expect("non-zero"),
            ],
            pack_hash: crypthix_crypto::hash::Hash32::try_from_bytes([1; 32]).expect("non-zero"),
            wrap_epoch: Epoch::try_new(1).expect("non-zero"),
            wrap: [1; 104],
            pack_kind: crypthix_core::pack::PackKind::Meta,
        };
        // At offset 1,000, so a short child that lies before it resolves.
        LocatedRef::new(reference, record, 1_000, 100)
    }
}
