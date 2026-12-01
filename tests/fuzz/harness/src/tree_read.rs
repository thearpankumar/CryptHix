//! A tree of many sealed nodes read from a hostile source (FS-58, FS-72, T-47).

use std::cell::Cell;
use std::collections::BTreeSet;
use std::sync::OnceLock;

use crypthix_core::blob::{MetaContext, MetaKey, MetaKind};
use crypthix_core::error::ReadError;
use crypthix_core::table::{BlobRef, EpochKeyring, EpochKeys, KeyEntry};
use crypthix_core::tree::{
    NodeCache, ShapeLimits, TreeEntry, TreeReader, TreeRoot, write_sealed_tree,
    write_sealed_tree_with,
};
use crypthix_crypto::key::KdfKey;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{BlobId, DekId, Epoch, ObjectId, VaultId};

/// A tree of sealed key-table nodes: one of 4,097 entries cut at keyed boundaries into leaves and
/// inner nodes (about 80 nodes, at least three: two leaves and a root), and one of 600 entries cut
/// by size alone (nodes of at most 3,000 bytes and no natural cut: forced cuts at every level).
struct Fixture {
    ring: EpochKeyring,
    blobs: Vec<(BlobId, Vec<u8>)>,
    root: TreeRoot<BlobRef>,
    keys: BTreeSet<Vec<u8>>,
}

fn entry(n: u32) -> KeyEntry {
    let mut id = [0u8; 16];
    id[..4].copy_from_slice(&(n + 1).to_be_bytes());
    KeyEntry {
        object_id: ObjectId::try_from_bytes(id).expect("non-zero"),
        dek_id: DekId::try_from_bytes([1; 16]).expect("non-zero"),
        dek_salt: [2; 32],
        wrap_epoch: Epoch::try_new(1).expect("non-zero"),
        wrap: [3; 104],
    }
}

fn build(count: u32, by_size: bool) -> Fixture {
    let kek = KdfKey::from_bytes([5; 32]).expect("non-zero key");
    let vault = VaultId::try_from_bytes([1; 16]).expect("non-zero ID");
    let epoch = Epoch::try_new(1).expect("non-zero");
    let mut ring = EpochKeyring::new(vault);
    ring.insert(EpochKeys::derive(&kek, vault, epoch).expect("derives"))
        .expect("inserts");
    let key =
        MetaKey::derive(&kek, MetaContext::new(vault, MetaKind::KeyTable, epoch)).expect("derives");
    let entries: Vec<KeyEntry> = (0..count).map(entry).collect();
    let keys = entries.iter().map(|e| e.key().into_owned()).collect();
    let (blobs, root) = if by_size {
        // Only the size bound cuts: no item is ever 2^40 items after a candidate.
        let shape = ShapeLimits {
            fanout: 4096,
            max_bytes: 3000,
            min_items: 1 << 40,
            target_shift: 5,
        };
        write_sealed_tree_with(entries, &key, shape).expect("builds")
    } else {
        write_sealed_tree(entries, &key).expect("builds")
    };
    assert!(blobs.len() >= 3, "{} nodes", blobs.len());
    assert!(root.level >= 1);
    let blobs = blobs
        .into_iter()
        .map(|blob| (*blob.blob_id(), blob.into_sealed()))
        .collect();
    Fixture {
        ring,
        blobs,
        root,
        keys,
    }
}

/// The fixture the mode byte picks: bit 1 set takes the tree cut by size.
fn fixture(by_size: bool) -> &'static Fixture {
    static KEYED: OnceLock<Fixture> = OnceLock::new();
    static SIZED: OnceLock<Fixture> = OnceLock::new();
    if by_size {
        SIZED.get_or_init(|| build(600, true))
    } else {
        KEYED.get_or_init(|| build(4097, false))
    }
}

/// The input is a mode byte (bit 0: 0 lists every entry, 1 looks one up; bit 1: the tree cut by
/// size instead of the tree cut at keyed boundaries; bits 2 and 3: the size of a cache of
/// verified nodes that a second reader of the same source uses, which must give the same answer,
/// errors included, as the reader without one), a two-byte number that picks
/// the key to look up, and then edits of three bytes each: a blob, a position in it and a value
/// to xor into the byte there. Edited blobs are what the source gives.
///
/// # Panics
///
/// If the tree reads and is not the tree that was built, an edit that changed a blob read is
/// not `Binding`, more nodes are fetched than the tree has, or a lookup fetches more than one
/// node per level (the root's level plus one), or a reader with a cache answers differently from
/// the reader without one.
pub fn tree_read(data: &[u8]) {
    let by_size = data.first().is_some_and(|mode| mode & 2 != 0);
    let fixture = fixture(by_size);
    let (mode, pick, edits) = match data {
        [mode, hi, lo, edits @ ..] => (*mode, u16::from_be_bytes([*hi, *lo]), edits),
        _ => (0, 0, &[][..]),
    };
    let mut blobs = fixture.blobs.clone();
    let mut changed = vec![false; blobs.len()];
    let (chunks, _) = edits.as_chunks::<4>();
    for edit in chunks {
        let index = usize::from(edit[0]) % blobs.len();
        let at = usize::from(u16::from_be_bytes([edit[1], edit[2]])) % blobs[index].1.len();
        if edit[3] != 0 {
            blobs[index].1[at] ^= edit[3];
            changed[index] = !changed[index] || blobs[index].1 != fixture.blobs[index].1;
        }
    }
    // A blob edited twice may be back to what it was.
    for (flag, (edited, original)) in changed.iter_mut().zip(blobs.iter().zip(&fixture.blobs)) {
        *flag = edited.1 != original.1;
    }
    let fetches = Cell::new(0usize);
    let source = |reference: &BlobRef| {
        fetches.set(fetches.get() + 1);
        blobs
            .iter()
            .find(|(id, _)| *id == reference.blob_id)
            .map(|(_, bytes)| bytes.clone())
            .ok_or(ReadError::NotFound)
    };
    let mut tree =
        TreeReader::<KeyEntry, BlobRef, _>::new(fixture.root.clone(), &fixture.ring, source)
            .expect("the root is of level 1");
    // The same source read through a cache of verified nodes: one node, four nodes, many nodes
    // or none.
    let sizes = [0, 1, 4, 64];
    let weight = |nodes: usize| nodes * 3 * 4096 + nodes * 3000;
    let cache = NodeCache::new(weight(sizes[usize::from(mode >> 2) % 4]));
    let cached_source = |reference: &BlobRef| {
        blobs
            .iter()
            .find(|(id, _)| *id == reference.blob_id)
            .map(|(_, bytes)| bytes.clone())
            .ok_or(ReadError::NotFound)
    };
    let mut cached =
        TreeReader::<KeyEntry, BlobRef, _>::new(fixture.root.clone(), &fixture.ring, cached_source)
            .expect("the root is of level 1")
            .with_nodes(Some(&cache));
    if mode % 2 == 0 {
        let read: Result<Vec<KeyEntry>, ReadError> = tree.iter().collect();
        for pass in 0..2 {
            let with: Result<Vec<KeyEntry>, ReadError> = cached.iter().collect();
            assert_eq!(
                with, read,
                "a cache changed the answer of a walk (pass {pass})"
            );
        }
        match read {
            Ok(entries) => {
                assert!(
                    !changed.iter().any(|c| *c),
                    "a changed blob was read as it was"
                );
                let keys: BTreeSet<Vec<u8>> =
                    entries.iter().map(|e| e.key().into_owned()).collect();
                assert_eq!(keys, fixture.keys);
            }
            Err(error) => {
                assert!(changed.iter().any(|c| *c), "{error:?} from an intact tree");
                assert_eq!(error, ReadError::Format(FormatError::Binding));
            }
        }
        assert!(
            fetches.get() <= fixture.blobs.len(),
            "{} fetches",
            fetches.get()
        );
    } else {
        let wanted = entry(u32::from(pick) % 4200);
        let key = wanted.key().into_owned();
        let plain = tree.get(&key);
        for pass in 0..2 {
            assert_eq!(
                cached.get(&key),
                plain,
                "a cache changed the answer of a lookup (pass {pass})"
            );
        }
        assert!(cache.bytes() <= cache.limit());
        match plain {
            Ok(found) => assert_eq!(found.is_some(), fixture.keys.contains(&key)),
            Err(error) => {
                assert!(changed.iter().any(|c| *c), "{error:?} from an intact tree");
                assert_eq!(error, ReadError::Format(FormatError::Binding));
            }
        }
        assert!(
            fetches.get() <= usize::from(fixture.root.level) + 1,
            "{} fetches",
            fetches.get()
        );
    }
}
