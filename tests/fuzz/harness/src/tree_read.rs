//! A tree of many sealed nodes read from a hostile source (FS-58, FS-72, T-47).

use std::cell::Cell;
use std::collections::BTreeSet;
use std::sync::OnceLock;

use crypthix_core::blob::{MetaContext, MetaKey, MetaKind};
use crypthix_core::error::ReadError;
use crypthix_core::table::{BlobRef, EpochKeyring, EpochKeys, KeyEntry};
use crypthix_core::tree::{TreeEntry, TreeReader, TreeRoot, write_sealed_tree};
use crypthix_crypto::key::KdfKey;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{BlobId, DekId, Epoch, ObjectId, VaultId};

/// A tree of 4,097 key-table entries cut at keyed boundaries into leaves and inner nodes, sealed
/// (about 80 nodes, at least three: two leaves and a root).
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

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let kek = KdfKey::from_bytes([5; 32]).expect("non-zero key");
        let vault = VaultId::try_from_bytes([1; 16]).expect("non-zero ID");
        let epoch = Epoch::try_new(1).expect("non-zero");
        let mut ring = EpochKeyring::new(vault);
        ring.insert(EpochKeys::derive(&kek, vault, epoch).expect("derives"))
            .expect("inserts");
        let key = MetaKey::derive(&kek, MetaContext::new(vault, MetaKind::KeyTable, epoch))
            .expect("derives");
        let entries: Vec<KeyEntry> = (0..4097).map(entry).collect();
        let keys = entries.iter().map(|e| e.key().into_owned()).collect();
        let (blobs, root) = write_sealed_tree(entries, &key).expect("builds");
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
    })
}

/// The input is a mode byte (0 lists every entry, 1 looks one up), a two-byte number that picks
/// the key to look up, and then edits of three bytes each: a blob, a position in it and a value
/// to xor into the byte there. Edited blobs are what the source gives.
///
/// # Panics
///
/// If the tree reads and is not the tree that was built, an edit that changed a blob read is
/// not `Binding`, more nodes are fetched than the tree has, or a lookup fetches more than one
/// node per level (the root's level plus one).
pub fn tree_read(data: &[u8]) {
    let fixture = fixture();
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
    if mode % 2 == 0 {
        let read: Result<Vec<KeyEntry>, ReadError> = tree.iter().collect();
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
        match tree.get(&key) {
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
