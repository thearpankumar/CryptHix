//! A path index read from a hostile source: lookups, listings and walks must give the answer of
//! the tree that was built or an error, never another answer (FS-72, FS-73, M-40, T-86).

use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::OnceLock;

use crypthix_core::blob::{MetaContext, MetaKey, MetaKind, ObjectClass};
use crypthix_core::error::ReadError;
use crypthix_core::index::{
    FileEntry, IndexEntry, IndexPath, ListedChild, SymlinkTarget, build_index,
};
use crypthix_core::table::{BlobRef, EpochKeyring, EpochKeys, ManifestRef};
use crypthix_core::tree::{NodeCache, TreeReader, TreeRoot};
use crypthix_crypto::hash::Hash32;
use crypthix_crypto::key::KdfKey;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{BlobId, DekId, Epoch, ObjectId, VaultId};

/// The directories a listing or walk may ask for, by pick.
const DIRECTORIES: [&str; 8] = ["", "a", "a/b", "big", "zz", "a-b", "a/b/c", "b"];

/// A tree of 4,110 entries, sealed: cut at keyed boundaries (FS-95) into about 80 nodes in two or
/// three levels.
struct Fixture {
    ring: EpochKeyring,
    blobs: Vec<(BlobId, Vec<u8>)>,
    root: TreeRoot<BlobRef>,
    model: BTreeMap<Vec<u8>, IndexEntry>,
}

fn path(text: &str) -> IndexPath {
    IndexPath::try_new(text.as_bytes()).expect("a valid path")
}

fn file(text: &str, n: u8) -> IndexEntry {
    let n = n.max(1);
    let manifest = ManifestRef::new(
        BlobId::try_from_bytes([n; 32]).expect("non-zero"),
        Hash32::try_from_bytes([n; 32]).expect("non-zero"),
        DekId::try_from_bytes([n; 16]).expect("non-zero"),
    );
    let file = FileEntry::new(
        ObjectId::try_from_bytes([n; 16]).expect("non-zero"),
        u64::from(n),
        manifest,
        ObjectClass::Ordinary,
    )
    .expect("a valid file");
    IndexEntry::file(path(text), file)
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
        let key = MetaKey::derive(&kek, MetaContext::new(vault, MetaKind::Index, epoch))
            .expect("derives");
        let mut entries = vec![
            IndexEntry::directory(path("a")),
            file("a-b", 1),
            file("a.txt", 2),
            IndexEntry::directory(path("a/b")),
            file("a/b-x", 3),
            file("a/b/c", 4),
            file("a/c", 5),
            file("a0", 6),
            IndexEntry::symlink(
                path("b"),
                SymlinkTarget::try_new(b"../a").expect("a target"),
            ),
            IndexEntry::directory(path("big")),
        ];
        entries.extend((0..4100u32).map(|n| file(&format!("big/f{n:05}"), (n % 250) as u8)));
        let model: BTreeMap<Vec<u8>, IndexEntry> = entries
            .iter()
            .map(|entry| (entry.path().as_bytes().to_vec(), entry.clone()))
            .collect();
        let (blobs, root) = build_index(model.values().cloned(), &key).expect("builds");
        assert!(blobs.len() >= 3, "{} nodes", blobs.len());
        let blobs = blobs
            .into_iter()
            .map(|blob| (*blob.blob_id(), blob.into_sealed()))
            .collect();
        Fixture {
            ring,
            blobs,
            root: root.into(),
            model,
        }
    })
}

/// The input is a mode byte (0 walks everything, 1 looks one path up, 2 lists the children of a
/// directory, 3 walks one), a two-byte number that picks the path or directory, and then edits
/// of four bytes each: a blob, two bytes of position and a value to xor into the byte there.
/// Edited blobs are what the source gives. Bits 2 and 3 of the mode pick the size of a cache of
/// verified nodes (none, one node, four, many) for a second reader of the same source, which
/// must give the same answer, errors included, as a reader without one, twice in a row.
///
/// # Panics
///
/// If a reader with a cache answers differently from one without, if a read succeeds with an answer other than the built tree's, fails when no blob changed,
/// fails with anything but `Binding`, or fetches more nodes than a read of that shape needs.
pub fn index_read(data: &[u8]) {
    let fixture = fixture();
    let (mode, pick, edits) = match data {
        [mode, hi, lo, edits @ ..] => (*mode, usize::from(u16::from_be_bytes([*hi, *lo])), edits),
        _ => (0, 0, &[][..]),
    };
    let mut blobs = fixture.blobs.clone();
    let (chunks, _) = edits.as_chunks::<4>();
    for edit in chunks {
        let index = usize::from(edit[0]) % blobs.len();
        let at = usize::from(u16::from_be_bytes([edit[1], edit[2]])) % blobs[index].1.len();
        blobs[index].1[at] ^= edit[3];
    }
    let changed = blobs
        .iter()
        .zip(&fixture.blobs)
        .any(|(edited, original)| edited.1 != original.1);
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
        TreeReader::<IndexEntry, BlobRef, _>::new(fixture.root.clone(), &fixture.ring, source)
            .expect("the root opens");
    let directory = DIRECTORIES[pick % DIRECTORIES.len()];
    let prefix = if directory.is_empty() {
        String::new()
    } else {
        format!("{directory}/")
    };
    let below: Vec<&IndexEntry> = fixture
        .model
        .iter()
        .filter(|(key, _)| key.starts_with(prefix.as_bytes()) && key.len() > prefix.len())
        .map(|(_, entry)| entry)
        .collect();
    let outcome: Result<(), ReadError>;
    let limit;
    match mode % 4 {
        0 | 3 => {
            let walk_all = mode % 4 == 0;
            let wanted: Vec<&IndexEntry> = if walk_all {
                fixture.model.values().collect()
            } else {
                below
            };
            let got: Result<Vec<IndexEntry>, ReadError> = if walk_all {
                tree.iter().collect()
            } else {
                tree.walk(directory.as_bytes())
                    .expect("a valid directory")
                    .collect()
            };
            outcome = got.map(|entries| {
                assert_eq!(entries.iter().collect::<Vec<_>>(), wanted, "a walk");
            });
            limit = fixture.blobs.len();
        }
        1 => {
            let wanted = wanted_key(fixture, pick);
            outcome = tree.entry(&wanted).map(|found| {
                assert_eq!(found.as_ref(), fixture.model.get(&wanted), "a lookup");
            });
            limit = usize::from(fixture.root.level) + 1; // one node per level
        }
        _ => {
            let direct: Vec<&IndexEntry> = below
                .into_iter()
                .filter(|entry| !entry.path().as_bytes()[prefix.len()..].contains(&b'/'))
                .collect();
            let got: Result<Vec<ListedChild>, ReadError> = tree
                .children(directory.as_bytes())
                .expect("a valid directory")
                .collect();
            outcome = got.map(|children| {
                let wanted: Vec<ListedChild> = direct
                    .into_iter()
                    .map(|entry| ListedChild::Entry(entry.clone()))
                    .collect();
                assert_eq!(children, wanted, "a listing");
            });
            // The directory's nodes, and a lookup and a seek for each child with entries below.
            limit = fixture.blobs.len() + 4 * (usize::from(fixture.root.level) + 2);
        }
    }
    match outcome {
        Ok(()) => {}
        Err(error) => {
            assert!(changed, "{error:?} from an intact tree");
            assert_eq!(error, ReadError::Format(FormatError::Binding));
        }
    }
    assert!(fetches.get() <= limit, "{} fetches", fetches.get());
    same_with_a_cache(fixture, &blobs, mode, pick, directory);
}

/// The path a lookup of `pick` asks for: a path of the tree, or one it does not hold.
fn wanted_key(fixture: &Fixture, pick: usize) -> Vec<u8> {
    let keys: Vec<&Vec<u8>> = fixture.model.keys().collect();
    match keys.get(pick % (keys.len() + 8)) {
        Some(key) => (*key).clone(),
        None => format!("a/n{pick}").into_bytes(),
    }
}

/// The answer of a reader with a cache of verified nodes, twice, against a reader without one.
fn same_with_a_cache(
    fixture: &Fixture,
    blobs: &[(BlobId, Vec<u8>)],
    mode: u8,
    pick: usize,
    directory: &str,
) {
    let nodes = [0, 1, 4, 64][usize::from(mode >> 2) % 4];
    let cache = NodeCache::new(nodes * (3 * 4096 + 12_000));
    let source = || {
        |reference: &BlobRef| {
            blobs
                .iter()
                .find(|(id, _)| *id == reference.blob_id)
                .map(|(_, bytes)| bytes.clone())
                .ok_or(ReadError::NotFound)
        }
    };
    let mut plain =
        TreeReader::<IndexEntry, BlobRef, _>::new(fixture.root.clone(), &fixture.ring, source())
            .expect("the root opens");
    let mut cached =
        TreeReader::<IndexEntry, BlobRef, _>::new(fixture.root.clone(), &fixture.ring, source())
            .expect("the root opens")
            .with_nodes(Some(&cache));
    for pass in 0..2 {
        match mode % 4 {
            0 => {
                let with: Result<Vec<IndexEntry>, ReadError> = cached.iter().collect();
                let without: Result<Vec<IndexEntry>, ReadError> = plain.iter().collect();
                assert_eq!(with, without, "a cache changed a walk (pass {pass})");
            }
            3 => {
                let with: Result<Vec<IndexEntry>, ReadError> = cached
                    .walk(directory.as_bytes())
                    .expect("a valid directory")
                    .collect();
                let without: Result<Vec<IndexEntry>, ReadError> = plain
                    .walk(directory.as_bytes())
                    .expect("a valid directory")
                    .collect();
                assert_eq!(with, without, "a cache changed a walk below a directory");
            }
            1 => {
                let wanted = wanted_key(fixture, pick);
                assert_eq!(
                    cached.entry(&wanted),
                    plain.entry(&wanted),
                    "a cache changed a lookup (pass {pass})"
                );
            }
            _ => {
                let with: Result<Vec<ListedChild>, ReadError> = cached
                    .children(directory.as_bytes())
                    .expect("a valid directory")
                    .collect();
                let without: Result<Vec<ListedChild>, ReadError> = plain
                    .children(directory.as_bytes())
                    .expect("a valid directory")
                    .collect();
                assert_eq!(with, without, "a cache changed a listing");
            }
        }
        assert!(cache.bytes() <= cache.limit(), "the bound is passed");
    }
}
