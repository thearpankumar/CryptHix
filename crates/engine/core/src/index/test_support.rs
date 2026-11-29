//! Helpers the tests of the index share: entries, a key for index nodes and trees built with a
//! chosen fan-out into an in-memory store.

use crypthix_types::id::ObjectId;

use crate::blob::{MetaContext, MetaKey, MetaKind, ObjectClass, seal_meta_blob};
use crate::error::ReadError;
use crate::index::{FileEntry, IndexEntry, IndexPath, SymlinkTarget};
use crate::table::epoch_keys_tests::{kek, vault};
use crate::table::test_support::{blob_ref, epoch};
use crate::table::{BlobRef, EpochKeyring, EpochKeys, ManifestRef};
use crate::tree::test_support::Store;
use crate::tree::{TreeEntry, TreeReader, TreeRoot, TreeWriter};

pub(crate) fn index_key() -> MetaKey {
    MetaKey::derive(
        &kek(5),
        MetaContext::new(vault(), MetaKind::Index, epoch(2)),
    )
    .expect("derives")
}

pub(crate) fn ring() -> EpochKeyring {
    let mut ring = EpochKeyring::new(vault());
    ring.insert(EpochKeys::derive(&kek(5), vault(), epoch(2)).expect("derives"))
        .expect("inserts");
    ring
}

pub(crate) fn path(text: &str) -> IndexPath {
    IndexPath::try_new(text.as_bytes()).expect("valid path")
}

/// A manifest reference whose bytes depend on `n`.
pub(crate) fn manifest_ref(n: u8) -> ManifestRef {
    let blob = blob_ref(n);
    ManifestRef::new(
        blob.blob_id,
        blob.blob_hash,
        crypthix_types::id::DekId::try_from_bytes([n; 16]).expect("non-zero"),
    )
}

/// A file whose object ID, version and manifest depend on `n`.
pub(crate) fn file_of(n: u8) -> FileEntry {
    FileEntry::new(
        ObjectId::try_from_bytes([n; 16]).expect("non-zero"),
        u64::from(n),
        manifest_ref(n),
        ObjectClass::Ordinary,
    )
    .expect("valid")
}

pub(crate) fn file(text: &str, n: u8) -> IndexEntry {
    IndexEntry::file(path(text), file_of(n))
}

pub(crate) fn dir(text: &str) -> IndexEntry {
    IndexEntry::directory(path(text))
}

pub(crate) fn link(text: &str, target: &[u8]) -> IndexEntry {
    IndexEntry::symlink(path(text), SymlinkTarget::try_new(target).expect("kept"))
}

/// Seals a tree of `entries` (sorted here) with nodes of at most `fanout` entries into `store`.
pub(crate) fn build(store: &Store, entries: &[IndexEntry], fanout: usize) -> TreeRoot<BlobRef> {
    let mut sorted: Vec<IndexEntry> = entries.to_vec();
    sorted.sort_by(|a, b| a.key().cmp(&b.key()));
    let key = index_key();
    let mut writer = TreeWriter::with_fanout(
        |_: u8, cbor: &[u8]| {
            let sealed = seal_meta_blob(&key, cbor)?;
            Ok(store.put(sealed))
        },
        key.split_key(),
        fanout,
    );
    for entry in sorted {
        writer.push(entry).expect("pushes");
    }
    writer.finish().expect("finishes")
}

pub(crate) type Fetch<'a> = Box<dyn FnMut(&BlobRef) -> Result<Vec<u8>, ReadError> + 'a>;

pub(crate) fn reader<'a>(
    store: &'a Store,
    root: TreeRoot<BlobRef>,
    ring: &'a EpochKeyring,
    fanout: usize,
) -> TreeReader<'a, IndexEntry, BlobRef, Fetch<'a>> {
    let source: Fetch<'a> = Box::new(store.source());
    TreeReader::with_fanout(root, ring, source, fanout).expect("opens")
}
