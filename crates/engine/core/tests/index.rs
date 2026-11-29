//! The path index as a caller sees it, through the public API only: an index tree whose nodes
//! sit in meta packs, found through the location tree and the pack table (FS-58), read back
//! by lookup, listing and walk, and the failures that must stay told apart: a pack the backend
//! lacks (`NotFound`), a location that names the wrong pack (`Binding`), a node the backend
//! changed (`Binding`) and a dropped entry (`Merkle`) (M-40, T-86).

use std::collections::{BTreeMap, HashMap};

use crypthix_core::blob::{MetaContext, MetaKey, MetaKind, ObjectClass, seal_meta_blob};
use crypthix_core::error::ReadError;
use crypthix_core::index::{
    FileEntry, IndexChanges, IndexEntry, IndexPath, IndexRoot, ListedChild, build_index,
    rebuild_index,
};
use crypthix_core::pack::{LocKey, PackKeys, PackKind, build_pack};
use crypthix_core::shard::build_shard;
use crypthix_core::table::{
    BlobRef, EpochKeyring, EpochKeys, IndirectSource, LocatedRef, LocatedSource, LocationEntry,
    ManifestRef, PackReader, PackRecord, PackTable,
};
use crypthix_core::tree::{TreeEntry, TreeReader, TreeRoot, TreeWriter};
use crypthix_crypto::hash::{self, Hash32};
use crypthix_crypto::key::KdfKey;
use crypthix_crypto::label::HashLabel;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{BlobId, DekId, Epoch, ObjectId, PackId, ShardId, VaultId};

const EPOCH: u32 = 2;

fn vault() -> VaultId {
    VaultId::try_from_bytes([1; 16]).expect("non-zero")
}

fn kek() -> KdfKey {
    KdfKey::from_bytes([5; 32]).expect("non-zero")
}

fn epoch() -> Epoch {
    Epoch::try_new(EPOCH).expect("non-zero")
}

fn epoch_keys() -> EpochKeys {
    EpochKeys::derive(&kek(), vault(), epoch()).expect("derives")
}

fn ring() -> EpochKeyring {
    let mut ring = EpochKeyring::new(vault());
    ring.insert(epoch_keys()).expect("inserts");
    ring
}

fn meta_key(kind: MetaKind) -> MetaKey {
    MetaKey::derive(&kek(), MetaContext::new(vault(), kind, epoch())).expect("derives")
}

fn blob_id(n: u8) -> BlobId {
    BlobId::try_from_bytes([n; 32]).expect("non-zero")
}

fn pack_id(n: u8) -> PackId {
    PackId::try_from_bytes([n; 16]).expect("non-zero")
}

/// The shard files by ID, as a backend would hold them.
#[derive(Default)]
struct Backend {
    files: HashMap<ShardId, Vec<u8>>,
}

impl Backend {
    fn get(&self, id: &ShardId) -> Result<Vec<u8>, ReadError> {
        self.files.get(id).cloned().ok_or(ReadError::NotFound)
    }
}

/// Puts `blobs` into pack `n` of `kind`, stores its shard and returns its record.
fn put_pack(
    backend: &mut Backend,
    n: u8,
    seq: u64,
    kind: PackKind,
    blobs: &[(LocKey, Vec<u8>)],
) -> PackRecord {
    let pack_key = KdfKey::from_bytes([n; 32]).expect("non-zero");
    let keys = PackKeys::derive(&pack_key, vault(), pack_id(n)).expect("derives");
    let refs: Vec<(LocKey, &[u8])> = blobs
        .iter()
        .map(|(k, b)| (k.clone(), b.as_slice()))
        .collect();
    let pack = build_pack(&keys, kind, &refs).expect("builds");
    let shard = build_shard(&keys, &pack).expect("builds");
    backend
        .files
        .insert(*shard.shard_id(), shard.bytes().to_vec());
    PackRecord {
        pack_id: pack_id(n),
        pack_seq: seq,
        size_class: pack.size_class(),
        k: 1,
        m: 0,
        shard_ids: vec![*shard.shard_id()],
        pack_hash: hash::hash(HashLabel::Pack, pack.bytes()),
        wrap_epoch: epoch(),
        wrap: epoch_keys()
            .wrap_pack_key(&pack_id(n), &pack_key)
            .expect("wraps"),
        pack_kind: kind,
    }
}

/// Writes a tree whose every node goes into a meta pack of its own, from pack `first` up.
fn located_tree<E: TreeEntry>(
    backend: &mut Backend,
    entries: impl IntoIterator<Item = E>,
    first: u8,
    first_seq: u64,
) -> (Vec<PackRecord>, TreeRoot<LocatedRef>) {
    let key = meta_key(E::KIND);
    let mut records: Vec<PackRecord> = Vec::new();
    let mut writer = TreeWriter::new(|_level: u8, cbor: &[u8]| {
        let sealed = seal_meta_blob(&key, cbor)?;
        let n = first + u8::try_from(records.len()).expect("few");
        let loc_key = LocKey::meta(E::KIND.code(), sealed.blob_id()).expect("kind");
        let reference = BlobRef::to_sealed(*sealed.blob_id(), sealed.sealed(), Some(epoch()));
        let length = sealed.sealed().len() as u64;
        let seq = first_seq + records.len() as u64;
        let record = put_pack(
            backend,
            n,
            seq,
            PackKind::Meta,
            &[(loc_key, sealed.into_sealed())],
        );
        records.push(record.clone());
        Ok(LocatedRef::new(reference, record, 0, length))
    });
    for entry in entries {
        writer.push(entry).expect("pushes");
    }
    let root = writer.finish().expect("finishes");
    (records, root)
}

fn path(text: &str) -> IndexPath {
    IndexPath::try_new(text.as_bytes()).expect("valid path")
}

fn file(text: &str, n: u8) -> IndexEntry {
    let manifest = ManifestRef::new(
        blob_id(n),
        Hash32::try_from_bytes([n; 32]).expect("non-zero"),
        DekId::try_from_bytes([n; 16]).expect("non-zero"),
    );
    let file = FileEntry::new(
        ObjectId::try_from_bytes([n; 16]).expect("non-zero"),
        1,
        manifest,
        ObjectClass::Ordinary,
    )
    .expect("valid");
    IndexEntry::file(path(text), file)
}

struct Vault {
    backend: Backend,
    pack_table: TreeRoot<LocatedRef>,
    location: TreeRoot<LocatedRef>,
    index: IndexRoot,
    entries: BTreeMap<Vec<u8>, IndexEntry>,
    /// The shards of the packs that hold the index's nodes.
    index_shards: Vec<ShardId>,
}

/// The entries of the vault: 4,100 files, so the index has two levels, and a few directories.
fn entries() -> BTreeMap<Vec<u8>, IndexEntry> {
    let mut all: Vec<IndexEntry> = (0..4100u32)
        .map(|n| {
            file(
                &format!("big/f{n:05}"),
                1 + u8::try_from(n % 200).expect("small"),
            )
        })
        .collect();
    all.extend([
        IndexEntry::directory(path("big")),
        IndexEntry::directory(path("a")),
        file("a/b", 7),
        file("a-b", 8),
        IndexEntry::directory(path("a/c")),
        file("a/c/d", 9),
    ]);
    all.into_iter()
        .map(|entry| (entry.key().into_owned(), entry))
        .collect()
}

/// A vault whose index nodes are in the meta packs 40 up, one per pack. `locate` can rewrite
/// the location entries.
fn vault_with(locate: impl FnOnce(&mut BTreeMap<Vec<u8>, LocationEntry>)) -> Vault {
    let mut backend = Backend::default();
    let entries = entries();
    let (blobs, index) =
        build_index(entries.values().cloned(), &meta_key(MetaKind::Index)).expect("builds");
    assert_eq!(index.level, 1);
    let mut records: Vec<PackRecord> = Vec::new();
    let mut locations: BTreeMap<Vec<u8>, LocationEntry> = BTreeMap::new();
    for blob in blobs {
        let n = 40 + u8::try_from(records.len()).expect("few");
        let loc_key = LocKey::meta(0x03, blob.blob_id()).expect("kind");
        let record = put_pack(
            &mut backend,
            n,
            1 + records.len() as u64,
            PackKind::Meta,
            &[(loc_key.clone(), blob.into_sealed())],
        );
        locations.insert(
            loc_key.as_bytes().to_vec(),
            LocationEntry {
                loc_key,
                pack_id: record.pack_id,
            },
        );
        records.push(record);
    }
    let index_shards: Vec<ShardId> = records.iter().map(|r| r.shard_ids[0]).collect();
    locate(&mut locations);
    let (location_packs, location) = located_tree(&mut backend, locations.into_values(), 20, 10);
    records.extend(location_packs);
    let (_, pack_table) = located_tree(&mut backend, records, 30, 100);
    Vault {
        backend,
        pack_table,
        location,
        index,
        entries,
        index_shards,
    }
}

/// Runs `read` on the index of `vault`, read through the pack table and the location tree.
fn with_index<T>(
    vault: &Vault,
    index: IndexRoot,
    read: impl FnOnce(
        &mut TreeReader<
            '_,
            IndexEntry,
            BlobRef,
            &mut dyn FnMut(&BlobRef) -> Result<Vec<u8>, ReadError>,
        >,
    ) -> T,
) -> Result<T, ReadError> {
    let ring = ring();
    let shards = |id: &ShardId| vault.backend.get(id);
    let table = PackTable::load(vault.pack_table.clone(), &ring, shards)?;
    let source = LocatedSource::new(
        PackReader::new(&ring, shards),
        MetaKind::Location,
        Some(&table),
    );
    let mut locations =
        TreeReader::<LocationEntry, LocatedRef, _>::new(vault.location.clone(), &ring, source)?;
    let mut indirect = IndirectSource::new(
        PackReader::new(&ring, shards),
        MetaKind::Index,
        &mut locations,
        &table,
    );
    let mut fetch = |reference: &BlobRef| {
        use crypthix_core::tree::NodeSource;
        indirect.sealed(reference)
    };
    let mut tree = TreeReader::<IndexEntry, BlobRef, _>::new(
        TreeRoot::from(index),
        &ring,
        &mut fetch as &mut dyn FnMut(&BlobRef) -> Result<Vec<u8>, ReadError>,
    )?;
    Ok(read(&mut tree))
}

fn format(error: FormatError) -> ReadError {
    ReadError::Format(error)
}

#[test]
fn lookups_listings_and_walks_work_through_the_location_tree_and_the_pack_table() {
    let vault = standard();
    let model = vault.entries.clone();
    with_index(&vault, vault.index, |tree| {
        for key in ["big/f00000", "big/f04099", "a", "a/b", "a/c/d", "a-b"] {
            assert_eq!(
                tree.entry(key.as_bytes()),
                Ok(model.get(key.as_bytes()).cloned())
            );
        }
        for missing in ["big/f04100", "a/x", "b", "a/c/e"] {
            assert_eq!(tree.entry(missing.as_bytes()), Ok(None), "{missing}");
        }
        let children: Vec<Vec<u8>> = tree
            .children(b"a")
            .expect("opens")
            .map(|child| child.expect("reads").path().as_bytes().to_vec())
            .collect();
        assert_eq!(children, [b"a/b".to_vec(), b"a/c".to_vec()]);
        let walked: Vec<Vec<u8>> = tree
            .walk(b"a")
            .expect("opens")
            .map(|entry| entry.expect("reads").path().as_bytes().to_vec())
            .collect();
        assert_eq!(
            walked,
            [b"a/b".to_vec(), b"a/c".to_vec(), b"a/c/d".to_vec()]
        );
        let top: Vec<String> = tree
            .children(b"")
            .expect("opens")
            .map(|child| match child.expect("reads") {
                ListedChild::Entry(entry) => {
                    String::from_utf8(entry.path().as_bytes().to_vec()).expect("text")
                }
                other => panic!("an implied directory: {other:?}"),
            })
            .collect();
        assert_eq!(top, ["a", "a-b", "big"]);
        let big = tree.walk(b"big").expect("opens").count();
        assert_eq!(big, 4100);
    })
    .expect("opens the trees");
}

#[test]
fn a_backend_that_lacks_a_pack_is_not_found_and_never_tampering() {
    let mut vault = standard();
    for shard in vault.index_shards.clone() {
        vault.backend.files.remove(&shard);
    }
    for key in ["big/f00000", "a/b", "nothing"] {
        let result = with_index(&vault, vault.index, |tree| tree.entry(key.as_bytes()));
        assert_eq!(result, Ok(Err(ReadError::NotFound)), "{key}");
    }
}

#[test]
fn an_index_node_located_in_another_pack_is_binding() {
    let other = pack_id(41);
    let vault = vault_with(|locations| {
        for entry in locations.values_mut() {
            if entry.loc_key.as_bytes()[0] == 0x03 {
                entry.pack_id = other;
            }
        }
    });
    let result = with_index(&vault, vault.index, |tree| tree.entry(b"a/b"));
    assert_eq!(result, Ok(Err(format(FormatError::Binding))));
}

#[test]
fn a_changed_index_replaces_the_old_one_and_reads_back_through_the_same_tables() {
    let vault = standard();
    let mut changes = IndexChanges::new();
    changes.put(file("a/b", 77));
    changes.remove(&path("a-b"));
    changes.put(file("new", 78));
    let ring = ring();
    let key = meta_key(MetaKind::Index);
    // The old index read straight from the sealed nodes, as the rebuild's source.
    let (blobs, index) = build_index(vault.entries.values().cloned(), &key).expect("builds");
    let sealed: HashMap<BlobId, Vec<u8>> = blobs
        .into_iter()
        .map(|blob| (*blob.blob_id(), blob.into_sealed()))
        .collect();
    let mut old = TreeReader::<IndexEntry, BlobRef, _>::new(
        TreeRoot::from(index),
        &ring,
        |reference: &BlobRef| {
            sealed
                .get(&reference.blob_id)
                .cloned()
                .ok_or(ReadError::NotFound)
        },
    )
    .expect("opens");
    let mut written: HashMap<BlobId, Vec<u8>> = HashMap::new();
    let new_index = rebuild_index(&mut old, changes, |_, cbor| {
        let blob = seal_meta_blob(&key, cbor)?;
        let reference = BlobRef::to_sealed(*blob.blob_id(), blob.sealed(), Some(epoch()));
        written.insert(*blob.blob_id(), blob.into_sealed());
        Ok(reference)
    })
    .expect("rebuilds");
    assert_eq!(new_index.leaf_count, vault.entries.len() as u64);
    let mut fresh = TreeReader::<IndexEntry, BlobRef, _>::new(
        TreeRoot::from(new_index),
        &ring,
        |reference: &BlobRef| {
            written
                .get(&reference.blob_id)
                .cloned()
                .ok_or(ReadError::NotFound)
        },
    )
    .expect("opens");
    assert_eq!(fresh.entry(b"a/b"), Ok(Some(file("a/b", 77))));
    assert_eq!(fresh.entry(b"a-b"), Ok(None));
    assert_eq!(fresh.entry(b"new"), Ok(Some(file("new", 78))));
}

fn standard() -> Vault {
    vault_with(|_| {})
}
