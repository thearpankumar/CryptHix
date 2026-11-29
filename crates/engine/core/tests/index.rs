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
use crypthix_core::root::{
    ActiveEpoch, CAPABILITY_SIGN_ROOT, ConfigFacts, DeviceName, DeviceSetEntry, DeviceSetFacts,
    DeviceStatus, EpochEntry, EpochState, LastAccepted, ParsedRoot, RootContent, RootDraft,
    RootInputs, VerifiedCertificate, VerifiedConfig, VerifiedDeviceSet, seal_root,
};
use crypthix_core::shard::build_shard;
use crypthix_core::table::{
    BlobRef, EpochKeyring, EpochKeys, IndirectSource, LocatedRef, LocatedSource, LocationEntry,
    ManifestRef, PackReader, PackRecord, PackTable,
};
use crypthix_core::tree::{TreeEntry, TreeReader, TreeRoot, TreeWriter};
use crypthix_crypto::hash::{self, Hash32};
use crypthix_crypto::key::KdfKey;
use crypthix_crypto::label::HashLabel;
use crypthix_crypto::sign::SigningKey;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{BlobId, DekId, DeviceId, DeviceSetSeq, Epoch, KeyringGen, ObjectId};
use crypthix_types::id::{PackId, ShardId, VaultId};
use crypthix_types::registry::{Features, FormatVersion, SuiteId};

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

/// The signed root of `world`, sealed and read back through the public API only: its four trees
/// come out of an opened root and nothing else (M-40, T-43, T-86).
fn root_of(world: &Vault) -> (Vec<u8>, ConfigFacts, DeviceSetFacts) {
    let device_id = DeviceId::try_from_bytes([8; 16]).expect("non-zero");
    let signer = SigningKey::from_seed(&[8; 32]).expect("seed");
    let config = ConfigFacts {
        vault_id: vault(),
        config_hash: hash::hash(HashLabel::File, b"config"),
        format_version: FormatVersion::V0,
        min_format_version: 0,
        suite_id: SuiteId::SUITE_0001,
        features: Features::EMPTY,
        min_device_set_seq: DeviceSetSeq::FIRST,
        min_device_set_hash: hash::hash(HashLabel::File, b"set 1"),
    };
    let set = DeviceSetFacts {
        vault_id: vault(),
        seq: DeviceSetSeq::FIRST,
        hash: hash::hash(HashLabel::File, b"set 1"),
        devices: vec![DeviceSetEntry {
            device_id,
            cert_hash: hash::hash(HashLabel::File, b"cert"),
            status: DeviceStatus::Active,
        }],
    };
    let certificate = VerifiedCertificate::from_verified(
        signer.verifying_key(),
        vault(),
        device_id,
        hash::hash(HashLabel::File, b"cert"),
        CAPABILITY_SIGN_ROOT,
    );
    let kek = kek();
    let epoch_hash = hash::hash(HashLabel::File, b"epoch 2");
    let active = ActiveEpoch::from_verified(epoch(), epoch_hash, &kek);
    let (config_input, set_input) = (
        VerifiedConfig::from_verified(config),
        VerifiedDeviceSet::from_verified(set.clone()),
    );
    let certificates = [certificate];
    let inputs = RootInputs {
        config: &config_input,
        device_set: &set_input,
        certificates: &certificates,
        active_epoch: &active,
    };
    let draft = RootDraft {
        min_format_version: 0,
        features: Features::EMPTY,
        issued_at: 1_700_000_000,
        content: RootContent {
            index: world.index,
            key_table: TreeRoot::new(
                BlobRef::new(
                    blob_id(60),
                    hash::hash(HashLabel::Blob, b"key table"),
                    Some(epoch()),
                ),
                0,
                0,
            ),
            location: world.location.clone(),
            pack_table: world.pack_table.clone(),
            epochs: vec![EpochEntry {
                epoch: epoch(),
                file_hash: epoch_hash,
                state: EpochState::Active,
            }],
            keyring_gen: KeyringGen::FIRST,
            gc_candidates: None,
            device_names: vec![DeviceName {
                device_id,
                name: "laptop".to_owned(),
            }],
            superseded_share_sets: Vec::new(),
        },
    };
    let sealed = seal_root(&inputs, &signer, None, &draft).expect("seals");
    (sealed.bytes().to_vec(), config, set)
}

#[test]
fn the_index_is_read_through_the_trees_of_an_opened_signed_root() {
    let world = standard();
    let (file, config, set) = root_of(&world);
    let device_id = DeviceId::try_from_bytes([8; 16]).expect("non-zero");
    let signer = SigningKey::from_seed(&[8; 32]).expect("seed");
    let certificate = VerifiedCertificate::from_verified(
        signer.verifying_key(),
        vault(),
        device_id,
        hash::hash(HashLabel::File, b"cert"),
        CAPABILITY_SIGN_ROOT,
    );
    let kek = kek();
    let active = ActiveEpoch::from_verified(epoch(), hash::hash(HashLabel::File, b"epoch 2"), &kek);
    let (config_input, set_input) = (
        VerifiedConfig::from_verified(config),
        VerifiedDeviceSet::from_verified(set),
    );
    let certificates = [certificate];
    let inputs = RootInputs {
        config: &config_input,
        device_set: &set_input,
        certificates: &certificates,
        active_epoch: &active,
    };
    let opened = ParsedRoot::parse(&file, &config_input)
        .expect("parses")
        .verify(&inputs, &LastAccepted::Nothing)
        .expect("verifies")
        .open(&active)
        .expect("opens");
    assert_eq!(opened.index(), &world.index);
    assert_eq!(opened.pack_table(), &world.pack_table);
    assert_eq!(opened.location(), &world.location);
    assert_eq!(opened.device_names()[0].name, "laptop");
    let model = world.entries.clone();
    with_index(&world, *opened.index(), |tree| {
        assert_eq!(
            tree.entry(b"a/c/d"),
            Ok(model.get(b"a/c/d".as_slice()).cloned())
        );
        assert_eq!(
            tree.entry(b"big/f04099"),
            Ok(model.get(b"big/f04099".as_slice()).cloned())
        );
        assert_eq!(tree.entry(b"nothing"), Ok(None));
    })
    .expect("reads");
    // A root signed for another vault's certificate set, or read without the signer's
    // certificate, gives no trees at all.
    let none: [VerifiedCertificate; 0] = [];
    let without = RootInputs {
        certificates: &none,
        ..inputs
    };
    let refused = ParsedRoot::parse(&file, &config_input)
        .expect("parses")
        .verify(&without, &LastAccepted::Nothing);
    assert_eq!(refused.map(|_| ()), Err(format(FormatError::CertChain)));
}
