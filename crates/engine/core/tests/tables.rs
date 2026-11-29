//! The storage tables as a caller sees them, through the public API only: a key table, a
//! location tree and a pack table, written into packs and shards, then read back from the
//! pack table down to a DEK, with every cross-check of FS-58 (T-47, T-86, M-40).

use std::collections::{BTreeMap, HashMap};

use crypthix_core::blob::{MetaContext, MetaKey, MetaKind, seal_meta_blob};
use crypthix_core::error::ReadError;
use crypthix_core::pack::{LocKey, PackKeys, PackKind, build_pack};
use crypthix_core::shard::build_shard;
use crypthix_core::table::{
    BlobRef, EpochKeyring, EpochKeys, IndirectSource, KeyEntry, LocatedRef, LocatedSource,
    LocationEntry, PackReader, PackRecord, PackTable,
};
use crypthix_core::tree::{TreeEntry, TreeReader, TreeRoot, TreeWriter, write_sealed_tree};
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
    let mut writer = TreeWriter::new(
        |_level: u8, cbor: &[u8]| {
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
        },
        key.split_key(),
    );
    for entry in entries {
        writer.push(entry).expect("pushes");
    }
    let root = writer.finish().expect("finishes");
    (records, root)
}

const OBJECT: [u8; 16] = [3; 16];
const DEK_ID: [u8; 16] = [4; 16];

struct Vault {
    backend: Backend,
    pack_table: TreeRoot<LocatedRef>,
    location: TreeRoot<LocatedRef>,
    key_table: TreeRoot<BlobRef>,
}

/// A vault with one object whose DEK is in the key table, a data pack with three blobs of it,
/// and the packs of the key table's nodes, the location tree's nodes and the pack table's.
/// `locate` can rewrite the location entries, `keys` the key-table entries.
fn vault_with(
    locate: impl FnOnce(&mut BTreeMap<Vec<u8>, LocationEntry>),
    keys: impl FnOnce(&mut Vec<KeyEntry>),
    table: impl FnOnce(&mut Vec<PackRecord>),
) -> Vault {
    let mut backend = Backend::default();
    let object = ObjectId::try_from_bytes(OBJECT).expect("non-zero");
    let dek_id = DekId::try_from_bytes(DEK_ID).expect("non-zero");
    let dek = KdfKey::from_bytes([9; 32]).expect("non-zero");
    let mut entries = vec![
        epoch_keys()
            .wrap_dek(object, dek_id, [6; 32], &dek)
            .expect("wraps"),
    ];
    keys(&mut entries);
    let (blobs, key_table) =
        write_sealed_tree(entries, &meta_key(MetaKind::KeyTable)).expect("builds");
    let key_blobs: Vec<(LocKey, Vec<u8>)> = blobs
        .into_iter()
        .map(|b| {
            (
                LocKey::meta(0x04, b.blob_id()).expect("kind"),
                b.into_sealed(),
            )
        })
        .collect();
    let data_blobs: Vec<(LocKey, Vec<u8>)> = (1..=3u8)
        .map(|n| {
            (
                LocKey::data(&object, &blob_id(n)),
                vec![n; 100 + usize::from(n)],
            )
        })
        .collect();
    let key_pack = put_pack(&mut backend, 10, 1, PackKind::Meta, &key_blobs);
    let data_pack = put_pack(&mut backend, 11, 2, PackKind::Data, &data_blobs);
    let mut locations: BTreeMap<Vec<u8>, LocationEntry> = BTreeMap::new();
    for (pack, blobs) in [(&key_pack, &key_blobs), (&data_pack, &data_blobs)] {
        for (loc_key, _) in blobs {
            locations.insert(
                loc_key.as_bytes().to_vec(),
                LocationEntry {
                    loc_key: loc_key.clone(),
                    pack_id: pack.pack_id,
                },
            );
        }
    }
    locate(&mut locations);
    let (location_packs, location) = located_tree(&mut backend, locations.into_values(), 20, 3);
    let mut records = vec![key_pack, data_pack];
    records.extend(location_packs);
    table(&mut records);
    let (_, pack_table) = located_tree(&mut backend, records, 30, 100);
    Vault {
        backend,
        pack_table,
        location,
        key_table,
    }
}

fn standard() -> Vault {
    vault_with(|_| {}, |_| {}, |_| {})
}

/// Reads the DEK of the standard object through every layer.
fn read_dek(vault: &Vault, object: [u8; 16], dek_id: [u8; 16]) -> Result<[u8; 32], ReadError> {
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
    let indirect = IndirectSource::new(
        PackReader::new(&ring, shards),
        MetaKind::KeyTable,
        &mut locations,
        &table,
    );
    let mut key_table =
        TreeReader::<KeyEntry, BlobRef, _>::new(vault.key_table.clone(), &ring, indirect)?;
    let dek = key_table.dek(
        &ring,
        &ObjectId::try_from_bytes(object).expect("non-zero"),
        &DekId::try_from_bytes(dek_id).expect("non-zero"),
    )?;
    assert_eq!(dek.salt, [6; 32]);
    Ok(dek.key.to_bytes())
}

const fn format(error: FormatError) -> Result<[u8; 32], ReadError> {
    Err(ReadError::Format(error))
}

#[test]
fn a_dek_is_found_through_the_pack_table_the_location_tree_and_the_key_table() {
    assert_eq!(read_dek(&standard(), OBJECT, DEK_ID), Ok([9; 32]));
}

#[test]
fn a_missed_dek_lookup_is_a_missing_key_and_never_a_stand_in() {
    let vault = standard();
    assert_eq!(
        read_dek(&vault, [8; 16], DEK_ID),
        format(FormatError::MissingKey)
    );
    assert_eq!(
        read_dek(&vault, OBJECT, [8; 16]),
        format(FormatError::MissingKey)
    );
}

#[test]
fn a_wrap_moved_to_another_object_does_not_open() {
    // The key table lists the wrap of the standard object under object 7.
    let vault = vault_with(
        |_| {},
        |entries| entries[0].object_id = ObjectId::try_from_bytes([7; 16]).expect("non-zero"),
        |_| {},
    );
    assert_eq!(
        read_dek(&vault, [7; 16], DEK_ID),
        format(FormatError::Decrypt)
    );
}

#[test]
fn a_location_that_names_another_pack_is_binding() {
    // Every key-table blob is said to be in the data pack, whose header does not list it.
    let vault = vault_with(
        |locations| {
            for entry in locations.values_mut() {
                if entry.loc_key.as_bytes()[0] == 0x04 {
                    entry.pack_id = pack_id(11);
                }
            }
        },
        |_| {},
        |_| {},
    );
    assert_eq!(
        read_dek(&vault, OBJECT, DEK_ID),
        format(FormatError::Binding)
    );
}

#[test]
fn a_location_that_names_a_pack_the_table_lacks_is_a_missing_key() {
    let vault = vault_with(
        |_| {},
        |_| {},
        |records| records.retain(|r| r.pack_id != pack_id(10)),
    );
    assert_eq!(
        read_dek(&vault, OBJECT, DEK_ID),
        format(FormatError::MissingKey)
    );
}

#[test]
fn a_located_ref_whose_record_differs_from_the_pack_tables_is_binding() {
    // The location tree's own nodes are in packs 20 and up; the table lists pack 20 with
    // another hash than the located ref carries.
    let vault = vault_with(
        |_| {},
        |_| {},
        |records| {
            let node_pack = records
                .iter_mut()
                .find(|r| r.pack_id == pack_id(20))
                .expect("listed");
            node_pack.pack_hash = Hash32::try_from_bytes([0x77; 32]).expect("non-zero");
        },
    );
    assert_eq!(
        read_dek(&vault, OBJECT, DEK_ID),
        format(FormatError::Binding)
    );
}

#[test]
fn a_damaged_shard_is_found_by_its_name_before_anything_is_decoded() {
    let mut vault = standard();
    for file in vault.backend.files.values_mut() {
        let last = file.len() - 1;
        file[last] ^= 1;
    }
    assert_eq!(
        read_dek(&vault, OBJECT, DEK_ID),
        format(FormatError::ShardHash)
    );
}

#[test]
fn a_dek_wrap_under_an_epoch_nobody_holds_is_a_missing_key() {
    let vault = standard();
    let ring = ring();
    let shards = |id: &ShardId| vault.backend.get(id);
    let table = PackTable::load(vault.pack_table.clone(), &ring, shards).expect("loads");
    assert_eq!(
        table.len(),
        3,
        "the key table's pack, the data pack and the location leaf's pack"
    );
    let empty = EpochKeyring::new(vault_id());
    assert_eq!(
        PackTable::load(vault.pack_table.clone(), &empty, shards).map(|_| ()),
        Err(ReadError::Format(FormatError::MissingKey))
    );
}

fn vault_id() -> VaultId {
    vault()
}

#[test]
fn a_blob_is_found_from_its_location_key_to_its_pack_and_its_offset() {
    let vault = standard();
    let ring = ring();
    let shards = |id: &ShardId| vault.backend.get(id);
    let table = PackTable::load(vault.pack_table.clone(), &ring, shards).expect("loads");
    let source = LocatedSource::new(
        PackReader::new(&ring, shards),
        MetaKind::Location,
        Some(&table),
    );
    let mut locations =
        TreeReader::<LocationEntry, LocatedRef, _>::new(vault.location.clone(), &ring, source)
            .expect("opens");
    let object = ObjectId::try_from_bytes(OBJECT).expect("non-zero");
    let data_key = |n: u8| LocKey::data(&object, &blob_id(n));
    assert_eq!(locations.pack_of(&data_key(2)), Ok(pack_id(11)));
    assert_eq!(
        locations.pack_of(&data_key(9)),
        Err(ReadError::Format(FormatError::MissingKey))
    );
    let mut indirect = IndirectSource::new(
        PackReader::new(&ring, shards),
        MetaKind::KeyTable,
        &mut locations,
        &table,
    );
    for n in 1..=3u8 {
        assert_eq!(
            indirect.read(&data_key(n)),
            Ok(vec![n; 100 + usize::from(n)])
        );
    }
    assert_eq!(
        indirect.read(&data_key(9)),
        Err(ReadError::Format(FormatError::MissingKey))
    );
}
