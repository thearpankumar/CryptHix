//! A location tree and a pack table read with hostile references, records and shards (FS-58,
//! T-47): the cross-checks between a pack record, a pack header and a located ref.

use std::collections::HashMap;
use std::sync::OnceLock;

use crypthix_core::blob::{MetaContext, MetaKey, MetaKind, seal_meta_blob};
use crypthix_core::error::ReadError;
use crypthix_core::pack::{LocKey, PackKeys, PackKind, build_pack};
use crypthix_core::shard::build_shard;
use crypthix_core::table::{
    BlobRef, EpochKeyring, EpochKeys, LocatedRef, LocatedSource, LocationEntry, PackReader,
    PackRecord, PackTable,
};
use crypthix_core::tree::{TreeEntry, TreeReader, TreeRoot, TreeWriter};
use crypthix_crypto::hash;
use crypthix_crypto::key::KdfKey;
use crypthix_crypto::label::HashLabel;
use crypthix_types::cbor::{Encoder, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{BlobId, Epoch, PackId, ShardId, VaultId};

/// Two packs: `a` holds the one node of the pack table (and is not listed in it), `b` the one
/// node of the location tree. The table lists `b` and a third pack `c`, which the location tree
/// names for its second blob.
struct Fixture {
    ring: EpochKeyring,
    shards: HashMap<ShardId, Vec<u8>>,
    shard_ids: [ShardId; 2],
    table_root: TreeRoot<LocatedRef>,
    location_root: TreeRoot<LocatedRef>,
    records: Vec<PackRecord>,
    wanted: Vec<(LocKey, PackId)>,
}

pub(crate) fn id16(n: u8) -> PackId {
    PackId::try_from_bytes([n; 16]).expect("non-zero")
}

pub(crate) fn pack_of(
    n: u8,
    seq: u64,
    kind: PackKind,
    blobs: &[(LocKey, Vec<u8>)],
    ring: &EpochKeys,
) -> (PackRecord, Vec<u8>) {
    let pack_key = KdfKey::from_bytes([n; 32]).expect("non-zero key");
    let keys = PackKeys::derive(&pack_key, *ring.vault_id(), id16(n)).expect("derives");
    let listed: Vec<(LocKey, &[u8])> = blobs
        .iter()
        .map(|(key, bytes)| (key.clone(), bytes.as_slice()))
        .collect();
    let pack = build_pack(&keys, kind, &listed).expect("builds");
    let shard = build_shard(&keys, &pack).expect("builds");
    let record = PackRecord {
        pack_id: id16(n),
        pack_seq: seq,
        size_class: pack.size_class(),
        k: 1,
        m: 0,
        shard_ids: vec![*shard.shard_id()],
        pack_hash: hash::hash(HashLabel::Pack, pack.bytes()),
        wrap_epoch: Epoch::try_new(1).expect("non-zero"),
        wrap: ring.wrap_pack_key(&id16(n), &pack_key).expect("wraps"),
        pack_kind: kind,
    };
    (record, shard.bytes().to_vec())
}

/// One node of `entries` sealed under `key`, as the root of a tree of one leaf.
pub(crate) fn one_node<E: TreeEntry>(entries: Vec<E>, key: &MetaKey) -> (BlobRef, Vec<u8>, u64) {
    let mut placed: Option<(Vec<u8>, u64)> = None;
    let mut writer = TreeWriter::new(
        |_: u8, cbor: &[u8]| {
            let sealed = seal_meta_blob(key, cbor)?;
            placed = Some((sealed.sealed().to_vec(), sealed.sealed().len() as u64));
            Ok(BlobRef::to_sealed(
                *sealed.blob_id(),
                sealed.sealed(),
                Some(Epoch::try_new(1).expect("non-zero")),
            ))
        },
        key.split_key(),
    );
    for entry in entries {
        writer.push(entry).expect("pushes");
    }
    let root = writer.finish().expect("finishes");
    let (sealed, length) = placed.expect("one node");
    (root.reference, sealed, length)
}

/// A pack record, for a reference whose record is never read.
pub(crate) fn sample_record() -> PackRecord {
    fixture().records[0].clone()
}

/// The keyring of the fixture, which every table fixture of this target is sealed under.
pub(crate) fn ring() -> &'static EpochKeyring {
    &fixture().ring
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let kek = KdfKey::from_bytes([5; 32]).expect("non-zero key");
        let vault = VaultId::try_from_bytes([1; 16]).expect("non-zero ID");
        let epoch = Epoch::try_new(1).expect("non-zero");
        let epoch_keys = EpochKeys::derive(&kek, vault, epoch).expect("derives");
        let meta = |kind| MetaKey::derive(&kek, MetaContext::new(vault, kind, epoch));

        // The location tree: one leaf in pack b.
        let c = id16(3);
        let b = id16(2);
        let wanted_keys = [
            LocKey::meta(0x02, &BlobId::try_from_bytes([7; 32]).expect("non-zero")).expect("kind"),
            LocKey::meta(0x03, &BlobId::try_from_bytes([8; 32]).expect("non-zero")).expect("kind"),
        ];
        let entries = vec![
            LocationEntry {
                loc_key: wanted_keys[0].clone(),
                pack_id: b,
            },
            LocationEntry {
                loc_key: wanted_keys[1].clone(),
                pack_id: c,
            },
        ];
        let (loc_ref, loc_sealed, loc_len) =
            one_node(entries, &meta(MetaKind::Location).expect("derives"));
        let (record_b, shard_b) = pack_of(
            2,
            2,
            PackKind::Meta,
            &[(
                LocKey::meta(MetaKind::Location.code(), &loc_ref.blob_id).expect("kind"),
                loc_sealed,
            )],
            &epoch_keys,
        );
        let (record_c, _) = pack_of(
            3,
            3,
            PackKind::Meta,
            &[(
                LocKey::meta(0x02, &BlobId::try_from_bytes([9; 32]).expect("non-zero"))
                    .expect("kind"),
                vec![9; 100],
            )],
            &epoch_keys,
        );
        let records = vec![record_b.clone(), record_c];
        let location_root = TreeRoot::new(LocatedRef::new(loc_ref, record_b, 0, loc_len), 0, 2);

        // The pack table: one leaf of the two records, in pack a.
        let (table_ref, table_sealed, table_len) = one_node(
            records.clone(),
            &meta(MetaKind::PackTable).expect("derives"),
        );
        let (record_a, shard_a) = pack_of(
            1,
            1,
            PackKind::Meta,
            &[(
                LocKey::meta(MetaKind::PackTable.code(), &table_ref.blob_id).expect("kind"),
                table_sealed,
            )],
            &epoch_keys,
        );
        let table_root = TreeRoot::new(
            LocatedRef::new(table_ref, record_a.clone(), 0, table_len),
            0,
            2,
        );

        let mut ring = EpochKeyring::new(vault);
        ring.insert(epoch_keys).expect("inserts");
        let shard_ids = [record_a.shard_ids[0], records[0].shard_ids[0]];
        let shards = HashMap::from([(shard_ids[0], shard_a), (shard_ids[1], shard_b)]);
        Fixture {
            ring,
            shards,
            shard_ids,
            table_root,
            location_root,
            records,
            wanted: vec![(wanted_keys[0].clone(), b), (wanted_keys[1].clone(), c)],
        }
    })
}

pub(crate) fn encode(write: impl FnOnce(&mut Encoder) -> Result<(), FormatError>) -> Vec<u8> {
    let mut encoder = Encoder::new();
    write(&mut encoder).expect("writes");
    encoder.finish(&Limits::FORMAT_0).expect("one item")
}

/// `bytes` with the edits applied: each is four bytes, a selector, a two-byte position (taken
/// modulo the length) and a value to xor into the byte there.
pub(crate) fn edited(bytes: &[u8], edits: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    let (chunks, _) = edits.as_chunks::<4>();
    for edit in chunks {
        let at = usize::from(u16::from_be_bytes([edit[1], edit[2]])) % out.len();
        out[at] ^= edit[3];
    }
    out
}

/// What a read of hostile references may fail with: the cross-checks and the shard and seal
/// checks they reach, never a parser or sequence error.
pub(crate) fn allowed(error: ReadError) -> bool {
    match error {
        ReadError::NotFound => true,
        ReadError::Format(error) => matches!(
            error,
            FormatError::Binding
                | FormatError::Layout
                | FormatError::ShardHash
                | FormatError::Decrypt
                | FormatError::MissingKey
                | FormatError::Schema
                | FormatError::Merkle
                | FormatError::Limit
                | FormatError::ZeroValue
                | FormatError::NameMismatch
                | FormatError::Truncated
        ),
        _ => false,
    }
}

fn read_table(
    root: TreeRoot<LocatedRef>,
    files: &HashMap<ShardId, Vec<u8>>,
) -> Result<PackTable, ReadError> {
    let fixture = fixture();
    let source = |id: &ShardId| files.get(id).cloned().ok_or(ReadError::NotFound);
    PackTable::load(root, &fixture.ring, source)
}

/// Every record of `table` in order, read through `files`.
fn walk_table(
    table: &PackTable,
    files: &HashMap<ShardId, Vec<u8>>,
) -> Result<Vec<PackRecord>, ReadError> {
    let fixture = fixture();
    let source = |id: &ShardId| files.get(id).cloned().ok_or(ReadError::NotFound);
    table.iter(PackReader::new(&fixture.ring, source)).collect()
}

fn read_locations(
    root: TreeRoot<LocatedRef>,
    table: &PackTable,
    files: &HashMap<ShardId, Vec<u8>>,
) -> Result<Vec<PackId>, ReadError> {
    let fixture = fixture();
    let source = |id: &ShardId| files.get(id).cloned().ok_or(ReadError::NotFound);
    let located = LocatedSource::new(
        PackReader::new(&fixture.ring, source),
        MetaKind::Location,
        Some(table),
    );
    let mut tree = TreeReader::<LocationEntry, LocatedRef, _>::new(root, &fixture.ring, located)?;
    fixture
        .wanted
        .iter()
        .map(|(key, _)| tree.pack_of(key))
        .collect()
}

/// Mode 3: one shard file edited, which must fail its name or hash checks.
fn shard_edit(edits: &[u8], expected: &[PackId]) {
    let fixture = fixture();
    let mut files = fixture.shards.clone();
    let which = fixture.shard_ids[usize::from(edits[0] % 2)];
    let original = files[&which].clone();
    let changed = edited(&original, &edits[..4]);
    files.insert(which, changed.clone());
    let read = read_table(fixture.table_root.clone(), &files)
        .and_then(|table| read_locations(fixture.location_root.clone(), &table, &files));
    match read {
        Ok(found) => {
            assert_eq!(changed, original, "an edited shard read");
            assert_eq!(found, expected);
        }
        Err(error) => {
            assert!(allowed(error), "{error:?}");
            assert_ne!(changed, original, "an intact shard failed: {error:?}");
        }
    }
}

/// The input is a mode byte and edits of four bytes (a selector, a two-byte position and a value
/// to xor in). Mode 0 edits the located ref of the pack table's root, mode 1 that of the location
/// tree's root, mode 2 the pack table's record of the pack that holds the location node, and
/// mode 3 a shard file (the selector picks the pack table's pack or the location tree's). Modes 4
/// to 7 read a location tree with an inner root whose children are short references into the
/// pack that holds the node (`table_shared`): mode 4 edits the parent's CBOR before it is
/// sealed (a hostile writer with a signing key), mode 5 the root's located ref, mode 6 swaps two
/// shard files and mode 7 lays the parent before or between its children.
///
/// # Panics
///
/// If a read fails with an error other than the cross-checks, seals and shard checks give, or
/// reads without error anything but the tables as they were built.
pub fn table_load(data: &[u8]) {
    let fixture = fixture();
    let Some((mode, edits)) = data.split_first() else {
        return;
    };
    let intact_table =
        read_table(fixture.table_root.clone(), &fixture.shards).expect("the tables read");
    assert_eq!(
        walk_table(&intact_table, &fixture.shards),
        Ok(fixture.records.clone())
    );
    let expected: Vec<PackId> = fixture.wanted.iter().map(|(_, pack)| *pack).collect();
    assert_eq!(
        read_locations(
            fixture.location_root.clone(),
            &intact_table,
            &fixture.shards
        ),
        Ok(expected.clone())
    );
    // The tree with short children reads as built; the edits below damage it.
    crate::table_shared::intact();
    if edits.len() < 4 {
        return;
    }
    match mode % 8 {
        4..=7 => crate::table_shared::edited(mode % 8, edits),
        0 => {
            let bytes = encode(|e| fixture.table_root.reference.write(e));
            let Ok(reference) = LocatedRef::decode(&edited(&bytes, edits)) else {
                return;
            };
            let root = TreeRoot::new(reference, 0, 2);
            match read_table(root, &fixture.shards) {
                Ok(table) => match walk_table(&table, &fixture.shards) {
                    Ok(records) => assert_eq!(records, fixture.records),
                    Err(error) => assert!(allowed(error), "{error:?}"),
                },
                Err(error) => assert!(allowed(error), "{error:?}"),
            }
        }
        1 => {
            let bytes = encode(|e| fixture.location_root.reference.write(e));
            let Ok(reference) = LocatedRef::decode(&edited(&bytes, edits)) else {
                return;
            };
            let record = reference.record.clone();
            let root = TreeRoot::new(reference, 0, 2);
            match read_locations(root, &intact_table, &fixture.shards) {
                Ok(found) => {
                    assert_eq!(found, expected);
                    let source =
                        |id: &ShardId| fixture.shards.get(id).cloned().ok_or(ReadError::NotFound);
                    assert_eq!(
                        intact_table
                            .record(&record.pack_id, &PackReader::new(&fixture.ring, source)),
                        Ok(Some(record))
                    );
                }
                Err(error) => assert!(allowed(error), "{error:?}"),
            }
        }
        2 => {
            let bytes = encode(|e| fixture.records[0].write(e));
            let Ok(record) = PackRecord::decode(&edited(&bytes, edits)) else {
                return;
            };
            let same = record == fixture.records[0];
            let Ok(table) = PackTable::from_records(vec![record, fixture.records[1].clone()])
            else {
                return;
            };
            match read_locations(fixture.location_root.clone(), &table, &fixture.shards) {
                Ok(found) => {
                    assert!(same, "a changed record agreed with the located ref");
                    assert_eq!(found, expected);
                }
                Err(error) => {
                    assert!(allowed(error), "{error:?}");
                    if !same {
                        assert!(
                            matches!(
                                error,
                                ReadError::Format(FormatError::Binding | FormatError::MissingKey)
                            ),
                            "{error:?}"
                        );
                    }
                }
            }
        }
        3 => shard_edit(edits, &expected),
        _ => {}
    }
}
