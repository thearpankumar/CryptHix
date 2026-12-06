//! Runs TV-10 and TV-22: the storage tables and references of FS-58 (format spec 10.5), the
//! candidate entry and tree of FS-91 (v0.25) and trees read through packs and sealed nodes. TV-10
//! holds `StructureParse`, `NodeParse`, `Split`, `Edit` and `DekWrapOpen`, TV-22 `TreeRead`,
//! `PackResolve`, `InlineRecord` and `LocatedTree` (moved from TV-10 in part 7d4). `Edit` edits
//! the candidate tree of the entries `2, 4, ..., 2 × count` by adding `adds` and removing
//! `removes` and checks the shape of the result against the tree of a build of the entries left.
//! A structure, node, split or tree of kind `gc-candidate` is the candidate tree's (pattern
//! `gc-candidate-sequence`: entry `i` from 1 is the shard `24 zero bytes ‖ u64be(i)`, sequence 1,
//! time 0).
//!
//! Groups. `StructureParse` reads one structure from its CBOR. `NodeParse` reads one tree
//! node on its own; a node of the `location-sequence` pattern has `count` entries, entry `i`
//! (from 1) being the location key `0x02 ‖ 24 zero bytes ‖ u64be(i)` and the pack `[0x11; 16]`.
//! `TreeRead` (also `junkLen`: the root names that many bytes of 0xAA, `SealedSize`) gives a tree
//! of sealed key-table nodes (`blobs`, cut by `blobLens`, with their IDs
//! in `blobIds`) and the root reference, and iterates it or looks one key up. `PackResolve`
//! gives a meta pack of class 18 as `body`, the sealed `header` and the shard's `preamble` and
//! `sealedShardHeader`: the pack is `body ‖ zeros ‖ header ‖ u32be(len(header))`, the shard file
//! `preamble ‖ sealedShardHeader ‖ pack`, which a test may damage (`flipAt`, `flipBy`).
//! `InlineRecord` builds a pack table from `records` and checks a located ref's `inline` record
//! against it or only builds it. `LocatedTree` reads a location tree (`kind` `location`, with the
//! pack table's `records` and a `locKey` to look up) or a pack table (`pack-table`) from the
//! `root` located ref, level and count, through the meta packs given as parts (`shardIds`,
//! `preambles`, `sealedShardHeaders`, `bodies` and `headers`, each cut by its `...Lens`; a pack
//! is built as in `PackResolve`). `DekWrapOpen` opens the DEK of a key-table `entry`. `Split` writes
//! a tree of the `pattern`'s `count` entries with the bounds `fanout` and `maxBytes` and checks the number of items in
//! every node, level by level (`widths`), or `Limit`; a `NodeParse` test with `padLen` reads the
//! node `cbor` with an unknown key 1 of that many zero bytes added.

#[allow(dead_code, reason = "each runner uses part of the shared helpers")]
mod common;
#[path = "common/split.rs"]
mod split_input;

use std::collections::{BTreeMap, HashMap};

use crypthix_core::blob::MetaKind;
use crypthix_core::error::{ReadError, WriteError};
use crypthix_core::pack::{LocKey, PackKind};
use crypthix_core::table::{
    BlobRef, CandidateEntry, EpochKeyring, EpochKeys, KeyEntry, LocatedRef, LocatedSource,
    LocationEntry, ManifestRef, PackReader, PackRecord, PackTable,
};
use crypthix_core::tree::{TreeEntry, TreeReader, TreeRoot, edited_shape, node_count, tree_shape};
use crypthix_crypto::hash::Hash32;
use crypthix_crypto::key::KdfKey;
use crypthix_types::cbor::{Document, Encoder, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{BlobId, DekId, Epoch, ObjectId, PackId, ShardId, VaultId};
use serde_json::Value;

use common::{VectorSet, comment, expect, usize_of};

const FILE: &str = "crypthix/v0/tv-10-tables.json";
const READS_FILE: &str = "crypthix/v0/tv-22-table-reads.json";

/// The groups of TV-10 and their sizes.
const GROUPS: [(&str, usize); 5] = [
    ("StructureParse", 190),
    ("NodeParse", 82),
    ("Split", 23),
    ("Edit", 8),
    ("DekWrapOpen", 12),
];

/// The groups of TV-22, which part 7d4 moved out of TV-10 (the same cases) and their sizes.
const READ_GROUPS: [(&str, usize); 5] = [
    ("TreeRead", 53),
    ("PackResolve", 19),
    ("InlineRecord", 11),
    ("LocatedTree", 16),
    ("TreeKind", 1),
];

fn name(error: ReadError) -> &'static str {
    match error {
        ReadError::Format(error) => error.name(),
        ReadError::NotFound => "NotFound",
        other => panic!("not a format error: {other:?}"),
    }
}

/// What a result must be: `Ok` or the named error.
fn check<T: PartialEq + std::fmt::Debug>(
    test: &Value,
    result: Result<T, &'static str>,
    ok: impl FnOnce(&T),
) {
    match (expect(test), result) {
        ("Ok", Ok(value)) => ok(&value),
        ("Ok", Err(error)) => panic!("{}: expected Ok, got {error}", comment(test)),
        (wanted, Err(error)) => assert_eq!(error, wanted, "{}", comment(test)),
        (wanted, Ok(_)) => panic!("{}: expected {wanted}, got Ok", comment(test)),
    }
}

fn format_name(error: FormatError) -> &'static str {
    error.name()
}

fn structure(test: &Value) -> Result<(), &'static str> {
    let bytes = common::input(test, "cbor");
    let one = |read: fn(crypthix_types::cbor::Decoder<'_>) -> Result<(), FormatError>| {
        Document::parse(&bytes, &Limits::FORMAT_0)
            .and_then(|document| read(document.root()))
            .map_err(format_name)
    };
    match common::text(test, "structure") {
        "blob-ref" => BlobRef::decode(&bytes).map(|_| ()).map_err(format_name),
        "manifest-ref" => ManifestRef::decode(&bytes).map(|_| ()).map_err(format_name),
        "pack-record" => PackRecord::decode(&bytes).map(|_| ()).map_err(format_name),
        "located-ref" => LocatedRef::decode(&bytes).map(|_| ()).map_err(format_name),
        "key-entry" => one(|item| KeyEntry::read_map(item).map(|_| ())),
        "location-entry" => one(|item| LocationEntry::read_map(item).map(|_| ())),
        "gc-candidate" => one(|item| CandidateEntry::read(item).map(|_| ())),
        other => panic!("structure {other}"),
    }
}

/// The CBOR of a node of `count` location entries.
fn location_sequence(count: usize) -> Vec<u8> {
    let mut encoder = Encoder::new();
    encoder
        .map(|map| {
            map.entry(-1, |e| {
                e.uint(0);
                Ok(())
            })?;
            map.entry(-2, |e| {
                e.array(|e| {
                    for i in 1..=count as u64 {
                        let mut key = vec![2u8];
                        key.extend_from_slice(&[0; 24]);
                        key.extend_from_slice(&i.to_be_bytes());
                        LocationEntry {
                            loc_key: LocKey::from_bytes(&key)?,
                            pack_id: crypthix_types::id::PackId::try_from_bytes([0x11; 16])?,
                        }
                        .write_map(e)?;
                    }
                    Ok(())
                })
            })
        })
        .expect("encodes");
    encoder.finish(&Limits::FORMAT_0).expect("one item")
}

/// The shard of candidate entry `i`: 24 zero bytes then `u64be(i)`.
fn candidate_shard(i: u64) -> ShardId {
    let mut bytes = [0u8; 32];
    bytes[24..].copy_from_slice(&i.to_be_bytes());
    ShardId::try_from_bytes(bytes).expect("non-zero")
}

/// Candidate entry `i` of the pattern `gc-candidate-sequence`: sequence 1, time 0.
fn candidate_entry(i: u64) -> CandidateEntry {
    CandidateEntry {
        shard_id: candidate_shard(i),
        marked_at_seq: 1,
        marked_at_time: 0,
    }
}

/// The CBOR of a node of `count` candidate entries of the pattern.
fn candidate_sequence(count: usize) -> Vec<u8> {
    let mut encoder = Encoder::new();
    encoder
        .map(|map| {
            map.entry(-1, |e| {
                e.uint(0);
                Ok(())
            })?;
            map.entry(-2, |e| {
                e.array(|e| {
                    for i in 1..=count as u64 {
                        candidate_entry(i).write(e)?;
                    }
                    Ok(())
                })
            })
        })
        .expect("encodes");
    encoder.finish(&Limits::FORMAT_0).expect("one item")
}

fn nodes(test: &Value) -> Result<u64, &'static str> {
    let bytes = if common::has_input(test, "pattern") {
        let count = usize_of(common::int(test, "count"));
        match common::text(test, "pattern") {
            "location-sequence" => location_sequence(count),
            "gc-candidate-sequence" => candidate_sequence(count),
            other => panic!("pattern {other}"),
        }
    } else if common::has_input(test, "padLen") {
        common::padded(
            &common::input(test, "cbor"),
            usize_of(common::int(test, "padLen")),
        )
    } else {
        common::input(test, "cbor")
    };
    let level = u8::try_from(common::int(test, "level")).expect("small");
    // The located ref the node was read through, which a short child resolves against.
    let parent = common::has_input(test, "parent").then(|| {
        LocatedRef::decode(&common::input(test, "parent")).expect("the vector's parent is valid")
    });
    match common::text(test, "kind") {
        "key-table" => node_count::<KeyEntry, BlobRef>(&bytes, level, None),
        "gc-candidate" => node_count::<CandidateEntry, BlobRef>(&bytes, level, None),
        "location" => node_count::<LocationEntry, LocatedRef>(&bytes, level, parent.as_ref()),
        "pack-table" => node_count::<PackRecord, LocatedRef>(&bytes, level, parent.as_ref()),
        other => panic!("kind {other}"),
    }
    .map_err(format_name)
}

/// The reference every node of a tree is given in a `Split` test: a blob reference of
/// `[0x01; 32]`, `[0x02; 32]` and epoch 2.
fn split_blob_ref() -> BlobRef {
    BlobRef::new(
        BlobId::try_from_bytes([1; 32]).expect("non-zero"),
        Hash32::try_from_bytes([2; 32]).expect("non-zero"),
        Some(Epoch::try_new(2).expect("non-zero")),
    )
}

/// A located ref whose pack record has `shards` shard IDs.
fn split_located(shards: usize) -> LocatedRef {
    let record = PackRecord {
        pack_id: PackId::try_from_bytes([7; 16]).expect("non-zero"),
        pack_seq: 1,
        size_class: 18,
        k: u8::try_from(shards).expect("at most 255"),
        m: 0,
        shard_ids: vec![ShardId::try_from_bytes([7; 32]).expect("non-zero"); shards],
        pack_hash: Hash32::try_from_bytes([0x47; 32]).expect("non-zero"),
        wrap_epoch: Epoch::try_new(2).expect("non-zero"),
        wrap: [0x27; 104],
        pack_kind: PackKind::Meta,
    };
    LocatedRef::new(split_blob_ref(), record, 0, 200)
}

/// The result of a `Split` test: the widths of every level as the vector writes them, the root's
/// level and the number of entries. The entries come from the pattern the test names.
fn split(test: &Value) -> Result<(String, u8, u64), &'static str> {
    let count = usize_of(common::int(test, "count"));
    let limits = split_input::limits(test);
    if comment(test).contains("at the format's parameters") {
        assert!(split_input::is_format(&limits), "{}", comment(test));
    }
    let shape = match (common::text(test, "kind"), common::text(test, "pattern")) {
        ("key-table", "key-table-sequence") => tree_shape(
            (1..=count as u128).map(|i| KeyEntry {
                object_id: ObjectId::try_from_bytes(i.to_be_bytes()).expect("non-zero"),
                dek_id: DekId::try_from_bytes([2; 16]).expect("non-zero"),
                dek_salt: [3; 32],
                wrap_epoch: Epoch::try_new(2).expect("non-zero"),
                wrap: [4; 104],
            }),
            &split_blob_ref(),
            split_input::key(test, MetaKind::KeyTable).split_key(),
            limits,
        ),
        ("gc-candidate", "gc-candidate-sequence") => tree_shape(
            (1..=count as u64).map(candidate_entry),
            &split_blob_ref(),
            split_input::key(test, MetaKind::GcCandidate).split_key(),
            limits,
        ),
        ("location", "location-sequence") => tree_shape(
            (1..=count as u64).map(|i| {
                let mut key = vec![2u8];
                key.extend_from_slice(&[0; 24]);
                key.extend_from_slice(&i.to_be_bytes());
                LocationEntry {
                    loc_key: LocKey::from_bytes(&key).expect("a location key"),
                    pack_id: PackId::try_from_bytes([0x11; 16]).expect("non-zero"),
                }
            }),
            &split_located(usize_of(common::int(test, "refShards"))),
            split_input::key(test, MetaKind::Location).split_key(),
            limits,
        ),
        ("pack-table", "pack-records") => {
            let shards = usize_of(common::int(test, "shards"));
            tree_shape(
                (0..count as u64).map(|i| PackRecord {
                    pack_id: PackId::try_from_bytes((u128::from(i) + 1).to_be_bytes())
                        .expect("non-zero"),
                    pack_seq: i + 1,
                    size_class: 18,
                    k: u8::try_from(shards).expect("at most 255"),
                    m: 0,
                    shard_ids: vec![ShardId::try_from_bytes([8; 32]).expect("non-zero"); shards],
                    pack_hash: Hash32::try_from_bytes([9; 32]).expect("non-zero"),
                    wrap_epoch: Epoch::try_new(2).expect("non-zero"),
                    wrap: [6; 104],
                    pack_kind: PackKind::Meta,
                }),
                &split_located(usize_of(common::int(test, "refShards"))),
                split_input::key(test, MetaKind::PackTable).split_key(),
                limits,
            )
        }
        other => panic!("pattern {other:?}"),
    }
    .map_err(|error| match error {
        WriteError::Format(error) => error.name(),
        other => panic!("not a format error: {other:?}"),
    })?;
    Ok(shape_text(&shape))
}

/// The widths of a shape as the vector writes them, its root's level and its count.
fn shape_text(shape: &crypthix_core::tree::TreeShape) -> (String, u8, u64) {
    let widths = shape
        .widths
        .iter()
        .map(|level| {
            level
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",")
        })
        .collect::<Vec<_>>()
        .join("/");
    (widths, shape.level, shape.count)
}

/// An `Edit` test: the candidate tree of the entries `2, 4, ..., 2 × count`, edited by adding
/// the entries `adds` and removing the entries `removes`.
fn edit(test: &Value) -> Result<(String, u8, u64), &'static str> {
    let count = common::int(test, "count");
    assert_eq!(common::text(test, "kind"), "gc-candidate");
    assert_eq!(common::text(test, "pattern"), "gc-candidate-evens");
    let base = (1..=count).map(|i| candidate_entry(i * 2));
    let mut changes: BTreeMap<Vec<u8>, Option<CandidateEntry>> = BTreeMap::new();
    for n in common::input_ints(test, "removes") {
        changes.insert(candidate_shard(n).as_bytes().to_vec(), None);
    }
    for n in common::input_ints(test, "adds") {
        changes.insert(
            candidate_shard(n).as_bytes().to_vec(),
            Some(candidate_entry(n)),
        );
    }
    let ring = ring(test, &[common::int(test, "epoch")]);
    let key = split_input::key(test, MetaKind::GcCandidate);
    edited_shape(base, changes, &key, &ring, split_input::limits(test))
        .map(|shape| shape_text(&shape))
        .map_err(|error| match error {
            WriteError::Format(error) => error.name(),
            other => panic!("not a format error: {other:?}"),
        })
}

fn ring(test: &Value, epochs: &[u64]) -> EpochKeyring {
    let kek = KdfKey::from_bytes(common::input_array(test, "kek")).expect("non-zero key");
    let vault = VaultId::try_from_bytes(common::input_array(test, "vaultId")).expect("non-zero ID");
    let mut ring = EpochKeyring::new(vault);
    for epoch in epochs {
        let epoch = Epoch::try_new(u32::try_from(*epoch).expect("small")).expect("non-zero");
        ring.insert(EpochKeys::derive(&kek, vault, epoch).expect("derives"))
            .expect("inserts");
    }
    ring
}

/// The `blobs` of a test, cut by `blobLens` and named by `blobIds`.
fn blobs(test: &Value) -> HashMap<BlobId, Vec<u8>> {
    let ids = common::input(test, "blobIds");
    let all = common::input(test, "blobs");
    let mut rest = all.as_slice();
    let mut out = HashMap::new();
    for (index, len) in common::input_ints(test, "blobLens").iter().enumerate() {
        let (blob, tail) = rest.split_at(usize_of(*len));
        rest = tail;
        let id: [u8; 32] = ids[index * 32..index * 32 + 32]
            .try_into()
            .expect("32 bytes");
        out.insert(BlobId::try_from_bytes(id).expect("non-zero"), blob.to_vec());
    }
    assert!(rest.is_empty(), "the blobs fill blobLens exactly");
    out
}

/// Iterates the tree of entries `E` from `root` or looks one key up: the keys it holds in order,
/// or whether the key was found.
fn read_tree<E: TreeEntry>(
    test: &Value,
    root: TreeRoot<BlobRef>,
    ring: &EpochKeyring,
    source: impl FnMut(&BlobRef) -> Result<Vec<u8>, ReadError>,
) -> Result<(Vec<u8>, bool), &'static str> {
    let mut reader = TreeReader::<E, BlobRef, _>::new(root, ring, source).map_err(name)?;
    if common::text(test, "mode") == "get" {
        let key = common::input(test, "key");
        let found = reader.get(&key).map_err(name)?;
        return Ok((Vec::new(), found.is_some()));
    }
    let mut keys = Vec::new();
    for entry in reader.iter() {
        keys.extend_from_slice(&entry.map_err(name)?.key());
    }
    Ok((keys, false))
}

fn tree(test: &Value) {
    let ring = ring(test, &[2]);
    let mut store = blobs(test);
    if common::has_input(test, "junkLen") {
        // Sealed bytes that are no seal, named by the root (`SealedSize`).
        let id = BlobId::try_from_bytes(common::input_array(test, "rootBlobId")).expect("non-zero");
        store.insert(id, vec![0xAA; usize_of(common::int(test, "junkLen"))]);
    }
    let epoch = common::int(test, "rootEpoch");
    let root = TreeRoot::new(
        BlobRef::new(
            BlobId::try_from_bytes(common::input_array(test, "rootBlobId")).expect("non-zero"),
            Hash32::try_from_bytes(common::input_array(test, "rootBlobHash")).expect("non-zero"),
            (epoch != 0)
                .then(|| Epoch::try_new(u32::try_from(epoch).expect("small")).expect("non-zero")),
        ),
        u8::try_from(common::int(test, "rootLevel")).expect("small"),
        common::text(test, "rootCount")
            .parse()
            .expect("a decimal count"),
    );
    let source = |reference: &BlobRef| {
        store
            .get(&reference.blob_id)
            .cloned()
            .ok_or(ReadError::NotFound)
    };
    let result = match common::text(test, "kind") {
        "gc-candidate" => read_tree::<CandidateEntry>(test, root, &ring, source),
        _ => read_tree::<KeyEntry>(test, root, &ring, source),
    };
    check(test, result, |(keys, found)| {
        if common::text(test, "mode") == "get" {
            assert_eq!(
                u64::from(*found),
                common::output_int(test, "found"),
                "{}",
                comment(test)
            );
        } else {
            assert_eq!(*keys, common::output(test, "keys"), "{}", comment(test));
        }
    });
}

fn resolve(test: &Value) -> Result<Vec<u8>, &'static str> {
    let held = common::input_ints(test, "heldEpochs");
    let ring = ring(test, &held);
    let record = PackRecord::decode(&common::input(test, "record")).map_err(format_name)?;
    let header = common::input(test, "header");
    let mut pack = common::input(test, "body");
    pack.resize((1 << 18) - 4 - header.len(), 0);
    pack.extend_from_slice(&header);
    pack.extend_from_slice(&u32::try_from(header.len()).expect("small").to_be_bytes());
    let mut file = [
        common::input(test, "preamble"),
        common::input(test, "sealedShardHeader"),
        pack,
    ]
    .concat();
    if common::has_input(test, "flipAt") {
        let at = usize_of(common::int(test, "flipAt"));
        file[at] ^= u8::try_from(common::int(test, "flipBy")).expect("a byte");
    }
    let first: Option<ShardId> = record.shard_ids.first().copied();
    let shards = |id: &ShardId| {
        if Some(*id) == first {
            Ok(file.clone())
        } else {
            Err(ReadError::NotFound)
        }
    };
    let at = common::has_input(test, "offset")
        .then(|| (common::int(test, "offset"), common::int(test, "length")));
    let loc_key = LocKey::from_bytes(&common::input(test, "locKey")).map_err(format_name)?;
    PackReader::new(&ring, shards)
        .blob(&record, &loc_key, at)
        .map_err(name)
}

fn records(test: &Value) -> Vec<PackRecord> {
    let all = common::input(test, "records");
    let mut rest = all.as_slice();
    common::input_ints(test, "recordLens")
        .iter()
        .map(|len| {
            let (bytes, tail) = rest.split_at(usize_of(*len));
            rest = tail;
            PackRecord::decode(bytes).expect("the records of a table are valid")
        })
        .collect()
}

fn table(test: &Value) -> Result<(), &'static str> {
    let table = PackTable::from_records(records(test)).map_err(format_name)?;
    if common::text(test, "mode") == "check" {
        let inline = PackRecord::decode(&common::input(test, "inline")).expect("a record");
        let ring = EpochKeyring::new(VaultId::try_from_bytes([1; 16]).expect("non-zero"));
        let nothing = |_: &ShardId| Err(ReadError::NotFound);
        return table
            .check_inline(&inline, &PackReader::new(&ring, nothing))
            .map_err(name);
    }
    Ok(())
}

/// The parts of `name`, cut by `lens`.
fn cut(test: &Value, name: &str, lens: &str) -> Vec<Vec<u8>> {
    let all = common::input(test, name);
    let mut rest = all.as_slice();
    let parts: Vec<Vec<u8>> = common::input_ints(test, lens)
        .iter()
        .map(|len| {
            let (part, tail) = rest.split_at(usize_of(*len));
            rest = tail;
            part.to_vec()
        })
        .collect();
    assert!(rest.is_empty(), "{name} fills {lens} exactly");
    parts
}

fn located(test: &Value) -> Result<Vec<u8>, &'static str> {
    let ring = ring(test, &common::input_ints(test, "heldEpochs"));
    let ids = cut(test, "shardIds", "shardIdLens");
    let preambles = cut(test, "preambles", "preambleLens");
    let sealed = cut(test, "sealedShardHeaders", "sealedShardHeaderLens");
    let bodies = cut(test, "bodies", "bodyLens");
    let headers = cut(test, "headers", "headerLens");
    let mut files: HashMap<ShardId, Vec<u8>> = HashMap::new();
    for index in 0..ids.len() {
        let mut pack = bodies[index].clone();
        pack.resize((1 << 18) - 4 - headers[index].len(), 0);
        pack.extend_from_slice(&headers[index]);
        pack.extend_from_slice(
            &u32::try_from(headers[index].len())
                .expect("small")
                .to_be_bytes(),
        );
        let file = [preambles[index].clone(), sealed[index].clone(), pack].concat();
        let id: [u8; 32] = ids[index].clone().try_into().expect("32 bytes");
        files.insert(ShardId::try_from_bytes(id).expect("non-zero"), file);
    }
    let shards = |id: &ShardId| files.get(id).cloned().ok_or(ReadError::NotFound);
    let reference = LocatedRef::decode(&common::input(test, "root")).map_err(format_name)?;
    let root = TreeRoot::new(
        reference,
        u8::try_from(common::int(test, "rootLevel")).expect("small"),
        common::text(test, "rootCount")
            .parse()
            .expect("a decimal count"),
    );
    if common::text(test, "kind") == "pack-table" {
        let table = PackTable::load(root, &ring, shards).map_err(name)?;
        let mut ids = Vec::new();
        for record in table.iter(PackReader::new(&ring, shards)) {
            ids.extend_from_slice(record.map_err(name)?.pack_id.as_bytes());
        }
        return Ok(ids);
    }
    let table = PackTable::from_records(
        cut(test, "records", "recordLens")
            .iter()
            .map(|bytes| PackRecord::decode(bytes).expect("the records of a table are valid"))
            .collect(),
    )
    .map_err(format_name)?;
    let source = LocatedSource::new(
        PackReader::new(&ring, shards),
        MetaKind::Location,
        Some(&table),
    );
    let mut tree =
        TreeReader::<LocationEntry, LocatedRef, _>::new(root, &ring, source).map_err(name)?;
    let loc_key = LocKey::from_bytes(&common::input(test, "locKey")).map_err(format_name)?;
    tree.pack_of(&loc_key)
        .map(|pack| pack.as_bytes().to_vec())
        .map_err(name)
}

fn dek(test: &Value) -> Result<[u8; 32], &'static str> {
    let ring = ring(test, &common::input_ints(test, "heldEpochs"));
    let bytes = common::input(test, "entry");
    let entry = Document::parse(&bytes, &Limits::FORMAT_0)
        .and_then(|document| KeyEntry::read_map(document.root()))
        .map_err(format_name)?;
    let keys = ring.get(entry.wrap_epoch).map_err(format_name)?;
    keys.unwrap_dek(&entry)
        .map(|dek| dek.to_bytes())
        .map_err(name)
}

/// Runs one test of a group of TV-10 or TV-22.
fn run(group: &str, test: &Value) {
    match group {
        "StructureParse" => check(test, structure(test), |()| {}),
        "NodeParse" => check(test, nodes(test), |count| {
            if test.get("count").is_some() {
                assert_eq!(
                    *count,
                    common::output_int(test, "count"),
                    "{}",
                    comment(test)
                );
            }
        }),
        "Split" => check(test, split(test), |(widths, level, count)| {
            assert_eq!(
                widths,
                common::text_output(test, "widths"),
                "{}",
                comment(test)
            );
            assert_eq!(u64::from(*level), common::output_int(test, "level"));
            assert_eq!(*count, common::output_int(test, "count"));
        }),
        "Edit" => check(test, edit(test), |(widths, level, count)| {
            assert_eq!(
                widths,
                common::text_output(test, "widths"),
                "{}",
                comment(test)
            );
            assert_eq!(u64::from(*level), common::output_int(test, "level"));
            assert_eq!(*count, common::output_int(test, "count"));
        }),
        "TreeRead" | "TreeKind" => tree(test),
        "PackResolve" => check(test, resolve(test), |blob| {
            assert_eq!(*blob, common::output(test, "blob"), "{}", comment(test));
        }),
        "InlineRecord" => check(test, table(test), |()| {}),
        "LocatedTree" => check(test, located(test), |found| {
            let key = if common::text(test, "kind") == "pack-table" {
                "packIds"
            } else {
                "pack"
            };
            assert_eq!(*found, common::output(test, key), "{}", comment(test));
        }),
        "DekWrapOpen" => check(test, dek(test), |key| {
            assert_eq!(
                key.to_vec(),
                common::output(test, "dek"),
                "{}",
                comment(test)
            );
        }),
        other => panic!("group {other}"),
    }
}

#[test]
fn storage_tables() {
    let set = VectorSet::load_exact(FILE, &GROUPS);
    for group in &set.test_groups {
        for test in &group.tests {
            run(&group.kind, test);
        }
    }
}

#[test]
fn table_reads() {
    let set = VectorSet::load_exact(READS_FILE, &READ_GROUPS);
    for group in &set.test_groups {
        for test in &group.tests {
            run(&group.kind, test);
        }
    }
}
