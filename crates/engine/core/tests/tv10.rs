//! Runs TV-10: the storage tables and references of FS-58 (format spec 10.5).
//!
//! Seven groups. `StructureParse` reads one structure from its CBOR. `NodeParse` reads one tree
//! node on its own; a node of the `location-sequence` pattern has `count` entries, entry `i`
//! (from 1) being the location key `0x02 ‖ 24 zero bytes ‖ u64be(i)` and the pack `[0x11; 16]`.
//! `TreeRead` gives a tree of sealed key-table nodes (`blobs`, cut by `blobLens`, with their IDs
//! in `blobIds`) and the root reference, and iterates it or looks one key up. `PackResolve`
//! gives a meta pack of class 18 as `body`, the sealed `header` and the shard's `preamble` and
//! `sealedShardHeader`: the pack is `body ‖ zeros ‖ header ‖ u32be(len(header))`, the shard file
//! `preamble ‖ sealedShardHeader ‖ pack`, which a test may damage (`flipAt`, `flipBy`).
//! `InlineRecord` builds a pack table from `records` and checks a located ref's `inline` record
//! against it or only builds it. `LocatedTree` reads a location tree (`kind` `location`, with the
//! pack table's `records` and a `locKey` to look up) or a pack table (`pack-table`) from the
//! `root` located ref, level and count, through the meta packs given as parts (`shardIds`,
//! `preambles`, `sealedShardHeaders`, `bodies` and `headers`, each cut by its `...Lens`; a pack
//! is built as in `PackResolve`). `DekWrapOpen` opens the DEK of a key-table `entry`.

#[allow(dead_code, reason = "each runner uses part of the shared helpers")]
mod common;

use std::collections::HashMap;

use crypthix_core::blob::MetaKind;
use crypthix_core::error::ReadError;
use crypthix_core::pack::LocKey;
use crypthix_core::table::{
    BlobRef, EpochKeyring, EpochKeys, KeyEntry, LocatedRef, LocatedSource, LocationEntry,
    ManifestRef, PackReader, PackRecord, PackTable,
};
use crypthix_core::tree::{TreeReader, TreeRoot, node_count};
use crypthix_crypto::hash::Hash32;
use crypthix_crypto::key::KdfKey;
use crypthix_types::cbor::{Document, Encoder, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{BlobId, Epoch, ShardId, VaultId};
use serde_json::Value;

use common::{VectorSet, comment, expect, usize_of};

const FILE: &str = "crypthix/v0/tv-10-tables.json";

/// The groups of TV-10 and their sizes.
const GROUPS: [(&str, usize); 7] = [
    ("StructureParse", 162),
    ("NodeParse", 36),
    ("TreeRead", 34),
    ("PackResolve", 19),
    ("InlineRecord", 11),
    ("LocatedTree", 10),
    ("DekWrapOpen", 12),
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

fn nodes(test: &Value) -> Result<u64, &'static str> {
    let bytes = if common::has_input(test, "pattern") {
        assert_eq!(common::text(test, "pattern"), "location-sequence");
        location_sequence(usize_of(common::int(test, "count")))
    } else {
        common::input(test, "cbor")
    };
    let level = u8::try_from(common::int(test, "level")).expect("small");
    match common::text(test, "kind") {
        "key-table" => node_count::<KeyEntry, BlobRef>(&bytes, level),
        "location" => node_count::<LocationEntry, LocatedRef>(&bytes, level),
        "pack-table" => node_count::<PackRecord, LocatedRef>(&bytes, level),
        other => panic!("kind {other}"),
    }
    .map_err(format_name)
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

fn tree(test: &Value) {
    let ring = ring(test, &[2]);
    let store = blobs(test);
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
    let result: Result<(Vec<u8>, bool), &'static str> = (|| {
        let mut reader =
            TreeReader::<KeyEntry, BlobRef, _>::new(root, &ring, source).map_err(name)?;
        if common::text(test, "mode") == "get" {
            let key = common::input(test, "key");
            let found = reader.get(&key).map_err(name)?;
            return Ok((Vec::new(), found.is_some()));
        }
        let mut keys = Vec::new();
        for entry in reader.iter() {
            use crypthix_core::tree::TreeEntry as _;
            keys.extend_from_slice(&entry.map_err(name)?.key());
        }
        Ok((keys, false))
    })();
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
        return table.check_inline(&inline).map_err(format_name);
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
        return Ok(table
            .iter()
            .flat_map(|r| r.pack_id.as_bytes().to_vec())
            .collect());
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

#[test]
fn storage_tables() {
    let set = VectorSet::load_exact(FILE, &GROUPS);
    for group in &set.test_groups {
        for test in &group.tests {
            match group.kind.as_str() {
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
                "TreeRead" => tree(test),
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
    }
}
