//! Runs TV-21: the path index (format spec 12, FS-70 to FS-73).
//!
//! Seven groups. `Path` checks the path rules of FS-71 (`path`, or `pathPattern` repeated to
//! `pathLength` bytes). `EntryParse` reads a leaf entry from its `cbor` and checks the `kind`,
//! `path` and `target` it reads as. `NodeParse` reads one index node (`level`, `cbor`) and its
//! entry `count`. `IndexTree` gives a tree of sealed index nodes (`blobs`, cut by `blobLens`,
//! named by `blobIds`) and its root reference, and runs the `mode`: `get` a `path` (`found` and
//! `kind`), list the `children` of a `directory` (lines `E path` for an entry and `I path` for
//! a directory that has none), `walk` everything below a `directory` or `iterate` all (lines
//! of paths). `ManifestCheck` checks a file entry against a manifest, both given by their
//! fields. `RootParse` reads the `index` field of the signed root (`cbor`, with the `level` and
//! `leafCount` it must read as). `Split` writes the tree of the `index-paths` pattern with the
//! bounds `fanout` and `maxBytes` and checks the items in every node (`widths`), or `Limit`; a
//! `NodeParse` test with `padLen` reads the node `cbor` with an unknown key 1 of that many zero
//! bytes added. An `EntryParse` test with a `rewritten` output also writes the
//! entry again and compares the bytes (FS-20).

#[allow(dead_code, reason = "each runner uses part of the shared helpers")]
mod common;
#[path = "common/split.rs"]
mod split_input;

use std::collections::HashMap;

use crypthix_core::blob::{MetaKind, ObjectClass};
use crypthix_core::error::{ReadError, WriteError};
use crypthix_core::index::{
    EntryKind, FileEntry, IndexEntry, IndexPath, IndexRoot, ListedChild, validate_path,
};
use crypthix_core::manifest::Manifest;
use crypthix_core::table::{BlobRef, EpochKeyring, EpochKeys, ManifestRef};
use crypthix_core::tree::{TreeReader, TreeRoot, node_count, tree_shape};
use crypthix_crypto::hash::Hash32;
use crypthix_crypto::key::KdfKey;
use crypthix_types::cbor::{Encoder, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{BlobId, DekId, DeviceId, Epoch, ObjectId, VaultId};
use serde_json::Value;

use common::{VectorSet, comment, expect, usize_of};

const FILE: &str = "crypthix/v0/tv-21-path-index.json";

/// The groups of TV-21 and their sizes.
const GROUPS: [(&str, usize); 7] = [
    ("Path", 37),
    ("EntryParse", 115),
    ("NodeParse", 37),
    ("Split", 24),
    ("IndexTree", 87),
    ("ManifestCheck", 9),
    ("RootParse", 33),
];

fn name(error: ReadError) -> &'static str {
    match error {
        ReadError::Format(error) => error.name(),
        ReadError::NotFound => "NotFound",
        other => panic!("not a format error: {other:?}"),
    }
}

/// What a result must be: `Ok` or the named error.
fn check<T>(test: &Value, result: Result<T, &'static str>, ok: impl FnOnce(&T)) {
    match (expect(test), result) {
        ("Ok", Ok(value)) => ok(&value),
        ("Ok", Err(error)) => panic!("{}: expected Ok, got {error}", comment(test)),
        (wanted, Err(error)) => assert_eq!(error, wanted, "{}", comment(test)),
        (wanted, Ok(_)) => panic!("{}: expected {wanted}, got Ok", comment(test)),
    }
}

/// A path given as `path` hex, or as `pathPattern` repeated to `pathLength` bytes.
fn path(test: &Value) -> Vec<u8> {
    if common::has_input(test, "path") {
        common::input(test, "path")
    } else {
        let len = usize::try_from(common::int(test, "pathLength")).expect("fits");
        common::input(test, "pathPattern")
            .into_iter()
            .cycle()
            .take(len)
            .collect()
    }
}

fn paths(test: &Value) {
    let result = validate_path(&path(test)).map_err(FormatError::name);
    check(test, result, |()| {});
}

fn entries(test: &Value) {
    assert_eq!(common::text(test, "structure"), "index-entry");
    let result = IndexEntry::decode(&common::input(test, "cbor")).map_err(FormatError::name);
    check(test, result, |entry| {
        let (kind, target) = match entry.kind() {
            EntryKind::File(_) => (1, None),
            EntryKind::Directory => (2, None),
            EntryKind::Symlink(target) => (3, Some(target.as_bytes().to_vec())),
            other => panic!("a new kind: {other:?}"),
        };
        assert_eq!(kind, common::output_int(test, "kind"), "{}", comment(test));
        assert_eq!(
            entry.path().as_bytes(),
            common::output(test, "path"),
            "{}",
            comment(test)
        );
        let wanted = common::has_output(test, "target").then(|| common::output(test, "target"));
        assert_eq!(target, wanted, "{}", comment(test));
        if common::has_output(test, "rewritten") {
            let mut encoder = Encoder::new();
            entry
                .write_map(&mut encoder)
                .expect("an entry can be written");
            assert_eq!(
                encoder.finish(&Limits::FORMAT_0).expect("one item"),
                common::output(test, "rewritten"),
                "{}",
                comment(test)
            );
        }
    });
}

fn roots(test: &Value) {
    assert_eq!(common::text(test, "structure"), "index-root");
    let result = IndexRoot::decode(&common::input(test, "cbor")).map_err(FormatError::name);
    check(test, result, |root| {
        assert_eq!(
            u64::from(root.level),
            common::output_int(test, "level"),
            "{}",
            comment(test)
        );
        assert_eq!(
            root.leaf_count,
            common::output_int(test, "leafCount"),
            "{}",
            comment(test)
        );
        let mut encoder = Encoder::new();
        root.write(&mut encoder).expect("a root can be written");
        let written = encoder.finish(&Limits::FORMAT_0).expect("one item");
        assert_eq!(
            IndexRoot::decode(&written).as_ref(),
            Ok(root),
            "{}",
            comment(test)
        );
    });
}

/// The CBOR of a node of `count` entries or children of a pattern: entry `i` is the directory
/// with the path `i` as four lowercase hex digits, and child `i` has that path as its first key,
/// a reference of 32 bytes 0x01 twice with epoch 2 and a leaf count of 1.
fn index_pattern(pattern: &str, level: u8, count: usize) -> Vec<u8> {
    let mut encoder = Encoder::new();
    encoder
        .map(|map| {
            map.entry(-1, |e| {
                e.uint(u64::from(level));
                Ok(())
            })?;
            map.entry(-2, |e| {
                e.array(|e| {
                    for i in 0..count {
                        let path = format!("{i:04x}");
                        match pattern {
                            "index-sequence" => IndexEntry::directory(
                                IndexPath::try_new(path.as_bytes()).expect("valid"),
                            )
                            .write_map(e)?,
                            "index-children-sequence" => e.map(|child| {
                                child.entry(-1, |e| {
                                    e.bytes(path.as_bytes());
                                    Ok(())
                                })?;
                                child.entry(-2, |e| {
                                    e.map(|reference| {
                                        reference.entry(-1, |e| {
                                            e.bytes(&[1; 32]);
                                            Ok(())
                                        })?;
                                        reference.entry(-2, |e| {
                                            e.bytes(&[1; 32]);
                                            Ok(())
                                        })?;
                                        reference.entry(-3, |e| {
                                            e.uint(2);
                                            Ok(())
                                        })
                                    })
                                })?;
                                child.entry(-3, |e| {
                                    e.uint(1);
                                    Ok(())
                                })
                            })?,
                            other => panic!("pattern {other}"),
                        }
                    }
                    Ok(())
                })
            })
        })
        .expect("encodes");
    encoder.finish(&Limits::FORMAT_0).expect("one item")
}

fn nodes(test: &Value) {
    assert_eq!(common::text(test, "kind"), "index");
    let level = u8::try_from(common::int(test, "level")).expect("small");
    let bytes = if common::has_input(test, "pattern") {
        index_pattern(
            common::text(test, "pattern"),
            level,
            usize_of(common::int(test, "count")),
        )
    } else if common::has_input(test, "padLen") {
        common::padded(
            &common::input(test, "cbor"),
            usize_of(common::int(test, "padLen")),
        )
    } else {
        common::input(test, "cbor")
    };
    let result = node_count::<IndexEntry, BlobRef>(&bytes, level, None).map_err(FormatError::name);
    check(test, result, |count| {
        assert_eq!(
            *count,
            common::output_int(test, "count"),
            "{}",
            comment(test)
        );
    });
}

/// Entry `i` of the `index-paths` pattern (see the generator): a path of `path_len` bytes of `a`
/// with a `/` at every 241st byte but the last and `i` in decimal as its first six bytes, then
/// a file entry (`target_len` below 0) or a link of `target_len` bytes `0x74`, and `unknown_len`
/// bytes `0xcd` in an unknown key 1 (none when 0).
fn pattern_entry(i: usize, path_len: usize, target_len: i64, unknown_len: usize) -> IndexEntry {
    let mut path: Vec<u8> = (0..path_len)
        .map(|j| {
            if (j + 1) % 241 == 0 && j != path_len - 1 {
                b'/'
            } else {
                b'a'
            }
        })
        .collect();
    path[..6].copy_from_slice(format!("{i:06}").as_bytes());
    let mut encoder = Encoder::new();
    encoder
        .map(|map| {
            if unknown_len > 0 {
                map.entry(1, |e| {
                    e.bytes(&vec![0xcd; unknown_len]);
                    Ok(())
                })?;
            }
            map.entry(-1, |e| {
                e.bytes(&path);
                Ok(())
            })?;
            if target_len < 0 {
                map.entry(-2, |e| {
                    e.uint(1);
                    Ok(())
                })?;
                map.entry(-3, |e| {
                    e.bytes(&[1; 16]);
                    Ok(())
                })?;
                map.entry(-4, |e| {
                    e.uint(1);
                    Ok(())
                })?;
                map.entry(-5, |e| {
                    e.map(|m| {
                        m.entry(-1, |e| {
                            e.bytes(&[1; 32]);
                            Ok(())
                        })?;
                        m.entry(-2, |e| {
                            e.bytes(&[0x11; 32]);
                            Ok(())
                        })?;
                        m.entry(-3, |e| {
                            e.bytes(&[1; 16]);
                            Ok(())
                        })
                    })
                })?;
                map.entry(-6, |e| {
                    e.uint(1);
                    Ok(())
                })
            } else {
                map.entry(-2, |e| {
                    e.uint(3);
                    Ok(())
                })?;
                map.entry(-7, |e| {
                    e.bytes(&vec![b't'; usize::try_from(target_len).expect("small")]);
                    Ok(())
                })
            }
        })
        .expect("encodes");
    let bytes = encoder.finish(&Limits::FORMAT_0).expect("one item");
    IndexEntry::decode(&bytes).expect("an entry of the pattern reads")
}

/// A `Split` test: write the tree of the `index-paths` entries with the bounds `fanout` and
/// `maxBytes` and check the items in every node, level by level, or `Limit`.
fn split(test: &Value) {
    assert_eq!(common::text(test, "pattern"), "index-paths");
    let path_len = usize_of(common::int(test, "pathLen"));
    let target_len = common::signed(test, "targetLen");
    let unknown_len = usize_of(common::int(test, "unknownLen"));
    let reference = BlobRef::new(
        BlobId::try_from_bytes([1; 32]).expect("non-zero"),
        Hash32::try_from_bytes([2; 32]).expect("non-zero"),
        Some(Epoch::try_new(2).expect("non-zero")),
    );
    let limits = split_input::limits(test);
    if comment(test).contains("at the format's parameters") {
        assert!(split_input::is_format(&limits), "{}", comment(test));
    }
    let result = tree_shape(
        (0..usize_of(common::int(test, "count")))
            .map(|i| pattern_entry(i, path_len, target_len, unknown_len)),
        &reference,
        split_input::key(test, MetaKind::Index).split_key(),
        limits,
    )
    .map_err(|error| match error {
        WriteError::Format(error) => error.name(),
        other => panic!("not a format error: {other:?}"),
    });
    check(test, result, |shape| {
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
        assert_eq!(
            widths,
            common::text_output(test, "widths"),
            "{}",
            comment(test)
        );
        assert_eq!(u64::from(shape.level), common::output_int(test, "level"));
        assert_eq!(shape.count, common::output_int(test, "count"));
    });
}

fn ring(test: &Value) -> EpochKeyring {
    let kek = KdfKey::from_bytes(common::input_array(test, "kek")).expect("non-zero key");
    let vault = VaultId::try_from_bytes(common::input_array(test, "vaultId")).expect("non-zero ID");
    let mut ring = EpochKeyring::new(vault);
    let epoch = Epoch::try_new(2).expect("non-zero");
    ring.insert(EpochKeys::derive(&kek, vault, epoch).expect("derives"))
        .expect("inserts");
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

fn lines(items: &[String]) -> String {
    items.join("\n")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).expect("vector paths are text")
}

/// What a mode gives: found and kind for `get`, listing lines for the others.
enum Answer {
    Entry(Option<IndexEntry>),
    Lines(String),
}

fn tree(test: &Value) {
    let ring = ring(test);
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
    let mode = common::text(test, "mode");
    let result: Result<Answer, &'static str> = (|| {
        let mut reader =
            TreeReader::<IndexEntry, BlobRef, _>::new(root, &ring, source).map_err(name)?;
        match mode {
            "get" => reader
                .entry(&common::input(test, "path"))
                .map(Answer::Entry)
                .map_err(name),
            "children" => {
                let directory = common::input(test, "directory");
                let mut out = Vec::new();
                for child in reader.children(&directory).map_err(name)? {
                    out.push(match child.map_err(name)? {
                        ListedChild::Entry(entry) => format!("E {}", text(entry.path().as_bytes())),
                        ListedChild::Implied(path) => format!("I {}", text(path.as_bytes())),
                        other => panic!("a new kind of child: {other:?}"),
                    });
                }
                Ok(Answer::Lines(lines(&out)))
            }
            "walk" | "iterate" => {
                let mut out = Vec::new();
                if mode == "walk" {
                    let directory = common::input(test, "directory");
                    for entry in reader.walk(&directory).map_err(name)? {
                        out.push(text(entry.map_err(name)?.path().as_bytes()));
                    }
                } else {
                    for entry in reader.iter() {
                        out.push(text(entry.map_err(name)?.path().as_bytes()));
                    }
                }
                Ok(Answer::Lines(lines(&out)))
            }
            other => panic!("mode {other}"),
        }
    })();
    check(test, result, |answer| match answer {
        Answer::Entry(found) => {
            assert_eq!(
                u64::from(found.is_some()),
                common::output_int(test, "found"),
                "{}",
                comment(test)
            );
            if let Some(entry) = found {
                let kind = match entry.kind() {
                    EntryKind::File(_) => 1,
                    EntryKind::Directory => 2,
                    EntryKind::Symlink(_) => 3,
                    other => panic!("a new kind: {other:?}"),
                };
                assert_eq!(kind, common::output_int(test, "kind"), "{}", comment(test));
            }
        }
        Answer::Lines(got) => {
            let key = if mode == "children" {
                "children"
            } else {
                "paths"
            };
            assert_eq!(got, common::text_output(test, key), "{}", comment(test));
        }
    });
}

fn manifest_check(test: &Value) -> Result<(), &'static str> {
    let id = |key: &str| common::input_array::<16>(test, key);
    let wide = |key: &str| common::input_array::<32>(test, key);
    let version = |key: &str| common::int(test, key);
    let class = |key: &str| match common::int(test, key) {
        0 => ObjectClass::Ordinary,
        _ => ObjectClass::Secret,
    };
    let entry = FileEntry::new(
        ObjectId::try_from_bytes(id("entryObjectId")).expect("non-zero"),
        version("entryVersion"),
        ManifestRef::new(
            BlobId::try_from_bytes(wide("entryBlobId")).expect("non-zero"),
            Hash32::try_from_bytes(wide("entryBlobHash")).expect("non-zero"),
            DekId::try_from_bytes(id("entryDekId")).expect("non-zero"),
        ),
        class("entryClass"),
    )
    .expect("a valid entry");
    let manifest = Manifest {
        vault_id: VaultId::try_from_bytes([1; 16]).expect("non-zero"),
        object_id: ObjectId::try_from_bytes(id("manifestObjectId")).expect("non-zero"),
        object_version: version("manifestVersion"),
        prev_manifest_hash: None,
        class: class("manifestClass"),
        dek_id: DekId::try_from_bytes(id("manifestDekId")).expect("non-zero"),
        plaintext_len: 0,
        plaintext_mac: Hash32::try_from_bytes([9; 32]).expect("non-zero"),
        chunks: Vec::new(),
        author_device_id: DeviceId::try_from_bytes([7; 16]).expect("non-zero"),
        created_at: 1,
        fs_attrs: None,
    };
    entry
        .check_manifest(
            &manifest,
            &BlobId::try_from_bytes(wide("manifestBlobId")).expect("non-zero"),
            &Hash32::try_from_bytes(wide("manifestBlobHash")).expect("non-zero"),
        )
        .map_err(FormatError::name)
}

#[test]
fn index() {
    let set = VectorSet::load_exact(FILE, &GROUPS);
    let mut seen = std::collections::BTreeSet::new();
    for group in &set.test_groups {
        for test in &group.tests {
            match group.kind.as_str() {
                "Path" => paths(test),
                "EntryParse" => entries(test),
                "NodeParse" => nodes(test),
                "Split" => split(test),
                "IndexTree" => tree(test),
                "ManifestCheck" => check(test, manifest_check(test), |()| {}),
                "RootParse" => roots(test),
                other => panic!("group {other}"),
            }
            seen.insert(expect(test).to_owned());
        }
    }
    // Every error the matrix of section 20.4 lists for TV-21, and the ones the rules add.
    let seen: Vec<&str> = seen.iter().map(String::as_str).collect();
    for wanted in [
        "Binding",
        "Limit",
        "Merkle",
        "MissingKey",
        "NonCanonical",
        "Ok",
        "Path",
        "Schema",
        "Truncated",
        "UnknownCritical",
        "ZeroValue",
    ] {
        assert!(
            seen.contains(&wanted),
            "no vector expects {wanted}: {seen:?}"
        );
    }
}
