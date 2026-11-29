//! Runs every fuzz target on stable Rust: on each vector input, on one-bit mutations of the
//! short ones, and on every saved regression in `tests/fuzz/regressions/<target>/`.
//!
//! This keeps the fuzz properties in plain `cargo test`; `cargo xtask fuzz` searches further.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crypthix_fuzz_harness::{OracleLimits, SMALL, TARGETS, Target, accepts, cbor_differential};
use crypthix_types::cbor::Document;
use crypthix_types::format_error::FormatError;
use crypthix_vector_gen::seeds;

/// Seeds up to this length also run with each bit flipped in turn.
const MUTATE_UP_TO: usize = 64;

fn target(name: &str) -> Target {
    let (_, run) = TARGETS
        .iter()
        .find(|(known, _)| *known == name)
        .unwrap_or_else(|| panic!("no target {name}"));
    *run
}

/// The fewest vector seeds each target gets: the current counts. The vectors are generated
/// deterministically, so a lower count means a generator change stopped feeding a target.
/// Raise a count when vectors are added. `cbor_structured` gets no seeds of its own: every seed
/// drives it.
const MIN_SEEDS: [(&str, usize); 16] = [
    ("preamble", 54),
    ("cbor_document", 119),
    ("cbor_differential", 119),
    ("store_key", 6),
    ("config_toml", 5),
    ("id_text", 9),
    ("cx_open", 63),
    ("verifying_key", 3),
    ("inner_plaintext", 19),
    ("decompress", 37),
    ("data_blob_open", 92),
    ("chunker", 21),
    // No vector set feeds these yet (TV-10 to TV-13 and TV-21 are not generated); the tests
    // below and the saved regressions run them.
    ("pack_header", 0),
    ("shard_open", 0),
    ("manifest_open", 0),
    ("index_path", 0),
];

#[test]
fn every_vector_input_and_its_bit_flips() {
    let mut runs = 0usize;
    let mut per_target: BTreeMap<&str, usize> = BTreeMap::new();
    for seed in seeds() {
        for name in seed.target.fuzz_targets() {
            *per_target.entry(name).or_default() += 1;
            let run = target(name);
            run(&seed.bytes);
            runs += 1;
            if seed.bytes.len() <= MUTATE_UP_TO {
                for bit in 0..seed.bytes.len() * 8 {
                    let mut mutated = seed.bytes.clone();
                    mutated[bit / 8] ^= 1 << (bit % 8);
                    run(&mutated);
                    runs += 1;
                }
            }
        }
        // Any bytes drive the structured target.
        target("cbor_structured")(&seed.bytes);
    }
    assert!(runs > 10_000, "only {runs} runs");
    for (name, minimum) in MIN_SEEDS {
        let count = per_target.get(name).copied().unwrap_or(0);
        assert!(
            count >= minimum,
            "{name} got {count} seeds, fewer than the {minimum} it had"
        );
    }
    let unlisted: Vec<&str> = TARGETS
        .iter()
        .map(|(name, _)| *name)
        .filter(|name| {
            *name != "cbor_structured" && !MIN_SEEDS.iter().any(|(known, _)| known == name)
        })
        .collect();
    assert_eq!(
        unlisted,
        Vec::<&str>::new(),
        "targets without a seed minimum"
    );
}

#[test]
fn targets_match_the_fuzz_binaries() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fuzz_targets");
    let mut binaries: Vec<String> = fs::read_dir(&dir)
        .expect("tests/fuzz/fuzz_targets")
        .map(|entry| entry.expect("readable entry").path())
        .filter_map(|path| {
            path.file_stem()
                .map(|stem| stem.to_string_lossy().into_owned())
        })
        .collect();
    binaries.sort();
    let mut names: Vec<&str> = TARGETS.iter().map(|(name, _)| *name).collect();
    names.sort_unstable();
    assert_eq!(
        names, binaries,
        "every fuzz binary has a body in TARGETS, and back"
    );
}

#[test]
fn every_saved_regression() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../regressions");
    for (name, run) in TARGETS {
        let dir = root.join(name);
        // Every target has a directory (with a .gitkeep), so a renamed target cannot silently
        // stop replaying its regressions.
        let entries = fs::read_dir(&dir)
            .unwrap_or_else(|error| panic!("{}: {error}; add it with a .gitkeep", dir.display()));
        for entry in entries {
            let path = entry.expect("readable entry").path();
            if path.file_name().is_some_and(|file| file == ".gitkeep") {
                continue;
            }
            let input =
                fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            run(&input);
        }
    }
}

/// `n` copies of the item `item` in an array.
fn array_of(n: u8, item: &[u8]) -> Vec<u8> {
    assert!(n < 24, "a one-byte array head");
    let mut out = vec![0x80 | n];
    for _ in 0..n {
        out.extend_from_slice(item);
    }
    out
}

/// A byte string of `len` bytes, `len` below 24.
fn short_bytes(len: u8) -> Vec<u8> {
    let mut out = vec![0x40 | len];
    out.resize(usize::from(len) + 1, 0x61);
    out
}

/// Every small limit at exactly its value and one over, on both sides of the differential.
/// Random fuzzing rarely lands on an exact length, so the boundaries are built here.
#[test]
fn small_limit_boundaries() {
    let nested = |depth: usize| [vec![0x81; depth - 1], vec![0x80]].concat();
    let map = |n: u8| {
        let mut out = vec![0xa0 | n];
        for key in 0..n {
            out.extend_from_slice(&[key, 0]);
        }
        out
    };
    let seven = array_of(7, &[0]);
    let six = array_of(6, &[0]);
    let items = |last: &[u8]| [&[0x84][..], &seven, &seven, &seven, last].concat();
    // 1 + 5 × 17 + 14 = 100 bytes, then one more.
    let document = |last: u8| {
        let mut out = vec![0x86];
        for _ in 0..5 {
            out.extend_from_slice(&short_bytes(16));
        }
        out.extend_from_slice(&short_bytes(last));
        out
    };
    let cases: [(&str, Vec<u8>, Vec<u8>); 7] = [
        ("document length", document(13), document(14)),
        (
            "byte string length",
            short_bytes(16),
            [vec![0x51], vec![0; 17]].concat(),
        ),
        (
            "text string length",
            [vec![0x70], vec![b'a'; 16]].concat(),
            [vec![0x71], vec![b'a'; 17]].concat(),
        ),
        ("array length", array_of(8, &[0]), array_of(9, &[0])),
        ("map length", map(8), map(9)),
        ("total items", items(&six), items(&seven)),
        ("depth", nested(4), nested(5)),
    ];
    for (limit, at, over) in cases {
        assert_eq!(
            Document::parse(&at, &SMALL).map(|_| ()),
            Ok(()),
            "{limit} at the limit"
        );
        assert_eq!(
            Document::parse(&over, &SMALL).map(|_| ()),
            Err(FormatError::Limit),
            "{limit} one over"
        );
        assert!(
            accepts(&at, &OracleLimits::SMALL),
            "oracle: {limit} at the limit"
        );
        assert!(
            !accepts(&over, &OracleLimits::SMALL),
            "oracle: {limit} one over"
        );
        cbor_differential(&at);
        cbor_differential(&over);
    }
}

/// Inputs for the targets no vector set feeds yet, built to reach the accepting path of each.
#[test]
fn storage_targets_on_inputs_that_open() {
    use crypthix_core::blob::ObjectClass;
    use crypthix_core::manifest::{Manifest, ManifestChunk};
    use crypthix_crypto::hash::Hash32;
    use crypthix_types::cbor::{Encoder, Limits};
    use crypthix_types::id::{BlobId, DekId, DeviceId, ObjectId, VaultId};

    // A pack header with one data entry: class 0 (2^18), kind 0 (data), then the CBOR.
    let mut encoder = Encoder::new();
    encoder
        .map(|map| {
            map.entry(-1, |e| {
                e.bytes(&[2; 16]);
                Ok(())
            })?;
            map.entry(-2, |e| {
                e.uint(1);
                Ok(())
            })?;
            map.entry(-3, |e| {
                e.array(|e| {
                    e.array(|e| {
                        e.bytes(&[[1u8].as_slice(), &[4; 16], &[5; 32]].concat());
                        e.uint(0);
                        e.uint(100);
                        Ok(())
                    })
                })
            })
        })
        .expect("encodes");
    let cbor = encoder.finish(&Limits::FORMAT_0).expect("one item");
    target("pack_header")(&[&[0u8, 0][..], &cbor].concat());
    for bit in 0..cbor.len() * 8 {
        let mut mutated = [&[0u8, 0][..], &cbor].concat();
        mutated[2 + bit / 8] ^= 1 << (bit % 8);
        target("pack_header")(&mutated);
    }

    // A shard header for an all-zero 256 KiB pack: odd first byte, k = 1, size class 18.
    let mut header = vec![1u8; 1];
    header.resize(16, 0);
    header.extend_from_slice(&[0, 1, 0, 18]);
    header.extend_from_slice(&(1u32 << 18).to_be_bytes());
    header.extend_from_slice(&(1u32 << 18).to_be_bytes());
    target("shard_open")(&header);
    for bit in 0..header.len() * 8 {
        let mut mutated = header.clone();
        mutated[bit / 8] ^= 1 << (bit % 8);
        target("shard_open")(&mutated);
    }

    // A manifest of two chunks, then each of its bits flipped.
    let id = |n: u8| Hash32::try_from_bytes([n; 32]).expect("non-zero");
    let chunk = |n: u8| ManifestChunk {
        blob_id: BlobId::try_from_bytes([n; 32]).expect("non-zero"),
        ct_len: 1000,
        plain_len: 500,
        ct_hash: id(n + 1),
    };
    let manifest = Manifest {
        vault_id: VaultId::try_from_bytes([1; 16]).expect("non-zero"),
        object_id: ObjectId::try_from_bytes([2; 16]).expect("non-zero"),
        object_version: 1,
        prev_manifest_hash: None,
        class: ObjectClass::Ordinary,
        dek_id: DekId::try_from_bytes([3; 16]).expect("non-zero"),
        plaintext_len: 1000,
        plaintext_mac: id(9),
        chunks: vec![chunk(10), chunk(20)],
        author_device_id: DeviceId::try_from_bytes([5; 16]).expect("non-zero"),
        created_at: 1,
    };
    let body = manifest.encode().expect("encodes");
    target("manifest_open")(&body);
    for bit in 0..body.len() * 8 {
        let mut mutated = body.clone();
        mutated[bit / 8] ^= 1 << (bit % 8);
        target("manifest_open")(&mutated);
    }

    for path in [
        &b"a/b"[..],
        b"",
        b"/",
        b"a//b",
        b"a/..",
        b"a\0b",
        &[b'a'; 256],
        &[b'a'; 255],
    ] {
        target("index_path")(path);
    }
}
