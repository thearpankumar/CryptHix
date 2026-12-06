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
const MIN_SEEDS: [(&str, usize); 51] = [
    ("preamble", 54),
    ("cbor_document", 186),
    ("cbor_differential", 186),
    ("store_key", 64),
    ("config_toml", 5),
    ("id_text", 30),
    ("cli_args", 53),
    ("cx_open", 105),
    ("verifying_key", 3),
    ("inner_plaintext", 19),
    ("decompress", 37),
    ("data_blob_open", 134),
    ("chunker", 22),
    // TV-11 (header CBOR with its size class and kind), TV-12 (shard header plaintexts), TV-13
    // (manifest bodies) and TV-21 (paths).
    ("pack_header", 68),
    ("shard_open", 54),
    ("manifest_open", 75),
    ("index_path", 37),
    // TV-21: the leaf entries and the index roots, and ten edits of a sealed index tree read by lookup, listing and
    // walk.
    ("index_entry", 147),
    ("index_read", 10),
    // TV-10: the structures of 10.5 (candidate entries included), the nodes of a tree (the
    // candidate tree's and TV-21's index nodes too) and eight edits of a sealed tree and four of
    // a tree cut by size.
    ("table_structure", 190),
    ("tree_node", 138),
    ("tree_read", 12),
    // Eight edits of a pack table and a location tree: references, records and shards, and ten
    // of a location tree with short children in the pack of its node (part 7d1).
    ("table_load", 18),
    // The signed vault root: whole files, clear bodies with one rule broken each and sealed
    // plaintexts (the seeds of the generator's `root_seeds`).
    ("root_open", 92),
    // Edit scripts of a stored vault: one edit of each kind, edits of every shard, and the
    // untouched store.
    ("vault_read", 14),
    // The same edit scripts on a vault whose root names a candidate tree.
    ("candidate_read", 14),
    // TV-06: the keyring, epoch, vault signing key, device key and log key files with their keys and
    // vault IDs, each rule broken once; TV-08: the slot files; TV-16: the recovery texts with
    // their vault IDs; TV-14: the configs, certificates and device sets with their pins.
    ("key_file_open", 51),
    ("slot_parse", 58),
    ("recovery_decode", 22),
    ("trust_open", 60),
    // TV-15: the state files and the maps the target signs itself.
    ("device_state", 36),
    // TV-18: every job file of the set, and seven covered maps the target gives a MAC itself.
    ("job_open", 89),
    // TV-19: every segment file of the set, each rule of an entry and of a segment broken once.
    ("log_segment", 115),
    ("snapshot_open", 98),
    // TV-24: every lock of the set, each rule of the pending changes and holds broken once.
    ("snapshot_lock", 46),
    // The requests of the API (every method, each limit at its value and one above, and the
    // mistakes), the answers a caller reads and the messages between the daemon's processes.
    ("api_message", 228),
    // The policy and `/proc` targets have no vector files: `tests/policy_replay.rs` gives them
    // their own inputs, at their limits and one over.
    ("policy_toml", 0),
    ("policy_path", 0),
    ("proc_text", 0),
    // The integrity parsers have no vector files either: `tests/verity_replay.rs`.
    ("verity_text", 0),
    // The guard's status line and mount table have no vector files either: `tests/guard_replay.rs`.
    ("guard_text", 0),
    // The helper's answers about its guard and the telemetry's records have no vector files
    // either: `tests/guard_replay.rs`.
    ("guard_answer", 0),
    // Scripts of the kernel's requests (the limits of a name, a size and an offset, the foreign
    // caller, the life of a file) and the root helper's requests and mount table.
    ("fuse_request", 17),
    ("helper_request", 16),
    // The bus messages have no vector files: `tests/logind_replay.rs` gives them their own inputs.
    ("logind_message", 0),
    // The details of approvals, refused attempts and deny summaries, each limit at its value and
    // one over, with an unknown critical key and an unknown ordinary one.
    ("admin_details", 64),
    // `guard.toml`: every key, each bound at its value and one over, the mistakes, and the file
    // at its size limit and one byte over.
    ("guard_toml", 16),
    // The webhook sender's stored notice, URL, status line, signature headers, list of
    // destinations and link messages: the generator's seeds (every notice kind, the program bound
    // of eight and one over, each URL, status line and header at its limit and one over, signatures
    // made by an independent HMAC) and `tests/webhook_replay.rs`, which has its own inputs too.
    ("notice_decode", 25),
    // The notifier link's frames: the generator's streams at 0, 1 and 24 KiB bytes and one over,
    // two frames, a length of 2^24 and of 2^32 - 1, and cuts.
    ("notifier_link", 14),
    ("webhook_text", 63),
    // The inspector's request: each file of the list, the process ID at its edges, an unknown
    // file, and lengths either side of five.
    ("inspector_request", 19),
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

/// Runs `accepts` on `base`, which must be accepted (so the checks on what an accepted input
/// holds run), and on `base` with each of the bits `bits` yields flipped; some flip must be
/// rejected, or the input is not sensitive to its own bytes.
fn base_and_flips(
    name: &str,
    base: &[u8],
    bits: impl Iterator<Item = usize>,
    accepts: fn(&[u8]) -> bool,
) {
    assert!(accepts(base), "the {name} input must open");
    let mut rejected = 0;
    for bit in bits {
        let mut mutated = base.to_vec();
        mutated[bit / 8] ^= 1 << (bit % 8);
        rejected += usize::from(!accepts(&mutated));
    }
    assert!(rejected > 0, "no flipped bit changed the {name} result");
}

/// A pack header, as the `pack_header` target's input: the size class byte (minus 18), the kind
/// byte (0 data, 1 meta), then the CBOR of a header with the given entries.
fn pack_header_input(kind: u8, entries: &[(&[u8], u64, u64)]) -> Vec<u8> {
    use crypthix_types::cbor::{Encoder, Limits};
    let mut encoder = Encoder::new();
    encoder
        .map(|map| {
            map.entry(-1, |e| {
                e.bytes(&[2; 16]);
                Ok(())
            })?;
            map.entry(-2, |e| {
                e.uint(u64::from(kind) + 1);
                Ok(())
            })?;
            map.entry(-3, |e| {
                e.array(|e| {
                    for (loc_key, offset, length) in entries {
                        e.array(|e| {
                            e.bytes(loc_key);
                            e.uint(*offset);
                            e.uint(*length);
                            Ok(())
                        })?;
                    }
                    Ok(())
                })
            })
        })
        .expect("encodes");
    let cbor = encoder.finish(&Limits::FORMAT_0).expect("one item");
    [&[0, kind][..], &cbor].concat()
}

#[test]
fn pack_header_on_inputs_that_open() {
    use crypthix_fuzz_harness::pack_header_accepts;

    let data_key = |n: u8| [[1u8].as_slice(), &[4; 16], &[n; 32]].concat();
    let meta_key = [[2u8].as_slice(), &[5; 32]].concat();
    // Three data entries, so that a flipped offset or length can overlap, reorder or overrun.
    let three = pack_header_input(
        0,
        &[
            (&data_key(5), 0, 100),
            (&data_key(6), 100, 200),
            (&data_key(7), 300, 72),
        ],
    );
    base_and_flips(
        "pack header",
        &three,
        (2 * 8)..three.len() * 8,
        pack_header_accepts,
    );

    // Entries at the edge of the body of a 2^18 pack with a 4 KiB header (it ends at 258,044),
    // and `loc_key`s of the other kind's length: only some are valid headers.
    let body_end = (1u64 << 18) - 4 - 4096;
    let cases = [
        (
            "last entry fits",
            pack_header_input(0, &[(&data_key(5), body_end - 72, 72)]),
            true,
        ),
        (
            "one byte past the body",
            pack_header_input(0, &[(&data_key(5), body_end - 71, 72)]),
            false,
        ),
        (
            "starts at the header",
            pack_header_input(0, &[(&data_key(5), body_end, 72)]),
            false,
        ),
        (
            "a meta key in a data pack",
            pack_header_input(0, &[(&meta_key, 0, 72)]),
            false,
        ),
        (
            "a data key in a meta pack",
            pack_header_input(1, &[(&data_key(5), 0, 72)]),
            false,
        ),
        (
            "a meta key in a meta pack",
            pack_header_input(1, &[(&meta_key, 0, 72)]),
            true,
        ),
    ];
    for (name, input, accepted) in cases {
        assert_eq!(pack_header_accepts(&input), accepted, "{name}");
    }
}

#[test]
fn shard_open_on_inputs_that_open() {
    use crypthix_fuzz_harness::shard_open_accepts;

    // A shard header for an all-zero 256 KiB pack: first byte 3 (the target fills in the pack ID
    // and the true hash), k = 1, size class 18, a wrong hash that bit 1 of the first byte
    // exposes, and the reserved zeros, which a flipped bit must break.
    let mut header = vec![3u8; 1];
    header.resize(16, 0);
    header.extend_from_slice(&[0, 1, 0, 18]);
    header.extend_from_slice(&(1u32 << 18).to_be_bytes());
    header.extend_from_slice(&(1u32 << 18).to_be_bytes());
    header.extend_from_slice(&[7; 32]);
    header.resize(96, 0);
    // Every bit of the fields, then the low and high bit of each hash and reserved byte: each
    // run hashes a 256 KiB pack, which is slow unoptimised.
    let flips = (0..28 * 8).chain((28..96).flat_map(|byte| [byte * 8, byte * 8 + 7]));
    base_and_flips("shard", &header, flips, shard_open_accepts);
}

#[test]
fn manifest_open_on_inputs_that_open() {
    use crypthix_core::blob::ObjectClass;
    use crypthix_core::manifest::{Manifest, ManifestChunk};
    use crypthix_crypto::hash::Hash32;
    use crypthix_fuzz_harness::manifest_open_accepts;
    use crypthix_types::id::{BlobId, DekId, DeviceId, ObjectId, VaultId};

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
        fs_attrs: None,
    };
    let body = manifest.encode().expect("encodes");
    base_and_flips("manifest", &body, 0..body.len() * 8, manifest_open_accepts);
}

#[test]
fn job_open_on_inputs_that_open() {
    use crypthix_fuzz_harness::job_open_accepts;

    let seeds = seeds();
    let accepted = |name: &str| {
        let seed = seeds
            .iter()
            .find(|seed| seed.name == name)
            .unwrap_or_else(|| panic!("no seed {name}"));
        job_open_accepts(&seed.bytes)
    };
    // The jobs that open, as whole files and as covered maps the target gives a MAC.
    for name in [
        "tv-18-JobOpen-0001",
        "tv-18-JobOpen-0002",
        "tv-18-JobOpen-0009",
        "tv-18-JobOpen-0012",
        "tv-18-covered-map-good",
        "tv-18-covered-map-deep-payload",
    ] {
        assert!(accepted(name), "{name} should open");
    }
    // And the ones that must not.
    for name in [
        "tv-18-JobOpen-0013",
        "tv-18-JobOpen-0020",
        "tv-18-covered-map-kind-9",
        "tv-18-covered-map-payload-array",
        "tv-18-covered-map-seq-zero",
        "tv-18-covered-map-window-empty",
        "tv-18-covered-map-no-audience",
    ] {
        assert!(!accepted(name), "{name} should not open");
    }
    // Exactly these files of the set open: the valid ones and the ones with keys a reader ignores.
    let opens = seeds
        .iter()
        .filter(|seed| seed.name.starts_with("tv-18-JobOpen-"))
        .filter(|seed| job_open_accepts(&seed.bytes))
        .count();
    assert_eq!(opens, 15, "job files that open");
}

#[test]
fn id_text_on_queue_file_names_and_job_counters() {
    use crypthix_fuzz_harness::id_text;

    let sender = "ab".repeat(16);
    // Canonical names in every stage, and the shapes next to them that are not canonical or
    // are no queue file at all; none of them may panic or print back another way.
    for name in [
        format!("{sender}-1.chx"),
        format!("{sender}-18446744073709551614.taken"),
        format!("{sender}-18446744073709551615.done"),
        format!("{sender}-18446744073709551616.done"),
        format!("{sender}-0.tmp"),
        format!("{sender}-01.chx"),
        format!("{}-1.chx", sender.to_uppercase()),
        format!("{sender}-1.CHX"),
        format!("{sender}-1"),
        format!("{}-1.chx", "00".repeat(16)),
        "1".to_owned(),
        "18446744073709551615".to_owned(),
        "-1".to_owned(),
        "+1".to_owned(),
    ] {
        id_text(name.as_bytes());
    }
}

#[test]
fn root_open_on_inputs_that_open() {
    use crypthix_fuzz_harness::root_open_accepts;

    let seeds = seeds();
    let find = |name: &str| {
        seeds
            .iter()
            .find(|seed| seed.name == name)
            .unwrap_or_else(|| panic!("no seed {name}"))
            .bytes
            .clone()
    };
    // The roots that open, in each mode and against each state they follow.
    for name in [
        "root-file-one",
        "root-file-two-direct",
        "root-file-two-unanchored",
        "root-file-four-gap",
        "root-body-one",
        "root-body-two-direct",
        "root-body-unknown-4096",
        "root-body-grease-key",
        "root-body-expires-at",
        "root-body-ro-compat-bit",
        "root-plain-valid",
        "root-plain-no-gc",
        "root-plain-unknown-keys",
        "root-plain-grease",
        "root-plain-counter-anchors",
        "root-plain-names-256",
        "root-plain-superseded-64",
        "root-plain-epochs-64",
    ] {
        assert!(root_open_accepts(&find(name)), "{name} opens");
    }
    // And the ones that must not: older, forked, damaged.
    for name in [
        "root-body-log-bit-without-head",
        "root-file-one-rollback",
        "root-file-one-rollback-below-two",
        "root-file-two-fork",
        "root-file-hand-built",
        "root-file-flipped-signature",
        "root-body-seq-zero",
        "root-body-unknown-critical",
        "root-plain-log-head-without-bit",
        "root-plain-one-pad-byte-too-many",
        "root-plain-no-active-epoch",
        "root-plain-names-257",
        "root-plain-superseded-65",
        "root-plain-epochs-65",
    ] {
        assert!(!root_open_accepts(&find(name)), "{name} is refused");
    }
    // Every 13th bit of a signed root (all of them would take minutes in a debug build; the
    // unit tests of `crypthix-core` flip each bit of the preamble and signature): none of these
    // changes opens.
    let file = find("root-file-one");
    // The first two bytes are the mode and the state; flipping those picks another input.
    for bit in (16..file.len() * 8).step_by(13) {
        let mut changed = file.clone();
        changed[bit / 8] ^= 1 << (bit % 8);
        assert!(!root_open_accepts(&changed), "bit {bit}");
    }
}

#[test]
fn tree_node_at_its_size_limit() {
    use crypthix_core::table::{BlobRef, KeyEntry};
    use crypthix_core::tree::{MAX_NODE_BYTES, node_count};

    // An empty leaf with an unknown key 1 of zero bytes that makes the node exactly 2 MiB, and
    // one byte more, which a fuzzer's input length never reaches by chance. The size is
    // decided from the length alone: `Limit`, whatever the bytes are.
    let node = |len: usize| {
        let pad = len - 11;
        let mut bytes = vec![0xa3, 0x01, 0x5a];
        bytes.extend(u32::try_from(pad).expect("fits").to_be_bytes());
        bytes.resize(bytes.len() + pad, 0);
        bytes.extend_from_slice(&[0x20, 0x00, 0x21, 0x80]);
        assert_eq!(bytes.len(), len);
        bytes
    };
    let exact = node(MAX_NODE_BYTES);
    assert_eq!(node_count::<KeyEntry, BlobRef>(&exact, 0, None), Ok(0));
    let over = node(MAX_NODE_BYTES + 1);
    assert_eq!(
        node_count::<KeyEntry, BlobRef>(&over, 0, None),
        Err(FormatError::Limit)
    );
    assert_eq!(
        node_count::<KeyEntry, BlobRef>(&vec![0xff; MAX_NODE_BYTES + 1], 0, None),
        Err(FormatError::Limit),
        "junk of that size is Limit, not a CBOR error"
    );
    for kind in 0..4u8 {
        for bytes in [&exact, &over] {
            let mut input = vec![kind, 0];
            input.extend_from_slice(bytes);
            target("tree_node")(&input);
        }
    }
}

#[test]
fn index_entry_at_its_unknown_key_cap() {
    use crypthix_core::index::{IndexEntry, MAX_UNKNOWN_BYTES};

    // A directory entry with an unknown key 1 whose key and value take `total` bytes: the key
    // (1 byte) and a byte string with a 3-byte head (a length of 256 or more). Random input
    // rarely lands on the exact cap (FS-20, FS-95).
    let entry = |total: usize| {
        let len = total - 4;
        let mut bytes = vec![0xa3, 0x01, 0x59];
        bytes.extend(u16::try_from(len).expect("fits").to_be_bytes());
        bytes.resize(bytes.len() + len, 0xab);
        bytes.extend_from_slice(&[0x20, 0x41, b'a', 0x21, 0x02]);
        bytes
    };
    let at = entry(MAX_UNKNOWN_BYTES);
    assert!(
        IndexEntry::decode(&at).is_ok(),
        "1,024 bytes of unknown keys read"
    );
    let over = entry(MAX_UNKNOWN_BYTES + 1);
    assert_eq!(IndexEntry::decode(&over), Err(FormatError::Limit));
    for bytes in [&at, &over] {
        target("index_entry")(bytes);
    }
}

#[test]
fn index_path_at_its_limits() {
    use crypthix_core::index::validate_path;

    // Paths, among them 4,096 bytes (the longest) and 4,097, which the fuzzer's input length
    // never reaches by chance; and components of 255 and 256 bytes.
    let mut longest = Vec::new();
    for _ in 0..15 {
        longest.extend_from_slice(&[b'a'; 255]);
        longest.push(b'/');
    }
    longest.extend_from_slice(&[b'b'; 200]);
    longest.push(b'/');
    longest.extend_from_slice(&[b'b'; 55]);
    assert_eq!(longest.len(), 4096);
    let mut too_long = longest.clone();
    too_long.push(b'b');
    assert_eq!(validate_path(&longest), Ok(()));
    assert_eq!(validate_path(&too_long), Err(FormatError::Path));
    for path in [
        &b"a/b"[..],
        b"",
        b"/",
        b"a//b",
        b"a/..",
        b"a\0b",
        &[b'a'; 256],
        &[b'a'; 255],
        &longest,
        &too_long,
    ] {
        target("index_path")(path);
    }
}

#[test]
fn index_entry_on_inputs_that_open() {
    use crypthix_core::blob::ObjectClass;
    use crypthix_core::index::{FileEntry, IndexEntry, IndexPath};
    use crypthix_core::table::ManifestRef;
    use crypthix_crypto::hash::Hash32;
    use crypthix_types::cbor::{Document, Encoder, Limits};
    use crypthix_types::id::{BlobId, DekId, ObjectId};

    fn accepts_entry(bytes: &[u8]) -> bool {
        target("index_entry")(bytes);
        Document::parse(bytes, &Limits::FORMAT_0)
            .and_then(|document| IndexEntry::read_map(document.root()))
            .is_ok()
    }

    let manifest = ManifestRef::new(
        BlobId::try_from_bytes([4; 32]).expect("non-zero"),
        Hash32::try_from_bytes([5; 32]).expect("non-zero"),
        DekId::try_from_bytes([6; 16]).expect("non-zero"),
    );
    let file = FileEntry::new(
        ObjectId::try_from_bytes([3; 16]).expect("non-zero"),
        2,
        manifest,
        ObjectClass::Ordinary,
    )
    .expect("valid");
    let entry = IndexEntry::file(IndexPath::try_new(b"docs/a.txt").expect("valid"), file);
    let mut encoder = Encoder::new();
    entry.write_map(&mut encoder).expect("writes");
    let bytes = encoder.finish(&Limits::FORMAT_0).expect("one item");
    // Every bit of an entry: most flips break a rule, some give another valid entry.
    base_and_flips("index entry", &bytes, 0..bytes.len() * 8, accepts_entry);
}

#[test]
fn snapshot_lock_on_inputs_that_open() {
    use crypthix_types::snapshot_lock::SnapshotLock;

    let seeds = seeds();
    // The locks of the set that read, among them 64 pending changes and 64 holds.
    for number in [1, 2, 3, 4, 5, 6, 7, 8, 10] {
        let name = format!("tv-24-{number:04}");
        let seed = seeds
            .iter()
            .find(|seed| seed.name == name)
            .unwrap_or_else(|| panic!("no seed {name}"));
        assert!(
            SnapshotLock::parse(&seed.bytes).is_ok(),
            "{name} should read"
        );
        crypthix_fuzz_harness::snapshot_lock(&seed.bytes);
    }
    // And one the rules refuse, which reads as an error and is not a panic.
    let refused = seeds
        .iter()
        .find(|seed| seed.name == "tv-24-0009")
        .expect("65 pending");
    assert!(SnapshotLock::parse(&refused.bytes).is_err());
}

#[test]
fn admin_details_on_the_keys_and_actions_of_the_snapshot_lock() {
    use crypthix_log::{AdminRecord, ProtectedAction};

    let seeds = seeds();
    let record = |name: &str| {
        let seed = seeds
            .iter()
            .find(|seed| seed.name == name)
            .unwrap_or_else(|| panic!("no seed {name}"));
        crypthix_fuzz_harness::admin_details(&seed.bytes);
        AdminRecord::decode(&seed.bytes)
    };
    let delete = record("admin-snapshot-delete").expect("reads");
    assert_eq!(delete.action, ProtectedAction::DeleteSnapshot);
    assert_eq!((delete.snapshot_seq, delete.pending_id), (Some(3), Some(5)));
    let unpin = record("admin-snapshot-unpin").expect("reads");
    assert_eq!(unpin.action, ProtectedAction::UnpinSnapshot);
    let largest = record("admin-snapshot-largest").expect("reads");
    assert_eq!(largest.snapshot_seq, Some(u64::MAX));
    let shorten = record("admin-retention-three-windows").expect("reads");
    assert_eq!(shorten.action, ProtectedAction::ShortenRetention);
    assert_eq!(shorten.windows, Some([1, 0, 2]));
    let settings = record("admin-guard-settings").expect("reads");
    assert_eq!(settings.action, ProtectedAction::GuardSettings);
    let backend = record("admin-backend-retention").expect("reads");
    assert_eq!(backend.action, ProtectedAction::BackendRetention);
    let key = record("admin-notify-key").expect("reads");
    assert_eq!(key.action, ProtectedAction::NotifyKey);
    // Windows of two or four numbers, a snapshot number that is text and an action no one has
    // are refused.
    for name in [
        "admin-retention-two-windows",
        "admin-retention-four-windows",
        "admin-snapshot-text",
        "admin-unknown-action",
    ] {
        assert!(record(name).is_err(), "{name} should be refused");
    }
}

#[test]
fn snapshot_open_on_inputs_that_open() {
    use crypthix_fuzz_harness::snapshot_open_accepts;

    let seeds = seeds();
    let accepted = |name: &str| {
        let seed = seeds
            .iter()
            .find(|seed| seed.name == name)
            .unwrap_or_else(|| panic!("no seed {name}"));
        snapshot_open_accepts(&seed.bytes)
    };
    // Records and their signed bodies, one with a key a reader ignores, and the entries.
    for name in [
        "tv-23-0001-record",
        "tv-23-0001-signed",
        "tv-23-0002-record",
        "tv-23-0003-record",
        "tv-23-0004-record",
        "tv-23-0005-record",
        "tv-23-0005-signed",
        "tv-23-entry-entry",
        "tv-23-entry-pinned",
        "tv-23-entry-origin-2",
        "tv-23-entry-largest",
    ] {
        assert!(accepted(name), "{name} should open");
    }
    // And each rule broken once: an unknown critical key, a file over the limit, a changed bit of
    // the body or the signature, and entries with a zero, a short hash and a wrong shape.
    for name in [
        "tv-23-0006-record",
        "tv-23-0006-signed",
        "tv-23-0007-record",
        "tv-23-0022-record",
        "tv-23-0023-record",
        "tv-23-entry-zero-number",
        "tv-23-entry-zero-hash",
        "tv-23-entry-origin-3",
        "tv-23-entry-short-hash",
        "tv-23-entry-three-items",
        "tv-23-entry-five-items",
    ] {
        assert!(!accepted(name), "{name} should not open");
    }
}

#[test]
fn log_segment_on_inputs_that_open() {
    use crypthix_fuzz_harness::log_segment_accepts;

    let seeds = seeds();
    let accepted = |name: &str| {
        let seed = seeds
            .iter()
            .find(|seed| seed.name == name)
            .unwrap_or_else(|| panic!("no seed {name}"));
        log_segment_accepts(&seed.bytes)
    };
    // Segments of valid entries, and ones whose only difference is a key a reader ignores or
    // details at their longest.
    for name in [
        "tv-19-0001-segment1",
        "tv-19-0002-segment3",
        "tv-19-0003-segment2",
        "tv-19-0033-segment1",
        "tv-19-0034-segment1",
        "tv-19-0039-segment1",
    ] {
        assert!(accepted(name), "{name} should open");
    }
    // And the ones with one rule broken: a changed signature, an unknown critical key, details
    // one byte too long, a file of another type.
    for name in [
        "tv-19-0016-segment1",
        "tv-19-0032-segment1",
        "tv-19-0035-segment1",
        "tv-19-0040-segment1",
        "tv-19-0048-segment1",
        "tv-19-0056-segment1",
    ] {
        assert!(!accepted(name), "{name} should not open");
    }
    // The bodies and sealed plaintexts the target signs and seals itself (modes 1 and 2) reach
    // the decode and the sealed fields: the good ones open, each rule broken once does not.
    for name in [
        "tv-19-fuzz-body-good",
        "tv-19-fuzz-body-non-critical-key",
        "tv-19-fuzz-plain-good",
        "tv-19-fuzz-plain-details-at-cap",
        "tv-19-fuzz-plain-grease-kind",
        "tv-19-fuzz-plain-approval",
    ] {
        assert!(accepted(name), "{name} should open");
    }
    for name in [
        "tv-19-fuzz-body-critical-key",
        "tv-19-fuzz-body-prev-on-one",
        "tv-19-fuzz-body-other-vault",
        "tv-19-fuzz-body-other-device",
        "tv-19-fuzz-body-sealed-at-cap",
        "tv-19-fuzz-body-sealed-over-cap",
        "tv-19-fuzz-plain-details-over-cap",
        "tv-19-fuzz-plain-details-not-canonical",
        "tv-19-fuzz-plain-quota-full",
        "tv-19-fuzz-plain-critical-key",
        "tv-19-fuzz-plain-no-used",
        "tv-19-fuzz-plain-kind-text",
    ] {
        assert!(!accepted(name), "{name} should not open");
    }
}
