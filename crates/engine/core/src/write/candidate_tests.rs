//! The candidate tree: written by a test path and read back through the real tree code, and the
//! reuse rule of FS-91 that rests on it.

use crypthix_testkit::MemoryBackend;
use crypthix_types::backend::ReadMode;
use crypthix_types::id::ShardId;

use crate::read::{TreeRoots, VaultReader};
use crate::table::CandidateEntry;
use crate::test_vault::{TestVault, committed, path, put_owned};
use crate::write::{Base, Change};

pub(super) fn shard(n: u32) -> ShardId {
    let mut bytes = [0u8; 32];
    bytes[..4].copy_from_slice(&(n + 1).to_be_bytes());
    ShardId::try_from_bytes(bytes).expect("non-zero")
}

pub(super) fn entries(range: std::ops::Range<u32>) -> Vec<CandidateEntry> {
    range
        .map(|n| CandidateEntry {
            shard_id: shard(n),
            marked_at_seq: 1 + u64::from(n % 3),
            marked_at_time: 1_700_000_000 + u64::from(n),
        })
        .collect()
}

pub(super) fn some_file() -> Vec<Change<'static>> {
    vec![put_owned(
        "a/file",
        crate::blob::ObjectClass::Ordinary,
        b"hello".to_vec(),
    )]
}

#[test]
fn a_candidate_tree_is_written_and_read_back_whole() {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    // 300 candidates: more than one leaf, so the tree has two levels.
    let marked = entries(0..300);
    let file = committed(
        vault
            .commit_marked(&backend, Base::Empty, some_file(), &marked)
            .expect("commits"),
    );
    let root = vault.open_root(&file, &crate::root::LastAccepted::Nothing);
    let tree = root.gc_candidates().expect("the root names a tree");
    assert_eq!(tree.count, 300);
    assert!(tree.level >= 1, "level {}", tree.level);
    let reader = VaultReader::open(
        &backend,
        &vault.ring,
        TreeRoots::from(&root),
        ReadMode::Uncached,
        None,
    )
    .expect("opens");
    let set = reader.candidates(Some(tree), 1_000).expect("reads");
    assert_eq!(set.len(), 300);
    for n in 0..300 {
        assert!(set.contains(&shard(n)), "{n}");
    }
    assert!(!set.contains(&shard(300)));
    // No tree: no candidate, and nothing is read.
    assert!(reader.candidates(None, 1_000).expect("none").is_empty());
    let _ = path;
}

/// A base root that names `count` candidates, its store and the vault.
fn marked(count: u32) -> (TestVault, MemoryBackend, crate::root::OpenedRoot) {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let file = committed(
        vault
            .commit_marked(&backend, Base::Empty, some_file(), &entries(0..count))
            .expect("commits"),
    );
    let root = vault.open_root(&file, &crate::root::LastAccepted::Nothing);
    (vault, backend, root)
}

fn reader<'a>(
    vault: &'a TestVault,
    backend: &'a MemoryBackend,
    root: &crate::root::OpenedRoot,
) -> VaultReader<'a> {
    VaultReader::open(
        backend,
        &vault.ring,
        TreeRoots::from(root),
        ReadMode::Uncached,
        None,
    )
    .expect("opens")
}

use crate::error::ReadError;
use crypthix_types::format_error::FormatError;

fn format_of(result: Result<crate::read::CandidateSet, ReadError>) -> FormatError {
    match result {
        Err(ReadError::Format(error)) => error,
        other => panic!("not a format error: {other:?}"),
    }
}

#[test]
fn a_tree_of_three_levels_reads() {
    // About 50 entries a leaf and 50 children an inner node: 6,000 entries need three levels.
    let (vault, backend, root) = marked(6_000);
    let tree = root.gc_candidates().expect("names a tree").clone();
    assert!(tree.level >= 2, "level {}", tree.level);
    let set = reader(&vault, &backend, &root)
        .candidates(Some(&tree), 10_000)
        .expect("reads");
    assert_eq!(set.len(), 6_000);
}

#[test]
fn a_root_over_the_bound_is_limit_before_anything_is_read_and_the_edge_reads() {
    let (vault, backend, root) = marked(300);
    let tree = root.gc_candidates().expect("names a tree").clone();
    let reader = reader(&vault, &backend, &root);
    assert_eq!(
        format_of(reader.candidates(Some(&tree), 299)),
        FormatError::Limit
    );
    assert!(reader.candidates(Some(&tree), 300).is_ok());
}

#[test]
fn a_root_that_lies_about_its_count_level_or_tree_is_an_exact_error() {
    let (vault, backend, root) = marked(300);
    let tree = root.gc_candidates().expect("names a tree").clone();
    let reader = reader(&vault, &backend, &root);
    let mut more = tree.clone();
    more.count += 1;
    assert_eq!(
        format_of(reader.candidates(Some(&more), 1_000)),
        FormatError::Merkle
    );
    let mut fewer = tree.clone();
    fewer.count -= 1;
    assert_eq!(
        format_of(reader.candidates(Some(&fewer), 1_000)),
        FormatError::Merkle
    );
    let mut taller = tree.clone();
    taller.level += 1;
    assert_eq!(
        format_of(reader.candidates(Some(&taller), 1_000)),
        FormatError::Merkle
    );
    // The key table's root is a tree of another kind: no kind 0x08 location names it.
    let other = root.key_table().clone();
    assert_eq!(
        format_of(reader.candidates(Some(&other), 1_000)),
        FormatError::MissingKey
    );
    // A node of another epoch: the ring holds no key for it.
    let mut elsewhere = tree.clone();
    elsewhere.reference.epoch = Some(crypthix_types::id::Epoch::try_new(9).expect("non-zero"));
    assert!(reader.candidates(Some(&elsewhere), 1_000).is_err());
    // A wrong hash is found before the node is decrypted.
    let mut hash = tree;
    hash.reference.blob_hash =
        crypthix_crypto::hash::Hash32::try_from_bytes([5; 32]).expect("non-zero");
    assert_eq!(
        format_of(reader.candidates(Some(&hash), 1_000)),
        FormatError::Binding
    );
}

#[test]
fn a_damaged_or_missing_pack_is_an_exact_error() {
    let (vault, backend, root) = marked(300);
    let tree = root.gc_candidates().expect("names a tree").clone();
    // Every shard but those of the pack table (the reader opens with it) is damaged in turn.
    let (mut checked, mut unread) = (0, 0);
    for (key, bytes) in backend.files() {
        let crypthix_types::store_key::StoreKey::Shard(_) = key else {
            continue;
        };
        for damage in ["flip", "missing"] {
            let mut files = backend.files();
            if damage == "flip" {
                files.get_mut(&key).expect("held")[bytes.len() / 2] ^= 1;
            } else {
                files.remove(&key);
            }
            let broken = MemoryBackend::from_files(files);
            let opened = VaultReader::open(
                &broken,
                &vault.ring,
                TreeRoots::from(&root),
                ReadMode::Uncached,
                None,
            );
            let result = opened.and_then(|reader| reader.candidates(Some(&tree), 1_000));
            if result.is_err() {
                checked += 1;
            } else {
                unread += 1;
            }
        }
    }
    // The shared meta pack and the pack table's own pack are read, flipped or missing: 4 cases.
    // The data pack holds only the file and is not read for the candidates: 2 cases.
    assert_eq!((checked, unread), (4, 2));
}

#[test]
fn no_tree_and_a_count_of_zero_are_no_candidates() {
    let (vault, backend, root) = marked(3);
    let reader = reader(&vault, &backend, &root);
    assert!(reader.candidates(None, 0).expect("none").is_empty());
    // A root with no candidates names no tree: the writer leaves the field out.
    let file = committed(
        vault
            .commit_marked(&backend, Base::After(&root), some_file(), &[])
            .expect("commits"),
    );
    let next = vault.open_root(&file, &crate::root::LastAccepted::Root(root.accepted()));
    assert!(next.gc_candidates().is_none());
}
