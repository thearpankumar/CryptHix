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
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
pub(super) fn marked(count: u32) -> (TestVault, MemoryBackend, crate::root::OpenedRoot) {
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

pub(super) fn reader<'a>(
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
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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

// ---- the reuse rule of FS-91 -----------------------------------------------------------

use std::collections::HashSet;

use crypthix_testkit::FaultBackend;
use crypthix_types::id::BlobId;

use crate::blob::{MetaKind, ObjectClass};
use crate::error::WriteError;
use crate::root::{LastAccepted, OpenedRoot, RootContent};
use crate::tree::NodeLimits;
use crate::write::cost_tests::all_nodes;

const SMALL: NodeLimits = NodeLimits {
    fanout: 6,
    max_bytes: 1 << 21,
    min_items: 3,
    target_shift: 2,
};

fn noise(len: usize, seed: u8) -> Vec<u8> {
    let mut state = u64::from(seed) | 1;
    (0..len)
        .map(|_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            u8::try_from((state >> 33) & 0xff).expect("a byte")
        })
        .collect()
}

/// Which shards a pack holds, by what it holds.
struct Shards {
    data: crypthix_types::id::ShardId,
    meta: crypthix_types::id::ShardId,
}

/// A vault of `many` small files and one of 3 MiB, committed once (root A); then a marking
/// commit M that lists `mark(A's shards)` and a root H that a device could have signed: A's
/// index and key table (their nodes in A's packs) with M's location tree, pack table and list,
/// so the list names packs that hold nodes H references.
struct Hostile {
    vault: TestVault,
    backend: MemoryBackend,
    a: OpenedRoot,
    h: OpenedRoot,
    shards: Shards,
    big: Vec<u8>,
}

fn forge(
    vault: &TestVault,
    backend: &MemoryBackend,
    previous: &OpenedRoot,
    content: RootContent,
) -> OpenedRoot {
    use crate::root::{
        ActiveEpoch, Predecessor, RootDraft, RootInputs, VerifiedConfig, VerifiedDeviceSet,
        seal_root,
    };
    use crypthix_types::backend::{Backend, PutMode};
    use crypthix_types::registry::Features;
    use crypthix_types::store_key::StoreKey;
    let config = VerifiedConfig::from_verified(vault.config);
    let set = VerifiedDeviceSet::from_verified(vault.set.clone());
    let active = ActiveEpoch::from_verified(vault.epoch, crate::test_vault::hash(12), &vault.kek);
    let inputs = RootInputs {
        config: &config,
        device_set: &set,
        certificates: &vault.certificates,
        active_epoch: &active,
    };
    let accepted = previous.accepted();
    let draft = RootDraft {
        min_format_version: 0,
        features: Features::EMPTY,
        issued_at: 1_700_000_001,
        content,
    };
    let sealed = seal_root(
        &inputs,
        &vault.signer,
        Predecessor::After(&accepted),
        &draft,
    )
    .expect("seals");
    let _outcome = backend
        .put(
            &StoreKey::Root(sealed.root_seq()),
            sealed.bytes(),
            PutMode::IfAbsent,
        )
        .expect("puts");
    vault.open_root(sealed.bytes(), &LastAccepted::Root(accepted))
}

fn content_of(root: &OpenedRoot) -> RootContent {
    RootContent {
        index: *root.index(),
        key_table: root.key_table().clone(),
        location: root.location().clone(),
        pack_table: root.pack_table().clone(),
        epochs: root.epochs().to_vec(),
        keyring_gen: root.keyring_gen(),
        gc_candidates: root.gc_candidates().cloned(),
        device_names: root.device_names().to_vec(),
        superseded_share_sets: root.superseded_share_sets().to_vec(),
        log_head: root.log_head(),
        snapshot_set: None,
        snapshot_lock: crypthix_types::snapshot_lock::SnapshotLock::default(),
    }
}

/// `mark` chooses, from A's data and meta shards, the ones M lists (and others it makes up).
fn hostile(mark: impl FnOnce(&Shards) -> Vec<crypthix_types::id::ShardId>) -> Hostile {
    hostile_with(false, mark)
}

/// `again`: a second plain commit A2 (a few new files) follows A, so that the nodes of the path it
/// rewrites lie in a pack of their own and the rest in A's; the list names A's pack.
fn hostile_with(
    again: bool,
    mark: impl FnOnce(&Shards) -> Vec<crypthix_types::id::ShardId>,
) -> Hostile {
    NodeLimits::writing_with(SMALL, || {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let big = noise(3 * 1024 * 1024, 4);
        let mut changes: Vec<Change<'static>> = (0..60)
            .map(|n| {
                put_owned(
                    &format!("d{}/f{n:03}", n % 6),
                    ObjectClass::Ordinary,
                    vec![u8::try_from(n).expect("small"); 100],
                )
            })
            .collect();
        changes.push(put_owned("big", ObjectClass::Ordinary, big.clone()));
        let a = vault.open_root(
            &committed(
                vault
                    .commit_to(&backend, Base::Empty, changes)
                    .expect("commits"),
            ),
            &LastAccepted::Nothing,
        );
        let records = vault.pack_records(&backend, &a);
        let a = if again {
            let more: Vec<Change<'static>> = (0..3)
                .map(|n| put_owned(&format!("d3/g{n}"), ObjectClass::Ordinary, vec![7; 50]))
                .collect();
            let file = committed(
                vault
                    .commit_to(&backend, Base::After(&a), more)
                    .expect("commits"),
            );
            vault.open_root(&file, &LastAccepted::Root(a.accepted()))
        } else {
            a
        };
        let first = |kind| {
            records
                .iter()
                .find(|record| record.pack_kind == kind)
                .expect("a pack of the kind")
                .shard_ids[0]
        };
        let shards = Shards {
            data: first(crate::pack::PackKind::Data),
            meta: first(crate::pack::PackKind::Meta),
        };
        let marked: Vec<CandidateEntry> = mark(&shards)
            .into_iter()
            .map(|shard_id| CandidateEntry {
                shard_id,
                marked_at_seq: 2,
                marked_at_time: 1_700_000_000,
            })
            .collect();
        // M: a marking commit; it differs from its base in its list, so it keeps nothing.
        let m = vault.open_root(
            &committed(
                vault
                    .commit_marked(&backend, Base::After(&a), vec![], &marked)
                    .expect("commits"),
            ),
            &LastAccepted::Root(a.accepted()),
        );
        // H: A's index and key table, M's location tree, pack table and list.
        let mut content = content_of(&m);
        content.index = *a.index();
        content.key_table = a.key_table().clone();
        let h = forge(&vault, &backend, &m, content);
        Hostile {
            vault,
            backend,
            a,
            h,
            shards,
            big,
        }
    })
}

fn nodes_in(world: &Hostile, root: &OpenedRoot, store: &MemoryBackend) -> [HashSet<BlobId>; 4] {
    all_nodes(&world.vault, store, root)
}

/// The commit N on H: one new small file, over a copy of the store; the new root and the
/// store after it.
fn commit_on_h(world: &Hostile) -> (OpenedRoot, MemoryBackend) {
    NodeLimits::writing_with(SMALL, || {
        let scratch = MemoryBackend::from_files(world.backend.files());
        let n = committed(
            world
                .vault
                .commit_to(
                    &scratch,
                    Base::After(&world.h),
                    vec![put_owned("zz/new", ObjectClass::Ordinary, b"new".to_vec())],
                )
                .expect("commits"),
        );
        (
            world
                .vault
                .open_root(&n, &LastAccepted::Root(world.h.accepted())),
            scratch,
        )
    })
}

fn kept(world: &Hostile, tree: usize, new: &(OpenedRoot, MemoryBackend)) -> usize {
    let old = nodes_in(world, &world.h, &world.backend);
    let now = nodes_in(world, &new.0, &new.1);
    now[tree].intersection(&old[tree]).count()
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_candidate_that_no_node_or_chunk_of_the_commit_touches_stops_no_reuse() {
    // The list names a shard that no pack holds (a shard of nothing), and that of the data pack.
    let world = hostile(|shards| vec![shard(9_999), shards.data]);
    let new = commit_on_h(&world);
    // The index and key table of H are A's: their nodes are kept where they are not rewritten.
    assert!(kept(&world, 0, &new) > 0, "index nodes are kept");
    assert!(kept(&world, 1, &new) > 0, "key table nodes are kept");
    assert!(kept(&world, 2, &new) > 0, "location nodes are kept");
    assert_eq!(world.vault.paths(&new.1, &new.0).len(), 60 + 6 + 2 + 1);
    let _ = (&world.shards, &world.a);
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn nodes_in_a_candidate_pack_are_stored_again_and_the_others_kept() {
    // A's meta pack holds the nodes of H's index and key table.
    let world = hostile(|shards| vec![shards.meta]);
    let new = commit_on_h(&world);
    assert_eq!(
        kept(&world, 0, &new),
        0,
        "no index node of a candidate pack is kept"
    );
    assert_eq!(
        kept(&world, 1, &new),
        0,
        "no key table node of a candidate pack is kept"
    );
    // The location tree and the pack table of H are M's and lie in packs that are not listed.
    assert!(kept(&world, 2, &new) > 0, "location nodes are kept");
    // Every file still reads, the trees verify.
    let reader = VaultReader::open(
        &new.1,
        &world.vault.ring,
        TreeRoots::from(&new.0),
        ReadMode::Uncached,
        None,
    )
    .expect("opens");
    reader.verify_trees().expect("the trees read");
    let _ = MetaKind::Index;
}

/// What a commit adds to the data packs: the sizes of the data packs after `seq`.
fn data_added(world: &Hostile, store: &MemoryBackend, root: &OpenedRoot) -> u64 {
    let seq = world
        .vault
        .pack_records(&world.backend, &world.h)
        .iter()
        .map(|r| r.pack_seq)
        .max()
        .expect("packs");
    world
        .vault
        .pack_records(store, root)
        .iter()
        .filter(|r| r.pack_kind == crate::pack::PackKind::Data && r.pack_seq > seq)
        .map(|r| 1u64 << r.size_class)
        .sum()
}

fn change_big(world: &Hostile) -> (OpenedRoot, MemoryBackend) {
    NodeLimits::writing_with(SMALL, || {
        let scratch = MemoryBackend::from_files(world.backend.files());
        let mut content = world.big.clone();
        content[10] ^= 1;
        let n = committed(
            world
                .vault
                .commit_to(
                    &scratch,
                    Base::After(&world.h),
                    vec![put_owned("big", ObjectClass::Ordinary, content)],
                )
                .expect("commits"),
        );
        (
            world
                .vault
                .open_root(&n, &LastAccepted::Root(world.h.accepted())),
            scratch,
        )
    })
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_chunk_is_reused_unless_its_pack_is_a_candidate() {
    // Unrelated candidate (the meta pack): the chunks of the previous version are reused.
    let world = hostile(|shards| vec![shards.meta]);
    let (root, store) = change_big(&world);
    assert!(
        data_added(&world, &store, &root) < 1024 * 1024,
        "one chunk is written"
    );
    // The data pack is a candidate: every chunk is stored again, and the file reads.
    let world = hostile(|shards| vec![shards.data]);
    let (root, store) = change_big(&world);
    assert!(
        data_added(&world, &store, &root) >= 2 * 1024 * 1024,
        "all chunks written again"
    );
    let mut changed = world.big.clone();
    changed[10] ^= 1;
    assert_eq!(
        world
            .vault
            .read_file(&store, &root, "big", ReadMode::Uncached, None)
            .expect("reads"),
        changed
    );
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_rename_keeps_the_manifest_so_it_is_refused_when_its_pack_is_a_candidate() {
    let rename = |world: &Hostile| {
        NodeLimits::writing_with(SMALL, || {
            let scratch = FaultBackend::new(
                MemoryBackend::from_files(world.backend.files()),
                crypthix_testkit::Fault::None,
            );
            let result = world.vault.commit_to(
                &scratch,
                Base::After(&world.h),
                vec![Change::Rename {
                    from: path("big"),
                    to: path("renamed"),
                }],
            );
            (result, scratch.inner().files() == world.backend.files())
        })
    };
    // The manifests are in A's meta pack.
    let world = hostile(|shards| vec![shards.meta]);
    let (result, untouched) = rename(&world);
    assert!(matches!(result, Err(WriteError::Candidate)), "{result:?}");
    assert!(untouched, "no shard was written");
    // Another pack is the candidate: the rename goes through.
    let world = hostile(|shards| vec![shards.data]);
    let (result, _) = rename(&world);
    assert!(
        matches!(result, Ok(crate::write::CommitOutcome::Committed(_))),
        "{result:?}"
    );
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_list_that_cannot_be_read_or_is_too_long_is_an_exact_error_and_no_shard_is_written() {
    let world = hostile(|shards| vec![shards.data]);
    let attempt = |limits: crate::write::WriterLimits, h: &OpenedRoot| {
        let vault = TestVault::new().with_limits(limits);
        let scratch = MemoryBackend::from_files(world.backend.files());
        let result = NodeLimits::writing_with(SMALL, || {
            vault.commit_to(
                &scratch,
                Base::After(h),
                vec![put_owned("zz/new", ObjectClass::Ordinary, b"new".to_vec())],
            )
        });
        (result, scratch.files() == world.backend.files())
    };
    // The list is longer than the writer reads: Limit, before anything is read or written.
    let small = crate::write::WriterLimits {
        candidate_entries: 0,
        ..crate::write::WriterLimits::DEFAULT
    };
    let (result, untouched) = attempt(small, &world.h);
    assert!(
        matches!(result, Err(WriteError::Format(FormatError::Limit))),
        "{:?}",
        result.map(|_| ())
    );
    assert!(untouched);
    // A list whose tree the store does not hold (the same list is carried, so it is read).
    let mut content = content_of(&world.h);
    let mut lying = content.gc_candidates.clone().expect("names a tree");
    lying.reference.blob_id = BlobId::try_from_bytes([77; 32]).expect("non-zero");
    content.gc_candidates = Some(lying);
    let forged = forge(&world.vault, &world.backend, &world.h, content);
    let (result, untouched) = attempt(crate::write::WriterLimits::DEFAULT, &forged);
    assert!(
        matches!(result, Err(WriteError::Format(FormatError::MissingKey))),
        "{:?}",
        result.map(|_| ())
    );
    assert!(untouched, "no shard was written");
}

/// Where a node of a tree lies: whether its pack has a shard in `candidates`.
fn node_is_in(
    world: &Hostile,
    store: &MemoryBackend,
    root: &OpenedRoot,
    kind: MetaKind,
    id: &BlobId,
    candidates: &[crypthix_types::id::ShardId],
) -> bool {
    let reader = VaultReader::open(
        store,
        &world.vault.ring,
        TreeRoots::from(root),
        ReadMode::Uncached,
        None,
    )
    .expect("opens");
    let key = crate::pack::LocKey::meta(kind.code(), id).expect("a key");
    let pack_id = reader
        .location_tree()
        .expect("opens")
        .pack_of(&key)
        .expect("located");
    let record = reader
        .pack_record(&pack_id)
        .expect("reads")
        .expect("listed");
    record
        .shard_ids
        .iter()
        .any(|shard| candidates.contains(shard))
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_node_below_the_root_in_a_candidate_pack_is_not_kept_though_the_root_is_in_another() {
    // A2 rewrote the path to a few new files into a pack of its own, so the root of H's index
    // is there and most leaves are in A's pack, which is the candidate.
    let mut named = Vec::new();
    let world = hostile_with(true, |shards| {
        named = vec![shards.meta];
        named.clone()
    });
    let old = nodes_in(&world, &world.h, &world.backend);
    let in_candidate = |id: &BlobId| {
        node_is_in(
            &world,
            &world.backend,
            &world.h,
            MetaKind::Index,
            id,
            &named,
        )
    };
    let root_id = world.h.index().reference.blob_id;
    assert!(
        !in_candidate(&root_id),
        "the root is not in the candidate pack"
    );
    let below: Vec<&BlobId> = old[0].iter().filter(|id| in_candidate(id)).collect();
    assert!(
        !below.is_empty(),
        "some index node is in the candidate pack"
    );
    let new = commit_on_h(&world);
    let now = nodes_in(&world, &new.0, &new.1);
    for id in &below {
        assert!(
            !now[0].contains(id),
            "a node of the candidate pack was kept"
        );
    }
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn the_old_root_of_a_tree_the_commit_does_not_change_is_not_kept_in_a_candidate_pack() {
    // A directory is made: the index changes, the key table does not, so the key table's old
    // root would be kept as it is, and it lies in A's pack, the candidate.
    let world = hostile(|shards| vec![shards.meta]);
    NodeLimits::writing_with(SMALL, || {
        let scratch = MemoryBackend::from_files(world.backend.files());
        let file = committed(
            world
                .vault
                .commit_to(
                    &scratch,
                    Base::After(&world.h),
                    vec![Change::MakeDirectory(path("zz"))],
                )
                .expect("commits"),
        );
        let now = world
            .vault
            .open_root(&file, &LastAccepted::Root(world.h.accepted()));
        assert_ne!(
            now.key_table(),
            world.h.key_table(),
            "the key table is written again"
        );
    });
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_list_over_the_bound_is_limit_before_any_node_is_read() {
    // The tree the root names does not exist: only a check of the count before the read gives
    // `Limit`; a read first would give `MissingKey`.
    let (vault, backend, root) = marked(3);
    let mut lying = root.gc_candidates().expect("names a tree").clone();
    lying.reference.blob_id = BlobId::try_from_bytes([77; 32]).expect("non-zero");
    lying.count = 10;
    let reader = reader(&vault, &backend, &root);
    assert_eq!(
        format_of(reader.candidates(Some(&lying), 5)),
        FormatError::Limit
    );
    assert_eq!(
        format_of(reader.candidates(Some(&lying), 10)),
        FormatError::MissingKey
    );
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_commit_that_changes_the_list_keeps_the_safe_rule_and_reuses_nothing() {
    // The new root drops the list of the base root: the marks of the base are not carried, so
    // nothing is reused (the safe rule): no node of any tree is kept.
    let world = hostile(|shards| vec![shards.data]);
    let scratch = MemoryBackend::from_files(world.backend.files());
    let file = committed(NodeLimits::writing_with(SMALL, || {
        world
            .vault
            .commit_with(
                &scratch,
                Base::After(&world.h),
                vec![put_owned("zz/new", ObjectClass::Ordinary, b"new".to_vec())],
                |extras| extras.gc_candidates = None,
            )
            .expect("commits")
    }));
    let now = world
        .vault
        .open_root(&file, &LastAccepted::Root(world.h.accepted()));
    for tree in 0..4 {
        assert_eq!(
            kept(&world, tree, &(now.clone(), scratch.clone())),
            0,
            "tree {tree}"
        );
    }
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_new_list_that_cannot_be_read_is_an_exact_error_before_any_shard_is_written() {
    // A root that names a list nobody can read would make every later commit fail: the writer
    // reads a list it did not write, and refuses what a reader rejects.
    let world = hostile(|shards| vec![shards.data]);
    let attempt = |edit: &dyn Fn(&mut crate::write::RootExtras), base: Base<'_>| {
        let scratch = MemoryBackend::from_files(world.backend.files());
        let result = world.vault.commit_with(
            &scratch,
            base,
            vec![put_owned("zz/new", ObjectClass::Ordinary, b"new".to_vec())],
            |extras| edit(extras),
        );
        (result, scratch.files() == world.backend.files())
    };
    // The count of the list is not what its tree holds: `Merkle`.
    let wrong_count = |extras: &mut crate::write::RootExtras| {
        let mut list = world.h.gc_candidates().expect("names a tree").clone();
        list.count += 1;
        extras.gc_candidates = Some(list);
    };
    let (result, untouched) = attempt(&wrong_count, Base::After(&world.h));
    assert!(
        matches!(result, Err(WriteError::Format(FormatError::Merkle))),
        "{:?}",
        result.map(|_| ())
    );
    assert!(untouched, "no shard was written");
    // A list on a first commit names nothing that exists: `MissingKey`.
    let (result, _) = attempt(&wrong_count, Base::Empty);
    assert!(
        matches!(result, Err(WriteError::Format(FormatError::MissingKey))),
        "{:?}",
        result.map(|_| ())
    );
}
