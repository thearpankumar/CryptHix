//! What one small change costs a commit, per tree, in nodes written and in backend operations
//! (small nodes, so trees of several levels: the counts are those of the depth and the change).

use std::collections::HashSet;

use crypthix_testkit::{Fault, FaultBackend, MemoryBackend, OpKind};
use crypthix_types::backend::ReadMode;
use crypthix_types::id::BlobId;
use crypthix_types::store_key::StoreKey;

use crate::blob::{MetaKind, ObjectClass};
use crate::read::{TreeRoots, VaultReader};
use crate::root::{LastAccepted, OpenedRoot};
use crate::table::{IndirectSource, KeyEntry, LocatedRef, PackRecord};
use crate::test_vault::{TestVault, committed, path, put_owned};
use crate::tree::node::Body;
use crate::tree::{NodeLimits, NodeSource, TreeEntry, TreeReader, TreeRef};
use crate::write::{Base, Change};

const SMALL: NodeLimits = NodeLimits {
    fanout: 6,
    max_bytes: 1 << 21,
    min_items: 3,
    target_shift: 2,
};

/// Every node of a tree, by blob ID.
fn nodes_of<E: TreeEntry, R: TreeRef, S: NodeSource<R>>(
    tree: &mut TreeReader<'_, E, R, S>,
) -> HashSet<BlobId> {
    let root = tree.root().clone();
    let mut out = HashSet::new();
    let mut level = vec![(root.reference.clone(), None::<Vec<u8>>, root.count)];
    for at in (0..=root.level).rev() {
        let mut next = Vec::new();
        for (reference, first, count) in level {
            out.insert(reference.blob().blob_id);
            let node = tree
                .load(&reference, at, first.as_deref(), None, count)
                .expect("loads");
            if let Body::Inner(children) = node.body {
                for child in children {
                    next.push((child.reference, Some(child.first_key), child.count));
                }
            }
        }
        level = next;
    }
    out
}

/// The nodes of the four trees of a root: index, key table, location tree, pack table.
pub(crate) fn all_nodes(
    vault: &TestVault,
    backend: &MemoryBackend,
    root: &OpenedRoot,
) -> [HashSet<BlobId>; 4] {
    let reader = VaultReader::open(
        backend,
        &vault.ring,
        TreeRoots::from(root),
        ReadMode::Uncached,
        None,
    )
    .expect("opens");
    let mut locations = reader.location_tree().expect("opens");
    let index = {
        let mut places = reader.location_tree().expect("opens");
        let source =
            IndirectSource::new(reader.packs(), MetaKind::Index, &mut places, &reader.table);
        let mut tree = TreeReader::<crate::index::IndexEntry, _, _>::new(
            reader.roots.index.into(),
            reader.ring,
            source,
        )
        .expect("opens");
        nodes_of(&mut tree)
    };
    let keys = {
        let mut places = reader.location_tree().expect("opens");
        let source = IndirectSource::new(
            reader.packs(),
            MetaKind::KeyTable,
            &mut places,
            &reader.table,
        );
        let mut tree =
            TreeReader::<KeyEntry, _, _>::new(reader.roots.key_table.clone(), reader.ring, source)
                .expect("opens");
        nodes_of(&mut tree)
    };
    let location = nodes_of(&mut locations);
    let table = {
        let source = crate::table::LocatedSource::new(reader.packs(), MetaKind::PackTable, None);
        let mut tree = TreeReader::<PackRecord, LocatedRef, _>::new(
            reader.roots.pack_table.clone(),
            reader.ring,
            source,
        )
        .expect("opens");
        nodes_of(&mut tree)
    };
    [index, keys, location, table]
}

fn levels(root: &OpenedRoot) -> [usize; 4] {
    let roots = TreeRoots::from(root);
    [
        usize::from(roots.index.level) + 1,
        usize::from(roots.key_table.level) + 1,
        usize::from(roots.location.level) + 1,
        usize::from(roots.pack_table.level) + 1,
    ]
}

/// One new small file in a vault of 60 files: the nodes each tree writes are its path to the root
/// (one node per level) plus the slack of a split, the pack table takes the new records at its
/// right edge, and the new location entries (one for each blob the commit stores) each land in a
/// leaf of their own, so the location tree writes up to one path per entry.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn one_new_file_writes_a_path_in_each_tree_and_one_path_per_location_entry() {
    NodeLimits::writing_with(SMALL, || {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let mut root: Option<OpenedRoot> = None;
        for round in 0..6usize {
            let changes: Vec<Change<'static>> = (round * 10..round * 10 + 10)
                .map(|i| put_owned(&format!("f{i:03}"), ObjectClass::Ordinary, vec![7; 16]))
                .collect();
            let base = root.as_ref().map_or(Base::Empty, Base::After);
            let file = committed(vault.commit_to(&backend, base, changes).expect("commits"));
            root = Some(vault.open_root(&file, &LastAccepted::Nothing));
        }
        let base_root = root.expect("a root");
        let before = all_nodes(&vault, &backend, &base_root);
        let counting = FaultBackend::new(backend.clone(), Fault::None);
        let file = committed(
            vault
                .commit_to(
                    &counting,
                    Base::After(&base_root),
                    vec![put_owned("f999", ObjectClass::Ordinary, vec![9; 16])],
                )
                .expect("commits"),
        );
        let backend = counting.inner().clone();
        let now = vault.open_root(&file, &LastAccepted::Nothing);
        let after = all_nodes(&vault, &backend, &now);
        let written: Vec<usize> = (0..4)
            .map(|n| after[n].difference(&before[n]).count())
            .collect();
        let depth = levels(&now);
        // The index and the key table: one path, and a split or the neighbours a cut meets add a
        // node or two to each level (measured: 3 to 8 nodes for 3 levels).
        assert!(
            written[0] >= depth[0] && written[0] <= 4 * depth[0],
            "index {written:?} {depth:?}"
        );
        assert!(
            written[1] >= depth[1] && written[1] <= 4 * depth[1],
            "key table {written:?} {depth:?}"
        );
        // The pack table: new records at the right edge: its path, a split adds at most a node
        // per level.
        assert!(
            written[3] >= depth[3] && written[3] <= 3 * depth[3],
            "pack table {written:?} {depth:?}"
        );
        // The location tree: the new entries are the blobs stored (data, manifest, nodes of the
        // index and key table: at most 8 for one small file), at random places: at most one
        // path each, and at least one path.
        assert!(
            written[2] >= depth[2] && written[2] <= 10 * depth[2],
            "location tree {written:?} {depth:?}"
        );
        // Backend operations: three shards (data pack, shared meta pack, pack table) and the root.
        let log = counting.log();
        let puts = log.iter().filter(|op| op.kind == OpKind::Put).count();
        let shards = log
            .iter()
            .filter(|op| op.kind == OpKind::Put && matches!(op.key, Some(StoreKey::Shard(_))))
            .count();
        assert_eq!((shards, puts), (3, 4), "puts");
        // Reads (measured: 21 here): the base pack table once and the new one, the nodes on the
        // paths of the lookups, and the packs read back. Each is a whole shard (the backend serves
        // files, not ranges). Measured nodes written here: 3, 3 to 8, 27 to 36 and 2 for trees of 3, 3, 4 and 2
        // levels: the location tree writes about one path for each of its seven or so new entries.
        let reads = counting.reads();
        assert!((10..=40).contains(&reads), "{reads} reads");
    });
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_change_that_changes_nothing_writes_no_shard() {
    NodeLimits::writing_with(SMALL, || {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let changes: Vec<Change<'static>> = (0..30)
            .map(|i| put_owned(&format!("f{i:03}"), ObjectClass::Ordinary, vec![7; 16]))
            .collect();
        let file = committed(
            vault
                .commit_to(&backend, Base::Empty, changes)
                .expect("commits"),
        );
        let root = vault.open_root(&file, &LastAccepted::Nothing);
        let counting = FaultBackend::new(backend.clone(), Fault::None);
        // A removal of a path that was never there.
        let _ = committed(
            vault
                .commit_to(
                    &counting,
                    Base::After(&root),
                    vec![Change::Remove(path("missing"))],
                )
                .expect("commits"),
        );
        let shards = counting
            .log()
            .iter()
            .filter(|op| op.kind == OpKind::Put && matches!(op.key, Some(StoreKey::Shard(_))))
            .count();
        assert_eq!(shards, 0, "no pack is stored");
    });
}

/// The packs that hold the nodes of the pack table, from the located refs of its root and nodes.
fn packs_of_pack_table_nodes(reader: &VaultReader<'_>) -> Vec<crypthix_types::id::PackId> {
    let source = crate::table::LocatedSource::new(reader.packs(), MetaKind::PackTable, None);
    let mut tree = TreeReader::<PackRecord, LocatedRef, _>::new(
        reader.roots.pack_table.clone(),
        reader.ring,
        source,
    )
    .expect("opens");
    let root = tree.root().clone();
    let mut out = vec![root.reference.record.pack_id];
    let mut level = vec![(root.reference.clone(), None::<Vec<u8>>, root.count)];
    for at in (0..=root.level).rev() {
        let mut next = Vec::new();
        for (reference, first, count) in level {
            let node = tree
                .load(&reference, at, first.as_deref(), None, count)
                .expect("loads");
            if let Body::Inner(children) = node.body {
                for child in children {
                    out.push(child.reference.record.pack_id);
                    next.push((child.reference, Some(child.first_key), child.count));
                }
            }
        }
        level = next;
    }
    out
}

/// The pack table lists every pack but the ones that hold its own nodes, after the first commit
/// and after commits that edit it.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn the_nodes_of_the_pack_table_never_lie_in_a_pack_the_table_lists() {
    NodeLimits::writing_with(SMALL, || {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let mut root: Option<OpenedRoot> = None;
        for round in 0..8usize {
            let changes: Vec<Change<'static>> = (round * 6..round * 6 + 6)
                .map(|i| put_owned(&format!("f{i:03}"), ObjectClass::Ordinary, vec![7; 16]))
                .collect();
            let base = root.as_ref().map_or(Base::Empty, Base::After);
            let file = committed(vault.commit_to(&backend, base, changes).expect("commits"));
            let now = vault.open_root(&file, &LastAccepted::Nothing);
            let reader = VaultReader::open(
                &backend,
                &vault.ring,
                TreeRoots::from(&now),
                ReadMode::Uncached,
                None,
            )
            .expect("opens");
            let packs = packs_of_pack_table_nodes(&reader);
            assert_ne!(packs.len(), 0, "a root has a pack");
            for pack in packs {
                assert!(
                    reader.pack_record(&pack).expect("reads").is_none(),
                    "round {round}: a pack-table node lies in a pack the table lists"
                );
            }
            root = Some(now);
        }
    });
}

/// A commit that stores a blob adds its location entry, so the location tree has a new root and
/// the pack that holds the commit's manifests and nodes is written; a commit that stores nothing
/// keeps the root and writes nothing. A kept location root with blobs waiting to be written
/// cannot happen: the blobs waiting are the ones the new entries name.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_commit_that_stores_a_blob_has_a_new_location_root_and_one_that_stores_none_keeps_it() {
    NodeLimits::writing_with(SMALL, || {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let changes: Vec<Change<'static>> = (0..20)
            .map(|i| put_owned(&format!("f{i:03}"), ObjectClass::Ordinary, vec![7; 16]))
            .collect();
        let file = committed(
            vault
                .commit_to(&backend, Base::Empty, changes)
                .expect("commits"),
        );
        let root = vault.open_root(&file, &LastAccepted::Nothing);
        let before = TreeRoots::from(&root);
        for (change, stores) in [
            (Change::MakeDirectory(path("dir")), true),
            (Change::Remove(path("missing")), false),
            (put_owned("f001", ObjectClass::Ordinary, vec![7; 16]), true),
        ] {
            let backend = backend.clone();
            let shards = || {
                backend
                    .files()
                    .keys()
                    .filter(|key| matches!(key, StoreKey::Shard(_)))
                    .count()
            };
            let was = shards();
            let file = committed(
                vault
                    .commit_to(&backend, Base::After(&root), vec![change])
                    .expect("commits"),
            );
            let now = TreeRoots::from(&vault.open_root(&file, &LastAccepted::Nothing));
            assert_eq!(shards() > was, stores);
            assert_eq!(now.location != before.location, stores);
            assert_eq!(now.pack_table != before.pack_table, stores);
        }
    });
}

/// The location tree and the pack table cannot shrink in a commit, so the kept-lower-node root of
/// an edit that shrinks a tree never occurs in them: a commit only adds blobs and packs and
/// removes no entry of either (nothing replaces or deletes a location entry or a pack record),
/// so their counts and levels never fall, whatever the commit removes from the index.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn the_location_tree_and_the_pack_table_never_shrink_in_a_commit() {
    NodeLimits::writing_with(SMALL, || {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let files: Vec<Change<'static>> = (0..60)
            .map(|i| put_owned(&format!("f{i:03}"), ObjectClass::Ordinary, vec![7; 16]))
            .collect();
        let file = committed(
            vault
                .commit_to(&backend, Base::Empty, files)
                .expect("commits"),
        );
        let mut root = vault.open_root(&file, &LastAccepted::Nothing);
        for round in 0..6usize {
            let changes: Vec<Change<'static>> = if round % 2 == 0 {
                (0..60 - round * 8)
                    .filter(|i| i % 2 == 0 || round > 2)
                    .map(|i| Change::Remove(path(&format!("f{i:03}"))))
                    .collect()
            } else {
                vec![put_owned(
                    &format!("g{round}"),
                    ObjectClass::Ordinary,
                    vec![1; 16],
                )]
            };
            let before = TreeRoots::from(&root);
            let file = committed(
                vault
                    .commit_to(&backend, Base::After(&root), changes)
                    .expect("commits"),
            );
            root = vault.open_root(&file, &LastAccepted::Nothing);
            let after = TreeRoots::from(&root);
            assert!(
                after.location.count >= before.location.count,
                "round {round}"
            );
            assert!(
                after.location.level >= before.location.level,
                "round {round}"
            );
            assert!(
                after.pack_table.count >= before.pack_table.count,
                "round {round}"
            );
            assert!(
                after.pack_table.level >= before.pack_table.level,
                "round {round}"
            );
        }
    });
}

/// A vault of `files` files in commits of 100, with small nodes so that the trees have levels.
fn vault_of(files: usize) -> (TestVault, MemoryBackend, OpenedRoot) {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let mut root: Option<OpenedRoot> = None;
    let mut next = 0;
    while next < files {
        let end = (next + 100).min(files);
        let changes: Vec<Change<'static>> = (next..end)
            .map(|i| {
                put_owned(
                    &format!("d{}/f{i:05}", i % 9),
                    ObjectClass::Ordinary,
                    vec![7; 16],
                )
            })
            .collect();
        let base = root.as_ref().map_or(Base::Empty, Base::After);
        let file = committed(vault.commit_to(&backend, base, changes).expect("commits"));
        root = Some(vault.open_root(&file, &LastAccepted::Nothing));
        next = end;
    }
    (vault, backend, root.expect("a root"))
}

/// The opens of a path lookup are one for each node on the index path and, for each, one for
/// each node on the location path, and each of those nodes names a pack whose record is read
/// from the pack table's tree when the reader does not hold it: at most `index levels ×
/// (1 + location levels) × (1 + pack table levels)`, so they follow the depths of the trees and
/// never the size of the vault; every open costs one backend read
/// without a pack cache, and a warm cache of verified nodes opens and reads nothing.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn the_opens_and_reads_of_a_lookup_follow_the_depths_of_the_trees() {
    use crate::tree::{NodeCache, node_opens};
    NodeLimits::writing_with(SMALL, || {
        let mut shown = Vec::new();
        for files in [30usize, 300, 1_500] {
            let (vault, backend, root) = vault_of(files);
            let counting = FaultBackend::new(backend, Fault::None);
            let reader = VaultReader::open(
                &counting,
                &vault.ring,
                TreeRoots::from(&root),
                ReadMode::Uncached,
                None,
            )
            .expect("opens");
            let depth = levels(&root);
            let name = format!("d{}/f{:05}", (files / 2) % 9, files / 2);
            let (opens, reads) = (node_opens(), counting.reads());
            assert!(reader.entry(name.as_bytes()).expect("reads").is_some());
            let (opens, reads) = (node_opens() - opens, counting.reads() - reads);
            assert!(
                opens >= depth[0] as u64,
                "{files}: {opens} opens, depths {depth:?}"
            );
            assert!(
                opens <= (depth[0] * (1 + depth[2]) * (1 + depth[3])) as u64,
                "{files}: {opens} opens, depths {depth:?}"
            );
            assert_eq!(
                reads, opens,
                "{files}: one read for each open without a cache"
            );
            shown.push((files, depth, opens, reads));
            // A warm cache of verified nodes opens and reads nothing.
            let nodes = NodeCache::default();
            let warm = VaultReader::open(
                &counting,
                &vault.ring,
                TreeRoots::from(&root),
                ReadMode::Cached,
                None,
            )
            .expect("opens")
            .with_node_cache(&nodes);
            warm.entry(name.as_bytes()).expect("fills");
            let (opens, reads) = (node_opens(), counting.reads());
            warm.entry(name.as_bytes()).expect("hits");
            assert_eq!(
                (node_opens() - opens, counting.reads() - reads),
                (0, 0),
                "{files}"
            );
        }
        // The opens grew with the depths: the largest vault is deeper, and not by more than the
        // product of its depths.
        assert!(shown[2].2 > shown[0].2, "{shown:?}");
    });
}

/// A small commit (one new directory, one small file, one removal) opens a number of nodes that
/// follows the depths of the four trees and the location lookups under each, and reads from the
/// backend, apart from the pack table's own packs, a number that follows the same: not the
/// number of files in the vault. The pack table is read whole by a reader, so the reads of the
/// packs that hold its nodes (the shards the table does not list, since it cannot list its own)
/// are counted apart and bounded by the number of packs. Node opens stand in for the AEAD opens
/// of the trees: each node is one open of its seal, and the pack opens are one for each pack
/// read, which the reads count.
#[test]
fn the_opens_and_reads_of_a_small_commit_follow_the_depths_not_the_vault() {
    use crypthix_testkit::OpKind;
    use crypthix_types::store_key::StoreKey;

    use crate::tree::node_opens;
    let mut shown = Vec::new();
    NodeLimits::writing_with(SMALL, || {
        for files in [30usize, 300, 1_500] {
            let (vault, backend, root) = vault_of(files);
            let depth = levels(&root);
            for (name, change) in [
                ("mkdir", Change::MakeDirectory(path("zz-new"))),
                (
                    "put",
                    put_owned("zz/new", ObjectClass::Ordinary, vec![5; 16]),
                ),
                (
                    "remove",
                    Change::Remove(path(&format!("d{}/f{:05}", (files / 3) % 9, files / 3))),
                ),
            ] {
                let counting =
                    FaultBackend::new(MemoryBackend::from_files(backend.files()), Fault::None);
                let opens = node_opens();
                let file = committed(
                    vault
                        .commit_to(&counting, Base::After(&root), vec![change])
                        .expect("commits"),
                );
                let opens = node_opens() - opens;
                let new_root = vault.open_root(&file, &LastAccepted::Root(root.accepted()));
                let reader = VaultReader::open(
                    &counting,
                    &vault.ring,
                    TreeRoots::from(&new_root),
                    ReadMode::Uncached,
                    None,
                )
                .expect("opens");
                let listed: std::collections::HashSet<_> = reader
                    .pack_records()
                    .flat_map(|record| record.expect("reads").shard_ids)
                    .collect();
                let (mut table, mut rest) = (0u64, 0u64);
                for op in counting.log() {
                    if let (OpKind::Get, Some(StoreKey::Shard(id))) = (op.kind, op.key) {
                        if listed.contains(&id) {
                            rest += 1;
                        } else {
                            table += 1;
                        }
                    }
                }
                shown.push((files, name, depth, opens, rest, table));
                let packs = reader.pack_table().len() as u64;
                // The table's own packs are read twice at most by a commit (the base root's
                // table when it is opened, the new one by the final check).
                assert!(
                    table <= 4 * packs,
                    "{files} {name}: {table} reads of the table's packs, {packs} packs"
                );
                // Everything else: a few lookups of each tree (the edit, the final check, the
                // base lookups of the check), each a path of nodes, each node a location lookup.
                let product = (depth[0] + depth[1] + depth[2] + depth[3]) * (1 + depth[2]);
                assert!(
                    opens <= (7 * product) as u64,
                    "{files} {name}: {opens} opens, depths {depth:?}"
                );
                assert!(
                    3 * rest <= product as u64,
                    "{files} {name}: {rest} reads, depths {depth:?}"
                );
            }
        }
    });
    {
        use std::io::Write;
        for (files, name, depth, opens, rest, table) in &shown {
            writeln!(
                std::io::stderr(),
                "{files} files, {name}: depths {depth:?}, {opens} node opens, {rest} backend reads, {table} of the pack table's packs"
            )
            .expect("stderr");
        }
    }
    // From 30 to 1,500 files the depths grow, and the opens of a mkdir grow by no more than the
    // growth of the product of the depths.
    let (small, large) = (&shown[0], &shown[shown.len() - 3]);
    let product = |depth: &[usize; 4]| depth.iter().sum::<usize>() * (1 + depth[2]);
    assert!(
        large.3 * (product(&small.2) as u64) <= small.3 * 3 * (product(&large.2) as u64),
        "{shown:?}"
    );
}

/// The cache of verified nodes of a commit (its lookups and its final check, each with a cache
/// that starts empty) cuts the node opens of a commit: each new file is read whole by the final
/// check through the trees, and without the cache every read opens the same nodes again.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn the_node_caches_of_a_commit_cut_its_node_opens() {
    use crate::tree::{DEFAULT_NODE_CACHE_BYTES, node_opens};
    let opens = |bytes: usize| {
        NodeLimits::writing_with(SMALL, || {
            let mut vault = TestVault::new();
            vault.limits.node_cache_bytes = bytes;
            let backend = MemoryBackend::new();
            let changes: Vec<Change<'static>> = (0..120usize)
                .map(|i| {
                    put_owned(
                        &format!("d{}/f{i:04}", i % 5),
                        ObjectClass::Ordinary,
                        vec![7; 16],
                    )
                })
                .collect();
            let before = node_opens();
            committed(
                vault
                    .commit_to(&backend, Base::Empty, changes)
                    .expect("commits"),
            );
            node_opens() - before
        })
    };
    let (with, without) = (opens(DEFAULT_NODE_CACHE_BYTES), opens(0));
    assert!(
        with * 2 <= without,
        "{with} node opens with the caches, {without} without"
    );
}
