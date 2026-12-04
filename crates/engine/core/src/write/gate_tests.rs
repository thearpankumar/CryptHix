//! The reuse gate of each tree, one tree at a time and in both of its cases (FS-91): a commit
//! that carries the base root's list over keeps no node of a listed pack, and a commit that
//! changes the list keeps nothing and reuses no chunk. Each test works through whole commits and
//! asserts per tree, so a gate that is bypassed for one tree alone, a gate that always answers
//! no or one that asks for the wrong kind of node fails it.

use std::collections::HashSet;

use crypthix_testkit::MemoryBackend;
use crypthix_types::id::{BlobId, ShardId};
use crypthix_types::store_key::StoreKey;

use crate::blob::ObjectClass;
use crate::error::WriteError;
use crate::read::{TreeRoots, VaultReader};
use crate::root::{LastAccepted, OpenedRoot};
use crate::table::CandidateEntry;
use crate::test_vault::{TestVault, committed, noise, path, put_owned};
use crate::tree::NodeLimits;
use crate::write::cost_tests::all_nodes;
use crate::write::{Base, Change};

const SMALL: NodeLimits = NodeLimits {
    fanout: 6,
    max_bytes: 1 << 21,
    min_items: 3,
    target_shift: 2,
};

const TREES: [&str; 4] = ["index", "key table", "location tree", "pack table"];

fn marks(n: u8) -> Vec<CandidateEntry> {
    (0..n)
        .map(|i| CandidateEntry {
            shard_id: ShardId::try_from_bytes([i + 1; 32]).expect("non-zero"),
            marked_at_seq: 2,
            marked_at_time: 1_700_000_000,
        })
        .collect()
}

struct World {
    vault: TestVault,
    backend: MemoryBackend,
    root: OpenedRoot,
}

/// Fifteen commits of a few small files each (so every tree has several nodes in several
/// packs) and a file of 3 MiB; `listed` makes the last one a marking commit whose list names
/// shards that no pack holds.
fn world(listed: bool) -> World {
    world_marked_at(listed.then_some(14))
}

/// As [`world`], with the marking commit at `round`: the commits after it carry the list over
/// and edit the trees, so their nodes lie in several packs.
fn world_marked_at(marked: Option<u8>) -> World {
    NodeLimits::writing_with(SMALL, || {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let mut root: Option<OpenedRoot> = None;
        for round in 0..15u8 {
            let mut changes: Vec<Change<'static>> = (0..4u8)
                .map(|n| {
                    put_owned(
                        &format!("d{}/f{round:02}{n}", n % 3),
                        ObjectClass::Ordinary,
                        vec![round * 4 + n; 90],
                    )
                })
                .collect();
            if round == 0 {
                changes.push(put_owned(
                    "big",
                    ObjectClass::Ordinary,
                    noise(3 * 1024 * 1024, 4),
                ));
            }
            let marking = marked == Some(round);
            let (base, last) = root
                .as_ref()
                .map_or((Base::Empty, LastAccepted::Nothing), |r| {
                    (Base::After(r), LastAccepted::Root(r.accepted()))
                });
            let file = committed(if marking {
                vault
                    .commit_marked(&backend, base, changes, &marks(3))
                    .expect("commits")
            } else {
                vault.commit_to(&backend, base, changes).expect("commits")
            });
            root = Some(vault.open_root(&file, &last));
        }
        World {
            vault,
            backend,
            root: root.expect("a root"),
        }
    })
}

fn every_shard(backend: &MemoryBackend) -> Vec<ShardId> {
    backend
        .files()
        .keys()
        .filter_map(|key| match key {
            StoreKey::Shard(id) => Some(*id),
            _ => None,
        })
        .collect()
}

fn nodes(world: &World, root: &OpenedRoot, store: &MemoryBackend) -> [HashSet<BlobId>; 4] {
    all_nodes(&world.vault, store, root)
}

/// How many nodes of each old tree the new root keeps.
fn kept(world: &World, new: &(OpenedRoot, MemoryBackend)) -> [usize; 4] {
    let old = nodes(world, &world.root, &world.backend);
    let now = nodes(world, &new.0, &new.1);
    std::array::from_fn(|tree| now[tree].intersection(&old[tree]).count())
}

fn on_copy(
    world: &World,
    run: impl FnOnce(&MemoryBackend) -> Result<crate::write::CommitOutcome, WriteError>,
) -> Result<(OpenedRoot, MemoryBackend), WriteError> {
    NodeLimits::writing_with(SMALL, || {
        let scratch = MemoryBackend::from_files(world.backend.files());
        let file = committed(run(&scratch)?);
        let root = world
            .vault
            .open_root(&file, &LastAccepted::Root(world.root.accepted()));
        Ok((root, scratch))
    })
}

fn one_more_file(world: &World) -> Result<(OpenedRoot, MemoryBackend), WriteError> {
    on_copy(world, |scratch| {
        world.vault.commit_to(
            scratch,
            Base::After(&world.root),
            vec![put_owned("zz/new", ObjectClass::Ordinary, b"new".to_vec())],
        )
    })
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_carried_list_that_names_every_pack_keeps_no_node_of_any_tree() {
    let world = world(true);
    // Control: with the list as it is (it names no pack), each tree keeps nodes, so the
    // assertions below are not about trees too small to keep anything.
    let plain = one_more_file(&world).expect("commits");
    let control = kept(&world, &plain);
    for (tree, name) in TREES.iter().enumerate() {
        assert!(
            control[tree] > 0,
            "{name} keeps nodes when nothing is listed"
        );
    }
    let listed = crate::tree::fault::with_extra_candidates(every_shard(&world.backend), || {
        one_more_file(&world)
    })
    .expect("commits: a node in a listed pack is stored again");
    let after = kept(&world, &listed);
    for (tree, name) in TREES.iter().enumerate() {
        assert_eq!(after[tree], 0, "the {name} keeps a node of a listed pack");
    }
    // Everything still reads and verifies.
    let reader = VaultReader::open(
        &listed.1,
        &world.vault.ring,
        TreeRoots::from(&listed.0),
        crypthix_types::backend::ReadMode::Uncached,
        None,
    )
    .expect("opens");
    reader.verify_trees().expect("the trees read");
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_commit_that_marks_keeps_nothing_with_no_list_before_and_with_the_same_list_carried() {
    for listed in [false, true] {
        let world = world(listed);
        // The new list is the old list again when there is one.
        let same = if listed { marks(3) } else { marks(2) };
        let changed = |scratch: &MemoryBackend| {
            let mut content = noise(3 * 1024 * 1024, 4);
            content[7] ^= 1;
            world.vault.commit_marked(
                scratch,
                Base::After(&world.root),
                vec![put_owned("big", ObjectClass::Ordinary, content)],
                &same,
            )
        };
        let marked = on_copy(&world, changed).expect("commits");
        let after = kept(&world, &marked);
        for (tree, name) in TREES.iter().enumerate() {
            assert_eq!(after[tree], 0, "listed={listed}: the {name} keeps a node");
        }
        // No chunk of the earlier version is reused: the whole file is stored again.
        let seq = world
            .vault
            .pack_records(&world.backend, &world.root)
            .iter()
            .map(|record| record.pack_seq)
            .max()
            .expect("packs");
        let added: u64 = world
            .vault
            .pack_records(&marked.1, &marked.0)
            .iter()
            .filter(|record| {
                record.pack_kind == crate::pack::PackKind::Data && record.pack_seq > seq
            })
            .map(|record| 1u64 << record.size_class)
            .sum();
        assert!(
            added >= 3 * 1024 * 1024,
            "listed={listed}: {added} bytes of data"
        );
    }
    // Control: a commit that does not mark reuses the chunks and keeps nodes.
    let world = world(true);
    let plain = on_copy(&world, |scratch| {
        let mut content = noise(3 * 1024 * 1024, 4);
        content[7] ^= 1;
        world.vault.commit_to(
            scratch,
            Base::After(&world.root),
            vec![put_owned("big", ObjectClass::Ordinary, content)],
        )
    })
    .expect("commits");
    assert!(kept(&world, &plain).iter().all(|n| *n > 0));
}

/// The pack that holds the manifest of `name`: its shards.
fn manifest_shards(world: &World, name: &str) -> Vec<ShardId> {
    let reader = VaultReader::open(
        &world.backend,
        &world.vault.ring,
        TreeRoots::from(&world.root),
        crypthix_types::backend::ReadMode::Uncached,
        None,
    )
    .expect("opens");
    let Some(entry) = reader.entry(name.as_bytes()).expect("reads") else {
        panic!("{name} is there");
    };
    let crate::index::EntryKind::File(file) = entry.kind() else {
        panic!("a file");
    };
    let key = crate::pack::LocKey::meta(0x02, &file.manifest_ref.blob_id).expect("a key");
    let pack = reader
        .location_tree()
        .expect("the tree")
        .pack_of(&key)
        .expect("located");
    reader
        .pack_record(&pack)
        .expect("reads")
        .expect("listed")
        .shard_ids
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn renaming_a_directory_checks_the_manifest_of_every_file_it_moves() {
    let world = world(true);
    let files: Vec<String> = (0..15u8).map(|round| format!("d0/f{round:02}0")).collect();
    let rename = |extra: Vec<ShardId>| {
        crate::tree::fault::with_extra_candidates(extra, || {
            on_copy(&world, |scratch| {
                world.vault.commit_to(
                    scratch,
                    Base::After(&world.root),
                    vec![Change::Rename {
                        from: path("d0"),
                        to: path("moved"),
                    }],
                )
            })
        })
    };
    // Each file's manifest lies in the pack of the commit that made it: list one at a time.
    for name in &files {
        let result = rename(manifest_shards(&world, name));
        assert!(
            matches!(result, Err(WriteError::Candidate)),
            "{name}: {:?}",
            result.map(|_| ())
        );
    }
    // A list that names no manifest pack of the directory lets the rename through.
    assert!(rename(vec![]).is_ok());
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn the_pack_table_of_a_commit_that_marks_is_the_old_records_and_the_new_ones_written_whole() {
    // With the gate closed the table is rebuilt from the old records and the new ones (the
    // branch that did this on its own is gone: the closed gate's `Reuse::Nothing` is the same
    // rebuild), so its content is exactly the base table followed by the commit's packs.
    let world = world(true);
    let marked = on_copy(&world, |scratch| {
        world.vault.commit_marked(
            scratch,
            Base::After(&world.root),
            vec![put_owned("m/one", ObjectClass::Ordinary, vec![1; 50])],
            &marks(1),
        )
    })
    .expect("commits");
    let old = world.vault.pack_records(&world.backend, &world.root);
    let new = world.vault.pack_records(&marked.1, &marked.0);
    assert_eq!(new[..old.len()], old[..], "the old records, unchanged");
    assert!(new.len() > old.len());
    assert!(
        new[old.len()..]
            .iter()
            .all(|r| r.pack_seq > old[old.len() - 1].pack_seq)
    );
    assert_eq!(
        kept(&world, &marked)[3],
        0,
        "every node of the table is written again"
    );
}

/// The packs of the nodes of the index of `root`: (level, blob ID, the first key, the shards of
/// the pack, the blob IDs of its children).
struct Shape {
    level: u8,
    id: BlobId,
    shards: Vec<ShardId>,
    children: Vec<BlobId>,
}

fn index_shape(world: &World) -> Vec<Shape> {
    use crate::table::IndirectSource;
    use crate::tree::TreeReader;
    use crate::tree::node::Body;
    let reader = VaultReader::open(
        &world.backend,
        &world.vault.ring,
        TreeRoots::from(&world.root),
        crypthix_types::backend::ReadMode::Uncached,
        None,
    )
    .expect("opens");
    let mut places = reader.location_tree().expect("opens");
    let source = IndirectSource::new(
        reader.packs(),
        crate::blob::MetaKind::Index,
        &mut places,
        reader.pack_table(),
    );
    let mut tree = TreeReader::<crate::index::IndexEntry, _, _>::new(
        reader.roots.index.into(),
        reader.ring,
        source,
    )
    .expect("opens");
    let root = tree.root().clone();
    let mut found = Vec::new();
    let mut level = vec![(root.reference, None::<Vec<u8>>, root.count)];
    for at in (0..=root.level).rev() {
        let mut next = Vec::new();
        for (reference, first, count) in level {
            let node = tree
                .load(&reference, at, first.as_deref(), None, count)
                .expect("loads");
            let mut children = Vec::new();
            if let Body::Inner(inner) = node.body {
                for child in inner {
                    children.push(child.reference.blob_id);
                    next.push((child.reference, Some(child.first_key), child.count));
                }
            }
            found.push((at, reference.blob_id, children));
        }
        level = next;
    }
    found
        .into_iter()
        .map(|(level, id, children)| {
            let key = crate::pack::LocKey::meta(0x03, &id).expect("a key");
            let pack = reader
                .location_tree()
                .expect("opens")
                .pack_of(&key)
                .expect("located");
            Shape {
                level,
                id,
                shards: reader
                    .pack_record(&pack)
                    .expect("reads")
                    .expect("listed")
                    .shard_ids,
                children,
            }
        })
        .collect()
}

/// Where the commit's check ends (FS-91, FS-88): a node it keeps is checked, the nodes below it
/// are not. The top of a subtree lies in a safe pack and a node below it in a listed one: the
/// commit keeps the subtree and the new root still references the listed pack. This is the
/// documented limit; only a sweep that proves each candidate unreferenced, with the commits kept
/// out, makes it safe. If this test starts to fail because the commit now reaches the lower
/// node, FS-91, the threat model and the backlog text must change with it.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn the_commit_checks_a_kept_node_but_not_the_nodes_below_it() {
    let world = world_marked_at(Some(3));
    let shape = index_shape(&world);
    let top = shape.iter().map(|node| node.level).max().expect("nodes");
    assert!(
        top >= 2,
        "the index has {top} levels: too small for the test"
    );
    let root = shape.iter().find(|node| node.level == top).expect("a root");
    let by_id = |id: &BlobId| shape.iter().find(|node| node.id == *id).expect("a node");
    // A node K of level 1 that is not the last of its level (the added file goes to the end)
    // and not in the root's pack, with a child C in a pack that is neither K's nor the root's.
    let last = shape
        .iter()
        .rfind(|node| node.level == 1)
        .expect("a level")
        .id;
    let (k, c) = shape
        .iter()
        .filter(|node| node.level == 1 && node.id != last && node.shards != root.shards)
        .find_map(|k| {
            k.children
                .iter()
                .map(by_id)
                .find(|c| c.shards != k.shards && c.shards != root.shards)
                .map(|c| (k, c))
        })
        .expect("a node whose child lies in another pack");
    let commit = |listed: &[ShardId]| {
        crate::tree::fault::with_extra_candidates(listed.to_vec(), || one_more_file(&world))
            .expect("commits")
    };
    // The child's pack is listed: the commit keeps K (its own pack is safe) and never looks at C.
    let new = commit(&c.shards);
    let now = nodes(&world, &new.0, &new.1);
    assert!(now[0].contains(&k.id), "K is kept");
    assert!(
        now[0].contains(&c.id),
        "C, below K and in a listed pack, is still referenced by the new root"
    );
    // The same for a tree the commit does not change: its old root is kept (it is checked, and
    // lies in a safe pack) and the node below it is not looked at.
    let unchanged = crate::tree::fault::with_extra_candidates(c.shards.clone(), || {
        on_copy(&world, |scratch| {
            world.vault.commit_to(
                scratch,
                Base::After(&world.root),
                vec![Change::Remove(path("not/there"))],
            )
        })
    })
    .expect("commits");
    assert_eq!(
        unchanged.0.index(),
        world.root.index(),
        "the index is unchanged"
    );
    assert!(nodes(&world, &unchanged.0, &unchanged.1)[0].contains(&c.id));
    // K's own pack is listed: K is a link the commit checks, so it is stored again, and so is C.
    let new = commit(&k.shards);
    let now = nodes(&world, &new.0, &new.1);
    assert!(
        !now[0].contains(&k.id),
        "K is not kept when its pack is listed"
    );
    assert!(!now[0].contains(&c.id), "nor is the node below it");
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_marking_commit_never_writes_a_list_longer_than_the_reader_accepts() {
    use crypthix_types::format_error::FormatError;
    let limits = crate::write::WriterLimits {
        candidate_entries: 5,
        ..crate::write::WriterLimits::DEFAULT
    };
    let vault = TestVault::new().with_limits(limits);
    let backend = MemoryBackend::new();
    let refused = vault.commit_marked(
        &backend,
        Base::Empty,
        vec![put_owned("a", ObjectClass::Ordinary, b"x".to_vec())],
        &marks(6),
    );
    assert!(
        matches!(refused, Err(WriteError::Format(FormatError::Limit))),
        "{:?}",
        refused.map(|_| ())
    );
    assert!(backend.files().is_empty(), "nothing was stored");
    // Exactly the limit is written, and the next commit carries it over and reads it.
    let first = committed(
        vault
            .commit_marked(
                &backend,
                Base::Empty,
                vec![put_owned("a", ObjectClass::Ordinary, b"x".to_vec())],
                &marks(5),
            )
            .expect("the limit itself is accepted"),
    );
    let root = vault.open_root(&first, &LastAccepted::Nothing);
    let next = vault.commit_to(
        &backend,
        Base::After(&root),
        vec![put_owned("b", ObjectClass::Ordinary, b"y".to_vec())],
    );
    assert!(next.is_ok(), "{:?}", next.map(|_| ()));
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_vault_whose_root_lists_more_than_the_limit_recovers_by_a_marking_commit() {
    use crypthix_types::format_error::FormatError;
    // A root that lists 8 candidates (a faulty or hostile device signed it), read by a writer
    // that accepts 5: every ordinary commit is refused with `Limit` and stays refused.
    let mut vault = TestVault::new();
    let backend = MemoryBackend::new();
    let file = |name: &str| vec![put_owned(name, ObjectClass::Ordinary, b"x".to_vec())];
    let first = committed(
        vault
            .commit_marked(&backend, Base::Empty, file("a"), &marks(8))
            .expect("commits"),
    );
    let root = vault.open_root(&first, &LastAccepted::Nothing);
    vault.limits.candidate_entries = 5;
    let refused = vault.commit_to(&backend, Base::After(&root), file("b"));
    assert!(
        matches!(refused, Err(WriteError::Format(FormatError::Limit))),
        "{:?}",
        refused.map(|_| ())
    );
    // The way out checks nothing less: a marking commit never reads the old list, writes a list
    // within the limit (or none, which drops the old list: its shards stay stored and are marked
    // again by a later mark) and rewrites every tree whole.
    for replacement in [marks(2), Vec::new()] {
        let scratch = MemoryBackend::from_files(backend.files());
        let next = committed(
            vault
                .commit_marked(&scratch, Base::After(&root), file("b"), &replacement)
                .expect("a marking commit gets out"),
        );
        let next = vault.open_root(&next, &LastAccepted::Root(root.accepted()));
        assert_eq!(
            next.gc_candidates().map_or(0, |tree| tree.count),
            replacement.len() as u64
        );
        let after = vault.commit_to(&scratch, Base::After(&next), file("c"));
        assert!(after.is_ok(), "ordinary commits work again");
    }
}

/// A list of no entries is no list (FS-91): a first commit that names one has nothing to read it
/// from and is not refused, and the commits after it reuse as if the root named none.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_candidate_tree_of_no_entries_is_no_list() {
    use crate::table::BlobRef;
    use crate::tree::TreeRoot;
    use crypthix_crypto::hash::Hash32;
    let empty = TreeRoot::new(
        BlobRef {
            blob_id: BlobId::try_from_bytes([5; 32]).expect("non-zero"),
            blob_hash: Hash32::try_from_bytes([6; 32]).expect("non-zero"),
            epoch: crypthix_types::id::Epoch::try_new(1).ok(),
        },
        0,
        0,
    );
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let file = |name: &str| vec![put_owned(name, ObjectClass::Ordinary, b"x".to_vec())];
    let first = vault.commit_with(&backend, Base::Empty, file("a"), |extras| {
        extras.gc_candidates = Some(empty.clone());
    });
    let first = committed(first.expect("a list of no entries is not read and not refused"));
    let root = vault.open_root(&first, &LastAccepted::Nothing);
    assert_eq!(root.gc_candidates().map(|tree| tree.count), Some(0));
    // The next commit carries it and keeps the nodes it can, as with no list: two meta packs
    // and the data pack, the same as a commit on a root that names none.
    let plain = MemoryBackend::new();
    let plain_first = committed(
        vault
            .commit_to(&plain, Base::Empty, file("a"))
            .expect("commits"),
    );
    let plain_root = vault.open_root(&plain_first, &LastAccepted::Nothing);
    let shards = |backend: &MemoryBackend| {
        backend
            .files()
            .keys()
            .filter(|key| matches!(key, StoreKey::Shard(_)))
            .count()
    };
    let (before, plain_before) = (shards(&backend), shards(&plain));
    let _carried = vault
        .commit_to(&backend, Base::After(&root), file("b"))
        .expect("commits");
    let _plain = vault
        .commit_to(&plain, Base::After(&plain_root), file("b"))
        .expect("commits");
    assert_eq!(shards(&backend) - before, shards(&plain) - plain_before);
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_commit_maps_one_chunker_window_for_all_its_objects() {
    // A window of 2 MiB per object cost half a millisecond of the 2.4 a small file took: one
    // window serves every object of a commit, wiped after each (the part that held input).
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let before = crate::chunk::windows_mapped();
    let files: Vec<Change<'static>> = (0..40u8)
        .map(|n| put_owned(&format!("f{n:02}"), ObjectClass::Ordinary, vec![n; 64]))
        .collect();
    let _outcome = vault
        .commit_to(&backend, Base::Empty, files)
        .expect("commits");
    let mapped = crate::chunk::windows_mapped() - before;
    assert!(mapped <= 2, "{mapped} windows for 40 objects");
}
