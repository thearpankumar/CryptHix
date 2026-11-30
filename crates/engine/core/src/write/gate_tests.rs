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
            let marking = listed && round == 14;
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
        .pack_table()
        .record(&pack)
        .expect("listed")
        .shard_ids
        .clone()
}

#[test]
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
