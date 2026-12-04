//! A long random history whose list of garbage-collection candidates changes (FS-91): after
//! every commit no node the commit keeps, no chunk of a file it changes and no manifest of a file
//! it changes lies in a pack with a candidate shard, every tree verifies and every file reads.

use std::collections::{BTreeMap, HashSet};

use crypthix_testkit::MemoryBackend;
use crypthix_types::backend::ReadMode;
use crypthix_types::id::{BlobId, ShardId};
use crypthix_types::store_key::StoreKey;

use crate::blob::{MetaKind, ObjectClass};
use crate::error::WriteError;
use crate::index::EntryKind;
use crate::read::{CandidateSet, TreeRoots, VaultReader};
use crate::root::{LastAccepted, OpenedRoot};
use crate::table::{
    CandidateEntry, IndirectSource, KeyEntry, LocatedRef, LocatedSource, PackRecord,
};
use crate::test_vault::{TestVault, committed, noise, path, put_owned};
use crate::tree::node::Body;
use crate::tree::{NodeLimits, NodeSource, TreeEntry, TreeReader, TreeRef};
use crate::write::reuse::record_has_candidate;
use crate::write::{Absent, Base, Change};

const SMALL: NodeLimits = NodeLimits {
    fanout: 6,
    max_bytes: 1 << 21,
    min_items: 3,
    target_shift: 2,
};

struct Lcg(u64);

impl Lcg {
    fn next(&mut self, below: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from((self.0 >> 33) % below as u64).expect("small")
    }
}

/// The links from a new node to a node of `old` (and the root, if it is an old node): the nodes a
/// commit keeps.
fn kept_links<E: TreeEntry, R: TreeRef, S: NodeSource<R>>(
    tree: &mut TreeReader<'_, E, R, S>,
    old: &HashSet<BlobId>,
) -> Vec<R> {
    let root = tree.root().clone();
    if old.contains(&root.reference.blob().blob_id) {
        return vec![root.reference];
    }
    let mut kept = Vec::new();
    let mut level = vec![(root.reference.clone(), None::<Vec<u8>>, root.count)];
    for at in (0..=root.level).rev() {
        let mut next = Vec::new();
        for (reference, first, count) in level {
            let node = tree
                .load(&reference, at, first.as_deref(), None, count)
                .expect("loads");
            if let Body::Inner(children) = node.body {
                for child in children {
                    if old.contains(&child.reference.blob().blob_id) {
                        kept.push(child.reference);
                    } else {
                        next.push((child.reference, Some(child.first_key), child.count));
                    }
                }
            }
        }
        level = next;
    }
    kept
}

fn open<'a>(
    vault: &'a TestVault,
    backend: &'a MemoryBackend,
    root: &OpenedRoot,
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

/// Every node the commit that made `new` kept from `old`, found by walking the new trees through
/// the new nodes only: no such node may lie in a pack with a candidate shard.
fn assert_no_kept_node_is_a_candidate(
    vault: &TestVault,
    backend: &MemoryBackend,
    old: &OpenedRoot,
    new: &OpenedRoot,
    set: &CandidateSet,
    what: &str,
) {
    let before = super::cost_tests::all_nodes(vault, backend, old);
    let reader = open(vault, backend, new);
    let mut kept_blobs: [Vec<crate::table::BlobRef>; 2] = [Vec::new(), Vec::new()];
    let mut records: Vec<PackRecord> = Vec::new();
    {
        let mut places = reader.location_tree().expect("opens");
        let source =
            IndirectSource::new(reader.packs(), MetaKind::Index, &mut places, &reader.table);
        let mut tree = TreeReader::<crate::index::IndexEntry, _, _>::new(
            reader.roots.index.into(),
            reader.ring,
            source,
        )
        .expect("opens");
        kept_blobs[0] = kept_links(&mut tree, &before[0])
            .iter()
            .map(|r| *r.blob())
            .collect();
    }
    {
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
        kept_blobs[1] = kept_links(&mut tree, &before[1])
            .iter()
            .map(|r| *r.blob())
            .collect();
    }
    {
        let mut tree = reader.location_tree().expect("opens");
        records.extend(
            kept_links(&mut tree, &before[2])
                .into_iter()
                .map(|r: LocatedRef| r.record),
        );
    }
    {
        let source = LocatedSource::new(reader.packs(), MetaKind::PackTable, None);
        let mut tree = TreeReader::<PackRecord, LocatedRef, _>::new(
            reader.roots.pack_table.clone(),
            reader.ring,
            source,
        )
        .expect("opens");
        records.extend(
            kept_links(&mut tree, &before[3])
                .into_iter()
                .map(|r| r.record),
        );
    }
    for (blobs, kind) in kept_blobs.iter().zip([MetaKind::Index, MetaKind::KeyTable]) {
        for blob in blobs {
            assert!(
                !reader
                    .node_pack_has_candidate(set, kind, blob)
                    .expect("checks"),
                "{what}: a kept {kind:?} node lies in a candidate pack"
            );
        }
    }
    for record in &records {
        assert!(
            !record_has_candidate(set, record),
            "{what}: a kept location or pack-table node lies in a candidate pack"
        );
    }
}

fn shard_of(reader: &VaultReader<'_>, key: &crate::pack::LocKey) -> ShardId {
    let pack = reader
        .location_tree()
        .expect("opens")
        .pack_of(key)
        .expect("located");
    reader
        .pack_record(&pack)
        .expect("reads")
        .expect("listed")
        .shard_ids[0]
}

/// The packs of what a commit that changed (`data`: put or modified) or only moved (`moved`) these
/// files wrote or kept: the manifest of both, the chunks of the first.
fn assert_changed_files_avoid_candidates(
    vault: &TestVault,
    backend: &MemoryBackend,
    root: &OpenedRoot,
    set: &CandidateSet,
    (data, moved): (&[String], &[String]),
    what: &str,
) {
    let reader = open(vault, backend, root);
    for (name, with_chunks) in data
        .iter()
        .map(|n| (n, true))
        .chain(moved.iter().map(|n| (n, false)))
    {
        let entry = vault.entry_of(backend, root, name).expect("there");
        let EntryKind::File(file) = entry.kind() else {
            panic!("a file");
        };
        let manifest_key =
            crate::pack::LocKey::meta(0x02, &file.manifest_ref.blob_id).expect("a key");
        assert!(
            !reader
                .blob_pack_has_candidate(set, &manifest_key, Absent::Error)
                .expect("checks"),
            "{what}: the manifest of {name} lies in a candidate pack"
        );
        if with_chunks {
            for chunk in &vault.manifest_of(backend, root, name).chunks {
                let key = crate::pack::LocKey::data(&file.object_id, &chunk.blob_id);
                assert!(
                    !reader
                        .blob_pack_has_candidate(set, &key, Absent::Error)
                        .expect("checks"),
                    "{what}: a chunk of {name} lies in a candidate pack"
                );
            }
        }
    }
}

/// Every tree verifies and every file reads as the model says.
fn assert_vault_is_whole(
    vault: &TestVault,
    backend: &MemoryBackend,
    root: &OpenedRoot,
    model: &BTreeMap<String, Vec<u8>>,
    what: &str,
) {
    open(vault, backend, root)
        .verify_trees()
        .unwrap_or_else(|error| panic!("{what}: {error:?}"));
    let listed: Vec<String> = vault
        .paths(backend, root)
        .into_iter()
        .filter(|p| model.contains_key(p))
        .collect();
    assert_eq!(listed.len(), model.len(), "{what}: the files listed");
    for (name, content) in model {
        let read = vault
            .read_file(backend, root, name, ReadMode::Uncached, None)
            .unwrap_or_else(|error| panic!("{what}: {name}: {error:?}"));
        assert!(read == *content, "{what}: {name} reads as written");
    }
}

fn roots_stored(backend: &MemoryBackend) -> usize {
    backend
        .files()
        .keys()
        .filter(|key| matches!(key, StoreKey::Root(_)))
        .count()
}

struct Tally {
    commits: usize,
    marks: usize,
    data_in_candidate_packs: usize,
}

#[allow(clippy::too_many_lines, reason = "one history, step by step")]
fn history(seed: u64, steps: usize) -> Tally {
    history_with_cache(seed, steps, crate::tree::DEFAULT_NODE_CACHE_BYTES)
}

#[allow(clippy::too_many_lines, reason = "one history, step by step")]
fn history_with_cache(seed: u64, steps: usize, cache: usize) -> Tally {
    let mut vault = TestVault::new();
    vault.limits.node_cache_bytes = cache;
    let backend = MemoryBackend::new();
    let mut rng = Lcg(seed * 7 + 1);
    let mut model: BTreeMap<String, Vec<u8>> = (0..30)
        .map(|n| {
            (
                format!("d{}/f{n:02}", n % 5),
                vec![u8::try_from(n).expect("small"); 64],
            )
        })
        .collect();
    model.insert("big".to_owned(), noise(900 * 1024, seed + 1));
    let first: Vec<Change<'static>> = model
        .iter()
        .map(|(name, content)| put_owned(name, ObjectClass::Ordinary, content.clone()))
        .collect();
    let mut root = vault.open_root(
        &committed(
            vault
                .commit_to(&backend, Base::Empty, first)
                .expect("commits"),
        ),
        &LastAccepted::Nothing,
    );
    let mut listed: Vec<ShardId> = Vec::new();
    let mut tally = Tally {
        commits: 0,
        marks: 0,
        data_in_candidate_packs: 0,
    };
    for step in 0..steps {
        // 0 and 1 mark, 2 drops the list, the rest carry it over.
        let action = rng.next(8);
        let what = format!("seed {seed} step {step} action {action}");
        let carrying = action > 2;
        let mut next = model.clone();
        let mut touched: HashSet<String> = HashSet::new();
        let (mut changes, mut data, mut moved): (Vec<Change<'static>>, Vec<String>, Vec<String>) =
            (Vec::new(), Vec::new(), Vec::new());
        for k in 0..=rng.next(3) {
            let existing: Vec<String> = next
                .keys()
                .filter(|n| *n != "big" && !touched.contains(*n))
                .cloned()
                .collect();
            match rng.next(4) {
                0 => {
                    let name = format!("d{}/n{step}-{k}", rng.next(5));
                    let content = vec![u8::try_from(step).expect("small"); 40 + k];
                    changes.push(put_owned(&name, ObjectClass::Ordinary, content.clone()));
                    next.insert(name.clone(), content);
                    touched.insert(name.clone());
                    data.push(name);
                }
                1 if !touched.contains("big") => {
                    let mut content = next["big"].clone();
                    let at = rng.next(content.len() - 40_000);
                    content[at..at + 40_000].copy_from_slice(&noise(40_000, step as u64 + 9));
                    changes.push(put_owned("big", ObjectClass::Ordinary, content.clone()));
                    next.insert("big".to_owned(), content);
                    touched.insert("big".to_owned());
                    data.push("big".to_owned());
                }
                2 if !existing.is_empty() => {
                    let name = existing[rng.next(existing.len())].clone();
                    changes.push(Change::Remove(path(&name)));
                    next.remove(&name);
                    touched.insert(name);
                }
                3 if carrying && !existing.is_empty() => {
                    let from = existing[rng.next(existing.len())].clone();
                    let to = format!("r{step}/m{k}");
                    changes.push(Change::Rename {
                        from: path(&from),
                        to: path(&to),
                    });
                    let content = next.remove(&from).expect("there");
                    next.insert(to.clone(), content);
                    touched.insert(from);
                    touched.insert(to.clone());
                    moved.push(to);
                }
                _ => {}
            }
        }
        // Does a file this commit rewrites have a chunk in a pack the list names?
        let reader = open(&vault, &backend, &root);
        let base_set = {
            let mut set = CandidateSet::default();
            for shard in &listed {
                set.insert_for_test(*shard);
            }
            set
        };
        let before = roots_stored(&backend);
        let outcome = match action {
            0 | 1 => {
                // Mark a few shards of the packs the base root holds (live ones included: a list
                // a device signed need not be honest), the pack of the first chunk of `big` and of
                // a manifest, and a shard of nothing.
                let records: Vec<PackRecord> = reader
                    .pack_records()
                    .map(|record| record.expect("reads"))
                    .collect();
                let mut shards: Vec<ShardId> = (0..=rng.next(4))
                    .map(|_| records[rng.next(records.len())].shard_ids[0])
                    .collect();
                let big = vault.manifest_of(&backend, &root, "big");
                let entry = vault.entry_of(&backend, &root, "big").expect("there");
                let EntryKind::File(file) = entry.kind() else {
                    panic!("a file");
                };
                if rng.next(2) == 0 {
                    let key = crate::pack::LocKey::data(&file.object_id, &big.chunks[0].blob_id);
                    shards.push(shard_of(&reader, &key));
                }
                shards.push(
                    ShardId::try_from_bytes([u8::try_from(step + 1).expect("small"); 32])
                        .expect("non-zero"),
                );
                shards.sort_by_key(|shard| *shard.as_bytes());
                shards.dedup();
                tally.marks += 1;
                listed.clone_from(&shards);
                let entries: Vec<CandidateEntry> = shards
                    .into_iter()
                    .map(|shard_id| CandidateEntry {
                        shard_id,
                        marked_at_seq: 2 + step as u64,
                        marked_at_time: 1_700_000_000,
                    })
                    .collect();
                vault.commit_marked(&backend, Base::After(&root), changes, &entries)
            }
            2 => {
                listed.clear();
                vault.commit_with(&backend, Base::After(&root), changes, |extras| {
                    extras.gc_candidates = None;
                })
            }
            _ => vault.commit_to(&backend, Base::After(&root), changes),
        };
        // A chunk of `big` that the base shares with the list: the rule must store it again.
        if carrying && data.iter().any(|n| n == "big") {
            let entry = vault.entry_of(&backend, &root, "big").expect("there");
            let EntryKind::File(file) = entry.kind() else {
                panic!("a file");
            };
            let in_list = vault
                .manifest_of(&backend, &root, "big")
                .chunks
                .iter()
                .any(|chunk| {
                    let key = crate::pack::LocKey::data(&file.object_id, &chunk.blob_id);
                    reader
                        .blob_pack_has_candidate(&base_set, &key, Absent::Error)
                        .expect("checks")
                });
            tally.data_in_candidate_packs += usize::from(in_list);
        }
        drop(reader);
        match outcome {
            Ok(crate::write::CommitOutcome::Committed(file)) => {
                let new = vault.open_root(file.bytes(), &LastAccepted::Root(root.accepted()));
                let set = {
                    let reader = open(&vault, &backend, &new);
                    reader
                        .candidates(new.gc_candidates(), 1 << 20)
                        .expect("the list reads")
                };
                assert_eq!(set.len(), listed.len(), "{what}: the list is the one named");
                assert_no_kept_node_is_a_candidate(&vault, &backend, &root, &new, &set, &what);
                assert_changed_files_avoid_candidates(
                    &vault,
                    &backend,
                    &new,
                    &set,
                    (&data, &moved),
                    &what,
                );
                model = next;
                assert_vault_is_whole(&vault, &backend, &new, &model, &what);
                root = new;
                tally.commits += 1;
            }
            Err(WriteError::Candidate) => {
                assert!(carrying, "{what}: only a carried list refuses a rename");
                assert_eq!(roots_stored(&backend), before, "{what}: a root was put");
            }
            other => panic!("{what}: {:?}", other.map(|_| ())),
        }
    }
    tally
}

/// The same histories with a cache of verified nodes that is off, holds about one node or a few:
/// the exact reuse rule decides from what the commit read, whatever the cache could keep.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn histories_with_changing_candidates_hold_with_a_cache_of_any_size() {
    std::thread::scope(|scope| {
        let handles: Vec<_> = [0usize, 14_000, 60_000]
            .into_iter()
            .zip(10u64..)
            .map(|(cache, seed)| {
                scope.spawn(move || {
                    NodeLimits::writing_with(SMALL, || history_with_cache(seed, 10, cache))
                })
            })
            .collect();
        for handle in handles {
            handle.join().expect("a history passes");
        }
    });
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_long_random_history_with_changing_candidates_never_leaves_a_needed_pack_a_candidate() {
    // One thread a seed (the node limits of a test are thread-local: each sets its own).
    let tallies: Vec<Tally> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..3)
            .map(|seed| scope.spawn(move || NodeLimits::writing_with(SMALL, || history(seed, 18))))
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("a history passes"))
            .collect()
    });
    let commits: usize = tallies.iter().map(|t| t.commits).sum();
    let marks: usize = tallies.iter().map(|t| t.marks).sum();
    let in_candidate_packs: usize = tallies.iter().map(|t| t.data_in_candidate_packs).sum();
    // The history exercised what it is for: lists that changed and a chunk of an earlier version
    // in a candidate pack that the commit stored again.
    assert!(commits >= 40, "{commits} commits");
    assert!(marks >= 6, "{marks} marking commits");
    assert!(
        in_candidate_packs >= 1,
        "no commit met a chunk in a candidate pack"
    );
}
