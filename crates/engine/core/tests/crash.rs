//! Crash tests of the commit (M-44, T-90): a commit crashed after every backend operation. A
//! restart finds the old root, complete and readable, or the new one, and nothing in between,
//! and the commit can be run again.

mod vault;

use std::collections::BTreeMap;
use std::sync::Mutex;

use crypthix_core::blob::ObjectClass;
use crypthix_core::error::WriteError;
use crypthix_core::read::{TreeRoots, VaultReader};
use crypthix_core::root::{LastAccepted, OpenedRoot};
use crypthix_core::write::{Base, Change, CommitOutcome};
use crypthix_testkit::{MemoryBackend, Op, OpKind, for_each_crash_point_reads_vary};
use crypthix_types::backend::{Backend, BackendError, ReadMode};
use crypthix_types::format_error::FormatError;
use crypthix_types::store_key::StoreKey;
use vault::{TestVault, committed, noise, put_owned};

type Files = BTreeMap<String, Vec<u8>>;

/// One kind of commit to crash: the state before it (committed once, or nothing), the changes,
/// and the files the vault holds before and after.
struct Scenario {
    before: Files,
    after: Files,
    changes: fn() -> Vec<Change<'static>>,
    first: Option<fn() -> Vec<Change<'static>>>,
    /// A commit on top of the first one, before the one that is crashed: the crashed commit
    /// then edits trees that an earlier edit wrote, and keeps nodes of both.
    later: Option<fn() -> Vec<Change<'static>>>,
    /// Whether the changes can be applied again on top of their own result: a rename cannot
    /// (its source is gone), and the commit is then refused with `Path`.
    repeatable: bool,
}

fn content(seed: u64, len: usize) -> Vec<u8> {
    noise(len, seed)
}

fn changes_of(files: &[(&str, ObjectClass, Vec<u8>)]) -> Vec<Change<'static>> {
    files
        .iter()
        .map(|(name, class, bytes)| put_owned(name, *class, bytes.clone()))
        .collect()
}

fn run(
    commit: &dyn Fn(&dyn Backend) -> Result<CommitOutcome, WriteError>,
    backend: &dyn Backend,
) -> Result<(), BackendError> {
    match commit(backend) {
        Ok(_) => Ok(()),
        Err(WriteError::Backend(error)) => Err(error),
        Err(_) => Err(BackendError::InvalidResponse),
    }
}

fn check_state(
    vault: &TestVault,
    survivor: &MemoryBackend,
    expected: &Files,
) -> Result<(), String> {
    let root = vault.current(survivor).ok_or("no root")?;
    let reader = VaultReader::open(
        survivor,
        &vault.ring,
        TreeRoots::from(&root),
        ReadMode::Uncached,
        None,
    )
    .map_err(|e| format!("the root's trees do not open: {e:?}"))?;
    reader
        .verify_trees()
        .map_err(|e| format!("a tree does not read: {e:?}"))?;
    let files: Vec<String> = reader
        .below(b"")
        .map_err(|e| format!("the index does not read: {e:?}"))?
        .iter()
        .filter(|entry| matches!(entry.kind(), crypthix_core::index::EntryKind::File(_)))
        .map(|entry| String::from_utf8_lossy(entry.path().as_bytes()).into_owned())
        .collect();
    let mut wanted: Vec<String> = expected.keys().cloned().collect();
    wanted.sort();
    if files != wanted {
        return Err(format!("the files are {files:?}, not {wanted:?}"));
    }
    for (name, bytes) in expected {
        let read = vault
            .read_file(survivor, &root, name, ReadMode::Uncached, None)
            .map_err(|e| format!("{name} does not read: {e:?}"))?;
        if &read != bytes {
            return Err(format!("{name} differs"));
        }
    }
    Ok(())
}

fn crash_every_step(scenario: &Scenario) -> u64 {
    let vault = TestVault::new();
    // The state before: one commit on an empty store, or nothing.
    let base_backend = MemoryBackend::new();
    let base_root: Option<OpenedRoot> = scenario.first.map(|first| {
        let file = committed(
            vault
                .commit_to(&base_backend, Base::Empty, first())
                .expect("the first commit"),
        );
        let first_root = vault.open_root(&file, &LastAccepted::Nothing);
        match scenario.later {
            Some(later) => {
                let file = committed(
                    vault
                        .commit_to(&base_backend, Base::After(&first_root), later())
                        .expect("the later commit"),
                );
                vault.open_root(&file, &LastAccepted::Nothing)
            }
            None => first_root,
        }
    });
    let setup = || MemoryBackend::from_files(base_backend.files());
    let workload = |backend: &dyn Backend| {
        let base = base_root.as_ref().map_or(Base::Empty, Base::After);
        run(&|b| vault.commit_to(b, base, (scenario.changes)()), backend)
    };
    let total = for_each_crash_point_reads_vary(setup, workload, |point, survivor| {
        let state = if vault.current(survivor).is_some_and(|root| {
            base_root
                .as_ref()
                .is_none_or(|base| root.accepted().root_seq() != base.accepted().root_seq())
        }) {
            &scenario.after
        } else {
            &scenario.before
        };
        if state.is_empty() && vault.current(survivor).is_none() {
            // The first commit crashed before its root: an empty store, no root.
            if survivor
                .files()
                .keys()
                .any(|k| matches!(k, crypthix_types::store_key::StoreKey::Root(_)))
            {
                return Err("a root file without a readable root".to_owned());
            }
        } else {
            check_state(&vault, survivor, state).map_err(|m| format!("at {point:?}: {m}"))?;
        }
        // The commit can be run again, on top of whatever root is current.
        let current = vault.current(survivor);
        let base = current.as_ref().map_or(Base::Empty, Base::After);
        let ran_before = std::ptr::eq(state, &raw const scenario.after);
        match vault.commit_to(survivor, base, (scenario.changes)()) {
            Ok(CommitOutcome::Committed(_)) => Ok(()),
            // The result of a rename cannot be renamed again: its source is gone.
            Err(WriteError::Format(FormatError::Path)) if !scenario.repeatable && ran_before => {
                Ok(())
            }
            other => Err(format!("running the commit again: {other:?}")),
        }
    })
    .expect("every crash point is safe");
    assert!(total > 5, "{total} operations");
    total
}

#[test]
fn the_first_commit_crashed_at_every_step_leaves_nothing_or_all() {
    let files = [
        ("a/small.txt", ObjectClass::Ordinary, content(1, 1000)),
        ("a/big.bin", ObjectClass::Ordinary, content(2, 300_000)),
        ("secret", ObjectClass::Secret, content(3, 200_000)),
    ];
    let after: Files = files
        .iter()
        .map(|(n, _, b)| ((*n).to_owned(), b.clone()))
        .collect();
    let scenario = Scenario {
        before: Files::new(),
        after,
        changes: || {
            changes_of(&[
                ("a/small.txt", ObjectClass::Ordinary, content(1, 1000)),
                ("a/big.bin", ObjectClass::Ordinary, content(2, 300_000)),
                ("secret", ObjectClass::Secret, content(3, 200_000)),
            ])
        },
        first: None,
        later: None,
        repeatable: true,
    };
    crash_every_step(&scenario);
}

fn first_files() -> Vec<Change<'static>> {
    changes_of(&[
        ("keep.txt", ObjectClass::Ordinary, content(10, 50_000)),
        ("big.bin", ObjectClass::Ordinary, content(11, 400_000)),
    ])
}

fn before_files() -> Files {
    Files::from([
        ("keep.txt".to_owned(), content(10, 50_000)),
        ("big.bin".to_owned(), content(11, 400_000)),
    ])
}

#[test]
fn a_commit_that_changes_a_vault_crashed_at_every_step() {
    let mut after = before_files();
    after.insert("new/file.txt".to_owned(), content(12, 70_000));
    after.insert("keep.txt".to_owned(), content(13, 20_000));
    let scenario = Scenario {
        before: before_files(),
        after,
        changes: || {
            changes_of(&[
                ("new/file.txt", ObjectClass::Ordinary, content(12, 70_000)),
                ("keep.txt", ObjectClass::Ordinary, content(13, 20_000)),
            ])
        },
        first: Some(first_files),
        later: None,
        repeatable: true,
    };
    crash_every_step(&scenario);
}

/// A crash right after each put of a pack (a data pack, the shared meta pack of manifests and
/// nodes, the pack table's own) leaves the old root current and the vault readable: the root
/// is put after every pack, so no pack that is stored is named before the last one is. The
/// commit makes at least three pack puts (one of data and two of meta), and each is a crash
/// point that this test checks by name.
#[test]
fn a_crash_after_each_pack_put_of_a_commit_leaves_the_old_root_whole() {
    let vault = TestVault::new();
    let base_backend = MemoryBackend::new();
    let file = committed(
        vault
            .commit_to(&base_backend, Base::Empty, first_files())
            .expect("the first commit"),
    );
    let base = vault.open_root(&file, &LastAccepted::Nothing);
    let changes = || {
        changes_of(&[
            ("new/file.txt", ObjectClass::Ordinary, content(12, 70_000)),
            ("keep.txt", ObjectClass::Ordinary, content(13, 20_000)),
        ])
    };
    let after_a_pack = Mutex::new(0usize);
    let total = for_each_crash_point_reads_vary(
        || MemoryBackend::from_files(base_backend.files()),
        |backend: &dyn Backend| {
            run(
                &|b| vault.commit_to(b, Base::After(&base), changes()),
                backend,
            )
        },
        |point, survivor| {
            if let Some(Op {
                kind: OpKind::Put,
                key: Some(StoreKey::Shard(_)),
                ..
            }) = point.last
            {
                *after_a_pack.lock().expect("lock") += 1;
                let current = vault.current(survivor).expect("a root");
                if current.accepted().root_seq() != base.accepted().root_seq() {
                    return Err(format!("a root before the last pack at {point:?}"));
                }
                check_state(&vault, survivor, &before_files())
                    .map_err(|m| format!("{point:?}: {m}"))?;
            }
            Ok(())
        },
    )
    .expect("every crash point is safe");
    assert!(total > 5);
    assert!(
        *after_a_pack.lock().expect("lock") >= 3,
        "a data pack and two meta packs"
    );
}

#[test]
fn a_commit_that_reuses_chunks_crashed_at_every_step() {
    let mut changed = content(11, 400_000);
    changed[200_000] ^= 0xff;
    let mut after = before_files();
    after.insert("big.bin".to_owned(), changed);
    let scenario = Scenario {
        before: before_files(),
        after,
        changes: || {
            let mut changed = content(11, 400_000);
            changed[200_000] ^= 0xff;
            changes_of(&[("big.bin", ObjectClass::Ordinary, changed)])
        },
        first: Some(first_files),
        later: None,
        repeatable: true,
    };
    crash_every_step(&scenario);
}

#[test]
fn a_removal_crashed_at_every_step() {
    let mut after = before_files();
    after.remove("keep.txt");
    let scenario = Scenario {
        before: before_files(),
        after,
        changes: || vec![Change::Remove(vault::path("keep.txt"))],
        first: Some(first_files),
        later: None,
        repeatable: true,
    };
    crash_every_step(&scenario);
}

fn many_names() -> Vec<String> {
    (0..300).map(|n| format!("d{:02}/f{n:04}", n % 7)).collect()
}

fn many_files() -> Vec<Change<'static>> {
    many_names()
        .iter()
        .map(|name| put_owned(name, ObjectClass::Ordinary, name.as_bytes().to_vec()))
        .collect()
}

/// Part 7d1: the nodes of every tree of this vault (several of the index, key table and
/// location tree) sit in one meta pack with the manifests, with short references between them,
/// so a crash after the pack's put but before the root must leave the old root whole.
#[test]
fn a_commit_whose_pack_holds_many_nodes_of_one_tree_crashed_at_every_step() {
    let before: Files = many_names()
        .into_iter()
        .map(|name| (name.clone(), name.into_bytes()))
        .collect();
    let mut after = before.clone();
    after.insert("d03/new".to_owned(), b"new".to_vec());
    after.remove("d00/f0000");
    let scenario = Scenario {
        before,
        after,
        changes: || {
            vec![
                put_owned("d03/new", ObjectClass::Ordinary, b"new".to_vec()),
                Change::Remove(vault::path("d00/f0000")),
            ]
        },
        first: Some(many_files),
        later: None,
        repeatable: true,
    };
    crash_every_step(&scenario);
}

/// Names for the crashes of a folder change: a folder of 260 files, which spans several leaves
/// of the index, and files before and after it in key order.
fn folder_names() -> Vec<String> {
    let mut names: Vec<String> = (0..260).map(|n| format!("big/f{n:04}")).collect();
    names.extend((0..40).map(|n| format!("a{n:02}")));
    names.extend((0..40).map(|n| format!("z{n:02}")));
    names
}

fn folder_files() -> Vec<Change<'static>> {
    folder_names()
        .iter()
        .map(|name| put_owned(name, ObjectClass::Ordinary, name.as_bytes().to_vec()))
        .collect()
}

fn folder_before() -> Files {
    folder_names()
        .into_iter()
        .map(|name| (name.clone(), name.into_bytes()))
        .collect()
}

/// A removal of a folder streams the base through the overlay while it edits and again in the
/// final check, so the reads it makes differ from those of a commit of single paths: a crash
/// after every operation leaves the old root whole or the new one, and the commit runs again.
#[test]
fn a_removal_of_a_folder_crashed_at_every_step() {
    let mut after = folder_before();
    after.retain(|name, _| !name.starts_with("big/"));
    let scenario = Scenario {
        before: folder_before(),
        after,
        changes: || vec![Change::RemoveTree(vault::path("big"))],
        first: Some(folder_files),
        later: None,
        repeatable: true,
    };
    crash_every_step(&scenario);
}

#[test]
fn a_rename_of_a_folder_crashed_at_every_step() {
    let mut after = Files::new();
    for (name, bytes) in folder_before() {
        match name.strip_prefix("big/") {
            Some(rest) => after.insert(format!("moved/{rest}"), bytes),
            None => after.insert(name, bytes),
        };
    }
    let scenario = Scenario {
        before: folder_before(),
        after,
        changes: || {
            vec![Change::Rename {
                from: vault::path("big"),
                to: vault::path("moved"),
            }]
        },
        first: Some(folder_files),
        later: None,
        repeatable: false,
    };
    crash_every_step(&scenario);
}

/// A third commit: the second added a file and removed one, the third edits those trees again,
/// keeping nodes the second wrote and nodes of the first, and reuses chunks of a file the second
/// changed. A crash after any operation leaves the second root whole.
#[test]
fn a_later_commit_that_edits_and_keeps_nodes_crashed_at_every_step() {
    fn later() -> Vec<Change<'static>> {
        vec![
            put_owned("d03/new", ObjectClass::Ordinary, content(40, 300_000)),
            Change::Remove(vault::path("d00/f0000")),
        ]
    }
    let mut before: Files = many_names()
        .into_iter()
        .map(|name| (name.clone(), name.into_bytes()))
        .collect();
    before.insert("d03/new".to_owned(), content(40, 300_000));
    before.remove("d00/f0000");
    let mut changed = content(40, 300_000);
    changed[150_000] ^= 0xff;
    let mut after = before.clone();
    after.insert("d03/new".to_owned(), changed);
    after.insert("d05/added".to_owned(), b"added".to_vec());
    after.remove("d01/f0001");
    let scenario = Scenario {
        before,
        after,
        changes: || {
            let mut changed = content(40, 300_000);
            changed[150_000] ^= 0xff;
            vec![
                put_owned("d03/new", ObjectClass::Ordinary, changed),
                put_owned("d05/added", ObjectClass::Ordinary, b"added".to_vec()),
                Change::Remove(vault::path("d01/f0001")),
            ]
        },
        first: Some(many_files),
        later: Some(later),
        repeatable: true,
    };
    crash_every_step(&scenario);
}

/// A commit on a root that names garbage-collection candidates, which it reads (the candidate
/// tree, through the location tree and the pack table) and whose gate then stores again every
/// node in a candidate pack: crashed after every operation, the old root (with its list) stays
/// whole and the commit can be run again.
#[cfg(feature = "vectors")]
#[test]
fn a_commit_that_reads_candidates_crashed_at_every_step() {
    use crypthix_core::table::CandidateEntry;
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let names: Vec<String> = (0..120).map(|n| format!("d{:02}/f{n:04}", n % 7)).collect();
    let first = committed(
        vault
            .commit_to(
                &backend,
                Base::Empty,
                names
                    .iter()
                    .map(|name| put_owned(name, ObjectClass::Ordinary, name.as_bytes().to_vec()))
                    .collect(),
            )
            .expect("commits"),
    );
    let root1 = vault.open_root(&first, &LastAccepted::Nothing);
    // Every pack of the first commit is a candidate, and so are shards of nothing.
    let mut entries: Vec<CandidateEntry> = (1..=20u8)
        .map(|n| CandidateEntry {
            shard_id: crypthix_types::id::ShardId::try_from_bytes([n; 32]).expect("non-zero"),
            marked_at_seq: 2,
            marked_at_time: 1_700_000_000,
        })
        .collect();
    entries.extend(
        vault
            .pack_records(&backend, &root1)
            .iter()
            .map(|record| CandidateEntry {
                shard_id: record.shard_ids[0],
                marked_at_seq: 2,
                marked_at_time: 1_700_000_000,
            }),
    );
    let marked = committed(
        vault
            .commit_marked(&backend, Base::After(&root1), vec![], &entries)
            .expect("commits"),
    );
    let root2 = vault.open_root(&marked, &LastAccepted::Nothing);
    let before: Files = names
        .iter()
        .map(|name| (name.clone(), name.clone().into_bytes()))
        .collect();
    let changes = || {
        vec![
            put_owned("d03/new", ObjectClass::Ordinary, content(50, 20_000)),
            Change::Remove(vault::path("d00/f0000")),
        ]
    };
    let mut after = before.clone();
    after.insert("d03/new".to_owned(), content(50, 20_000));
    after.remove("d00/f0000");
    let setup = || MemoryBackend::from_files(backend.files());
    let workload =
        |b: &dyn Backend| run(&|b| vault.commit_to(b, Base::After(&root2), changes()), b);
    let total = for_each_crash_point_reads_vary(setup, workload, |point, survivor| {
        let state = if vault
            .current(survivor)
            .is_some_and(|root| root.accepted().root_seq() != root2.accepted().root_seq())
        {
            &after
        } else {
            &before
        };
        check_state(&vault, survivor, state).map_err(|m| format!("at {point:?}: {m}"))?;
        // The commit can be run again on whatever root is current, which names the list.
        let current = vault.current(survivor).expect("a root");
        match vault.commit_to(survivor, Base::After(&current), changes()) {
            Ok(CommitOutcome::Committed(_)) => Ok(()),
            other => Err(format!("running the commit again: {other:?}")),
        }
    })
    .expect("every crash point is safe");
    assert!(total > 5, "{total} operations");
}
