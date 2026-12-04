//! A commit makes each `(object_id, object_version)` at most once, whatever paths lead to it,
//! and a committed entry is told from one the commit made by the whole entry (FS-96 rule 7,
//! FS-68). The second put is refused before anything is sealed, so nothing is written.

use crypthix_testkit::MemoryBackend;

use crate::blob::ObjectClass;
use crate::error::WriteError;
use crate::index::{EntryKind, FileEntry, IndexEntry};
use crate::root::{LastAccepted, OpenedRoot};
use crate::test_vault::{TestVault, committed, noise, path, put_owned, shard_count};
use crate::write::candidate_tests::entries;
use crate::write::edit_hooks::prime_with;
use crate::write::{Base, Change};

/// A vault whose base root holds `p`, a file of several chunks.
fn world(len: usize) -> (TestVault, MemoryBackend, OpenedRoot, Vec<u8>) {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let first = noise(len, 1);
    let root = vault.open_root(
        &committed(
            vault
                .commit_to(
                    &backend,
                    Base::Empty,
                    vec![put_owned("p", ObjectClass::Ordinary, first.clone())],
                )
                .expect("commits"),
        ),
        &LastAccepted::Nothing,
    );
    (vault, backend, root, first)
}

fn file_of(vault: &TestVault, backend: &MemoryBackend, root: &OpenedRoot, name: &str) -> FileEntry {
    match vault.entry_of(backend, root, name).expect("there").kind() {
        EntryKind::File(file) => *file,
        _ => panic!("a file"),
    }
}

fn refused(
    vault: &TestVault,
    backend: &MemoryBackend,
    base: &OpenedRoot,
    changes: Vec<Change<'static>>,
    marked: bool,
) -> Result<(), WriteError> {
    refused_with(vault, backend, base, changes, marked, 0)
}

/// `refused` where the puts before the refused one may have filled `packs` data packs, which a
/// commit stores as they fill (named by no root).
fn refused_with(
    vault: &TestVault,
    backend: &MemoryBackend,
    base: &OpenedRoot,
    changes: Vec<Change<'static>>,
    marked: bool,
    packs: usize,
) -> Result<(), WriteError> {
    let before = shard_count(backend);
    let outcome = if marked {
        vault.commit_marked(backend, Base::After(base), changes, &entries(0..2))
    } else {
        vault.commit_to(backend, Base::After(base), changes)
    };
    match outcome {
        Err(error) => {
            assert_eq!(shard_count(backend), before + packs, "only full packs");
            Err(error)
        }
        Ok(_) => Ok(()),
    }
}

fn contents(first: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let mut partly = first.to_vec();
    let at = partly.len() * 3 / 4;
    partly[at..].fill(9);
    vec![
        ("identical", first.to_vec()),
        ("partly equal", partly),
        ("other", noise(first.len(), 2)),
    ]
}

/// A second put of a path whose committed file the first put continued is refused, whatever the
/// second content shares with the first, with reuse on or off (a list that names a shard closes
/// the gate), in one data pack and across packs.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_second_put_of_a_committed_path_is_refused_before_anything_is_sealed() {
    for len in [300_000, 5 * 1024 * 1024] {
        let (vault, backend, root, first) = world(len);
        for (what, second) in contents(&first) {
            for marked in [false, true] {
                let changes = vec![
                    put_owned("p", ObjectClass::Ordinary, noise(len, 3)),
                    put_owned("p", ObjectClass::Ordinary, second.clone()),
                ];
                assert_eq!(
                    refused_with(&vault, &backend, &root, changes, marked, len / (4 << 20)),
                    Err(WriteError::AlreadyMade),
                    "{what}, {len} bytes, marked {marked}"
                );
            }
        }
    }
}

/// The same for a new path, and through a rename: the entry the commit made is recognised
/// wherever it lies.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_path_the_commit_made_is_not_put_again_also_after_a_rename() {
    let (vault, backend, root, _) = world(150_000);
    let new = |name: &str, seed| put_owned(name, ObjectClass::Ordinary, noise(100_000, seed));
    let twice = vec![new("n", 4), new("n", 5)];
    assert_eq!(
        refused(&vault, &backend, &root, twice, false),
        Err(WriteError::AlreadyMade)
    );
    let moved = vec![
        new("n", 4),
        Change::Rename {
            from: path("n"),
            to: path("m"),
        },
        new("m", 5),
    ];
    assert_eq!(
        refused(&vault, &backend, &root, moved, false),
        Err(WriteError::AlreadyMade)
    );
    let moved_base = vec![
        new("p", 4),
        Change::Rename {
            from: path("p"),
            to: path("m"),
        },
        new("m", 5),
    ];
    assert_eq!(
        refused(&vault, &backend, &root, moved_base, false),
        Err(WriteError::AlreadyMade)
    );
    // A removal in between makes a new object: nothing of it is continued or made twice.
    let removed = vec![new("n", 4), Change::Remove(path("n")), new("n", 5)];
    let file = committed(
        vault
            .commit_to(&backend, Base::After(&root), removed)
            .expect("an explicit replacement commits"),
    );
    let after = vault.open_root(&file, &LastAccepted::Root(root.accepted()));
    let read = vault
        .read_file(
            &backend,
            &after,
            "n",
            crypthix_types::backend::ReadMode::Uncached,
            None,
        )
        .expect("reads");
    assert_eq!(read, noise(100_000, 5));
}

/// Two paths of one version (an index a hostile device signed): the second put that would make
/// that version again is refused, also when the first was removed in between and also when the
/// version is reached through the other path first.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn two_paths_of_one_version_are_not_made_twice_whatever_the_order() {
    let (vault, backend, root, _) = world(200_000);
    let e1 = file_of(&vault, &backend, &root, "p");
    for changes in [
        vec![("p", false), ("q", false)],
        vec![("q", false), ("p", false)],
        vec![("p", false), ("p", true), ("q", false)],
        vec![("q", false), ("q", true), ("p", false)],
    ] {
        let list: Vec<Change<'static>> = changes
            .iter()
            .enumerate()
            .map(|(n, (name, remove))| {
                if *remove {
                    Change::Remove(path(name))
                } else {
                    put_owned(name, ObjectClass::Ordinary, noise(120_000, 10 + n as u64))
                }
            })
            .collect();
        // The remove of a path the commit just made leaves it empty; the put through the other
        // path then continues the same committed version.
        prime_with(vec![IndexEntry::file(path("q"), e1)]);
        assert_eq!(
            refused(&vault, &backend, &root, list, false),
            Err(WriteError::AlreadyMade),
            "{changes:?}"
        );
    }
}

/// A committed entry is told from one this commit made by the whole entry: `p` at version 1 and
/// `q` at version 2 of one object, put in turn, each continue their own committed manifest (the
/// second is not taken for the version the first made), so `q`'s manifest is checked.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_committed_entry_is_told_from_one_made_here_by_the_whole_entry() {
    let (vault, backend, root1, _) = world(200_000);
    let e1 = file_of(&vault, &backend, &root1, "p");
    let root2 = vault.open_root(
        &committed(
            vault
                .commit_to(
                    &backend,
                    Base::After(&root1),
                    vec![put_owned("p", ObjectClass::Ordinary, noise(200_000, 2))],
                )
                .expect("commits"),
        ),
        &LastAccepted::Root(root1.accepted()),
    );
    let e2 = file_of(&vault, &backend, &root2, "p");
    assert_eq!((e1.object_id, e2.object_version), (e2.object_id, 2));
    let puts = || {
        vec![
            put_owned("p", ObjectClass::Ordinary, noise(120_000, 7)),
            put_owned("q", ObjectClass::Ordinary, noise(120_000, 8)),
        ]
    };
    // q's committed manifest is damaged (its hash is not the one stored): the commit fails.
    let mut damaged = e2;
    damaged.manifest_ref.blob_hash = crate::test_vault::hash(77);
    prime_with(vec![
        IndexEntry::file(path("p"), e1),
        IndexEntry::file(path("q"), damaged),
    ]);
    assert!(refused(&vault, &backend, &root2, puts(), false).is_err());
    // q's manifest is valid: both commit, q one version above its own committed one.
    prime_with(vec![
        IndexEntry::file(path("p"), e1),
        IndexEntry::file(path("q"), e2),
    ]);
    let file = committed(
        vault
            .commit_to(&backend, Base::After(&root2), puts())
            .expect("commits"),
    );
    let after = vault.open_root(&file, &LastAccepted::Root(root2.accepted()));
    let (p, q) = (
        vault.manifest_of(&backend, &after, "p"),
        vault.manifest_of(&backend, &after, "q"),
    );
    assert_eq!((p.object_version, q.object_version), (2, 3));
    assert_eq!(p.prev_manifest_hash, Some(e1.manifest_ref.blob_hash));
    assert_eq!(q.prev_manifest_hash, Some(e2.manifest_ref.blob_hash));
}

/// A put on a file whose object has no key in the key table is the key error, before any shard
/// is written for it: the version is continued from a manifest opened with the object's DEK, and
/// a missing DEK is never replaced by a new object (the same path as a damaged manifest).
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_put_on_a_file_whose_object_has_no_key_is_the_key_error_and_stores_nothing() {
    use crypthix_types::format_error::FormatError;
    use crypthix_types::id::ObjectId;

    let (vault, backend, root, _) = world(200_000);
    let mut orphan = file_of(&vault, &backend, &root, "p");
    orphan.object_id = ObjectId::try_from_bytes([9; 16]).expect("non-zero");
    prime_with(vec![IndexEntry::file(path("p"), orphan)]);
    assert_eq!(
        refused(
            &vault,
            &backend,
            &root,
            vec![put_owned("p", ObjectClass::Ordinary, noise(200_000, 4))],
            false
        ),
        Err(WriteError::Format(FormatError::MissingKey))
    );
}
