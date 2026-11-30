//! A commit holds exactly the changes it was given: after it, the vault lists the paths the
//! changes leave and no others, whatever shape the trees had and however the removals are mixed
//! with changes that change nothing (FS-88, FS-95 item 9, FS-96).

mod vault;

use std::collections::BTreeSet;

use crypthix_core::blob::ObjectClass;
use crypthix_core::read::{TreeRoots, VaultReader};
use crypthix_core::root::{LastAccepted, OpenedRoot};
use crypthix_core::write::{Base, Change};
use crypthix_testkit::MemoryBackend;
use crypthix_types::backend::ReadMode;
use vault::{TestVault, committed, path, put_owned};

fn files(from: usize, to: usize) -> Vec<Change<'static>> {
    (from..to)
        .map(|i| put_owned(&format!("f{i:04}"), ObjectClass::Ordinary, vec![7u8; 16]))
        .collect()
}

fn removals(from: usize, to: usize) -> Vec<Change<'static>> {
    (from..to)
        .map(|i| Change::Remove(path(&format!("f{i:04}"))))
        .collect()
}

/// The vault lists exactly `wanted`, and every tree reads whole with the counts the root commits to.
fn assert_paths(
    vault: &TestVault,
    backend: &MemoryBackend,
    root: &OpenedRoot,
    wanted: &BTreeSet<String>,
    what: &str,
) {
    let listed: Vec<String> = vault.paths(backend, root);
    let listed_set: BTreeSet<String> = listed.iter().cloned().collect();
    assert_eq!(listed.len(), listed_set.len(), "{what}: a path twice");
    let missing: Vec<&String> = wanted.difference(&listed_set).collect();
    let extra: Vec<&String> = listed_set.difference(wanted).collect();
    assert!(missing.is_empty(), "{what}: lost entries {missing:?}");
    assert!(
        extra.is_empty(),
        "{what}: entries that must be gone {extra:?}"
    );
    let reader = VaultReader::open(
        backend,
        &vault.ring,
        TreeRoots::from(root),
        ReadMode::Uncached,
        None,
    )
    .expect("opens");
    let counts = reader.verify_trees().expect("every tree reads whole");
    assert_eq!(
        counts.index,
        u64::try_from(wanted.len()).expect("small"),
        "{what}"
    );
}

fn wanted(keep: usize, extra: &[&str]) -> BTreeSet<String> {
    (0..keep)
        .map(|i| format!("f{i:04}"))
        .chain(extra.iter().map(|p| (*p).to_string()))
        .collect()
}

/// Removing every file after the first `keep`, with something before it that leaves the path
/// index as it was: a path made and removed, moved away and back, a folder removed and made again.
#[test]
fn removals_beside_changes_that_cancel_are_not_lost() {
    for variant in 0..4u8 {
        for keep in 28usize..34 {
            let vault = TestVault::new();
            let backend = MemoryBackend::new();
            let mut first: Vec<Change<'_>> = vec![Change::MakeDirectory(path("d"))];
            first.extend(files(0, 130));
            if variant != 3 {
                first.remove(0);
            }
            let file = committed(
                vault
                    .commit_to(&backend, Base::Empty, first)
                    .expect("first"),
            );
            let root = vault.open_root(&file, &LastAccepted::Nothing);
            let mut ops: Vec<Change<'_>> = Vec::new();
            match variant {
                0 => {
                    ops.push(put_owned("a", ObjectClass::Ordinary, vec![1]));
                    ops.push(Change::Remove(path("a")));
                }
                1 => {
                    ops.push(Change::MakeDirectory(path("f0003x")));
                    ops.push(Change::Remove(path("f0003x")));
                }
                2 => {
                    ops.push(Change::Rename {
                        from: path("f0003"),
                        to: path("zz"),
                    });
                    ops.push(Change::Rename {
                        from: path("zz"),
                        to: path("f0003"),
                    });
                }
                _ => {
                    ops.push(Change::Remove(path("d")));
                    ops.push(Change::MakeDirectory(path("d")));
                }
            }
            ops.extend(removals(keep, 130));
            let out = committed(
                vault
                    .commit_to(&backend, Base::After(&root), ops)
                    .expect("commits"),
            );
            let now = vault.open_root(&out, &LastAccepted::Nothing);
            let extra: &[&str] = if variant == 3 { &["d"] } else { &[] };
            assert_paths(
                &vault,
                &backend,
                &now,
                &wanted(keep, extra),
                &format!("variant {variant} keep {keep}"),
            );
        }
    }
}

/// Removing all but the first `keep` of 130 files, for lengths around the leaves: the tree shrinks to a kept
/// leaf, and the commit succeeds with exactly those files.
#[test]
fn removing_all_but_a_prefix_leaves_exactly_the_prefix() {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let file = committed(
        vault
            .commit_to(&backend, Base::Empty, files(0, 130))
            .expect("first"),
    );
    let root = vault.open_root(&file, &LastAccepted::Nothing);
    for keep in [1usize, 2, 15, 16, 17, 31, 32, 33, 64, 100, 129] {
        let backend = backend.clone();
        let out = committed(
            vault
                .commit_to(&backend, Base::After(&root), removals(keep, 130))
                .expect("commits"),
        );
        let now = vault.open_root(&out, &LastAccepted::Nothing);
        assert_paths(
            &vault,
            &backend,
            &now,
            &wanted(keep, &[]),
            &format!("keep {keep}"),
        );
    }
}
