//! A whole commit, with the real writer and the real final check, over trees made deep by small
//! nodes (the seam of `NodeLimits::writing_with`): what the commit holds is exactly what its
//! changes leave, whatever levels the trees lose or gain.

use std::collections::BTreeSet;

use crypthix_testkit::MemoryBackend;
use crypthix_types::backend::ReadMode;

use crate::blob::ObjectClass;
use crate::read::{TreeRoots, VaultReader};
use crate::root::{LastAccepted, OpenedRoot};
use crate::test_vault::{TestVault, committed, path, put_owned};
use crate::tree::NodeLimits;
use crate::write::{Base, Change};

/// Nodes of 6 items at most, a natural cut after 3 items or more at 1 in 4: a vault of a few
/// hundred files has an index of four or more levels.
const SMALL: NodeLimits = NodeLimits {
    fanout: 6,
    max_bytes: 1 << 21,
    min_items: 3,
    target_shift: 2,
};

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

fn wanted(count: usize) -> BTreeSet<String> {
    (0..count).map(|i| format!("f{i:04}")).collect()
}

fn assert_vault(
    vault: &TestVault,
    backend: &MemoryBackend,
    root: &OpenedRoot,
    count: usize,
    what: &str,
) {
    let listed: BTreeSet<String> = vault.paths(backend, root).into_iter().collect();
    assert_eq!(listed, wanted(count), "{what}");
    let reader = VaultReader::open(
        backend,
        &vault.ring,
        TreeRoots::from(root),
        ReadMode::Uncached,
        None,
    )
    .expect("opens");
    let counts = reader.verify_trees().expect("every tree reads whole");
    assert_eq!(counts.index, count as u64, "{what}");
}

#[test]
fn a_deep_index_shrinks_by_one_level_and_by_many_and_grows_again() {
    NodeLimits::writing_with(SMALL, || {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let file = committed(
            vault
                .commit_to(&backend, Base::Empty, files(0, 150))
                .expect("first"),
        );
        let root = vault.open_root(&file, &LastAccepted::Nothing);
        let level = TreeRoots::from(&root).index.level;
        assert!(
            level >= 3,
            "the index has {level} levels above its leaves, four are needed"
        );
        for keep in [1usize, 2, 3, 6, 7, 20, 40, 100, 149] {
            let backend = backend.clone();
            let out = committed(
                vault
                    .commit_to(&backend, Base::After(&root), removals(keep, 150))
                    .expect("commits"),
            );
            let now = vault.open_root(&out, &LastAccepted::Nothing);
            assert_vault(&vault, &backend, &now, keep, &format!("keep {keep}"));
            let again = committed(
                vault
                    .commit_to(&backend, Base::After(&now), files(keep, keep + 60))
                    .expect("grows"),
            );
            let after = vault.open_root(&again, &LastAccepted::Nothing);
            assert_vault(
                &vault,
                &backend,
                &after,
                keep + 60,
                &format!("grown from {keep}"),
            );
        }
    });
}
