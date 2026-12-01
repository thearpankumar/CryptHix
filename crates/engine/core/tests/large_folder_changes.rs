//! A removal or rename of a folder of more entries than `max_changes` is not refused for its
//! size (what 0c4e14b capped at 131,071 and 65,536 and 106ee01 never limited): one change given
//! expands to one removal for each entry and two for each entry a rename moves, held in memory,
//! and the commit gives exactly the result of the change applied.

mod vault;

use crypthix_core::index::SymlinkTarget;
use crypthix_core::root::LastAccepted;
use crypthix_core::write::{Base, Change, WriterLimits};
use crypthix_testkit::MemoryBackend;
use vault::{TestVault, committed, path};

/// 140,000 entries, past the 131,072 changes one commit may be given.
const ENTRIES: usize = 140_000;

fn links(range: std::ops::Range<usize>) -> Vec<Change<'static>> {
    range
        .map(|i| Change::PutSymlink {
            path: path(&format!("d/s{i:07}")),
            target: SymlinkTarget::try_new(b"t").expect("target"),
        })
        .collect()
}

/// Builds the folder in two commits (each within `max_changes`) and returns the vault, the
/// backend and the opened root.
fn world() -> (TestVault, MemoryBackend, crypthix_core::root::OpenedRoot) {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let half = ENTRIES / 2;
    let first = committed(
        vault
            .commit_to(&backend, Base::Empty, links(0..half))
            .expect("the first half commits"),
    );
    let opened = vault.open_root(&first, &LastAccepted::Nothing);
    let second = committed(
        vault
            .commit_to(&backend, Base::After(&opened), links(half..ENTRIES))
            .expect("the second half commits"),
    );
    let root = vault.open_root(&second, &LastAccepted::Root(opened.accepted()));
    (vault, backend, root)
}

#[test]
#[ignore = "slow: builds and changes a folder of 140,000 entries (a few minutes)"]
fn a_removal_of_a_folder_of_more_entries_than_max_changes_commits_and_removes_them_all() {
    let (vault, backend, root) = world();
    const { assert!(ENTRIES > WriterLimits::DEFAULT.max_changes) };
    assert_eq!(vault.paths(&backend, &root).len(), ENTRIES + 1);
    let file = committed(
        vault
            .commit_to(
                &backend,
                Base::After(&root),
                vec![Change::RemoveTree(path("d"))],
            )
            .expect("the removal commits"),
    );
    let after = vault.open_root(&file, &LastAccepted::Root(root.accepted()));
    assert_eq!(vault.paths(&backend, &after), Vec::<String>::new());
}

#[test]
#[ignore = "slow: builds and changes a folder of 140,000 entries (a few minutes)"]
fn a_rename_of_a_folder_of_more_entries_than_max_changes_commits_and_moves_them_all() {
    let (vault, backend, root) = world();
    let file = committed(
        vault
            .commit_to(
                &backend,
                Base::After(&root),
                vec![Change::Rename {
                    from: path("d"),
                    to: path("e"),
                }],
            )
            .expect("the rename commits"),
    );
    let after = vault.open_root(&file, &LastAccepted::Root(root.accepted()));
    let paths = vault.paths(&backend, &after);
    assert_eq!(paths.len(), ENTRIES + 1);
    assert!(
        paths
            .iter()
            .all(|name| name == "e" || name.starts_with("e/s"))
    );
    assert!(paths.contains(&format!("e/s{:07}", ENTRIES - 1)));
}
