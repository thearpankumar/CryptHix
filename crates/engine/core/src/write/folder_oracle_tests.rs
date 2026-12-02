//! The final check of a removal or rename of a folder does not trust the overlay: it works the
//! entries out again with a plain function that shares no overlay code (FS-88). An overlay that
//! loses one removal or one move still stops the commit.

use crypthix_testkit::MemoryBackend;
use crypthix_types::format_error::FormatError;

use crate::blob::ObjectClass;
use crate::error::WriteError;
use crate::index::IndexEntry;
use crate::root::{LastAccepted, OpenedRoot};
use crate::test_vault::{TestVault, committed, path, put_owned, shard_count};
use crate::tree::NodeLimits;
use crate::write::folder_oracle::{Oracle, Step};
use crate::write::overlay::{BREAK, Broken, Lose};
use crate::write::{Base, Change};

/// Small nodes, so the trees have several levels and a commit keeps nodes of the base: the
/// entries of a kept node are not looked at by the leaf check, only by this one.
const SMALL: NodeLimits = NodeLimits {
    fanout: 4,
    max_bytes: 1 << 21,
    min_items: 2,
    target_shift: 1,
};

fn world() -> (TestVault, MemoryBackend, OpenedRoot) {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let mut changes: Vec<Change<'static>> = (0..40)
        .map(|n| put_owned(&format!("a/f{n:02}"), ObjectClass::Ordinary, vec![n; 40]))
        .collect();
    changes.extend(
        (0..40).map(|n| put_owned(&format!("b/g{n:02}"), ObjectClass::Ordinary, vec![9; 40])),
    );
    // Names that sort between a folder and its children (`-` and `.` before `/`, `0` after).
    changes.extend(
        ["a-x", "a.b", "a0", "b-y"].map(|name| put_owned(name, ObjectClass::Ordinary, vec![7; 40])),
    );
    let root = vault.open_root(
        &committed(
            vault
                .commit_to(&backend, Base::Empty, changes)
                .expect("commits"),
        ),
        &LastAccepted::Nothing,
    );
    (vault, backend, root)
}

fn commit_with(
    broken: Broken,
    changes: Vec<Change<'static>>,
) -> (Result<(), WriteError>, usize, usize) {
    NodeLimits::writing_with(SMALL, || {
        let (vault, backend, root) = world();
        let before = shard_count(&backend);
        let roots = backend.files().len();
        BREAK.with(|flag| flag.set(broken));
        let outcome = vault.commit_to(&backend, Base::After(&root), changes);
        BREAK.with(|flag| flag.set(Broken::default()));
        let put_root = backend.files().len() - roots - (shard_count(&backend) - before);
        (
            outcome.map(|_| ()),
            shard_count(&backend) - before,
            put_root,
        )
    })
}

/// The final check refuses with `Binding` and no root is put.
fn refused(broken: Broken, changes: Vec<Change<'static>>) {
    let (outcome, _, roots) = commit_with(broken, changes);
    assert_eq!(outcome, Err(WriteError::Format(FormatError::Binding)));
    assert_eq!(roots, 0, "no root was put");
}

/// The commit is refused by the final check's own comparison of the first thing that differs,
/// whichever error the layer that finds it gives, and no root is put.
fn stopped(broken: Broken, changes: Vec<Change<'static>>) {
    let (outcome, _, roots) = commit_with(broken, changes);
    assert!(outcome.is_err(), "the commit was not stopped");
    assert_eq!(roots, 0, "no root was put");
}

/// An overlay that loses the removal of a folder: the edit and the check that reads the same
/// overlay agree that nothing changed, and only an evaluation of its own sees the folder stay.
#[test]
fn an_overlay_that_loses_a_removal_stops_the_commit() {
    refused(
        Broken::of(Lose::Removals),
        vec![Change::RemoveTree(path("a"))],
    );
}

/// The same for a move.
#[test]
fn an_overlay_that_loses_a_move_stops_the_commit() {
    refused(
        Broken::of(Lose::Moves),
        vec![Change::Rename {
            from: path("a"),
            to: path("c"),
        }],
    );
}

/// A removal of a folder inside other changes, a single removal beside it.
#[test]
fn an_overlay_that_loses_a_removal_among_other_changes_stops_the_commit() {
    refused(
        Broken::of(Lose::Removals),
        vec![
            Change::Remove(path("b/g01")),
            Change::RemoveTree(path("a")),
            put_owned("a/new", ObjectClass::Ordinary, vec![1; 40]),
        ],
    );
}

/// With the overlay whole, the same changes commit: the evaluation agrees with it.
#[test]
fn the_same_changes_commit_with_the_overlay_whole() {
    for changes in [
        vec![Change::RemoveTree(path("a"))],
        vec![Change::Rename {
            from: path("a"),
            to: path("c"),
        }],
        vec![
            Change::Remove(path("b/g01")),
            Change::RemoveTree(path("a")),
            put_owned("a/new", ObjectClass::Ordinary, vec![1; 40]),
        ],
        vec![
            Change::Rename {
                from: path("a"),
                to: path("c/d"),
            },
            Change::Rename {
                from: path("c/d"),
                to: path("a"),
            },
            Change::Remove(path("a/f01")),
        ],
    ] {
        let (outcome, _, _) = commit_with(Broken::default(), changes);
        assert_eq!(outcome, Ok(()));
    }
}

/// An overlay that loses an entry put beside a folder change: the places the removals and moves
/// start from do not cover it, the commit's own record of what it put does.
#[test]
fn an_overlay_that_loses_a_put_beside_a_folder_change_stops_the_commit() {
    refused(
        Broken::of(Lose::Puts),
        vec![
            Change::RemoveTree(path("b")),
            put_owned("c/new", ObjectClass::Ordinary, vec![2; 40]),
        ],
    );
}

/// Two removals of folders, the first one correct: the walk of the first must not end the
/// check, so the lost removal of the second is found.
#[test]
fn an_overlay_that_loses_only_the_second_removal_stops_the_commit() {
    refused(
        Broken::at(Lose::Removals, "b"),
        vec![Change::RemoveTree(path("a")), Change::RemoveTree(path("b"))],
    );
    // A removal of one path after a folder's: its entry lies in a node the commit keeps.
    refused(
        Broken::at(Lose::SingleRemovals, "b/g20"),
        vec![Change::RemoveTree(path("a")), Change::Remove(path("b/g20"))],
    );
}

/// The same for the second move.
#[test]
fn an_overlay_that_loses_only_the_second_move_stops_the_commit() {
    refused(
        Broken::at(Lose::Moves, "b"),
        vec![
            Change::Rename {
                from: path("a"),
                to: path("c"),
            },
            Change::Rename {
                from: path("b"),
                to: path("d"),
            },
        ],
    );
}

/// `a-x` sorts between `a` and `a/f20`: the walk of `a-x` ends where its own names end and goes
/// on to the next place a change starts from, `a/f20`, whose entry lies in a node the commit
/// keeps.
#[test]
fn a_lost_removal_is_found_after_names_that_sort_beside_the_folder() {
    refused(
        Broken::at(Lose::SingleRemovals, "a/f20"),
        vec![
            Change::RemoveTree(path("a-x")),
            Change::Remove(path("a/f20")),
        ],
    );
    refused(
        Broken::at(Lose::SingleRemovals, "a0"),
        vec![Change::RemoveTree(path("a")), Change::Remove(path("a0"))],
    );
}

/// A removal of one path is held as a hole in a segment, so it needs the same check.
#[test]
fn an_overlay_that_loses_the_removal_of_one_path_stops_the_commit() {
    refused(
        Broken::of(Lose::SingleRemovals),
        vec![Change::Remove(path("b/g01"))],
    );
    refused(
        Broken::of(Lose::SingleRemovals),
        vec![Change::Remove(path("a-x")), Change::Remove(path("b/g00"))],
    );
}

/// The folders a put or a move makes above its path are entries the commit owes too.
#[test]
fn an_overlay_that_loses_the_folders_made_above_a_path_stops_the_commit() {
    stopped(
        Broken::of(Lose::Parents),
        vec![put_owned("x/y/z", ObjectClass::Ordinary, vec![3; 40])],
    );
    stopped(
        Broken::of(Lose::Parents),
        vec![Change::Rename {
            from: path("b"),
            to: path("new/deep/c"),
        }],
    );
}

/// A put lost in a commit of puts alone is found too.
#[test]
fn an_overlay_that_loses_a_put_in_a_commit_of_puts_stops_the_commit() {
    refused(
        Broken::of(Lose::Puts),
        vec![put_owned("q", ObjectClass::Ordinary, vec![3; 40])],
    );
}

/// The feed of changes the final check reads is checked on every key it names and every key it
/// is asked about, so a change the overlay invents, or a removal it makes of an unrelated key,
/// is refused even where no removal or move of a folder starts.
#[test]
fn the_feed_is_checked_on_every_key_it_names_or_is_asked_about() {
    use std::collections::BTreeMap;

    use crate::read::IndexChangeset;
    use crate::write::folder_oracle::OracleChangeset;

    let mut oracle = Oracle::default();
    oracle.record(Step::RemoveTree(b"a".to_vec()));
    let invented = IndexEntry::directory(path("z"));
    // The overlay names a key that no change put.
    let lies: BTreeMap<Vec<u8>, Option<IndexEntry>> =
        BTreeMap::from([(b"z".to_vec(), Some(invented))]);
    let checked = OracleChangeset {
        inner: &lies,
        oracle: &oracle,
    };
    let feed = checked.feed(None);
    assert!(feed.stream().any(|item| item.is_err()));
    assert!(feed.change_at(b"z").is_err());
    // It says nothing about a key the changes remove.
    let silent: BTreeMap<Vec<u8>, Option<IndexEntry>> = BTreeMap::new();
    let checked = OracleChangeset {
        inner: &silent,
        oracle: &oracle,
    };
    // Nothing to compare for "a/x" with no base: the base had no entry and none is expected.
    assert!(checked.feed(None).change_at(b"a/x").is_ok());
    // A change that is the right one passes.
    let removal: BTreeMap<Vec<u8>, Option<IndexEntry>> = BTreeMap::from([(b"a/x".to_vec(), None)]);
    let checked = OracleChangeset {
        inner: &removal,
        oracle: &oracle,
    };
    assert!(checked.feed(None).stream().all(|item| item.is_ok()));
}

/// The old evaluation, which looks at every step for every key: the reference the indexed one
/// must equal.
fn naive(oracle: &Oracle, key: &[u8]) -> Option<IndexEntry> {
    let at_or_below = |prefix: &[u8], key: &[u8]| {
        key == prefix
            || (key.len() > prefix.len() && key.starts_with(prefix) && key[prefix.len()] == b'/')
    };
    let mut at = key.to_vec();
    let mut folder = false;
    let made = |folder: bool| folder.then(|| IndexEntry::directory(path_of(key)));
    for step in oracle.steps.iter().rev() {
        match step {
            Step::Put(entry) => {
                let put = entry.path().as_bytes();
                if put == at.as_slice() {
                    return Some(IndexEntry::symlink(path_of(key), target()));
                }
                folder |= at_or_below(&at, put);
            }
            Step::Dir(put) => folder |= at_or_below(&at, put),
            Step::Remove(gone) => {
                if *gone == at {
                    return made(folder);
                }
            }
            Step::RemoveTree(gone) => {
                if at_or_below(gone, &at) {
                    return made(folder);
                }
            }
            Step::Rename(from, to) => {
                folder |= at_or_below(&at, to) && *to != at;
                if at_or_below(to, &at) {
                    let mut source = from.clone();
                    source.extend_from_slice(&at[to.len()..]);
                    at = source;
                } else if at_or_below(from, &at) {
                    return made(folder);
                }
            }
        }
    }
    made(folder)
}

fn path_of(bytes: &[u8]) -> crate::index::IndexPath {
    crate::index::IndexPath::try_new(bytes).expect("a path")
}

fn target() -> crate::index::SymlinkTarget {
    crate::index::SymlinkTarget::try_new(b"t").expect("a target")
}

/// The indexed evaluation equals the plain walk over every step, for random lists of changes
/// over names that sort beside each other, for every name and a few below them.
#[test]
fn the_indexed_evaluation_equals_the_walk_over_every_step() {
    const NAMES: [&str; 9] = ["a", "a-x", "a/b", "a/b/c", "a0", "b", "b/c", "c/d", "m"];
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move |n: usize| {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from(state >> 33).expect("fits") % n
    };
    for _ in 0..3000 {
        let mut oracle = Oracle::default();
        for _ in 0..=next(9) {
            let one = NAMES[next(NAMES.len())].as_bytes().to_vec();
            let two = NAMES[next(NAMES.len())].as_bytes().to_vec();
            oracle.record(match next(5) {
                0 => Step::Put(IndexEntry::symlink(path_of(&one), target())),
                1 => Step::Dir(one),
                2 => Step::Remove(one),
                3 => Step::RemoveTree(one),
                _ => Step::Rename(one, two),
            });
        }
        for name in NAMES.iter().chain(&["a/b/c/d", "b/c/d", "a/z", "z"]) {
            let got = oracle.expected(None, name.as_bytes()).expect("evaluates");
            assert_eq!(got, naive(&oracle, name.as_bytes()), "key {name}");
        }
    }
}
