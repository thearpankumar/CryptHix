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
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn an_overlay_that_loses_a_removal_stops_the_commit() {
    refused(
        Broken::of(Lose::Removals),
        vec![Change::RemoveTree(path("a"))],
    );
}

/// The same for a move.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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

/// The old `forward`, which looks at every step: where the base entry at `key` ends up.
fn naive_forward(oracle: &Oracle, key: &[u8]) -> Option<Vec<u8>> {
    let at_or_below = |prefix: &[u8], key: &[u8]| {
        key == prefix
            || (key.len() > prefix.len() && key.starts_with(prefix) && key[prefix.len()] == b'/')
    };
    let mut at = key.to_vec();
    for step in &oracle.steps {
        match step {
            Step::Remove(gone) if *gone == at => return None,
            Step::RemoveTree(gone) if at_or_below(gone, &at) => return None,
            Step::Rename(from, to) if at_or_below(from, &at) => {
                let mut moved = to.clone();
                moved.extend_from_slice(&at[from.len()..]);
                at = moved;
            }
            _ => {}
        }
    }
    Some(at)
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
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
            assert_eq!(
                oracle.forward(name.as_bytes()),
                naive_forward(&oracle, name.as_bytes()),
                "forward of {name}"
            );
        }
    }
}

/// Many removals of single paths beside a few of folders: what a key costs does not follow the
/// number of removals either (a removed key, and where a base key ends up, each look at the
/// removals of that path and at the few removals of folders and moves).
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn the_cost_of_a_key_does_not_follow_the_removals_of_single_paths() {
    use crate::write::folder_oracle::VISITS;

    for removals in [1_000usize, 4_000] {
        let mut oracle = Oracle::default();
        for n in 0..removals {
            oracle.record(Step::Remove(format!("d/{n:06}").into_bytes()));
        }
        oracle.record(Step::RemoveTree(b"x".to_vec()));
        oracle.record(Step::Rename(b"y".to_vec(), b"z".to_vec()));
        VISITS.with(|visits| visits.set(0));
        for n in 0..removals {
            let key = format!("d/{n:06}");
            assert!(
                oracle
                    .expected(None, key.as_bytes())
                    .expect("evaluates")
                    .is_none()
            );
            assert_eq!(oracle.forward(key.as_bytes()), None);
        }
        let visits = VISITS.with(std::cell::Cell::get);
        assert!(
            visits <= removals * 8,
            "{visits} steps looked at for {removals} removals: the cost follows the removals"
        );
    }
}

/// What a key costs follows the changes that can decide it: with many puts and one removal of a
/// folder, the evaluation of every put's path looks at a few steps for each, never at every put
/// (a walk over all steps for each key is the square of the commit's changes).
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn the_cost_of_a_key_follows_the_folder_changes_and_not_the_puts() {
    use crate::write::folder_oracle::VISITS;

    for puts in [1_000usize, 4_000] {
        let mut oracle = Oracle::default();
        for n in 0..puts {
            oracle.record(Step::Put(IndexEntry::symlink(
                path_of(format!("d/{n:06}").as_bytes()),
                target(),
            )));
        }
        oracle.record(Step::RemoveTree(b"x".to_vec()));
        oracle.record(Step::Rename(b"y".to_vec(), b"z".to_vec()));
        VISITS.with(|visits| visits.set(0));
        for n in 0..puts {
            let key = format!("d/{n:06}");
            let entry = oracle.expected(None, key.as_bytes()).expect("evaluates");
            assert!(entry.is_some());
        }
        let visits = VISITS.with(std::cell::Cell::get);
        assert!(
            visits <= puts * 8,
            "{visits} steps looked at for {puts} keys: the cost follows the puts"
        );
    }
}

/// The time of the evaluation at the most changes a commit may be given (131,072 puts and a
/// removal of a folder): every put's path evaluated once, as the stream check does, and the
/// memory of the steps. Run with `--ignored --nocapture` in a release build.
#[test]
#[ignore = "a measurement: prints the time and the memory of the evaluation at 131,072 changes"]
#[expect(clippy::print_stdout, reason = "a measurement that prints its figure")]
fn measure_the_evaluation_at_the_most_changes() {
    const PUTS: usize = 131_072;
    let mut oracle = Oracle::default();
    for n in 0..PUTS {
        oracle.record(Step::Put(IndexEntry::symlink(
            path_of(format!("d/{n:06}").as_bytes()),
            target(),
        )));
    }
    oracle.record(Step::RemoveTree(b"x".to_vec()));
    oracle.record(Step::Rename(b"y".to_vec(), b"z".to_vec()));
    let start = std::time::Instant::now();
    for n in 0..PUTS {
        let key = format!("d/{n:06}");
        assert!(
            oracle
                .expected(None, key.as_bytes())
                .expect("evaluates")
                .is_some()
        );
    }
    println!(
        "{PUTS} puts and 2 folder changes: {} keys evaluated in {:?}",
        PUTS,
        start.elapsed()
    );
}

/// The cursor answers exactly what a lookup in the tree answers, for every key present and for
/// keys between, before, after and far past the entries, in any order, and in key order it reads
/// the tree once for a batch of keys and not once for each key.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn the_cursor_answers_as_the_tree_does_and_reads_once_for_a_batch() {
    use crypthix_testkit::{Fault, FaultBackend};
    use crypthix_types::backend::ReadMode;

    use crate::read::{TreeRoots, VaultReader};
    use crate::write::folder_oracle::Cursor;

    let vault = TestVault::new();
    let memory = MemoryBackend::new();
    let names: Vec<String> = (0..300).map(|n| format!("d/s{n:04}")).collect();
    let changes: Vec<Change<'static>> = names
        .iter()
        .map(|name| put_owned(name, ObjectClass::Ordinary, vec![1; 20]))
        .collect();
    let root = vault.open_root(
        &committed(
            vault
                .commit_to(&memory, Base::Empty, changes)
                .expect("commits"),
        ),
        &LastAccepted::Nothing,
    );
    let backend = FaultBackend::new(memory, Fault::None);
    let reader = VaultReader::open(
        &backend,
        &vault.ring,
        TreeRoots::from(&root),
        ReadMode::Uncached,
        None,
    )
    .expect("opens");
    // Keys that are there, and keys that are not: before everything, between two entries, past
    // the last, and below an entry.
    let mut keys: Vec<Vec<u8>> = vec![b"a".to_vec(), b"d".to_vec(), b"zzz".to_vec()];
    for name in &names {
        keys.push(name.as_bytes().to_vec());
        keys.push(format!("{name}0").into_bytes());
        keys.push(format!("{name}/x").into_bytes());
    }
    keys.sort();
    let cursor = Cursor::default();
    for key in &keys {
        assert_eq!(
            cursor.entry(&reader, key).expect("reads"),
            reader.entry(key).expect("reads"),
            "key {}",
            String::from_utf8_lossy(key)
        );
    }
    // Any order gives the same answers.
    let cursor = Cursor::default();
    for key in keys.iter().rev().step_by(7).chain(keys.iter().step_by(11)) {
        assert_eq!(
            cursor.entry(&reader, key).expect("reads"),
            reader.entry(key).expect("reads")
        );
    }
    // In key order, against one lookup for each key.
    let (sequential, single) = {
        let start = backend.reads();
        let cursor = Cursor::default();
        for name in &names {
            cursor.entry(&reader, name.as_bytes()).expect("reads");
        }
        let sequential = backend.reads() - start;
        let start = backend.reads();
        for name in &names {
            reader.entry(name.as_bytes()).expect("reads");
        }
        (sequential, backend.reads() - start)
    };
    assert!(
        sequential * 8 <= single,
        "{sequential} reads in key order against {single} for single lookups"
    );
}

/// A reader of the tree a commit of `names` (files of a few bytes) made.
fn tree_of<'v>(
    vault: &'v TestVault,
    backend: &'v MemoryBackend,
    names: &[&str],
) -> crate::read::VaultReader<'v> {
    use crate::read::{TreeRoots, VaultReader};
    use crypthix_types::backend::ReadMode;

    let changes: Vec<Change<'static>> = names
        .iter()
        .map(|name| put_owned(name, ObjectClass::Ordinary, vec![1; 20]))
        .collect();
    let root = vault.open_root(
        &committed(
            vault
                .commit_to(backend, Base::Empty, changes)
                .expect("commits"),
        ),
        &LastAccepted::Nothing,
    );
    VaultReader::open(
        backend,
        &vault.ring,
        TreeRoots::from(&root),
        ReadMode::Cached,
        None,
    )
    .expect("opens")
}

/// The folders above the target of a move are compared with what the commit made: a new tree
/// without them is `Binding`, with no base to walk (so nothing else of the check can find it).
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn the_folders_above_the_target_of_a_move_are_compared() {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let new = tree_of(&vault, &backend, &["m"]);
    let mut oracle = Oracle::default();
    oracle.record(Step::Rename(b"a".to_vec(), b"q/r".to_vec()));
    assert_eq!(
        oracle.verify(None, &new),
        Err(crate::error::ReadError::Format(FormatError::Binding))
    );
    // With the folder there the same move passes.
    let backend = MemoryBackend::new();
    let new = tree_of(&vault, &backend, &["q/r/x"]);
    assert_eq!(oracle.verify(None, &new), Ok(()));
}

/// Where a base key ends up is compared too: a tree that dropped the folder and never made it at
/// its new path passes the comparisons of the old path and fails this one alone.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn where_a_moved_key_ends_up_is_compared() {
    let vault = TestVault::new();
    let (base_backend, new_backend) = (MemoryBackend::new(), MemoryBackend::new());
    let base = tree_of(&vault, &base_backend, &["a/f"]);
    let new = tree_of(&vault, &new_backend, &["m"]);
    let mut oracle = Oracle::default();
    oracle.record(Step::Rename(b"a".to_vec(), b"c".to_vec()));
    assert_eq!(
        oracle.verify(Some(&base), &new),
        Err(crate::error::ReadError::Format(FormatError::Binding))
    );
}
