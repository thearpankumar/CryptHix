//! The overlay against a plain map: whatever order and overlap of changes of folders, its
//! answers (a lookup, a listing, whether anything lies below a path, the changes between the
//! base and the result) are those of the changes applied one after the other, and a stream starts
//! again from its first entry. Entries are links and folders: the overlay moves
//! entries and does not look at what they hold.

use crypthix_testkit::MemoryBackend;
use crypthix_types::backend::ReadMode;

use crate::error::WriteError;
use crate::index::{EntryKind, IndexEntry, IndexPath, SymlinkTarget};
use crate::read::{TreeRoots, VaultReader};
use crate::root::LastAccepted;
use crate::test_vault::{TestVault, committed, path};
use crate::tree::NodeLimits;
use crate::tree::change_feed::ChangeFeed;
use crate::write::folder_model_tests::{Model, Node, Op, Refusal, apply};
use crate::write::overlay::{HELD_ENTRIES, Overlay, OverlayFeed};
use crate::write::{Base, Change};

const SMALL: NodeLimits = NodeLimits {
    fanout: 6,
    max_bytes: 1 << 21,
    min_items: 3,
    target_shift: 2,
};

fn link(path_text: &str, target: &[u8]) -> IndexEntry {
    IndexEntry::symlink(
        IndexPath::try_new(path_text.as_bytes()).expect("a path"),
        SymlinkTarget::try_new(target).expect("a target"),
    )
}

fn dir(path_text: &str) -> IndexEntry {
    IndexEntry::directory(IndexPath::try_new(path_text.as_bytes()).expect("a path"))
}

/// The entry the model holds under a path.
fn entry_of(path_text: &str, node: &Node) -> IndexEntry {
    match node {
        Node::Dir => dir(path_text),
        Node::Link(target) => link(path_text, target),
        Node::File { .. } => unreachable!("the overlay tests use links and folders"),
    }
}

/// An entry as text, so a failure shows paths (test data only).
fn show(entry: &IndexEntry) -> String {
    let path = String::from_utf8_lossy(entry.path().as_bytes()).into_owned();
    match entry.kind() {
        EntryKind::Directory => format!("{path} dir"),
        EntryKind::Symlink(target) => format!("{path} -> {:?}", target.as_bytes()),
        EntryKind::File(_) => format!("{path} file"),
    }
}

fn shown(entries: &[IndexEntry]) -> Vec<String> {
    entries.iter().map(show).collect()
}

/// The base: folders `a`, `a-`, `a0`, `b` with links and a subfolder each.
fn fill() -> Vec<Op> {
    let mut ops = Vec::new();
    for top in ["a", "a-", "a0", "b"] {
        for n in 0..6u8 {
            ops.push(Op::Link(format!("{top}/f{n}"), vec![n + 1; 3]));
        }
        for n in 0..3u8 {
            ops.push(Op::Link(format!("{top}/s/g{n}"), vec![10 + n; 2]));
        }
    }
    ops.push(Op::Link("z".to_string(), b"z".to_vec()));
    ops
}

fn name(seed: u32) -> String {
    let top = ["a", "a-", "a0", "b"][(seed % 4) as usize];
    match (seed / 4) % 6 {
        0 => top.to_string(),
        1 => format!("{top}/f{}", (seed / 24) % 6),
        2 => format!("{top}/s"),
        3 => format!("{top}/s/g{}", (seed / 24) % 3),
        4 => format!("{top}/n{}", (seed / 24) % 3),
        _ => format!("{top}/n{}/m", (seed / 24) % 2),
    }
}

fn op(kind: u8, a: u32, b: u32) -> Op {
    let first = name(a);
    match kind % 10 {
        0..=2 => Op::Link(first, vec![(b % 250) as u8 + 1; 1 + (b % 5) as usize]),
        3 => Op::Mkdir(first),
        4 => Op::Remove(first),
        5 | 6 => Op::RemoveTree(first),
        _ => Op::Rename(first, name(b)),
    }
}

/// One change applied to the overlay with the checks `apply` of the commit makes (FS-96):
/// `Err(())` is the refusal.
fn drive(overlay: &mut Overlay, base: Option<&VaultReader<'_>>, change: &Op) -> Result<(), ()> {
    let bad = |_: WriteError| ();
    match change {
        Op::Link(p, target) => {
            overlay.ensure_parents(base, p.as_bytes()).map_err(bad)?;
            if overlay.has_below(base, p.as_bytes()).map_err(bad)? {
                return Err(());
            }
            overlay.put(link(p, target));
        }
        Op::Mkdir(p) => {
            overlay.ensure_parents(base, p.as_bytes()).map_err(bad)?;
            match overlay.get(base, p.as_bytes()).expect("reads") {
                None => overlay.put(dir(p)),
                Some(entry) if matches!(entry.kind(), EntryKind::Directory) => {}
                Some(_) => return Err(()),
            }
        }
        Op::Remove(p) => {
            if overlay.has_below(base, p.as_bytes()).map_err(bad)? {
                return Err(());
            }
            overlay.remove(base, p.as_bytes()).expect("reads");
        }
        Op::RemoveTree(p) => overlay.remove_tree(p.as_bytes()),
        Op::Rename(from, to) => {
            let inside = to.starts_with(&format!("{from}/"));
            if overlay.get(base, from.as_bytes()).expect("reads").is_none()
                || inside
                || from == to
                || overlay.get(base, to.as_bytes()).expect("reads").is_some()
            {
                return Err(());
            }
            overlay.ensure_parents(base, to.as_bytes()).map_err(bad)?;
            overlay
                .rename(from.as_bytes(), to.as_bytes())
                .map_err(bad)?;
        }
        Op::Put(..) => unreachable!("links only"),
    }
    Ok(())
}

fn universe(model: &Model, base: &Model) -> Vec<String> {
    let mut names: std::collections::BTreeSet<String> = model.keys().cloned().collect();
    names.extend(base.keys().cloned());
    for seed in 0..288 {
        names.insert(name(seed));
    }
    names.into_iter().collect()
}

/// Everything the overlay answers, against `model`, with `base_model` the base index.
fn check(overlay: &Overlay, base: &VaultReader<'_>, model: &Model, base_model: &Model, what: &str) {
    let base = Some(base);
    for p in universe(model, base_model) {
        let want = model.get(&p).map(|node| entry_of(&p, node));
        assert_eq!(
            overlay.get(base, p.as_bytes()).expect("reads"),
            want,
            "{what}: get {p}"
        );
        let prefix = format!("{p}/");
        assert_eq!(
            overlay.has_below(base, p.as_bytes()).expect("reads"),
            model.keys().any(|k| k.starts_with(&prefix)),
            "{what}: has_below {p}"
        );
        let below: Vec<IndexEntry> = overlay
            .below(base, p.as_bytes())
            .collect::<Result<_, _>>()
            .expect("reads");
        let want: Vec<IndexEntry> = model
            .iter()
            .filter(|(k, _)| k.starts_with(&prefix))
            .map(|(k, node)| entry_of(k, node))
            .collect();
        assert_eq!(shown(&below), shown(&want), "{what}: below {p}");
    }
    let everything: Vec<IndexEntry> = overlay
        .below(base, b"")
        .collect::<Result<_, _>>()
        .expect("reads");
    let want: Vec<IndexEntry> = model.iter().map(|(k, node)| entry_of(k, node)).collect();
    assert_eq!(shown(&everything), shown(&want), "{what}: the whole index");
    // The changes from the base to the result, in key order, each one that differs and no other,
    // the same every time the stream starts.
    let mut wanted: Vec<(Vec<u8>, Option<IndexEntry>)> = Vec::new();
    let keys: std::collections::BTreeSet<&String> = model.keys().chain(base_model.keys()).collect();
    for k in keys {
        let (was, is) = (base_model.get(k), model.get(k));
        if was != is {
            wanted.push((k.as_bytes().to_vec(), is.map(|node| entry_of(k, node))));
        }
    }
    for round in 0..2 {
        let found: Vec<(Vec<u8>, Option<IndexEntry>)> = overlay
            .changes(base)
            .collect::<Result<_, _>>()
            .expect("reads");
        let text = |changes: &[(Vec<u8>, Option<IndexEntry>)]| -> Vec<String> {
            changes
                .iter()
                .map(|(key, entry)| {
                    format!(
                        "{} {}",
                        String::from_utf8_lossy(key),
                        entry.as_ref().map_or("removed".to_string(), show)
                    )
                })
                .collect()
        };
        assert_eq!(
            text(&found),
            text(&wanted),
            "{what}: changes, start {round}"
        );
    }
}

fn base_of(vault: &TestVault, backend: &MemoryBackend, root: &crate::root::OpenedRoot) -> Model {
    let _ = backend;
    let reader = VaultReader::open(
        backend,
        &vault.ring,
        TreeRoots::from(root),
        ReadMode::Cached,
        None,
    )
    .expect("opens");
    reader
        .below(b"")
        .expect("walks")
        .into_iter()
        .map(|entry| {
            let key = String::from_utf8(entry.path().as_bytes().to_vec()).expect("text");
            let node = match entry.kind() {
                EntryKind::Directory => Node::Dir,
                EntryKind::Symlink(target) => Node::Link(target.as_bytes().to_vec()),
                EntryKind::File(_) => unreachable!("links only"),
            };
            (key, node)
        })
        .collect()
}

/// Runs `rounds` of changes: each round starts from the base and applies its changes one at a
/// time, checking the overlay against the model after each one.
fn run(rounds: &[Vec<Op>]) {
    NodeLimits::writing_with(SMALL, || {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let changes: Vec<Change<'static>> = fill()
            .iter()
            .map(|change| match change {
                Op::Link(p, t) => Change::PutSymlink {
                    path: path(p),
                    target: SymlinkTarget::try_new(t).expect("target"),
                },
                _ => unreachable!(),
            })
            .collect();
        let bytes = committed(
            vault
                .commit_to(&backend, Base::Empty, changes)
                .expect("the fill commits"),
        );
        let root = vault.open_root(&bytes, &LastAccepted::Nothing);
        let base_model = base_of(&vault, &backend, &root);
        let reader = VaultReader::open(
            &backend,
            &vault.ring,
            TreeRoots::from(&root),
            ReadMode::Cached,
            None,
        )
        .expect("opens");
        for (n, round) in rounds.iter().enumerate() {
            let mut overlay = Overlay::new(usize::MAX, 0);
            let mut model = base_model.clone();
            let mut token = 0;
            for (at, change) in round.iter().enumerate() {
                let mut next = model.clone();
                let expected = apply(&mut next, change, &mut token);
                // The writer refuses a second put of a path the commit made before the overlay
                // sees it, so the overlay is not driven with one.
                if expected == Err(Refusal::AlreadyMade) {
                    continue;
                }
                let expected = expected.map_err(|_| ());
                let got = drive(&mut overlay, Some(&reader), change);
                assert_eq!(got, expected, "round {n} change {at}: {change:?}");
                if expected.is_ok() {
                    model = next;
                } else {
                    break;
                }
                check(
                    &overlay,
                    &reader,
                    &model,
                    &base_model,
                    &format!("round {n} after {at}: {change:?}"),
                );
            }
        }
    });
}

fn rename(from: &str, to: &str) -> Op {
    Op::Rename(from.to_string(), to.to_string())
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_rename_there_and_back_and_of_a_renamed_folder() {
    run(&[
        vec![rename("a", "c"), rename("c", "a")],
        vec![
            rename("a", "c"),
            rename("c", "d"),
            rename("d", "e/f"),
            rename("e/f", "g"),
        ],
        vec![
            rename("a", "x"),
            rename("x/s", "x/t"),
            rename("x/t", "x/s"),
            rename("x", "a"),
        ],
    ]);
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn names_that_sort_between_a_folder_and_its_children() {
    run(&[
        vec![rename("a", "a1")],
        vec![rename("a-", "a/x")],
        vec![
            Op::RemoveTree("a0".to_string()),
            Op::Link("a0".to_string(), b"t".to_vec()),
        ],
        vec![
            Op::RemoveTree("a".to_string()),
            Op::RemoveTree("a-".to_string()),
        ],
        vec![rename("a0", "a-/y"), Op::Mkdir("a0".to_string())],
    ]);
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn changes_inside_a_moved_or_removed_folder_before_and_after_it() {
    run(&[
        vec![
            Op::Link("a/f0".to_string(), b"new".to_vec()),
            Op::Remove("a/f1".to_string()),
            rename("a", "m"),
            Op::Link("m/f2".to_string(), b"newer".to_vec()),
            Op::Remove("m/s/g0".to_string()),
            Op::Link("m/extra".to_string(), b"e".to_vec()),
            rename("m", "n"),
            Op::Remove("n/f3".to_string()),
            Op::RemoveTree("n/s".to_string()),
        ],
        vec![
            Op::RemoveTree("b".to_string()),
            Op::Link("b/x".to_string(), b"x".to_vec()),
            rename("b", "c"),
            Op::RemoveTree("c".to_string()),
        ],
    ]);
}

/// A path put over a removed folder and then renamed moves only what was put: the entries the
/// removal took out do not come back at the new place (a rename of a region a hole already
/// took out has nothing to carve).
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_rename_of_a_path_put_over_a_removed_folder_moves_only_what_was_put() {
    run(&[
        vec![
            Op::RemoveTree("a".to_string()),
            Op::Link("a".to_string(), b"t".to_vec()),
            rename("a", "x"),
        ],
        vec![
            Op::RemoveTree("a/s".to_string()),
            Op::Link("a/s".to_string(), b"t".to_vec()),
            rename("a", "x"),
            rename("x", "y"),
        ],
        vec![
            Op::RemoveTree("b".to_string()),
            Op::Mkdir("b".to_string()),
            Op::Link("b/new".to_string(), b"n".to_vec()),
            rename("b", "c"),
            Op::RemoveTree("c".to_string()),
            Op::Mkdir("c".to_string()),
            rename("c", "b"),
        ],
    ]);
}

/// A folder moved into another that is then moved takes the holes cut out of it along: what was
/// removed from it after the first move stays removed after the second.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_folder_moved_into_another_that_is_moved_keeps_what_was_removed_from_it() {
    run(&[
        vec![
            rename("b", "a/n0"),
            Op::RemoveTree("a/n0/s".to_string()),
            Op::Remove("a/n0/f1".to_string()),
            rename("a", "c"),
        ],
        vec![
            rename("b", "a-/n0"),
            Op::Remove("a-/n0/f2".to_string()),
            rename("a-", "a0/m"),
            rename("a0", "d"),
            Op::Link("d/m/n0/f2".to_string(), b"again".to_vec()),
        ],
    ]);
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_removed_entry_is_not_held_for_a_path_the_base_never_had() {
    run(&[vec![
        Op::Remove("nope".to_string()),
        Op::Link("fresh".to_string(), b"f".to_vec()),
        Op::Remove("fresh".to_string()),
        rename("a", "c"),
        rename("c", "a"),
        rename("a", "c"),
        rename("c", "a"),
    ]]);
}

/// The three placed checks that `run` cannot see: what the overlay holds after removals of
/// paths the base never had or the commit made itself (nothing), what `put_below` says
/// of explicit and moved entries, and that a removed folder is skipped by one seek and not by
/// walking its entries.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn removals_of_missing_paths_hold_nothing_and_put_below_sees_what_changes_put() {
    NodeLimits::writing_with(SMALL, || {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let changes: Vec<Change<'static>> = (0..1000)
            .map(|n| Change::PutSymlink {
                path: path(&format!("d/f{n:04}")),
                target: SymlinkTarget::try_new(b"t").expect("target"),
            })
            .chain(std::iter::once(Change::PutSymlink {
                path: path("z"),
                target: SymlinkTarget::try_new(b"t").expect("target"),
            }))
            .collect();
        let bytes = committed(
            vault
                .commit_to(&backend, Base::Empty, changes)
                .expect("commits"),
        );
        let root = vault.open_root(&bytes, &LastAccepted::Nothing);
        let reader = VaultReader::open(
            &backend,
            &vault.ring,
            TreeRoots::from(&root),
            ReadMode::Cached,
            None,
        )
        .expect("opens");
        let base = Some(&reader);
        // Removals of paths the base does not have hold no hole; one it has holds one.
        let mut overlay = Overlay::new(usize::MAX, 0);
        overlay.remove(base, b"nope").expect("reads");
        overlay.remove(base, b"d/nope").expect("reads");
        overlay.put(link("fresh", b"f"));
        overlay.remove(base, b"fresh").expect("reads");
        assert_eq!(overlay.held(), (0, 1, 0), "nothing held");
        overlay.remove(base, b"z").expect("reads");
        assert_eq!(
            overlay.held(),
            (0, 1, 1),
            "one hole for the entry of the base"
        );
        // What `put_below` says, through the feed the checks are given.
        let mut overlay = Overlay::new(usize::MAX, 0);
        overlay.rename(b"d", b"e").expect("renames");
        overlay.put(link("g/x", b"x"));
        let feed = OverlayFeed::new(&overlay, base);
        assert!(
            feed.put_below(b"e/").expect("reads"),
            "a moved entry is a put"
        );
        assert!(
            feed.put_below(b"g/").expect("reads"),
            "an explicit entry is a put"
        );
        assert!(
            !feed.put_below(b"e/f100/").expect("reads"),
            "no entry below a file name"
        );
        assert!(
            !feed.put_below(b"d/").expect("reads"),
            "nothing shows at the old place"
        );
        assert!(!feed.put_below(b"h/").expect("reads"));
        // A removed folder of 1,000 entries is skipped by a seek: the first entry after it costs
        // a few batches (about 100 node opens here, with the location lookups of small nodes),
        // where walking its entries takes more than four times that.
        let mut overlay = Overlay::new(usize::MAX, 0);
        overlay.remove_tree(b"d");
        let before = crate::tree::node_opens();
        let first: Vec<IndexEntry> = overlay
            .below(base, b"")
            .take(1)
            .collect::<Result<_, _>>()
            .expect("reads");
        let opens = crate::tree::node_opens() - before;
        assert_eq!(shown(&first), vec!["z -> [116]".to_string()]);
        assert!(
            opens <= 200,
            "{opens} node opens for the first entry after a removed folder"
        );
    });
}

/// The base is asked once for a path the changes name, however often the feed is read: the
/// checks of the writer rules, the edit and the final check each read the stream (the first two
/// of one feed), and a point change costs the base a lookup each time otherwise.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_feed_looks_a_changed_path_up_in_the_base_once_however_often_it_is_read() {
    NodeLimits::writing_with(SMALL, || {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let changes: Vec<Change<'static>> = (0..100)
            .map(|n| Change::PutSymlink {
                path: path(&format!("d/f{n:03}")),
                target: SymlinkTarget::try_new(b"t").expect("target"),
            })
            .collect();
        let bytes = committed(
            vault
                .commit_to(&backend, Base::Empty, changes)
                .expect("commits"),
        );
        let root = vault.open_root(&bytes, &LastAccepted::Nothing);
        let reader = VaultReader::open(
            &backend,
            &vault.ring,
            TreeRoots::from(&root),
            ReadMode::Uncached,
            None,
        )
        .expect("opens");
        let mut overlay = Overlay::new(usize::MAX, 0);
        overlay.put(link("d/f050", b"changed"));
        overlay.put(link("d/new", b"new"));
        let feed = OverlayFeed::new(&overlay, Some(&reader));
        let read = |feed: &OverlayFeed<'_, '_>| -> (Vec<String>, u64) {
            let before = crate::tree::node_opens();
            let changes: Vec<_> = feed
                .stream()
                .map(|change| change.expect("reads"))
                .map(|(key, entry)| {
                    format!(
                        "{} {}",
                        String::from_utf8_lossy(&key),
                        entry.as_ref().map_or("removed".to_string(), show)
                    )
                })
                .collect();
            (changes, crate::tree::node_opens() - before)
        };
        let (first, first_opens) = read(&feed);
        let (second, second_opens) = read(&feed);
        assert_eq!(first, second, "the same changes every time");
        assert_eq!(first.len(), 2);
        assert!(first_opens > 0, "the base was read: {first_opens}");
        assert_eq!(second_opens, 0, "and not again: {second_opens}");
    });
}

/// What the base answers for a path the changes name is read by the stream itself, and never
/// from the batch that applying the changes left in the overlay (FS-88: nothing an earlier read
/// of the commit kept answers the final check). A rename of a link, applied (which reads the
/// source through the overlay's batch) and then streamed: the stream reads the source from the
/// base as many times as a stream of the same overlay with its batch dropped does.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_stream_reads_the_source_of_a_moved_entry_from_the_base_and_not_from_the_applying_batch() {
    NodeLimits::writing_with(SMALL, || {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let changes: Vec<Change<'static>> = fill()
            .iter()
            .map(|change| match change {
                Op::Link(p, t) => Change::PutSymlink {
                    path: path(p),
                    target: SymlinkTarget::try_new(t).expect("target"),
                },
                _ => unreachable!(),
            })
            .collect();
        let bytes = committed(
            vault
                .commit_to(&backend, Base::Empty, changes)
                .expect("commits"),
        );
        let root = vault.open_root(&bytes, &LastAccepted::Nothing);
        let reader = VaultReader::open(
            &backend,
            &vault.ring,
            TreeRoots::from(&root),
            ReadMode::Uncached,
            None,
        )
        .expect("opens");
        let opens_of_stream = |overlay: &Overlay| -> u64 {
            let feed = OverlayFeed::new(overlay, Some(&reader));
            let before = crate::tree::node_opens();
            let found: Vec<_> = feed.stream().map(|change| change.expect("reads")).collect();
            assert_eq!(found.len(), 2, "the old path goes and the new one comes");
            crate::tree::node_opens() - before
        };
        let mut overlay = Overlay::new(usize::MAX, 0);
        drive(&mut overlay, Some(&reader), &rename("z", "zz")).expect("renames");
        // Applying left the base's batch around the source.
        overlay.get(Some(&reader), b"z").expect("reads");
        let warm = opens_of_stream(&overlay);
        overlay.clear_window();
        let cold = opens_of_stream(&overlay);
        assert_eq!(warm, cold, "the stream read the batch the commit had kept");
    });
}

/// What a walk over many moved folders holds: the folders moved into one parent each make a
/// segment, and a walk of the parent reaches them one after the other, so it holds the batch of
/// the segment it is at and not one for each of them. A merge that began every segment at once
/// held an entry for each of the segments and then a batch beside them.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_walk_over_many_moved_folders_holds_the_entries_of_the_one_it_is_at() {
    NodeLimits::writing_with(SMALL, || {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let folders = 40;
        let per = 25;
        let changes: Vec<Change<'static>> = (0..folders)
            .flat_map(|f| {
                (0..per).map(move |n| Change::PutSymlink {
                    path: path(&format!("p/x{f:02}/f{n:02}")),
                    target: SymlinkTarget::try_new(&[b't'; 4000]).expect("target"),
                })
            })
            .collect();
        let bytes = committed(
            vault
                .commit_to(&backend, Base::Empty, changes)
                .expect("commits"),
        );
        let root = vault.open_root(&bytes, &LastAccepted::Nothing);
        let reader = VaultReader::open(
            &backend,
            &vault.ring,
            TreeRoots::from(&root),
            ReadMode::Cached,
            None,
        )
        .expect("opens");
        let mut overlay = Overlay::new(usize::MAX, 0);
        for f in 0..folders {
            overlay
                .rename(
                    format!("p/x{f:02}").as_bytes(),
                    format!("q/x{f:02}").as_bytes(),
                )
                .expect("renames");
        }
        overlay.rename(b"q", b"r").expect("renames the parent");
        let before = HELD_ENTRIES.with(|held| held.get().0);
        HELD_ENTRIES.with(|held| held.set((before, before)));
        let walked = overlay.below(Some(&reader), b"r").count();
        assert_eq!(walked, folders * (per + 1), "every entry shows once");
        let (now, peak) = HELD_ENTRIES.with(std::cell::Cell::get);
        assert_eq!(now, before, "nothing is held after the walk");
        assert!(
            peak - before <= per + 10,
            "held {} entries of the base at once for {folders} segments of {per}",
            peak - before
        );
    });
}

/// A removal or a rename of a folder holds a few segments and holes and no entry, whatever the
/// folder holds, and the same folder renamed over and over holds the same: where a removal was
/// kept for every path of the folder and every rename grew it.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_change_of_a_folder_holds_a_few_segments_and_holes_and_no_entries() {
    NodeLimits::writing_with(SMALL, || {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let changes: Vec<Change<'static>> = (0..40)
            .map(|n| Change::PutSymlink {
                path: path(&format!("d/f{n:02}")),
                target: SymlinkTarget::try_new(b"t").expect("target"),
            })
            .collect();
        let bytes = committed(
            vault
                .commit_to(&backend, Base::Empty, changes)
                .expect("commits"),
        );
        let root = vault.open_root(&bytes, &LastAccepted::Nothing);
        let reader = VaultReader::open(
            &backend,
            &vault.ring,
            TreeRoots::from(&root),
            ReadMode::Cached,
            None,
        )
        .expect("opens");
        let base = Some(&reader);
        let mut overlay = Overlay::new(usize::MAX, 0);
        overlay.remove_tree(b"d");
        assert_eq!(overlay.held(), (0, 1, 1), "one hole, no entry removed");
        // The same folder again, and a path inside it, are out already: no second hole.
        overlay.remove_tree(b"d");
        overlay.remove_tree(b"d/f01");
        assert_eq!(overlay.held(), (0, 1, 1), "a hole is held once");
        let mut overlay = Overlay::new(usize::MAX, 0);
        overlay.rename(b"d", b"e").expect("renames");
        assert_eq!(overlay.held(), (0, 2, 1), "one segment and one hole");
        for round in 0..100 {
            let (from, to) = if round % 2 == 0 {
                ("e", "d")
            } else {
                ("d", "e")
            };
            overlay
                .rename(from.as_bytes(), to.as_bytes())
                .expect("renames");
            let (explicit, segments, holes) = overlay.held();
            assert!(
                explicit == 0 && segments <= 3 && holes <= 3,
                "round {round}: {explicit} entries, {segments} segments, {holes} holes"
            );
        }
        // After 101 renames the folder is at `e`, with all its entries; one more and it is back.
        assert_eq!(overlay.below(base, b"e").count(), 40);
        assert_eq!(overlay.below(base, b"d").count(), 0);
        overlay.rename(b"e", b"d").expect("renames");
        assert_eq!(overlay.below(base, b"d").count(), 40);
        assert_eq!(
            overlay.changes(base).count(),
            0,
            "back where it was: no change"
        );
    });
}

mod random {
    use proptest::prelude::*;

    use super::*;
    use crate::test_data::cases;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(cases(8)))]

        #[test]
        #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
        fn random_changes_of_folders_give_the_answers_of_a_map(
            rounds in prop::collection::vec(
                prop::collection::vec((any::<u8>(), any::<u32>(), any::<u32>()), 1..10),
                1..4,
            ),
        ) {
            let rounds: Vec<Vec<Op>> = rounds
                .into_iter()
                .map(|round| round.into_iter().map(|(k, a, b)| op(k, a, b)).collect())
                .collect();
            run(&rounds);
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(cases(256)))]

        #[test]
        #[ignore = "slow: 256 cases take about 4 minutes on 4 CPUs"]
        fn random_changes_of_folders_give_the_answers_of_a_map_deep(
            rounds in prop::collection::vec(
                prop::collection::vec((any::<u8>(), any::<u32>(), any::<u32>()), 1..10),
                1..4,
            ),
        ) {
            let rounds: Vec<Vec<Op>> = rounds
                .into_iter()
                .map(|round| round.into_iter().map(|(k, a, b)| op(k, a, b)).collect())
                .collect();
            run(&rounds);
        }
    }
}

/// Removing nearly every file of a folder one by one, and reading the result, takes a time that
/// grows a little faster than the files, not with their square: a hole list that is scanned for
/// every path made a removal of all but 20 of 50,000 files take 389 s. The time is of the overlay
/// alone (the least of three runs, so a busy machine only makes the bound looser): five times
/// the files is 5 to 7 times the time, the square 25.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn removing_most_of_a_folder_path_by_path_costs_little_more_than_linear() {
    let work = |files: usize| {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let changes: Vec<Change<'static>> = (0..files)
            .map(|n| Change::PutSymlink {
                path: path(&format!("d/f{n:05}")),
                target: SymlinkTarget::try_new(b"t").expect("target"),
            })
            .collect();
        let bytes = committed(
            vault
                .commit_to(&backend, Base::Empty, changes)
                .expect("commits"),
        );
        let root = vault.open_root(&bytes, &LastAccepted::Nothing);
        // Packs are kept, so the time is the overlay's and not a backend read for each lookup.
        let packs = crate::table::PackCache::new(256 << 20);
        let reader = VaultReader::open(
            &backend,
            &vault.ring,
            TreeRoots::from(&root),
            ReadMode::Cached,
            Some(&packs),
        )
        .expect("opens");
        let base = Some(&reader);
        (0..3)
            .map(|_| {
                let started = std::time::Instant::now();
                let mut overlay = Overlay::new(usize::MAX, 0);
                for n in 20..files {
                    overlay
                        .remove(base, format!("d/f{n:05}").as_bytes())
                        .expect("removes");
                }
                assert_eq!(overlay.below(base, b"d").count(), 20, "the rest shows");
                let changes = overlay.changes(base).count();
                assert_eq!(changes, files - 20, "every removal is a change");
                started.elapsed()
            })
            .min()
            .expect("three runs")
    };
    let (small, large) = (work(4_000), work(20_000));
    assert!(
        large < small * 12,
        "{small:?} for 4,000 files and {large:?} for 20,000: more than 12 times"
    );
}
