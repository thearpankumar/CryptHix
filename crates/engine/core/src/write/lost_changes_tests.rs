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
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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

mod history {
    //! Random histories of commits (put, replace, remove, remove a tree, rename, make a
    //! directory, link, several changes of one path in a commit, changes that change nothing,
    //! removals of all but a prefix, suffix or middle of the paths), run through the real writer
    //! and the real final check against a plain map. After every commit the list of paths, the
    //! kind of every entry, the content of every file and `verify_trees` must match the model.

    use std::collections::BTreeMap;

    use proptest::prelude::*;

    use super::*;
    use crypthix_types::backend::ReadMode;

    #[derive(Clone, Debug, PartialEq)]
    enum Node {
        Dir,
        File(Vec<u8>),
        Link(Vec<u8>),
    }

    type Model = BTreeMap<String, Node>;

    /// A path of the pool: directories d0 to d3, a nested level, and files of 16 names, so that
    /// histories collide and revisit paths.
    fn pool(seed: u32) -> String {
        let (top, nested, file) = (seed % 4, (seed / 4) % 3, (seed / 12) % 16);
        match nested {
            0 => format!("d{top}/f{file:02}"),
            1 => format!("d{top}/s{}/f{file:02}", file % 3),
            _ => format!("top{file:02}"),
        }
    }

    fn ancestors(path: &str) -> Vec<String> {
        path.match_indices('/')
            .map(|(at, _)| path[..at].to_string())
            .collect()
    }

    /// Whether every ancestor of `path` is a directory or missing.
    fn parents_ok(model: &Model, path: &str) -> bool {
        ancestors(path)
            .iter()
            .all(|a| matches!(model.get(a), None | Some(Node::Dir)))
    }

    fn make_parents(model: &mut Model, path: &str) {
        for a in ancestors(path) {
            model.entry(a).or_insert(Node::Dir);
        }
    }

    fn has_below(model: &Model, path: &str) -> bool {
        let prefix = format!("{path}/");
        model.keys().any(|k| k.starts_with(&prefix))
    }

    fn content(seed: u32) -> Vec<u8> {
        let len = 1 + (seed % 37) as usize;
        vec![(seed % 251) as u8; len]
    }

    /// One operation drawn from seeds against the model as it stands: the change, or none if
    /// the operation would be refused (the generator only draws valid changes).
    fn step(model: &mut Model, kind: u8, a: u32, b: u32) -> Vec<Change<'static>> {
        let p = pool(a);
        match kind % 14 {
            0..=3 => {
                if !parents_ok(model, &p) || has_below(model, &p) {
                    return Vec::new();
                }
                make_parents(model, &p);
                let data = content(b);
                model.insert(p.clone(), Node::File(data.clone()));
                vec![put_owned(&p, ObjectClass::Ordinary, data)]
            }
            4 | 5 => match model.get(&p) {
                Some(_) if !has_below(model, &p) => {
                    model.remove(&p);
                    vec![Change::Remove(path(&p))]
                }
                None => vec![Change::Remove(path(&p))],
                Some(_) => Vec::new(),
            },
            6 => {
                let prefix = format!("{p}/");
                model.retain(|k, _| *k != p && !k.starts_with(&prefix));
                vec![Change::RemoveTree(path(&p))]
            }
            7 | 8 => {
                let q = pool(b);
                let inside = q.starts_with(&format!("{p}/"));
                if !model.contains_key(&p)
                    || q == p
                    || inside
                    || model.contains_key(&q)
                    || !parents_ok(model, &q)
                {
                    return Vec::new();
                }
                let prefix = format!("{p}/");
                let moved: Vec<(String, Node)> = model
                    .iter()
                    .filter(|(k, _)| **k == p || k.starts_with(&prefix))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                for (k, _) in &moved {
                    model.remove(k);
                }
                make_parents(model, &q);
                for (k, v) in moved {
                    model.insert(format!("{q}{}", &k[p.len()..]), v);
                }
                vec![Change::Rename {
                    from: path(&p),
                    to: path(&q),
                }]
            }
            9 => {
                if !parents_ok(model, &p)
                    || matches!(model.get(&p), Some(Node::File(_) | Node::Link(_)))
                {
                    return Vec::new();
                }
                make_parents(model, &p);
                model.insert(p.clone(), Node::Dir);
                vec![Change::MakeDirectory(path(&p))]
            }
            10 => {
                if !parents_ok(model, &p) || has_below(model, &p) {
                    return Vec::new();
                }
                make_parents(model, &p);
                let target = content(b);
                model.insert(p.clone(), Node::Link(target.clone()));
                vec![Change::PutSymlink {
                    path: path(&p),
                    target: crate::index::SymlinkTarget::try_new(&target).expect("a target"),
                }]
            }
            // Remove everything except a prefix, a suffix or a middle range of the paths (and
            // the directories above what stays), at a length drawn from `b`.
            _ => {
                let keys: Vec<String> = model.keys().cloned().collect();
                if keys.is_empty() {
                    return Vec::new();
                }
                let keep = (b as usize) % (keys.len() + 1);
                let from = match kind % 3 {
                    0 => 0,
                    1 => keys.len() - keep,
                    _ => (a as usize) % (keys.len() - keep + 1),
                };
                let mut stays: std::collections::BTreeSet<String> =
                    keys[from..from + keep].iter().cloned().collect();
                for k in &keys[from..from + keep] {
                    stays.extend(ancestors(k));
                }
                let mut changes = Vec::new();
                for k in keys.iter().rev().filter(|k| !stays.contains(*k)) {
                    model.remove(k);
                    changes.push(Change::Remove(path(k)));
                }
                changes
            }
        }
    }

    fn check(
        vault: &TestVault,
        backend: &MemoryBackend,
        root: &OpenedRoot,
        model: &Model,
        what: &str,
    ) {
        let listed: Vec<String> = vault.paths(backend, root);
        let wanted: Vec<String> = model.keys().cloned().collect();
        let mut sorted = listed.clone();
        sorted.sort();
        assert_eq!(sorted, wanted, "{what}: paths");
        let reader = VaultReader::open(
            backend,
            &vault.ring,
            TreeRoots::from(root),
            ReadMode::Uncached,
            None,
        )
        .expect("opens");
        let counts = reader.verify_trees().expect("every tree reads whole");
        assert_eq!(counts.index, wanted.len() as u64, "{what}: count");
        for (p, node) in model {
            let entry = vault
                .entry_of(backend, root, p)
                .unwrap_or_else(|| panic!("{what}: {p} missing"));
            match (node, entry.kind()) {
                (Node::Dir, crate::index::EntryKind::Directory)
                | (Node::Link(_), crate::index::EntryKind::Symlink(_)) => {}
                (Node::File(data), crate::index::EntryKind::File(_)) => {
                    let read = vault
                        .read_file(backend, root, p, ReadMode::Uncached, None)
                        .unwrap_or_else(|error| panic!("{what}: {p}: {error:?}"));
                    assert_eq!(&read, data, "{what}: content of {p}");
                }
                _ => panic!("{what}: {p} is of another kind"),
            }
        }
    }

    fn cases(default: u32) -> u32 {
        std::env::var("PROPTEST_CASES")
            .ok()
            .and_then(|t| t.parse().ok())
            .unwrap_or(default)
    }

    /// Operations: (kind, path seed, second seed).
    fn ops() -> impl Strategy<Value = Vec<(u8, u32, u32)>> {
        prop::collection::vec((any::<u8>(), any::<u32>(), any::<u32>()), 0..9)
    }

    fn run(limits: NodeLimits, fill: usize, rounds: &[Vec<(u8, u32, u32)>]) {
        run_with_cache(limits, crate::tree::DEFAULT_NODE_CACHE_BYTES, fill, rounds);
    }

    fn run_with_cache(
        limits: NodeLimits,
        cache: usize,
        fill: usize,
        rounds: &[Vec<(u8, u32, u32)>],
    ) {
        NodeLimits::writing_with(limits, || {
            let mut vault = TestVault::new();
            vault.limits.node_cache_bytes = cache;
            let backend = MemoryBackend::new();
            let mut model = Model::new();
            // The first commit makes enough files for trees of three levels or more.
            let mut first = Vec::new();
            for n in 0..fill {
                let p = format!("d{}/f{n:02}", n % 4);
                make_parents(&mut model, &p);
                let data = content(u32::try_from(n).expect("small"));
                model.insert(p.clone(), Node::File(data.clone()));
                first.push(put_owned(&p, ObjectClass::Ordinary, data));
            }
            let mut dirs: Vec<Change<'static>> = (0..4)
                .filter(|d| model.contains_key(&format!("d{d}")))
                .map(|d| Change::MakeDirectory(path(&format!("d{d}"))))
                .collect();
            dirs.append(&mut first);
            let bytes = committed(
                vault
                    .commit_to(&backend, Base::Empty, dirs)
                    .expect("first commit"),
            );
            let mut root = vault.open_root(&bytes, &LastAccepted::Nothing);
            assert!(
                TreeRoots::from(&root).index.level >= 2,
                "an index of three levels or more"
            );
            check(&vault, &backend, &root, &model, "first commit");
            for (n, round) in rounds.iter().enumerate() {
                let mut changes = Vec::new();
                // The paths whose file this commit made: a second put of one is refused by the
                // writer (FS-96 rule 7), so a step that would make one is left out whole.
                let mut made = std::collections::BTreeSet::<Vec<u8>>::new();
                for (kind, a, b) in round {
                    let mut next = model.clone();
                    let produced = step(&mut next, *kind, *a, *b);
                    let twice = produced.iter().any(|change| {
                        matches!(change, Change::PutFile { path, .. } if made.contains(path.as_bytes()))
                    });
                    if twice {
                        continue;
                    }
                    model = next;
                    for change in &produced {
                        match change {
                            Change::PutFile { path, .. } => {
                                made.insert(path.as_bytes().to_vec());
                            }
                            Change::Remove(path) | Change::PutSymlink { path, .. } => {
                                made.remove(path.as_bytes());
                            }
                            Change::Rename { from, to } => {
                                let (from, to) = (from.as_bytes(), to.as_bytes());
                                let moved: Vec<Vec<u8>> = made
                                    .iter()
                                    .filter(|k| {
                                        k.as_slice() == from
                                            || (k.starts_with(from) && k[from.len()] == b'/')
                                    })
                                    .cloned()
                                    .collect();
                                for k in moved {
                                    made.remove(&k);
                                    let mut renamed = to.to_vec();
                                    renamed.extend_from_slice(&k[from.len()..]);
                                    made.insert(renamed);
                                }
                            }
                            _ => {}
                        }
                    }
                    changes.extend(produced);
                }
                let bytes = committed(
                    vault
                        .commit_to(&backend, Base::After(&root), changes)
                        .unwrap_or_else(|error| panic!("round {n}: {error:?}")),
                );
                root = vault.open_root(&bytes, &LastAccepted::Nothing);
                check(&vault, &backend, &root, &model, &format!("round {n}"));
            }
        });
    }

    // About 2 s a case (a vault of 40 to 70 files and up to four commits, each read whole by the
    // model check): 8 cases by default, about 10 s for each test in the main suite;
    // `PROPTEST_CASES=128` and the long checks' 4096 go deeper.
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(cases(8)))]

        /// Small nodes: trees of three or more levels from a few dozen files.
        #[test]
        #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
        fn histories_of_commits_equal_a_map_with_small_nodes(
            fill in 40usize..70,
            rounds in prop::collection::vec(ops(), 1..5),
        ) {
            run(SMALL, fill, &rounds);
        }

        /// A cache of verified nodes that is off, holds one node or a few: every history gives
        /// the same files as with the default cache (the check against the map is the same).
        #[test]
        #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
        fn histories_of_commits_equal_a_map_with_a_cache_of_any_size(
            cache in prop::sample::select(vec![0usize, 1, 14_000, 40_000, 200_000]),
            fill in 40usize..60,
            rounds in prop::collection::vec(ops(), 1..4),
        ) {
            run_with_cache(SMALL, cache, fill, &rounds);
        }

        /// Nodes cut by size and count only (no natural cuts): every cut forced.
        #[test]
        #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
        fn histories_of_commits_equal_a_map_when_every_cut_is_forced(
            fill in 40usize..60,
            rounds in prop::collection::vec(ops(), 1..4),
        ) {
            run(NodeLimits::sized(4, 1 << 21), fill, &rounds);
        }
    }
}
