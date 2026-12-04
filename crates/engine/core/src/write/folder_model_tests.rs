//! What a list of changes means, as a plain map with the changes applied one at a time and the
//! error each can give, against the real writer and the real final check: the result, the exact
//! error and, for a refusal, that no root was put. It covers the changes of folders (renames
//! there and back, of renamed folders, names that sort just before and after a folder, changes
//! inside a moved or removed folder before and after it, removals in a moved folder, a folder
//! removed and made again, puts and links over removed entries, missing parents, refusals).

use std::collections::{BTreeMap, HashMap};

use crypthix_testkit::MemoryBackend;
use crypthix_types::backend::ReadMode;
use crypthix_types::format_error::FormatError;
use crypthix_types::store_key::StoreKey;

use crate::blob::ObjectClass;
use crate::error::WriteError;
use crate::index::{EntryKind, SymlinkTarget};
use crate::read::{TreeRoots, VaultReader};
use crate::root::{LastAccepted, OpenedRoot};
use crate::test_vault::{TestVault, path, put_owned};
use crate::tree::NodeLimits;
use crate::write::{Base, Change, CommitOutcome};

/// Nodes of 6 items at most, a natural cut after 3 items or more at 1 in 4: a vault of a few
/// dozen entries has an index of three or more levels, so a folder spans several nodes.
const SMALL: NodeLimits = NodeLimits {
    fanout: 6,
    max_bytes: 1 << 21,
    min_items: 3,
    target_shift: 2,
};

/// One change, with its paths as text.
#[derive(Clone, Debug)]
pub(crate) enum Op {
    Put(String, Vec<u8>),
    Mkdir(String),
    Link(String, Vec<u8>),
    Remove(String),
    RemoveTree(String),
    Rename(String, String),
}

/// Whether a file's version was made in the running commit, and then what its path held before.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Made {
    /// A version of an earlier commit.
    Before,
    /// Made in this commit, continuing `Some((token, version))` or a new object (`None`).
    Here(Option<(u32, u64)>),
}

/// What an entry of the model is. A file has the object it belongs to (`token`, the same for
/// every version and across renames), its version, and, while a commit runs, what the path held
/// before the commit if this commit made the version (`made`): a later put replaces a version
/// made in the commit and continues what the path held before it (FS-96 rule 7).
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Node {
    Dir,
    File {
        data: Vec<u8>,
        token: u32,
        version: u64,
        made: Made,
    },
    Link(Vec<u8>),
}

pub(crate) type Model = BTreeMap<String, Node>;

/// Why the model refuses a change: the error the writer must give.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Refusal {
    /// A rule of FS-96: `Path`.
    Path,
    /// A put of a path whose file the commit made (FS-96 rule 7): `AlreadyMade`.
    AlreadyMade,
}

fn ancestors(path: &str) -> Vec<String> {
    path.match_indices('/')
        .map(|(at, _)| path[..at].to_string())
        .collect()
}

fn has_below(model: &Model, path: &str) -> bool {
    let prefix = format!("{path}/");
    model.keys().any(|key| key.starts_with(&prefix))
}

/// Makes each missing ancestor a directory, shallowest first; an ancestor that is not one is the
/// refusal.
fn ensure_parents(model: &mut Model, path: &str) -> Result<(), Refusal> {
    for ancestor in ancestors(path) {
        match model.get(&ancestor) {
            None => {
                model.insert(ancestor, Node::Dir);
            }
            Some(Node::Dir) => {}
            Some(_) => return Err(Refusal::Path),
        }
    }
    Ok(())
}

/// Applies one change to the model: `Err(Refusal::Path)` is the refusal (`Path`, FS-96), and the model is
/// then thrown away with the whole commit.
pub(crate) fn apply(model: &mut Model, op: &Op, next_token: &mut u32) -> Result<(), Refusal> {
    match op {
        Op::Put(p, data) => {
            ensure_parents(model, p)?;
            if has_below(model, p) {
                return Err(Refusal::Path);
            }
            let node = match model.get(p) {
                Some(Node::File {
                    token,
                    version,
                    made,
                    ..
                }) => {
                    if matches!(made, Made::Here(_)) {
                        return Err(Refusal::AlreadyMade);
                    }
                    new_version(data, Some((*token, *version)), next_token)
                }
                _ => new_version(data, None, next_token),
            };
            model.insert(p.clone(), node);
        }
        Op::Mkdir(p) => {
            ensure_parents(model, p)?;
            match model.get(p) {
                None => {
                    model.insert(p.clone(), Node::Dir);
                }
                Some(Node::Dir) => {}
                Some(_) => return Err(Refusal::Path),
            }
        }
        Op::Link(p, target) => {
            ensure_parents(model, p)?;
            if has_below(model, p) {
                return Err(Refusal::Path);
            }
            model.insert(p.clone(), Node::Link(target.clone()));
        }
        Op::Remove(p) => {
            if has_below(model, p) {
                return Err(Refusal::Path);
            }
            model.remove(p);
        }
        Op::RemoveTree(p) => {
            let prefix = format!("{p}/");
            model.retain(|key, _| key != p && !key.starts_with(&prefix));
        }
        Op::Rename(from, to) => {
            let inside = to.starts_with(&format!("{from}/"));
            if !model.contains_key(from) || inside || from == to || model.contains_key(to) {
                return Err(Refusal::Path);
            }
            ensure_parents(model, to)?;
            let prefix = format!("{from}/");
            let moved: Vec<(String, Node)> = model
                .iter()
                .filter(|(key, _)| *key == from || key.starts_with(&prefix))
                .map(|(key, node)| (key.clone(), node.clone()))
                .collect();
            for (key, _) in &moved {
                model.remove(key);
            }
            for (key, node) in moved {
                model.insert(format!("{to}{}", &key[from.len()..]), node);
            }
        }
    }
    Ok(())
}

/// The file a put makes: the next version of `before`, or a new object at version 1.
fn new_version(data: &[u8], before: Option<(u32, u64)>, next_token: &mut u32) -> Node {
    let (token, version) = before.map_or_else(
        || {
            *next_token += 1;
            (*next_token, 1)
        },
        |(token, version)| (token, version + 1),
    );
    Node::File {
        data: data.to_vec(),
        token,
        version,
        made: Made::Here(before),
    }
}

fn change(op: &Op) -> Change<'static> {
    match op {
        Op::Put(p, data) => put_owned(p, ObjectClass::Ordinary, data.clone()),
        Op::Mkdir(p) => Change::MakeDirectory(path(p)),
        Op::Link(p, target) => Change::PutSymlink {
            path: path(p),
            target: SymlinkTarget::try_new(target).expect("a target"),
        },
        Op::Remove(p) => Change::Remove(path(p)),
        Op::RemoveTree(p) => Change::RemoveTree(path(p)),
        Op::Rename(from, to) => Change::Rename {
            from: path(from),
            to: path(to),
        },
    }
}

fn roots_in(backend: &MemoryBackend) -> usize {
    backend
        .files()
        .keys()
        .filter(|key| matches!(key, StoreKey::Root(_)))
        .count()
}

/// The vault, the model and what links them across commits.
pub(crate) struct World {
    vault: TestVault,
    backend: MemoryBackend,
    root: Option<OpenedRoot>,
    model: Model,
    next_token: u32,
    /// The object ID the real vault gave each token, one token for one object.
    ids: HashMap<u32, Vec<u8>>,
}

impl World {
    pub(crate) fn new() -> Self {
        Self {
            vault: TestVault::new(),
            backend: MemoryBackend::new(),
            root: None,
            model: Model::new(),
            next_token: 0,
            ids: HashMap::new(),
        }
    }

    /// Runs one commit of `ops` and compares everything with the model; returns whether it was
    /// refused.
    pub(crate) fn commit(&mut self, ops: &[Op], what: &str) -> bool {
        let mut next = self.model.clone();
        let mut token = self.next_token;
        let expected: Result<(), Refusal> = ops
            .iter()
            .try_for_each(|op| apply(&mut next, op, &mut token));
        let before = roots_in(&self.backend);
        let changes: Vec<Change<'static>> = ops.iter().map(change).collect();
        let base = self.root.as_ref().map_or(Base::Empty, Base::After);
        let outcome = self.vault.commit_to(&self.backend, base, changes);
        match (expected, outcome) {
            (Ok(()), Ok(CommitOutcome::Committed(sealed))) => {
                let file = sealed.bytes().to_vec();
                let last = self.root.as_ref().map_or(LastAccepted::Nothing, |root| {
                    LastAccepted::Root(root.accepted())
                });
                self.root = Some(self.vault.open_root(&file, &last));
                for node in next.values_mut() {
                    if let Node::File { made, .. } = node {
                        *made = Made::Before;
                    }
                }
                self.model = next;
                self.next_token = token;
                self.check(what);
                false
            }
            (Err(Refusal::Path), Err(WriteError::Format(FormatError::Path)))
            | (Err(Refusal::AlreadyMade), Err(WriteError::AlreadyMade)) => {
                assert_eq!(roots_in(&self.backend), before, "{what}: a root was put");
                true
            }
            (expected, outcome) => {
                panic!("{what}: the model says {expected:?}, the writer gave {outcome:?}")
            }
        }
    }

    fn check(&mut self, what: &str) {
        let root = self.root.as_ref().expect("a root");
        let reader = VaultReader::open(
            &self.backend,
            &self.vault.ring,
            TreeRoots::from(root),
            ReadMode::Uncached,
            None,
        )
        .expect("opens");
        let counts = reader.verify_trees().expect("every tree reads whole");
        assert_eq!(counts.index, self.model.len() as u64, "{what}: count");
        let listed: Vec<String> = self.vault.paths(&self.backend, root);
        let mut sorted = listed.clone();
        sorted.sort();
        assert_eq!(listed, sorted, "{what}: listing order");
        assert_eq!(
            sorted,
            self.model.keys().cloned().collect::<Vec<_>>(),
            "{what}: paths"
        );
        for (p, node) in &self.model {
            let entry = self
                .vault
                .entry_of(&self.backend, root, p)
                .unwrap_or_else(|| panic!("{what}: {p} missing"));
            match (node, entry.kind()) {
                (Node::Dir, EntryKind::Directory) => {}
                (Node::Link(target), EntryKind::Symlink(found)) => {
                    assert_eq!(found.as_bytes(), target.as_slice(), "{what}: target of {p}");
                }
                (
                    Node::File {
                        data,
                        token,
                        version,
                        ..
                    },
                    EntryKind::File(file),
                ) => {
                    assert_eq!(file.object_version, *version, "{what}: version of {p}");
                    let id = file.object_id.as_bytes().to_vec();
                    if let Some(known) = self.ids.get(token) {
                        assert_eq!(*known, id, "{what}: object of {p}");
                    } else {
                        assert!(
                            !self.ids.values().any(|other| *other == id),
                            "{what}: {p} shares an object that another token has"
                        );
                        self.ids.insert(*token, id);
                    }
                    let read = self
                        .vault
                        .read_file(&self.backend, root, p, ReadMode::Uncached, None)
                        .unwrap_or_else(|error| panic!("{what}: {p}: {error:?}"));
                    assert_eq!(&read, data, "{what}: content of {p}");
                }
                _ => panic!("{what}: {p} is of another kind"),
            }
        }
    }
}

/// Runs `rounds` of changes in a vault with small nodes, starting from `fill`.
pub(crate) fn run(fill: &[Op], rounds: &[Vec<Op>]) -> usize {
    NodeLimits::writing_with(SMALL, || {
        let mut world = World::new();
        assert!(!world.commit(fill, "fill"), "the fill is valid");
        let mut refused = 0;
        for (n, ops) in rounds.iter().enumerate() {
            refused += usize::from(world.commit(ops, &format!("round {n}: {ops:?}")));
        }
        refused
    })
}

fn p(text: &str) -> String {
    text.to_string()
}

fn put(text: &str, byte: u8) -> Op {
    Op::Put(p(text), vec![byte; 5 + usize::from(byte % 7)])
}

/// A folder `a` with files and a subfolder, neighbours that sort just before and after it
/// (`a-` < `a/` < `a0`), and enough other entries for three levels.
pub(crate) fn fill() -> Vec<Op> {
    let mut ops = Vec::new();
    for top in ["a", "a-", "a0", "b"] {
        for n in 0..6u8 {
            ops.push(put(&format!("{top}/f{n}"), n));
        }
        for n in 0..3u8 {
            ops.push(put(&format!("{top}/s/g{n}"), 10 + n));
        }
    }
    ops.push(put("z", 99));
    ops
}

#[cfg(test)]
mod scripts {
    use super::*;

    fn rename(from: &str, to: &str) -> Op {
        Op::Rename(p(from), p(to))
    }

    fn rounds(script: &[Vec<Op>]) -> usize {
        run(&fill(), script)
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_rename_there_and_back_and_of_a_renamed_folder() {
        let refused = rounds(&[
            vec![rename("a", "c"), rename("c", "a")],
            vec![rename("a", "c")],
            vec![rename("c", "d"), rename("d", "e/f"), rename("e/f", "g")],
            vec![rename("g", "a"), rename("a/s", "a/t"), rename("a/t", "a/s")],
        ]);
        assert_eq!(refused, 0);
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn names_that_sort_just_before_and_after_a_folder_are_left_alone() {
        let refused = rounds(&[
            vec![rename("a", "a1")],
            vec![rename("a-", "a/x")],
            vec![Op::RemoveTree(p("a0")), put("a0", 1)],
            vec![Op::RemoveTree(p("a")), Op::RemoveTree(p("a-"))],
            vec![rename("a0", "a"), rename("b", "a-")],
            // The new names of two folders sit between the others.
            vec![rename("a", "a-/y"), Op::Mkdir(p("a")), put("a/f0", 3)],
        ]);
        assert_eq!(refused, 0);
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn changes_inside_a_moved_or_removed_folder_before_and_after_it() {
        let refused = rounds(&[
            vec![
                put("a/f0", 50),
                Op::Remove(p("a/f1")),
                rename("a", "m"),
                put("m/f2", 51),
                Op::Remove(p("m/s/g0")),
                put("m/new", 52),
                Op::Link(p("m/lnk"), b"t".to_vec()),
            ],
            vec![
                put("m/f0", 60),
                Op::RemoveTree(p("m/s")),
                rename("m", "n"),
                put("n/s/again", 61),
                Op::Remove(p("n/f3")),
            ],
            vec![
                Op::RemoveTree(p("n")),
                put("n/x", 70),
                rename("n", "o"),
                Op::RemoveTree(p("o")),
            ],
        ]);
        assert_eq!(refused, 0);
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_folder_removed_and_made_again_and_puts_and_links_over_removed_entries() {
        let refused = rounds(&[
            vec![Op::RemoveTree(p("b")), Op::Mkdir(p("b")), put("b/f0", 8)],
            vec![Op::RemoveTree(p("b")), put("b", 9)],
            vec![Op::Remove(p("b")), Op::Link(p("b"), b"x".to_vec())],
            vec![Op::Remove(p("b")), Op::Mkdir(p("b")), put("b/q/r/s", 4)],
            vec![
                Op::RemoveTree(p("a/s")),
                put("a/s", 5),
                Op::Remove(p("a/s")),
                Op::Link(p("a/s"), b"y".to_vec()),
                Op::Remove(p("a/s")),
                Op::Mkdir(p("a/s")),
                put("a/s/h", 6),
            ],
        ]);
        assert_eq!(refused, 0);
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_path_put_over_a_removed_folder_and_renamed_moves_only_what_was_put() {
        let refused = rounds(&[
            vec![Op::RemoveTree(p("a")), put("a", 1), rename("a", "x")],
            vec![
                Op::RemoveTree(p("a/s")),
                Op::Link(p("a/s"), b"t".to_vec()),
                rename("a", "w"),
                rename("w", "y"),
            ],
        ]);
        assert_eq!(refused, 0);
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_path_put_below_a_removed_folder_and_renamed_moves_only_what_was_put() {
        let refused = rounds(&[
            vec![
                Op::RemoveTree(p("a")),
                Op::Mkdir(p("a")),
                Op::Link(p("a/s"), b"t".to_vec()),
                rename("a/s", "x"),
            ],
            vec![
                Op::RemoveTree(p("a")),
                Op::Mkdir(p("a")),
                Op::Link(p("a/n"), b"t".to_vec()),
                rename("a/n", "y"),
                rename("y", "a/s"),
            ],
        ]);
        assert_eq!(refused, 0);
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_folder_moved_into_another_that_is_moved_keeps_what_was_removed_from_it() {
        let refused = rounds(&[
            vec![
                rename("b", "a/n0"),
                Op::RemoveTree(p("a/n0/s")),
                Op::Remove(p("a/n0/f1")),
                rename("a", "c"),
            ],
            vec![rename("c", "a"), put("a/n0/f1", 7), rename("a/n0", "q")],
        ]);
        assert_eq!(refused, 0);
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_put_continues_the_committed_version_and_a_second_put_of_a_path_is_refused() {
        let refused = rounds(&[
            vec![put("a/f0", 1), put("new", 3)],
            vec![rename("a", "c"), put("c/f0", 5)],
            vec![Op::Remove(p("c/f0")), put("c/f0", 7)],
            // A second put of a path the commit made is refused, with no root.
            vec![put("a/f0", 1), put("a/f0", 2)],
            vec![put("fresh", 3), put("fresh", 4)],
            vec![put("fresh", 3), rename("fresh", "moved"), put("moved", 4)],
        ]);
        assert_eq!(refused, 3);
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn refusals_give_path_and_put_no_root() {
        let refused = rounds(&[
            // A missing source, a target that exists, the new place inside the old one, the same
            // name.
            vec![rename("nope", "x")],
            vec![rename("a", "b")],
            vec![rename("a", "a/x")],
            vec![rename("a", "a")],
            // A parent that is a file, a file with entries below it, a removal with entries below.
            vec![put("z/child", 1)],
            vec![put("a", 1)],
            vec![Op::Link(p("a"), b"t".to_vec())],
            vec![Op::Remove(p("a"))],
            vec![rename("a", "z/child")],
            vec![Op::Mkdir(p("z"))],
            // Valid changes before the refused one do not survive, and after it nothing runs.
            vec![put("fresh", 1), Op::RemoveTree(p("b")), rename("nope", "x")],
            // A refusal that depends on an earlier change of the same commit.
            vec![Op::RemoveTree(p("a")), put("a", 1), put("a/x", 1)],
            vec![rename("a", "e"), rename("a", "f")],
            vec![rename("a", "e"), put("e/f0", 1), Op::Remove(p("e"))],
        ]);
        assert_eq!(refused, 14, "every one of the 14 commits is refused");
    }
}

#[cfg(test)]
mod random {
    use proptest::prelude::*;

    use super::*;
    use crate::test_data::cases;

    /// Names that collide on purpose: tops that sort next to each other, one level of folders,
    /// files, and the tops themselves.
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
        match kind % 12 {
            0..=2 => Op::Put(first, vec![(b % 251) as u8; 1 + (b % 9) as usize]),
            3 => Op::Mkdir(first),
            4 => Op::Link(first, vec![(b % 250) as u8 + 1; 1 + (b % 5) as usize]),
            5 => Op::Remove(first),
            6 | 7 => Op::RemoveTree(first),
            _ => Op::Rename(first, name(b)),
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(cases(24)))]

        /// Random lists of changes of folders and files in a vault of small nodes: the result
        /// equals the map, every refusal is `Path` with no root put.
        #[test]
        #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
        fn random_changes_of_folders_equal_the_model(
            rounds in prop::collection::vec(
                prop::collection::vec((any::<u8>(), any::<u32>(), any::<u32>()), 1..8),
                1..6,
            ),
        ) {
            let rounds: Vec<Vec<Op>> = rounds
                .into_iter()
                .map(|round| round.into_iter().map(|(k, a, b)| op(k, a, b)).collect())
                .collect();
            let _ = run(&fill(), &rounds);
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(cases(256)))]

        /// Random lists of changes of folders and files in a vault of small nodes: the result
        /// equals the map, every refusal is `Path` with no root put.
        #[test]
        #[ignore = "slow: 256 cases take about 4 minutes on 4 CPUs"]
        fn random_changes_of_folders_equal_the_model_deep(
            rounds in prop::collection::vec(
                prop::collection::vec((any::<u8>(), any::<u32>(), any::<u32>()), 1..8),
                1..6,
            ),
        ) {
            let rounds: Vec<Vec<Op>> = rounds
                .into_iter()
                .map(|round| round.into_iter().map(|(k, a, b)| op(k, a, b)).collect())
                .collect();
            let _ = run(&fill(), &rounds);
        }
    }
}
