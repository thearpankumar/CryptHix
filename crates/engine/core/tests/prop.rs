//! Property tests of the whole path: any sequence of commits of files around every chunk, pack
//! and padding edge, ordinary and secret, reads back exactly what a simple model says.

mod vault;

use std::collections::BTreeMap;

use crypthix_core::blob::ObjectClass;
use crypthix_core::error::WriteError;
use crypthix_core::root::LastAccepted;
use crypthix_core::write::{Base, Change};
use crypthix_testkit::MemoryBackend;
use crypthix_types::backend::ReadMode;
use crypthix_types::format_error::FormatError;
use proptest::prelude::*;
use vault::{TestVault, committed, noise, path, put_owned};

const EDGES: [usize; 14] = [
    0, 1, 6, 70, 4095, 65_535, 65_536, 65_537, 262_144, 1_048_575, 1_048_576, 1_048_577, 1_500_000,
    2_200_000,
];
const NAMES: [&str; 4] = ["a", "d/b", "d/e/c", "z"];

#[derive(Clone, Debug)]
enum Op {
    Put {
        name: usize,
        class: bool,
        len: usize,
        kind: u8,
        seed: u64,
    },
    Remove {
        name: usize,
    },
}

fn bytes(len: usize, kind: u8, seed: u64) -> Vec<u8> {
    match kind % 4 {
        0 => noise(len, seed),
        1 => vec![0; len],
        2 => b"abcdefghij".iter().copied().cycle().take(len).collect(),
        _ => {
            let mut data = noise(len, seed);
            let half = data.len() / 2;
            data[half..].fill(7);
            data
        }
    }
}

fn class_of(secret: bool) -> ObjectClass {
    if secret {
        ObjectClass::Secret
    } else {
        ObjectClass::Ordinary
    }
}

fn changes_of(ops: &[Op]) -> Vec<Change<'static>> {
    ops.iter()
        .map(|op| match *op {
            Op::Put {
                name,
                class,
                len,
                kind,
                seed,
            } => put_owned(NAMES[name], class_of(class), bytes(len, kind, seed)),
            Op::Remove { name } => Change::Remove(path(NAMES[name])),
        })
        .collect()
}

/// `ops` with the `Remove` that FS-96 rule 8 asks for before every put that changes the class of
/// a committed file. A path removed earlier in the commit has no committed file to continue.
fn with_class_changes_made_explicit(ops: &[Op], committed: &BTreeMap<usize, bool>) -> Vec<Op> {
    let mut continued = committed.clone();
    let mut explicit = Vec::new();
    for op in ops {
        match *op {
            Op::Put { name, class, .. } => {
                if continued.get(&name).is_some_and(|held| *held != class) {
                    explicit.push(Op::Remove { name });
                    continued.remove(&name);
                }
            }
            Op::Remove { name } => {
                continued.remove(&name);
            }
        }
        explicit.push(op.clone());
    }
    explicit
}

/// `ops` without the second put of a path that the commit already made (FS-96 rule 7: refused
/// with `AlreadyMade`); a `Remove` of the path in between makes a new object, which is allowed.
fn without_second_puts(ops: &[Op]) -> Vec<Op> {
    let mut made = std::collections::BTreeSet::new();
    let mut kept = Vec::new();
    for op in ops {
        match *op {
            Op::Put { name, .. } if !made.insert(name) => continue,
            Op::Remove { name } => {
                made.remove(&name);
            }
            Op::Put { .. } => {}
        }
        kept.push(op.clone());
    }
    kept
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        3 => (0..NAMES.len(), any::<bool>(), prop::sample::select(EDGES.to_vec()), any::<u8>(), any::<u64>())
            .prop_map(|(name, class, len, kind, seed)| Op::Put { name, class, len, kind, seed }),
        1 => (0..NAMES.len()).prop_map(|name| Op::Remove { name }),
    ]
}

/// The cases of a run: `PROPTEST_CASES` as for every property test (the deep run sets 4096), and
/// 16 without it, since one case commits files of up to 2.2 MB, several times, in debug code.
fn cases() -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|text| text.parse().ok())
        .unwrap_or(16)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: cases(), ..ProptestConfig::default() })]

    #[test]
    fn any_sequence_of_commits_reads_back_what_the_model_says(
        commits in prop::collection::vec(prop::collection::vec(op(), 1..3), 1..3)
    ) {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let mut model: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut classes: BTreeMap<usize, bool> = BTreeMap::new();
        let mut current = None;
        for ops in commits {
            let base = || current.as_ref().map_or(Base::Empty, Base::After);
            let once = without_second_puts(&ops);
            if once.len() != ops.len() {
                // A second put of a path the commit made is refused, with nothing stored.
                let refused = vault.commit_to(&backend, base(), changes_of(&ops));
                prop_assert!(
                    matches!(
                        refused,
                        Err(WriteError::AlreadyMade | WriteError::Format(FormatError::Path))
                    ),
                    "a second put of a path was not refused"
                );
            }
            let explicit = with_class_changes_made_explicit(&once, &classes);
            if explicit.len() != once.len() {
                // A put that changes the class of a committed file without a `Remove` is refused.
                let refused = vault.commit_to(&backend, base(), changes_of(&once));
                prop_assert!(
                    matches!(refused, Err(WriteError::Format(FormatError::Path))),
                    "a class change without a Remove was not refused with Path"
                );
            }
            let file = committed(
                vault
                    .commit_to(&backend, base(), changes_of(&explicit))
                    .expect("commits"),
            );
            let mut staged = model.clone();
            for op in &explicit {
                match *op {
                    // The names never nest a file below a file, so every put is allowed.
                    Op::Put { name, class, len, kind, seed } => {
                        staged.insert(NAMES[name].to_owned(), bytes(len, kind, seed));
                        classes.insert(name, class);
                    }
                    Op::Remove { name } => {
                        staged.remove(NAMES[name]);
                        classes.remove(&name);
                    }
                }
            }
            let root = vault.open_root(&file, &LastAccepted::Nothing);
            model = staged;
            for (name, content) in &model {
                let read = vault.read_file(&backend, &root, name, ReadMode::Cached, None).expect("reads");
                prop_assert_eq!(&read, content, "{}", name);
            }
            let files: Vec<String> = vault
                .paths(&backend, &root)
                .into_iter()
                .filter(|p| NAMES.contains(&p.as_str()))
                .collect();
            let expected: Vec<String> = model.keys().cloned().collect();
            let mut sorted = expected;
            sorted.sort();
            prop_assert_eq!(files, sorted);
            current = Some(root);
        }
    }
}
