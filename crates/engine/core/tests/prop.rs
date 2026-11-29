//! Property tests of the whole path: any sequence of commits of files around every chunk, pack
//! and padding edge, ordinary and secret, reads back exactly what a simple model says.

mod vault;

use std::collections::BTreeMap;

use crypthix_core::blob::ObjectClass;
use crypthix_core::root::LastAccepted;
use crypthix_core::write::{Base, Change};
use crypthix_testkit::MemoryBackend;
use crypthix_types::backend::ReadMode;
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
        let mut current = None;
        for ops in commits {
            let mut changes: Vec<Change<'static>> = Vec::new();
            let mut staged = model.clone();
            for op in ops {
                match op {
                    Op::Put { name, class, len, kind, seed } => {
                        let name = NAMES[name];
                        let class = if class { ObjectClass::Secret } else { ObjectClass::Ordinary };
                        let content = bytes(len, kind, seed);
                        // A file path used as a directory above is refused: only paths whose
                        // parents are directories are put (the names above never nest a file).
                        staged.insert(name.to_owned(), content.clone());
                        changes.push(put_owned(name, class, content));
                    }
                    Op::Remove { name } => {
                        let name = NAMES[name];
                        staged.remove(name);
                        changes.push(Change::Remove(path(name)));
                    }
                }
            }
            let base = current.as_ref().map_or(Base::Empty, Base::After);
            let file = committed(vault.commit_to(&backend, base, changes).expect("commits"));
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
