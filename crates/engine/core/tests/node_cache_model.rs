//! The cache of verified nodes over a real pack-backed store, against a model: reads of a vault
//! through one cache that lives across commits, on stores that lie and fail, in both orders of
//! a cached and an uncached reader, never give a wrong answer, and a keyring that lacks the
//! epoch, or holds only another epoch, is refused with the same error whether the node is cached
//! or not.

mod vault;

use std::collections::BTreeSet;

use crypthix_core::blob::ObjectClass;
use crypthix_core::read::{TreeRoots, VaultReader};
use crypthix_core::root::{LastAccepted, OpenedRoot};
use crypthix_core::table::{EpochKeyring, EpochKeys};
use crypthix_core::tree::NodeCache;
use crypthix_core::write::{Base, Change};
use crypthix_crypto::key::KdfKey;
use crypthix_testkit::MemoryBackend;
use crypthix_types::backend::ReadMode;
use crypthix_types::id::Epoch;
use proptest::prelude::*;
use vault::tampered::{ALL_LIES, Tampered};
use vault::{TestVault, committed, path, put_owned};

const FILES: usize = 24;

fn name(i: usize) -> String {
    format!("d{}/f{i:02}", i % 3)
}

#[derive(Clone, Debug)]
enum Op {
    /// Look a path up through a cached and an uncached reader, in both orders, on stores that lie
    /// on read `at` (a lie of kind `lie`) when `at` is below 40, else tell the truth.
    Read {
        i: usize,
        at: u64,
        lie: usize,
    },
    /// The same with a keyring that holds no epoch.
    ReadWithoutKeys(usize),
    /// The same with a keyring that holds another epoch than the one the nodes are sealed under.
    ReadWithAnotherEpoch(usize),
    /// A commit that puts or removes a file.
    Put(usize),
    Remove(usize),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        4 => (0..FILES, 0..80u64, 0..ALL_LIES.len()).prop_map(|(i, at, lie)| Op::Read { i, at, lie }),
        1 => (0..FILES).prop_map(Op::ReadWithoutKeys),
        1 => (0..FILES).prop_map(Op::ReadWithAnotherEpoch),
        2 => (0..FILES).prop_map(Op::Put),
        1 => (0..FILES).prop_map(Op::Remove),
    ]
}

struct World {
    vault: TestVault,
    backend: MemoryBackend,
    root: OpenedRoot,
    model: BTreeSet<usize>,
    cache: NodeCache,
}

impl World {
    fn new() -> Self {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let file = committed(
            vault
                .commit_to(
                    &backend,
                    Base::Empty,
                    (0..FILES / 2)
                        .map(|i| put_owned(&name(i), ObjectClass::Ordinary, vec![1; 40]))
                        .collect(),
                )
                .expect("commits"),
        );
        let root = vault.open_root(&file, &LastAccepted::Nothing);
        Self {
            vault,
            backend,
            root,
            model: (0..FILES / 2).collect(),
            cache: NodeCache::default(),
        }
    }

    fn commit(&mut self, change: Change<'static>) {
        let file = committed(
            self.vault
                .commit_to(&self.backend, Base::After(&self.root), vec![change])
                .expect("a commit on a store that tells the truth"),
        );
        self.root = self
            .vault
            .open_root(&file, &LastAccepted::Root(self.root.accepted()));
    }

    /// `Ok(whether the path is there)`, or the error as text, through a reader over a store that
    /// lies on read `at`, cached or not, with `ring`.
    fn look(
        &self,
        ring: &EpochKeyring,
        i: usize,
        lie: Option<(u64, usize)>,
        cached: bool,
    ) -> Result<bool, String> {
        let store = Tampered::new(
            MemoryBackend::from_files(self.backend.files()),
            lie.map(|(at, kind)| (at, ALL_LIES[kind])),
        );
        let mode = if cached {
            ReadMode::Cached
        } else {
            ReadMode::Uncached
        };
        let reader = VaultReader::open(&store, ring, TreeRoots::from(&self.root), mode, None)
            .map_err(|error| format!("{error:?}"))?;
        let reader = if cached {
            reader.with_node_cache(&self.cache)
        } else {
            reader
        };
        reader
            .entry(name(i).as_bytes())
            .map(|entry| entry.is_some())
            .map_err(|error| format!("{error:?}"))
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 24, ..ProptestConfig::default() })]

    /// With a store that tells the truth every answer is the model's, cached or not. With a lie
    /// or a failure on some read, an answer is the model's or an error: never another answer.
    #[test]
    fn a_cache_over_packs_never_changes_an_answer_and_never_invents_one(
        ops in proptest::collection::vec(op(), 1..14)
    ) {
        let mut world = World::new();
        for op in ops {
            match op {
                Op::Put(i) => {
                    world.commit(put_owned(&name(i), ObjectClass::Ordinary, vec![2; 40]));
                    world.model.insert(i);
                }
                Op::Remove(i) => {
                    if world.model.remove(&i) {
                        world.commit(Change::Remove(path(&name(i))));
                    }
                }
                Op::Read { i, at, lie } => {
                    let lie = (at < 40).then_some((at, lie));
                    let truth = world.model.contains(&i);
                    // Both orders: the cache is filled by reads of the other kind or not.
                    for cached_first in [true, false] {
                        let ring = &world.vault.ring;
                        let (first, second) = if cached_first {
                            (world.look(ring, i, lie, true), world.look(ring, i, lie, false))
                        } else {
                            let uncached = world.look(ring, i, lie, false);
                            (world.look(ring, i, lie, true), uncached)
                        };
                        for found in [&first, &second].into_iter().flatten() {
                            prop_assert_eq!(*found, truth, "a wrong answer {:?} for {}", lie, i);
                        }
                        if lie.is_none() {
                            prop_assert_eq!(first.clone(), Ok(truth));
                            prop_assert_eq!(second.clone(), Ok(truth));
                        }
                    }
                }
                Op::ReadWithoutKeys(i) => {
                    // Warm the cache first, then read with a keyring that holds no epoch: the
                    // same error from the cached and the uncached reader, and no answer.
                    let ring = &world.vault.ring;
                    prop_assert_eq!(world.look(ring, i, None, true), Ok(world.model.contains(&i)));
                    let empty = EpochKeyring::new(*ring.vault_id());
                    let cached = world.look(&empty, i, None, true);
                    let uncached = world.look(&empty, i, None, false);
                    prop_assert!(cached.is_err(), "answered without the epoch's key: {:?}", cached);
                    prop_assert_eq!(cached, uncached);
                }
                Op::ReadWithAnotherEpoch(i) => {
                    // The keys of epoch 3 only, from the same KEK: the nodes are sealed under
                    // epoch 2, and a hit in a warm cache must not be answered without it.
                    let ring = &world.vault.ring;
                    prop_assert_eq!(world.look(ring, i, None, true), Ok(world.model.contains(&i)));
                    let other_epoch = Epoch::try_new(3).expect("non-zero");
                    let kek = KdfKey::from_bytes([5; 32]).expect("non-zero");
                    let mut other = EpochKeyring::new(*ring.vault_id());
                    other
                        .insert(EpochKeys::derive(&kek, *ring.vault_id(), other_epoch).expect("derives"))
                        .expect("inserts");
                    let cached = world.look(&other, i, None, true);
                    let uncached = world.look(&other, i, None, false);
                    prop_assert!(cached.is_err(), "answered with the wrong epoch's keys: {:?}", cached);
                    prop_assert_eq!(cached, uncached);
                }
            }
        }
    }
}
