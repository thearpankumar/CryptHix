//! What the writer and the reader do with a store that fails or lies (M-45, FS-88, T-91): the
//! read-back aborts the commit and the root is not put; later damage is an error, never data.

mod vault;

use crypthix_core::blob::ObjectClass;
use crypthix_core::error::{ReadError, WriteError};
use crypthix_core::read::{TreeRoots, VaultReader};
use crypthix_core::root::{LastAccepted, OpenedRoot};
use crypthix_core::table::PackCache;
use crypthix_core::write::{Base, CommitOutcome};
use crypthix_testkit::{Fault, FaultBackend, MemoryBackend, OpKind, for_each_case};
use crypthix_types::backend::{BackendError, ReadMode};
use crypthix_types::format_error::FormatError;
use crypthix_types::store_key::StoreKey;
use vault::tampered::{ALL_LIES, Lie, Tampered};
use vault::{TestVault, committed, noise, put_owned};

fn files() -> Vec<(&'static str, ObjectClass, Vec<u8>)> {
    vec![
        ("d/small.txt", ObjectClass::Ordinary, noise(900, 1)),
        ("d/big.bin", ObjectClass::Ordinary, noise(200_000, 2)),
        ("secret", ObjectClass::Secret, noise(70_000, 3)),
    ]
}

fn changes() -> Vec<crypthix_core::write::Change<'static>> {
    files()
        .into_iter()
        .map(|(n, c, b)| put_owned(n, c, b))
        .collect()
}

fn is_root(key: &StoreKey) -> bool {
    matches!(key, StoreKey::Root(_))
}

fn roots_in(backend: &MemoryBackend) -> usize {
    backend.files().keys().filter(|k| is_root(k)).count()
}

/// The first commit with one lie on read number `n`. Returns the outcome and whether the lie
/// was told at all (the commit made at least `n + 1` reads).
fn first_commit_with(
    vault: &TestVault,
    n: u64,
    lie: Lie,
) -> (Result<CommitOutcome, WriteError>, bool, Tampered) {
    let backend = Tampered::new(MemoryBackend::new(), Some((n, lie)));
    let outcome = vault.commit_to(&backend, Base::Empty, changes());
    let applied = backend.applied();
    (outcome, applied, backend)
}

/// `assert!` for a case that runs on a worker thread: the error names the case and the first
/// failing case in order is the one `for_each_case` reports.
macro_rules! ensure {
    ($cond:expr, $($message:tt)+) => {
        if !$cond {
            return Err(format!($($message)+));
        }
    };
}

/// Runs `body(lie, n)` for every lie and every read number below `reads`, each pair once, on
/// several threads (the same cases as the two nested loops they replace), and fails with the
/// first failing pair in the order of those loops.
fn for_each_lie(reads: u64, body: impl Fn(Lie, u64) -> Result<(), String> + Sync) {
    let cases = ALL_LIES.len() as u64 * reads;
    for_each_case(cases, |case| {
        let lie = ALL_LIES[usize::try_from(case / reads).expect("small")];
        body(lie, case % reads)
    })
    .unwrap_or_else(|message| panic!("{message}"));
}

#[test]
fn every_lie_on_every_read_of_a_commit_aborts_it_before_the_root() {
    let vault = TestVault::new();
    // How many reads a clean commit makes.
    let clean = Tampered::new(MemoryBackend::new(), None);
    committed(
        vault
            .commit_to(&clean, Base::Empty, changes())
            .expect("commits"),
    );
    let reads = clean.gets();
    // Part 7d1: the nodes of a commit share packs, so a small commit has one data pack, one meta
    // pack that holds the manifests and the nodes of three trees, and the pack table's own pack.
    // Part 7d2: the final check walks the new nodes of the pack table again (the reader loaded
    // it whole when it was opened, and still does, up to `MAX_PACK_RECORDS`), one more read than
    // before.
    // Exactly 8 reads (measured): pinned, so that a dropped read-back or final-check read
    // fails here instead of passing a lower bound.
    assert_eq!(reads, 8, "reads of a small commit");
    for_each_lie(reads, |lie, n| {
        let (outcome, applied, backend) = first_commit_with(&vault, n, lie);
        ensure!(applied, "{lie:?} at read {n}");
        match outcome {
            Err(error) => {
                ensure!(
                    matches!(
                        error,
                        WriteError::Format(_) | WriteError::Backend(_) | WriteError::ReadBack
                    ),
                    "{lie:?} at {n}: {error:?}"
                );
                // The root read-back is the last read: a lie there is reported after the
                // root was put, and the root file itself is intact.
                if n + 1 < reads {
                    ensure!(
                        roots_in(backend.inner()) == 0,
                        "{lie:?} at {n}: a root was put"
                    );
                } else {
                    ensure!(
                        matches!(error, WriteError::ReadBack | WriteError::Backend(_)),
                        "{error:?}"
                    );
                }
                Ok(())
            }
            Ok(other) => Err(format!("{lie:?} at read {n} was not noticed: {other:?}")),
        }
    });
}

#[test]
fn a_failed_put_at_any_step_leaves_no_root_and_the_old_one_current() {
    let vault = TestVault::new();
    let base_backend = MemoryBackend::new();
    let first = committed(
        vault
            .commit_to(&base_backend, Base::Empty, changes())
            .expect("commits"),
    );
    let root1 = vault.open_root(&first, &LastAccepted::Nothing);
    let second = || {
        vec![put_owned(
            "d/new.txt",
            ObjectClass::Ordinary,
            noise(40_000, 9),
        )]
    };
    let dry = FaultBackend::new(MemoryBackend::from_files(base_backend.files()), Fault::None);
    committed(
        vault
            .commit_to(&dry, Base::After(&root1), second())
            .expect("commits"),
    );
    let puts: Vec<u64> = dry
        .log()
        .iter()
        .enumerate()
        .filter(|(_, op)| op.kind == OpKind::Put)
        .map(|(i, _)| u64::try_from(i).expect("small"))
        .collect();
    // Data pack, shared meta pack, the pack table's pack, the root (part 7d1).
    assert_eq!(puts.len(), 4);
    for (nth, index) in puts.iter().enumerate() {
        let is_last = nth + 1 == puts.len();
        let backend = FaultBackend::new(
            MemoryBackend::from_files(base_backend.files()),
            Fault::ErrorAt(*index, BackendError::QuotaExceeded),
        );
        let outcome = vault.commit_to(&backend, Base::After(&root1), second());
        assert!(backend.applied());
        assert_eq!(
            outcome.map(|_| ()),
            Err(WriteError::Backend(BackendError::QuotaExceeded)),
            "put {nth}"
        );
        let survivor = backend.into_inner();
        assert_eq!(
            roots_in(&survivor),
            1,
            "put {nth}: no new root{}",
            if is_last { " (the root put)" } else { "" }
        );
        let current = vault.current(&survivor).expect("the old root");
        assert_eq!(
            vault
                .read_file(&survivor, &current, "d/big.bin", ReadMode::Uncached, None)
                .expect("reads"),
            noise(200_000, 2)
        );
    }
}

#[test]
fn a_root_put_that_failed_but_landed_is_a_commit_and_a_lost_race_is_not() {
    let vault = TestVault::new();
    let dry = FaultBackend::new(MemoryBackend::new(), Fault::None);
    committed(
        vault
            .commit_to(&dry, Base::Empty, changes())
            .expect("commits"),
    );
    let root_put = dry
        .log()
        .iter()
        .position(|op| op.kind == OpKind::Put && op.key.as_ref().is_some_and(is_root))
        .expect("a root put");
    // The put took effect, its reply was lost: the file is read and is this commit's own.
    let landed = FaultBackend::new(MemoryBackend::new(), Fault::LostReplyAt(root_put as u64));
    let outcome = vault
        .commit_to(&landed, Base::Empty, changes())
        .expect("resolved by reading");
    assert!(
        matches!(outcome, CommitOutcome::Committed(_)),
        "{outcome:?}"
    );
    assert!(landed.applied());
    let survivor = landed.into_inner();
    assert_eq!(roots_in(&survivor), 1);
    // The root read-back lies: the root was put and cannot be taken back, so it is an error
    // that says the read-back failed, never success.
    let corrupt = FaultBackend::new(
        MemoryBackend::new(),
        Fault::CorruptUncachedReadAt(root_put as u64 + 1),
    );
    let outcome = vault.commit_to(&corrupt, Base::Empty, changes());
    assert_eq!(outcome.map(|_| ()), Err(WriteError::ReadBack));
    assert!(corrupt.applied());
}

fn first_root(vault: &TestVault) -> (MemoryBackend, OpenedRoot) {
    let backend = MemoryBackend::new();
    let file = committed(
        vault
            .commit_to(&backend, Base::Empty, changes())
            .expect("commits"),
    );
    let root = vault.open_root(&file, &LastAccepted::Nothing);
    (backend, root)
}

fn read_everything(
    vault: &TestVault,
    backend: &MemoryBackend,
    root: &OpenedRoot,
) -> Result<(), ReadError> {
    let reader = VaultReader::open(
        backend,
        &vault.ring,
        TreeRoots::from(root),
        ReadMode::Uncached,
        None,
    )?;
    reader.verify_trees()?;
    for (name, _, bytes) in files() {
        let read = vault.read_file(backend, root, name, ReadMode::Uncached, None)?;
        assert_eq!(
            read, bytes,
            "{name}: data that looks complete is never wrong"
        );
    }
    Ok(())
}

#[test]
fn damage_to_any_stored_shard_later_is_a_shard_hash_error_never_wrong_data() {
    let vault = TestVault::new();
    let (backend, root) = first_root(&vault);
    read_everything(&vault, &backend, &root).expect("clean");
    let shards: Vec<StoreKey> = backend
        .files()
        .keys()
        .filter(|k| matches!(k, StoreKey::Shard(_)))
        .copied()
        .collect();
    assert_eq!(shards.len(), 3, "data, shared meta and pack-table packs");
    for key in &shards {
        for damage in ["flip", "short", "empty"] {
            let mut stored = backend.files();
            let file = stored.get_mut(key).expect("there");
            match damage {
                "flip" => {
                    let middle = file.len() / 2;
                    file[middle] ^= 1;
                }
                "short" => file.truncate(file.len() / 2),
                _ => file.clear(),
            }
            let damaged = MemoryBackend::from_files(stored);
            assert_eq!(
                read_everything(&vault, &damaged, &root),
                Err(ReadError::Format(FormatError::ShardHash)),
                "{damage} of a shard"
            );
        }
        // Missing is its own error, not corruption.
        let mut stored = backend.files();
        stored.remove(key);
        let missing = MemoryBackend::from_files(stored);
        assert_eq!(
            read_everything(&vault, &missing, &root),
            Err(ReadError::NotFound)
        );
    }
}

#[test]
fn a_damaged_or_foreign_root_file_does_not_open() {
    let vault = TestVault::new();
    let (backend, _) = first_root(&vault);
    let (key, file) = backend
        .files()
        .into_iter()
        .find(|(k, _)| is_root(k))
        .expect("a root");
    let _ = key;
    let config = crypthix_core::root::VerifiedConfig::from_verified(vault.config);
    for at in [0, 8, 19, 20, file.len() / 2, file.len() - 1] {
        let mut damaged = file.clone();
        damaged[at] ^= 1;
        let parsed = crypthix_core::root::ParsedRoot::parse(&damaged, &config);
        let opened = parsed.map_err(ReadError::from).and_then(|parsed| {
            let set = crypthix_core::root::VerifiedDeviceSet::from_verified(vault.set.clone());
            let active = crypthix_core::root::ActiveEpoch::from_verified(
                vault.epoch,
                vault::hash(12),
                &vault.kek,
            );
            let inputs = crypthix_core::root::RootInputs {
                config: &config,
                device_set: &set,
                certificates: &vault.certificates,
                active_epoch: &active,
            };
            parsed
                .verify(&inputs, &LastAccepted::Nothing)?
                .open(&active)
                .map(|_| ())
        });
        assert!(opened.is_err(), "a flipped byte at {at} opened");
    }
}

#[test]
fn the_read_back_never_trusts_a_cache_and_a_cached_reader_cannot_ask_for_one_to_be_skipped() {
    let vault = TestVault::new();
    let (backend, root) = first_root(&vault);
    let cache = PackCache::default();
    // Cached reads of every file warm the cache with every pack they need.
    for (name, _, bytes) in files() {
        let read = vault
            .read_file(&backend, &root, name, ReadMode::Cached, Some(&cache))
            .expect("reads");
        assert_eq!(read, bytes);
    }
    assert!(!cache.is_empty());
    // The cache still answers a cached reader after the medium is damaged: that is what a cache
    // is, and why FS-88 must not use one.
    let shards: Vec<StoreKey> = backend
        .files()
        .keys()
        .filter(|k| matches!(k, StoreKey::Shard(_)))
        .copied()
        .collect();
    for key in shards {
        let mut stored = backend.files();
        let file = stored.get_mut(&key).expect("there");
        let middle = file.len() / 2;
        file[middle] ^= 1;
        let damaged = MemoryBackend::from_files(stored);
        // The uncached reader is handed the same warm cache and ignores it: it sees the damage
        // wherever the damaged shard is read (the pack table is read at open, the rest after).
        let outcome = VaultReader::open(
            &damaged,
            &vault.ring,
            TreeRoots::from(&root),
            ReadMode::Uncached,
            Some(&cache),
        )
        .and_then(|reader| {
            reader.verify_trees()?;
            for (name, _, _) in files() {
                vault.read_file(&damaged, &root, name, ReadMode::Uncached, Some(&cache))?;
            }
            Ok(())
        });
        assert_eq!(outcome, Err(ReadError::Format(FormatError::ShardHash)));
    }
}

#[test]
fn a_shard_put_answered_already_exists_is_read_back_like_a_new_one() {
    let vault = TestVault::new();
    // The first attempt landed and the retry found the file: the read-back is the check, and it
    // passes because the file is what was written.
    let retried = Tampered::new(MemoryBackend::new(), None).answering_already_exists(true);
    committed(
        vault
            .commit_to(&retried, Base::Empty, changes())
            .expect("commits"),
    );
    // A backend that says the file exists and does not hold it: the read-back finds it missing.
    let lying = Tampered::new(MemoryBackend::new(), None).answering_already_exists(false);
    let outcome = vault.commit_to(&lying, Base::Empty, changes());
    assert_eq!(
        outcome.map(|_| ()),
        Err(WriteError::Backend(BackendError::NotFound))
    );
    assert_eq!(roots_in(lying.inner()), 0);
}

/// A second commit that reuses chunks, with every lie on every read: the commit fails, or it
/// commits a root whose files are exactly right; it never references data it did not verify.
#[test]
fn every_lie_on_a_commit_that_reuses_chunks_fails_or_reads_back_right() {
    let vault = TestVault::new();
    let (backend, root1) = first_root(&vault);
    let mut changed = noise(200_000, 2);
    changed[100_000] ^= 0xff;
    let second = |changed: &Vec<u8>| {
        vec![put_owned(
            "d/big.bin",
            ObjectClass::Ordinary,
            changed.clone(),
        )]
    };
    let clean = Tampered::new(MemoryBackend::from_files(backend.files()), None);
    committed(
        vault
            .commit_to(&clean, Base::After(&root1), second(&changed))
            .expect("commits"),
    );
    let reads = clean.gets();
    for_each_lie(reads, |lie, n| {
        let liar = Tampered::new(MemoryBackend::from_files(backend.files()), Some((n, lie)));
        match vault.commit_to(&liar, Base::After(&root1), second(&changed)) {
            Err(_) => {
                let wanted = 1 + usize::from(n + 1 == reads);
                let stored = roots_in(liar.inner());
                ensure!(
                    stored == wanted,
                    "{lie:?} at {n}: {stored} roots, not {wanted}"
                );
                Ok(())
            }
            Ok(CommitOutcome::Committed(file)) => {
                let root2 = vault.open_root(file.bytes(), &LastAccepted::Nothing);
                let read = vault
                    .read_file(liar.inner(), &root2, "d/big.bin", ReadMode::Uncached, None)
                    .map_err(|error| format!("{lie:?} at {n}: a committed root: {error:?}"))?;
                ensure!(read == changed, "{lie:?} at {n}");
                Ok(())
            }
            Ok(other) => Err(format!("{lie:?} at {n}: {other:?}")),
        }
    });
}

#[test]
fn a_damaged_blob_of_the_previous_version_is_not_reused_and_the_new_version_is_right() {
    let vault = TestVault::new();
    let (backend, root1) = first_root(&vault);
    // Damage every data shard except the metadata: find the pack of big.bin's chunks by
    // damaging each shard in turn and keeping the cases where only the data read fails.
    let mut changed = noise(200_000, 2);
    changed[100] ^= 1;
    let mut survived = 0;
    for key in backend
        .files()
        .keys()
        .filter(|k| matches!(k, StoreKey::Shard(_)))
        .copied()
        .collect::<Vec<_>>()
    {
        let mut stored = backend.files();
        let file = stored.get_mut(&key).expect("there");
        let middle = file.len() / 2;
        file[middle] ^= 1;
        let damaged = MemoryBackend::from_files(stored);
        match vault.commit_to(
            &damaged,
            Base::After(&root1),
            vec![put_owned(
                "d/big.bin",
                ObjectClass::Ordinary,
                changed.clone(),
            )],
        ) {
            Ok(CommitOutcome::Committed(file)) => {
                // Only a shard nothing needs to read (the damaged data pack, whose chunks were
                // not reused) lets the commit through, and then everything reads.
                let root2 = vault.open_root(file.bytes(), &LastAccepted::Nothing);
                let new = vault
                    .read_file(&damaged, &root2, "d/big.bin", ReadMode::Uncached, None)
                    .expect("reads");
                assert_eq!(new, changed);
                survived += 1;
            }
            Ok(other) => panic!("{other:?}"),
            Err(error) => assert!(
                matches!(error, WriteError::Format(_) | WriteError::Backend(_)),
                "{error:?}"
            ),
        }
    }
    assert!(
        survived >= 1,
        "a damaged data pack must not stop a new version that rewrites its chunks"
    );
}

/// A vault of many files, so every tree has several nodes and a later commit keeps most of them.
fn big_vault(vault: &TestVault) -> (MemoryBackend, OpenedRoot) {
    let backend = MemoryBackend::new();
    let names: Vec<String> = (0..300).map(|n| format!("d{:02}/f{n:04}", n % 7)).collect();
    let file = committed(
        vault
            .commit_to(
                &backend,
                Base::Empty,
                names
                    .iter()
                    .map(|name| put_owned(name, ObjectClass::Ordinary, name.as_bytes().to_vec()))
                    .collect(),
            )
            .expect("commits"),
    );
    let root = vault.open_root(&file, &LastAccepted::Nothing);
    (backend, root)
}

/// Item 7 of part 7d2: a later commit that edits the trees and keeps their nodes, with every
/// kind of lie on every read it makes. It fails before the root is put, or it commits a root that
/// reads right; the old root stays valid and complete either way (every tree node read, every
/// file read).
fn lies_on_every_read_of_an_editing_commit(
    vault: &TestVault,
    backend: &MemoryBackend,
    root1: &OpenedRoot,
) {
    let second = || {
        vec![
            put_owned("d03/new", ObjectClass::Ordinary, noise(3_000, 9)),
            crypthix_core::write::Change::Remove(vault::path("d00/f0000")),
        ]
    };
    lies_on_every_read_of(vault, backend, root1, &second, &|store, root2| {
        let read = vault
            .read_file(store, root2, "d03/new", ReadMode::Uncached, None)
            .map_err(|error| format!("a committed root: {error:?}"))?;
        ensure!(read == noise(3_000, 9), "the new file differs");
        Ok(())
    });
}

/// Every kind of lie on every read of the commit `second`, which edits the base `root1` of
/// [`big_vault`]: it fails before the root is put or commits a root that `committed` accepts,
/// and the old root stays whole either way.
fn lies_on_every_read_of(
    vault: &TestVault,
    backend: &MemoryBackend,
    root1: &OpenedRoot,
    second: &(dyn Fn() -> Vec<crypthix_core::write::Change<'static>> + Sync),
    committed_ok: &(dyn Fn(&MemoryBackend, &OpenedRoot) -> Result<(), String> + Sync),
) {
    /// The reads every run makes (measured: 11 or 12).
    const EVERY_RUN: u64 = 9;
    // How many reads a clean commit makes varies from run to run: which packs the final check
    // fetches depends on where the random blob IDs of the new location and key-table entries
    // fall in their trees. A lie is told at every read that every run makes (the least) and at
    // as many more as the longest run makes; a read a run does not make is not told.
    let counts: Vec<u64> = (0..12)
        .map(|_| {
            let clean = Tampered::new(MemoryBackend::from_files(backend.files()), None);
            committed(
                vault
                    .commit_to(&clean, Base::After(root1), second())
                    .expect("commits"),
            );
            clean.gets()
        })
        .collect();
    // The reads every run makes (measured: 11 or 12): the base root, the read-back of each pack,
    // the final check of the new nodes and the root. The lie is told at all of these in every
    // run and at as many more as the longest run makes.
    let most = *counts.iter().max().expect("runs");
    assert!(
        counts.iter().all(|count| *count >= EVERY_RUN),
        "reads of an editing commit: {counts:?}"
    );
    let old_is_whole = |store: &MemoryBackend| {
        let reader = VaultReader::open(
            store,
            &vault.ring,
            TreeRoots::from(root1),
            ReadMode::Uncached,
            None,
        )
        .expect("the old trees open");
        reader.verify_trees().expect("the old trees read");
        for n in [0usize, 150, 299] {
            let name = format!("d{:02}/f{n:04}", n % 7);
            let read = vault
                .read_file(store, root1, &name, ReadMode::Uncached, None)
                .expect("the old files read");
            assert_eq!(read, name.as_bytes());
        }
    };
    let roots_before = roots_in(backend);
    for_each_lie(most, |lie, n| {
        let liar = Tampered::new(MemoryBackend::from_files(backend.files()), Some((n, lie)));
        let outcome = vault.commit_to(&liar, Base::After(root1), second());
        if n < EVERY_RUN {
            ensure!(liar.applied(), "{lie:?} at read {n}");
        }
        match outcome {
            // Only a lie on the read-back of the root, the last read, is told after the root
            // was put, and then the error says so.
            Err(error) => {
                let stored = roots_in(liar.inner());
                ensure!(
                    stored == roots_before
                        || (stored == roots_before + 1
                            && matches!(error, WriteError::ReadBack | WriteError::Backend(_))),
                    "{lie:?} at {n}: {stored} roots, {error:?}"
                );
            }
            Ok(CommitOutcome::Committed(file)) => {
                let root2 = vault.open_root(file.bytes(), &LastAccepted::Nothing);
                committed_ok(liar.inner(), &root2)
                    .map_err(|error| format!("{lie:?} at {n}: {error}"))?;
            }
            Ok(other) => return Err(format!("{lie:?} at {n}: {other:?}")),
        }
        old_is_whole(liar.inner());
        Ok(())
    });
}

#[test]
fn every_lie_on_every_read_of_a_commit_that_edits_and_keeps_nodes_is_caught() {
    let vault = TestVault::new();
    let (backend, root1) = big_vault(&vault);
    lies_on_every_read_of_an_editing_commit(&vault, &backend, &root1);
}

/// The same lies with a cache of verified nodes that is off, holds about one node, or a few: the
/// commit's lookups see evictions on every read and still fail before the root or read right.
#[test]
fn every_lie_on_an_editing_commit_is_caught_with_a_small_node_cache() {
    for bytes in [0usize, 20_000, 80_000] {
        let mut vault = TestVault::new();
        vault.limits.node_cache_bytes = bytes;
        let (backend, root1) = big_vault(&vault);
        lies_on_every_read_of_an_editing_commit(&vault, &backend, &root1);
    }
}

/// The same commit on a root that names garbage-collection candidates, which it reads (the tree
/// of kind 0x08, through the location tree and the pack table) before it writes anything: a lie
/// on any of those reads, or on any later one, is caught or leaves a root that reads right.
#[cfg(feature = "vectors")]
#[test]
fn every_lie_on_every_read_of_a_commit_that_reads_candidates_is_caught() {
    use crypthix_core::table::CandidateEntry;
    let vault = TestVault::new();
    let (backend, root1) = big_vault(&vault);
    // A list of 40 shards, among them the first shard of every pack of the vault (live ones too).
    let mut entries: Vec<CandidateEntry> = (1..=40u8)
        .map(|n| CandidateEntry {
            shard_id: crypthix_types::id::ShardId::try_from_bytes([n; 32]).expect("non-zero"),
            marked_at_seq: 2,
            marked_at_time: 1_700_000_000,
        })
        .collect();
    entries.extend(
        vault
            .pack_records(&backend, &root1)
            .iter()
            .map(|record| CandidateEntry {
                shard_id: record.shard_ids[0],
                marked_at_seq: 2,
                marked_at_time: 1_700_000_000,
            }),
    );
    let marked = committed(
        vault
            .commit_marked(&backend, Base::After(&root1), vec![], &entries)
            .expect("commits"),
    );
    let root2 = vault.open_root(&marked, &LastAccepted::Nothing);
    assert!(root2.gc_candidates().is_some(), "the root names the list");
    lies_on_every_read_of_an_editing_commit(&vault, &backend, &root2);
}

/// A removal and a rename of a folder that spans several leaves, with every kind of lie on every
/// read of the commit (it streams the base through the overlay while it edits and again in the
/// final check, so the reads differ from those of a commit of single paths): each lie fails the
/// commit before the root, or leaves a root that holds exactly the folder change.
#[test]
fn every_lie_on_every_read_of_a_removal_of_a_folder_is_caught() {
    let vault = TestVault::new();
    let (backend, root1) = big_vault(&vault);
    let removal = || vec![crypthix_core::write::Change::RemoveTree(vault::path("d03"))];
    lies_on_every_read_of(&vault, &backend, &root1, &removal, &|store, root2| {
        for n in (0..300usize).filter(|n| n % 7 == 3) {
            let name = format!("d03/f{n:04}");
            ensure!(
                vault
                    .read_file(store, root2, &name, ReadMode::Uncached, None)
                    .is_err(),
                "{name} is still there"
            );
        }
        let kept = "d02/f0002";
        let read = vault
            .read_file(store, root2, kept, ReadMode::Uncached, None)
            .map_err(|error| format!("{kept}: {error:?}"))?;
        ensure!(read == kept.as_bytes(), "{kept} differs");
        Ok(())
    });
}

#[test]
fn every_lie_on_every_read_of_a_rename_of_a_folder_is_caught() {
    let vault = TestVault::new();
    let (backend, root1) = big_vault(&vault);
    let rename = || {
        vec![crypthix_core::write::Change::Rename {
            from: vault::path("d03"),
            to: vault::path("e03"),
        }]
    };
    lies_on_every_read_of(&vault, &backend, &root1, &rename, &|store, root2| {
        for n in (0..300usize).filter(|n| n % 7 == 3) {
            let old = format!("d03/f{n:04}");
            ensure!(
                vault
                    .read_file(store, root2, &old, ReadMode::Uncached, None)
                    .is_err(),
                "{old} is still there"
            );
            let new = format!("e03/f{n:04}");
            let read = vault
                .read_file(store, root2, &new, ReadMode::Uncached, None)
                .map_err(|error| format!("{new}: {error:?}"))?;
            ensure!(read == old.as_bytes(), "{new} differs");
        }
        Ok(())
    });
}
