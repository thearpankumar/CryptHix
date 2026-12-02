//! Rules of one commit through the public API: a path put twice, refused changes that store
//! nothing, the writer's limits at their value and one above, garbage-collection candidates and
//! previous versions that do not verify (FS-55, FS-91, FS-96).

mod vault;

use crypthix_core::blob::ObjectClass;
use crypthix_core::error::WriteError;
use crypthix_core::index::EntryKind;
use crypthix_core::read::{TreeRoots, VaultReader};
use crypthix_core::root::{LastAccepted, OpenedRoot};
use crypthix_core::write::{Base, Change, CommitOutcome, WriterLimits};
use crypthix_crypto::sign::SigningKey;
use crypthix_testkit::MemoryBackend;
use crypthix_types::backend::ReadMode;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::DeviceId;
use crypthix_types::store_key::StoreKey;
use vault::tampered::{Lie, Tampered};
use vault::{TestVault, committed, hash, noise, path, put, put_owned, shard_count};

#[test]
fn a_path_put_twice_in_one_commit_is_refused_and_one_put_for_each_commits() {
    let vault = TestVault::new();
    let (first, second) = (noise(150_000, 1), noise(90_000, 2));
    for base_empty in [true, false] {
        let backend = MemoryBackend::new();
        let opened = (!base_empty).then(|| {
            let root = committed(
                vault
                    .commit_to(
                        &backend,
                        Base::Empty,
                        vec![put("keep", ObjectClass::Ordinary, b"k")],
                    )
                    .expect("commits"),
            );
            vault.open_root(&root, &LastAccepted::Nothing)
        });
        let base = || opened.as_ref().map_or(Base::Empty, Base::After);
        let before = backend.files();
        // The second put of a path, also after a rename of the new file, is refused with
        // nothing stored (small files: nothing is packed before the refusal).
        for changes in [
            vec![
                put("a", ObjectClass::Ordinary, &first),
                put("a", ObjectClass::Ordinary, &second),
            ],
            vec![
                put("m", ObjectClass::Ordinary, &first),
                Change::Rename {
                    from: path("m"),
                    to: path("n"),
                },
                put("n", ObjectClass::Ordinary, &second),
            ],
            vec![
                put("s", ObjectClass::Ordinary, &first),
                put("s", ObjectClass::Secret, &second),
            ],
        ] {
            assert_eq!(
                vault.commit_to(&backend, base(), changes).map(|_| ()),
                Err(WriteError::AlreadyMade)
            );
            assert_eq!(backend.files(), before, "no shard, no root");
        }
        // One put for each path: the content of that put, at version 1.
        let root = committed(
            vault
                .commit_to(
                    &backend,
                    base(),
                    vec![
                        put("a", ObjectClass::Ordinary, &second),
                        put("m", ObjectClass::Ordinary, &second),
                        Change::Rename {
                            from: path("m"),
                            to: path("n"),
                        },
                        put("s", ObjectClass::Secret, &second),
                    ],
                )
                .expect("one put for each path commits"),
        );
        let opened = vault.open_root(&root, &LastAccepted::Nothing);
        for name in ["a", "n", "s"] {
            let read = vault
                .read_file(&backend, &opened, name, ReadMode::Uncached, None)
                .expect("reads");
            assert_eq!(read, second, "{name}, empty base {base_empty}");
        }
        assert_eq!(vault.manifest_of(&backend, &opened, "a").object_version, 1);
    }
}

#[test]
fn a_change_that_is_refused_stores_nothing() {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let root = committed(
        vault
            .commit_to(
                &backend,
                Base::Empty,
                vec![put("d/x", ObjectClass::Ordinary, b"x")],
            )
            .expect("commits"),
    );
    let opened = vault.open_root(&root, &LastAccepted::Nothing);
    let before = backend.files();
    let big = noise(300_000, 5);
    for changes in [
        // A file over a directory that has entries below it, after another put.
        vec![
            put("other", ObjectClass::Ordinary, &big),
            put("d", ObjectClass::Ordinary, &big),
        ],
        vec![
            put("other", ObjectClass::Ordinary, &big),
            Change::Remove(path("d")),
        ],
        vec![
            put("other", ObjectClass::Ordinary, &big),
            Change::PutSymlink {
                path: path("d"),
                target: crypthix_core::index::SymlinkTarget::try_new(b"t").expect("target"),
            },
        ],
    ] {
        let result = vault.commit_to(&backend, Base::After(&opened), changes);
        assert_eq!(
            result.map(|_| ()),
            Err(WriteError::Format(FormatError::Path))
        );
        assert_eq!(backend.files(), before, "no shard, no root");
    }
    assert_eq!(shard_count(&backend), before.len() - 1);
}

#[test]
fn the_meta_hold_limit_holds_at_its_value() {
    // The smallest `pending_meta_bytes` that lets a small commit through, found by halving,
    // passes, and one byte less is `Limit`.
    let commit = |limits: WriterLimits| {
        TestVault::new().with_limits(limits).commit_to(
            &MemoryBackend::new(),
            Base::Empty,
            vec![put("f", ObjectClass::Ordinary, b"small")],
        )
    };
    let with_hold =
        |pending_meta_bytes| WriterLimits::DEFAULT.with_pending_meta_bytes(pending_meta_bytes);
    let (mut low, mut high) = (0usize, 1usize << 20);
    assert!(matches!(
        commit(with_hold(high)),
        Ok(CommitOutcome::Committed(_))
    ));
    while high - low > 1 {
        let middle = usize::midpoint(low, high);
        if commit(with_hold(middle)).is_ok() {
            high = middle;
        } else {
            low = middle;
        }
    }
    assert!(matches!(
        commit(with_hold(high)),
        Ok(CommitOutcome::Committed(_))
    ));
    assert_eq!(
        commit(with_hold(high - 1)).map(|_| ()),
        Err(WriteError::Format(FormatError::Limit)),
        "one byte under the smallest hold that works"
    );
    assert!(high > 100, "a manifest and a node are held: {high}");
}

/// The smallest `pending_meta_bytes` with which the commit of `files` goes through, found by
/// halving.
fn smallest_hold(files: &[(&str, Vec<u8>)]) -> usize {
    let commit = |hold: usize| {
        TestVault::new()
            .with_limits(WriterLimits::DEFAULT.with_pending_meta_bytes(hold))
            .commit_to(
                &MemoryBackend::new(),
                Base::Empty,
                files
                    .iter()
                    .map(|(name, bytes)| put(name, ObjectClass::Ordinary, bytes))
                    .collect(),
            )
            .is_ok()
    };
    let (mut low, mut high) = (0usize, 1usize << 22);
    assert!(commit(high));
    while high - low > 1 {
        let middle = usize::midpoint(low, high);
        if commit(middle) {
            high = middle;
        } else {
            low = middle;
        }
    }
    high
}

/// What the hold counts is exactly the sealed manifests the commit holds, and nothing else (not
/// the nodes of the trees, which are written as meta packs fill, nor the data): the smallest
/// hold of two files is the sum of the smallest holds of each (a manifest of 11 chunks and one
/// of a single chunk differ in size), and one more file never needs less.
#[test]
fn the_meta_hold_is_the_sum_of_the_sealed_manifests_it_holds() {
    let small = ("f", b"small".to_vec());
    let large = ("g", noise(3 << 20, 5));
    let (one, other) = (
        smallest_hold(std::slice::from_ref(&small)),
        smallest_hold(std::slice::from_ref(&large)),
    );
    assert!(other > one, "a longer chunk list is a longer manifest");
    assert_eq!(smallest_hold(&[small, large]), one + other);
}

/// The size classes of the data packs of a first commit of `count` files of 60,000 bytes.
fn data_pack_classes(limits: WriterLimits, count: u64) -> Vec<u8> {
    let vault = TestVault::new().with_limits(limits);
    let backend = MemoryBackend::new();
    let files: Vec<Vec<u8>> = (0..count).map(|n| noise(60_000, 20 + n)).collect();
    let root = committed(
        vault
            .commit_to(
                &backend,
                Base::Empty,
                files
                    .iter()
                    .enumerate()
                    .map(|(n, bytes)| put(&format!("f{n}"), ObjectClass::Ordinary, bytes))
                    .collect(),
            )
            .expect("commits"),
    );
    let opened = vault.open_root(&root, &LastAccepted::Nothing);
    vault
        .pack_records(&backend, &opened)
        .iter()
        .filter(|r| r.pack_kind == crypthix_core::pack::PackKind::Data)
        .map(|r| r.size_class)
        .collect()
}

#[test]
fn every_object_past_objects_per_pack_starts_a_new_data_pack() {
    let per = |objects_per_pack| {
        data_pack_classes(
            WriterLimits::DEFAULT.with_objects_per_pack(objects_per_pack),
            3,
        )
        .len()
    };
    assert_eq!(per(3), 1, "three objects fit a pack of three");
    assert_eq!(per(2), 2, "one more than the limit starts another pack");
    assert_eq!(per(1), 3);
}

#[test]
fn a_data_pack_is_never_filled_past_its_class() {
    // Ten chunks of about 60 KiB need packs of at most 256 KiB at class 18, and one pack of a
    // larger class at class 22.
    let class = |data_pack_class| {
        data_pack_classes(
            WriterLimits::DEFAULT.with_data_pack_class(data_pack_class),
            10,
        )
    };
    let small = class(18);
    assert!(
        small.len() >= 3 && small.iter().all(|class| *class <= 18),
        "{small:?}"
    );
    let large = class(22);
    assert_eq!(large.len(), 1, "{large:?}");
    assert!(large[0] > 18);
}

#[test]
fn the_manifest_budget_admits_exactly_the_chunk_list_it_counts() {
    // Three chunks (a file of 1.5 MB cuts into chunks of 64 KiB to 1 MiB): the bytes of
    // its chunk list are the budget that passes, and one byte less is `Limit`.
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let content = noise(1_500_000, 9);
    let root = committed(
        vault
            .commit_to(
                &backend,
                Base::Empty,
                vec![put("f", ObjectClass::Ordinary, &content)],
            )
            .expect("commits"),
    );
    let chunks = vault
        .manifest_of(
            &backend,
            &vault.open_root(&root, &LastAccepted::Nothing),
            "f",
        )
        .chunks;
    let uint = |n: u64| match n {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    };
    let listed: usize = chunks
        .iter()
        .map(|c| 1 + 34 + uint(c.ct_len) + uint(c.plain_len) + 34)
        .sum();
    assert!(chunks.len() >= 2);
    let try_budget = |manifest_budget| {
        TestVault::new()
            .with_limits(WriterLimits::DEFAULT.with_manifest_budget(manifest_budget))
            .commit_to(
                &MemoryBackend::new(),
                Base::Empty,
                vec![put("f", ObjectClass::Ordinary, &content)],
            )
    };
    assert!(matches!(
        try_budget(listed),
        Ok(CommitOutcome::Committed(_))
    ));
    assert_eq!(
        try_budget(listed - 1).map(|_| ()),
        Err(WriteError::Format(FormatError::Limit))
    );
}

/// A 3 MiB file, committed once (root 1), and a marking commit on it that lists `list(root 1's
/// data shards)`; the data the next commit stores when it changes one byte of the file, with
/// `edit` applied to its root extras.
#[cfg(feature = "vectors")]
fn data_stored_after_marking(
    list: impl FnOnce(&[crypthix_types::id::ShardId]) -> Vec<crypthix_types::id::ShardId>,
    edit: impl FnOnce(&mut crypthix_core::write::RootExtras),
) -> (u64, bool) {
    use crypthix_core::table::CandidateEntry;
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let mut content = noise(3 * 1024 * 1024, 4);
    let first = committed(
        vault
            .commit_to(
                &backend,
                Base::Empty,
                vec![put("f", ObjectClass::Ordinary, &content)],
            )
            .expect("commits"),
    );
    let root1 = vault.open_root(&first, &LastAccepted::Nothing);
    let data_shards: Vec<_> = vault
        .pack_records(&backend, &root1)
        .iter()
        .filter(|r| r.pack_kind == crypthix_core::pack::PackKind::Data)
        .map(|r| r.shard_ids[0])
        .collect();
    let entries: Vec<CandidateEntry> = list(&data_shards)
        .into_iter()
        .map(|shard_id| CandidateEntry {
            shard_id,
            marked_at_seq: 2,
            marked_at_time: 1_700_000_000,
        })
        .collect();
    let marked = committed(
        vault
            .commit_marked(&backend, Base::After(&root1), vec![], &entries)
            .expect("commits"),
    );
    let root2 = vault.open_root(&marked, &LastAccepted::Nothing);
    // Keyed blob IDs are the same whether a chunk is reused or sealed again, so reuse is told
    // by what is newly stored: the size of the data packs this commit added.
    let seq2 = vault
        .pack_records(&backend, &root2)
        .iter()
        .map(|r| r.pack_seq)
        .max()
        .expect("packs");
    content[10] ^= 1;
    let third = committed(
        vault
            .commit_with(
                &backend,
                Base::After(&root2),
                vec![put("f", ObjectClass::Ordinary, &content)],
                edit,
            )
            .expect("commits"),
    );
    let opened = vault.open_root(&third, &LastAccepted::Nothing);
    let added: u64 = vault
        .pack_records(&backend, &opened)
        .iter()
        .filter(|r| r.pack_kind == crypthix_core::pack::PackKind::Data && r.pack_seq > seq2)
        .map(|r| 1u64 << r.size_class)
        .sum();
    let reads = vault
        .read_file(&backend, &opened, "f", ReadMode::Uncached, None)
        .expect("reads")
        == content;
    (added, reads)
}

/// FS-91, the exact rule: a chunk of the previous version whose pack the root lists as a
/// candidate is stored again, and a list that names nothing the file holds reuses as usual.
#[cfg(feature = "vectors")]
#[test]
fn a_chunk_in_a_candidate_pack_is_stored_again_and_an_unrelated_candidate_changes_nothing() {
    let (hostile, reads) = data_stored_after_marking(<[_]>::to_vec, |_| {});
    assert!(reads);
    assert!(
        hostile >= 2 * 1024 * 1024,
        "all chunks written again: {hostile}"
    );
    let (unrelated, reads) = data_stored_after_marking(
        |_| vec![crypthix_types::id::ShardId::try_from_bytes([6; 32]).expect("non-zero")],
        |_| {},
    );
    assert!(reads);
    assert!(unrelated < 1024 * 1024, "one chunk written: {unrelated}");
}

/// The gate reads the candidates of the verified base root and not only what the caller puts in
/// `extras`: extras that drop the list over a base that names one must not turn reuse on (the
/// safe rule for a commit that changes the list: nothing is reused, FS-91).
#[cfg(feature = "vectors")]
#[test]
fn the_candidates_of_the_base_root_stop_reuse_whatever_the_extras_say() {
    // The list names a shard of nothing: with it carried over, the chunks are reused ...
    let (carried, _) = data_stored_after_marking(
        |_| vec![crypthix_types::id::ShardId::try_from_bytes([6; 32]).expect("non-zero")],
        |_| {},
    );
    assert!(carried < 1024 * 1024, "{carried}");
    // ... and with the extras dropping it, the list has changed, so nothing is.
    let (dropped, reads) = data_stored_after_marking(
        |_| vec![crypthix_types::id::ShardId::try_from_bytes([6; 32]).expect("non-zero")],
        |extras| extras.gc_candidates = None,
    );
    assert!(reads);
    assert!(
        dropped >= 2 * 1024 * 1024,
        "all chunks written again: {dropped}"
    );
}

/// A second device that the first device's reader does not list as a signer.
fn other_device() -> TestVault {
    let mut other = TestVault::new();
    other.signer = SigningKey::from_seed(&[9; 32]).expect("seed");
    other.device_id = DeviceId::try_from_bytes([9; 16]).expect("non-zero");
    other.certificates = vec![crypthix_core::root::VerifiedCertificate::from_verified(
        other.signer.verifying_key(),
        other.vault_id,
        other.device_id,
        hash(9),
        0b11,
    )];
    other.set.devices[0].device_id = other.device_id;
    other
}

#[test]
fn a_previous_version_no_signer_vouches_for_fails_the_commit_and_stores_nothing() {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let mut content = noise(3 * 1024 * 1024, 11);
    let first = committed(
        vault
            .commit_to(
                &backend,
                Base::Empty,
                vec![put("f", ObjectClass::Ordinary, &content)],
            )
            .expect("commits"),
    );
    let root1 = vault.open_root(&first, &LastAccepted::Nothing);
    let other = other_device();
    content[10] ^= 1;
    let before = backend.files();
    let result = other.commit_to(
        &backend,
        Base::After(&root1),
        vec![put("f", ObjectClass::Ordinary, &content)],
    );
    assert!(
        matches!(result, Err(WriteError::Format(_))),
        "history is never dropped silently: {:?}",
        result.map(|_| ())
    );
    assert_eq!(backend.files(), before, "no shard is written for it");
}

#[test]
fn replacing_a_file_on_purpose_is_a_remove_then_a_put_and_reuses_nothing() {
    let vault = TestVault::new();
    let content = noise(3 * 1024 * 1024, 11);
    let other = other_device();
    let mut changed = content.clone();
    changed[10] ^= 1;
    for in_one_commit in [true, false] {
        let backend = MemoryBackend::new();
        let first = committed(
            vault
                .commit_to(
                    &backend,
                    Base::Empty,
                    vec![put("f", ObjectClass::Ordinary, &content)],
                )
                .expect("commits"),
        );
        let root1 = vault.open_root(&first, &LastAccepted::Nothing);
        let old = vault.manifest_of(&backend, &root1, "f");
        let remove = || Change::Remove(path("f"));
        let again = || put("f", ObjectClass::Ordinary, &changed);
        let second = if in_one_commit {
            committed(
                other
                    .commit_to(&backend, Base::After(&root1), vec![remove(), again()])
                    .expect(
                        "an explicit replacement commits, even for a signer no one vouches for",
                    ),
            )
        } else {
            let gone = committed(
                other
                    .commit_to(&backend, Base::After(&root1), vec![remove()])
                    .expect("removes"),
            );
            let gone = other.open_root(&gone, &LastAccepted::Nothing);
            committed(
                other
                    .commit_to(&backend, Base::After(&gone), vec![again()])
                    .expect("commits"),
            )
        };
        let root2 = other.open_root(&second, &LastAccepted::Nothing);
        let new = other.manifest_of(&backend, &root2, "f");
        assert_ne!(new.object_id, old.object_id, "a new object, no chain");
        assert_eq!((new.object_version, new.prev_manifest_hash), (1, None));
        let shared = new
            .chunks
            .iter()
            .filter(|c| old.chunks.iter().any(|o| o.blob_id == c.blob_id))
            .count();
        assert_eq!(shared, 0, "nothing of the old version is reused");
        assert_eq!(
            other
                .read_file(&backend, &root2, "f", ReadMode::Uncached, None)
                .expect("reads"),
            changed
        );
    }
}

#[test]
fn a_previous_manifest_that_is_missing_or_damaged_never_starts_a_new_object_silently() {
    // Every lie of the store, at every read of the second commit, either fails the
    // commit or leaves the file chained to its committed version, never a new object.
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let content = noise(300_000, 12);
    let first = committed(
        vault
            .commit_to(
                &backend,
                Base::Empty,
                vec![put_owned("f", ObjectClass::Ordinary, content.clone())],
            )
            .expect("commits"),
    );
    let root1 = vault.open_root(&first, &LastAccepted::Nothing);
    let old = vault.manifest_of(&backend, &root1, "f");
    let again = || vec![put_owned("f", ObjectClass::Ordinary, content.clone())];
    let clean = Tampered::new(MemoryBackend::from_files(backend.files()), None);
    committed(
        vault
            .commit_to(&clean, Base::After(&root1), again())
            .expect("commits"),
    );
    let (mut format, mut missing) = (0, 0);
    for lie in [Lie::Flip, Lie::Short, Lie::Empty, Lie::Missing, Lie::Stale] {
        for n in 0..clean.gets() {
            let tampered =
                Tampered::new(MemoryBackend::from_files(backend.files()), Some((n, lie)));
            match vault.commit_to(&tampered, Base::After(&root1), again()) {
                Ok(outcome) => {
                    let root = vault.open_root(&committed(outcome), &LastAccepted::Nothing);
                    let new = vault.manifest_of(tampered.inner(), &root, "f");
                    assert_eq!(new.object_id, old.object_id, "{lie:?} at read {n}");
                    assert_eq!(new.object_version, 2, "{lie:?} at read {n}");
                }
                Err(WriteError::Format(_)) => format += 1,
                Err(WriteError::ReadBack) => {}
                Err(WriteError::Backend(_)) => missing += 1,
                Err(other) => panic!("{lie:?} at read {n}: {other:?}"),
            }
        }
    }
    assert!(
        format > 0 && missing > 0,
        "damaged {format}, missing {missing}"
    );
}

#[test]
fn a_manifest_that_is_damaged_or_gone_gives_its_own_error_and_stores_nothing() {
    // Exactly: the shards of commit 1 are damaged or deleted one at a time, the manifest
    // of `f` among them (the trees of the second root do not use the others).
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let first = committed(
        vault
            .commit_to(
                &backend,
                Base::Empty,
                vec![put_owned("f", ObjectClass::Ordinary, noise(50_000, 3))],
            )
            .expect("commits"),
    );
    let root1 = vault.open_root(&first, &LastAccepted::Nothing);
    let first_files = backend.files();
    let second = committed(
        vault
            .commit_to(
                &backend,
                Base::After(&root1),
                vec![put_owned("g", ObjectClass::Ordinary, noise(50_000, 4))],
            )
            .expect("commits"),
    );
    let root2 = vault.open_root(&second, &LastAccepted::Nothing);
    let mut errors = std::collections::BTreeMap::<String, usize>::new();
    for key in first_files
        .keys()
        .filter(|key| matches!(key, StoreKey::Shard(_)))
    {
        for gone in [false, true] {
            let mut files = backend.files();
            if gone {
                files.remove(key);
            } else if let Some(bytes) = files.get_mut(key) {
                let middle = bytes.len() / 2;
                bytes[middle] ^= 1;
            }
            let damaged = MemoryBackend::from_files(files.clone());
            let result = vault.commit_to(
                &damaged,
                Base::After(&root2),
                vec![put_owned("f", ObjectClass::Ordinary, noise(50_000, 5))],
            );
            if let Err(error) = result {
                assert_eq!(damaged.files(), files, "no shard is written for it");
                *errors.entry(format!("{gone} {error:?}")).or_default() += 1;
            }
        }
    }
    assert_eq!(
        errors,
        std::collections::BTreeMap::from([
            ("false Format(ShardHash)".to_owned(), 1),
            ("true Backend(NotFound)".to_owned(), 1),
        ]),
        "the manifest's shard, damaged and gone, and no other"
    );
}

#[test]
fn a_put_continues_the_committed_version_of_a_file_in_the_base() {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let base = committed(
        vault
            .commit_to(
                &backend,
                Base::Empty,
                vec![
                    put("f", ObjectClass::Ordinary, &noise(100_000, 1)),
                    put("g", ObjectClass::Ordinary, &noise(100_000, 2)),
                    put("h", ObjectClass::Ordinary, &noise(100_000, 3)),
                ],
            )
            .expect("commits"),
    );
    let root1 = vault.open_root(&base, &LastAccepted::Nothing);
    let (c1, c2, c3) = (noise(120_000, 4), noise(130_000, 5), noise(140_000, 6));
    let root = committed(
        vault
            .commit_to(
                &backend,
                Base::After(&root1),
                vec![
                    put("f", ObjectClass::Ordinary, &c2),
                    Change::Rename {
                        from: path("g"),
                        to: path("g2"),
                    },
                    put("g2", ObjectClass::Ordinary, &c3),
                    put("h", ObjectClass::Ordinary, &c2),
                    put("n", ObjectClass::Ordinary, &c2),
                    put("s", ObjectClass::Ordinary, &c1),
                ],
            )
            .expect("commits"),
    );
    let root2 = vault.open_root(&root, &LastAccepted::Nothing);
    for (name, was, content) in [("f", "f", &c2), ("g2", "g", &c3), ("h", "h", &c2)] {
        let old = vault.manifest_of(&backend, &root1, was);
        let new = vault.manifest_of(&backend, &root2, name);
        let EntryKind::File(old_entry) = vault
            .entry_of(&backend, &root1, was)
            .expect("there")
            .kind()
            .clone()
        else {
            panic!("a file")
        };
        assert_eq!(new.object_id, old.object_id, "{name} continues its object");
        assert_eq!(new.object_version, old.object_version + 1, "{name}");
        assert_eq!(
            new.prev_manifest_hash,
            Some(old_entry.manifest_ref.blob_hash),
            "{name} chains to the committed manifest"
        );
        assert_eq!(
            &vault
                .read_file(&backend, &root2, name, ReadMode::Uncached, None)
                .expect("reads"),
            content
        );
    }
    let n = vault.manifest_of(&backend, &root2, "n");
    assert_eq!((n.object_version, n.prev_manifest_hash), (1, None));
}

#[test]
fn a_class_change_needs_a_remove() {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let (c1, c3) = (noise(120_000, 4), noise(140_000, 6));
    let root2 = vault.open_root(
        &committed(
            vault
                .commit_to(
                    &backend,
                    Base::Empty,
                    vec![put("f", ObjectClass::Ordinary, &noise(100_000, 1))],
                )
                .expect("commits"),
        ),
        &LastAccepted::Nothing,
    );
    // A class change is refused (FS-96 rule 8): for a file of the base, for one made in the
    // commit over a base file, after a rename, and whichever put comes last.
    let before = backend.files();
    let secret_f = || put("f", ObjectClass::Secret, &c3);
    let path_error = WriteError::Format(FormatError::Path);
    for (changes, error) in [
        (vec![secret_f()], path_error),
        // A second put of the path is refused whatever its class (FS-96 rule 7).
        (
            vec![put("f", ObjectClass::Ordinary, &c1), secret_f()],
            WriteError::AlreadyMade,
        ),
        (
            vec![secret_f(), put("f", ObjectClass::Ordinary, &c1)],
            path_error,
        ),
        (
            vec![
                Change::Rename {
                    from: path("f"),
                    to: path("f9"),
                },
                put("f9", ObjectClass::Secret, &c3),
            ],
            path_error,
        ),
    ] {
        let result = vault.commit_to(&backend, Base::After(&root2), changes);
        assert_eq!(
            result.map(|_| ()),
            Err(error),
            "a class change needs a Remove"
        );
        assert_eq!(backend.files(), before, "nothing is stored");
    }
    // Explicitly: Remove, then a put of the other class makes a new object.
    let again = committed(
        vault
            .commit_to(
                &backend,
                Base::After(&root2),
                vec![Change::Remove(path("f")), secret_f()],
            )
            .expect("commits"),
    );
    let root3 = vault.open_root(&again, &LastAccepted::Nothing);
    let f = vault.manifest_of(&backend, &root3, "f");
    assert_eq!((f.object_version, f.class), (1, ObjectClass::Secret));
}

#[test]
fn a_failing_backend_while_the_previous_version_is_read_fails_the_commit() {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let content = noise(300_000, 12);
    let first = committed(
        vault
            .commit_to(
                &backend,
                Base::Empty,
                vec![put_owned("f", ObjectClass::Ordinary, content.clone())],
            )
            .expect("commits"),
    );
    let root1 = vault.open_root(&first, &LastAccepted::Nothing);
    let again = || vec![put_owned("f", ObjectClass::Ordinary, content.clone())];
    let clean = Tampered::new(MemoryBackend::from_files(backend.files()), None);
    committed(
        vault
            .commit_to(&clean, Base::After(&root1), again())
            .expect("commits"),
    );
    for n in 0..clean.gets() {
        let failing = Tampered::new(
            MemoryBackend::from_files(backend.files()),
            Some((n, Lie::Fail)),
        );
        let result = vault.commit_to(&failing, Base::After(&root1), again());
        assert!(
            matches!(result, Err(WriteError::Backend(_))),
            "read {n}: a failed read is never hidden as 'nothing to reuse': {result:?}"
        );
    }
}

/// The hold limit of the tests below, in bytes: the paths of the live index alone are several
/// times it.
const HOLD: usize = 4 * 1024;

fn dirs(range: std::ops::Range<usize>) -> Vec<Change<'static>> {
    range
        .map(|i| Change::MakeDirectory(path(&format!("tree/dir-{i:05}"))))
        .collect()
}

#[test]
fn a_vault_far_past_the_hold_limit_still_commits_changes_that_are_small() {
    // Only what a commit itself must hold counts against `pending_meta_bytes`, not
    // the size of the vault's trees, which are written as meta packs as they fill.
    let vault = TestVault::new().with_limits(WriterLimits::DEFAULT.with_pending_meta_bytes(HOLD));
    let backend = MemoryBackend::new();
    let mut root = committed(
        vault
            .commit_to(&backend, Base::Empty, dirs(0..150))
            .expect("the first commit"),
    );
    let mut next = 150;
    let mut round = 0;
    while next < 2_000 {
        let opened = vault.open_root(&root, &LastAccepted::Nothing);
        let mut changes = dirs(next..next + 150);
        changes.push(put_owned(
            "tree/file",
            ObjectClass::Ordinary,
            noise(2_000, round),
        ));
        root = committed(
            vault
                .commit_to(&backend, Base::After(&opened), changes)
                .unwrap_or_else(|error| panic!("round {round}, {next} entries: {error:?}")),
        );
        next += 150;
        round += 1;
    }
    // The live metadata, measured by the paths of the current index (a lower bound: the entries
    // and nodes take more), is many times the limit.
    let opened = vault.open_root(&root, &LastAccepted::Nothing);
    let live: usize = vault.paths(&backend, &opened).iter().map(String::len).sum();
    assert!(
        live > 6 * HOLD,
        "{live} bytes of paths against a hold of {HOLD}"
    );
    // Adds, removals, renames and content changes still commit and everything reads.
    let opened = vault.open_root(&root, &LastAccepted::Nothing);
    let root = committed(
        vault
            .commit_to(
                &backend,
                Base::After(&opened),
                vec![
                    Change::MakeDirectory(path("tree/new")),
                    Change::Remove(path("tree/dir-00007")),
                    Change::Rename {
                        from: path("tree/dir-00008"),
                        to: path("tree/moved"),
                    },
                    put("tree/file", ObjectClass::Ordinary, b"changed"),
                ],
            )
            .expect("small changes in a big vault commit"),
    );
    let opened = vault.open_root(&root, &LastAccepted::Nothing);
    let listed = vault.paths(&backend, &opened);
    assert!(listed.contains(&"tree/new".to_owned()) && listed.contains(&"tree/moved".to_owned()));
    assert!(!listed.contains(&"tree/dir-00007".to_owned()));
    assert_eq!(
        vault
            .read_file(&backend, &opened, "tree/file", ReadMode::Uncached, None)
            .expect("reads"),
        b"changed"
    );
}

#[test]
fn one_large_commit_is_bounded_by_the_manifests_it_holds_and_not_by_the_trees() {
    // One commit of 3,000 directories and a few files: the held bytes are the commit's
    // manifests (a few hundred bytes each) plus one meta pack, whatever the size of the trees.
    let vault = TestVault::new().with_limits(WriterLimits::DEFAULT.with_pending_meta_bytes(HOLD));
    let backend = MemoryBackend::new();
    let mut changes = dirs(0..3_000);
    changes.push(put("tree/a", ObjectClass::Ordinary, b"a"));
    changes.push(put("tree/b", ObjectClass::Ordinary, b"b"));
    let root =
        committed(vault.commit_to(&backend, Base::Empty, changes).expect(
            "the index is several times the hold limit and the commit is not bounded by it",
        ));
    let opened = vault.open_root(&root, &LastAccepted::Nothing);
    assert_eq!(vault.paths(&backend, &opened).len(), 3_000 + 3);
    // The commit's own manifests are what is bounded: too many for the hold is `Limit`.
    let many = (0..400)
        .map(|i| put_owned(&format!("many-{i}"), ObjectClass::Ordinary, noise(100, i)))
        .collect();
    assert_eq!(
        vault
            .commit_to(&MemoryBackend::new(), Base::Empty, many)
            .map(|_| ()),
        Err(WriteError::Format(FormatError::Limit))
    );
}

#[test]
fn chunks_of_the_previous_version_are_reused_and_one_that_does_not_read_back_is_written_again() {
    // A file of many chunks, so keyed blob IDs; a version with one changed byte reuses
    // the others, and when a stored blob of the previous version is damaged or gone the chunk
    // is written again and the commit still reads back.
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let content = noise(3 * 1024 * 1024, 31);
    let first = committed(
        vault
            .commit_to(
                &backend,
                Base::Empty,
                vec![put("f", ObjectClass::Ordinary, &content)],
            )
            .expect("commits"),
    );
    let root1 = vault.open_root(&first, &LastAccepted::Nothing);
    let old = vault.manifest_of(&backend, &root1, "f");
    let mut changed = content.clone();
    changed[1_500_000] ^= 1;
    let again = || vec![put("f", ObjectClass::Ordinary, &changed)];
    let shared = |backend: &MemoryBackend, file: Vec<u8>| {
        let root = vault.open_root(&file, &LastAccepted::Nothing);
        let new = vault.manifest_of(backend, &root, "f");
        assert_eq!(
            vault
                .read_file(backend, &root, "f", ReadMode::Uncached, None)
                .expect("reads"),
            changed
        );
        new.chunks
            .iter()
            .filter(|c| old.chunks.iter().any(|o| o.blob_id == c.blob_id))
            .count()
    };
    let clean = MemoryBackend::from_files(backend.files());
    let file = committed(
        vault
            .commit_to(&clean, Base::After(&root1), again())
            .expect("commits"),
    );
    assert!(
        shared(&clean, file) >= old.chunks.len() - 2,
        "unchanged chunks are reused"
    );
    // Every stored shard of the first version damaged, and gone, in turn.
    let shards: Vec<_> = backend
        .files()
        .keys()
        .filter(|k| matches!(k, crypthix_types::store_key::StoreKey::Shard(_)))
        .copied()
        .collect();
    let (mut damaged_ok, mut gone_ok) = (0, 0);
    for key in shards {
        for gone in [false, true] {
            let mut files = backend.files();
            if gone {
                files.remove(&key);
            } else {
                let file = files.get_mut(&key).expect("there");
                let middle = file.len() / 2;
                file[middle] ^= 1;
            }
            let store = MemoryBackend::from_files(files);
            if let Ok(outcome) = vault.commit_to(&store, Base::After(&root1), again()) {
                let reused = shared(&store, committed(outcome));
                assert!(
                    reused < old.chunks.len(),
                    "a chunk of the lost pack is not reused"
                );
                if gone {
                    gone_ok += 1;
                } else {
                    damaged_ok += 1;
                }
            }
        }
    }
    assert!(damaged_ok >= 1 && gone_ok >= 1, "{damaged_ok} {gone_ok}");
}

mod modes {
    use super::*;
    use vault::tampered::{ModeLiar, ModeLie};

    fn base() -> (TestVault, MemoryBackend, Vec<u8>) {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let root = committed(
            vault
                .commit_to(
                    &backend,
                    Base::Empty,
                    vec![put("keep", ObjectClass::Ordinary, b"k")],
                )
                .expect("commits"),
        );
        (vault, backend, root)
    }

    #[test]
    fn the_read_back_of_a_pack_asks_for_the_medium_and_not_for_a_cache() {
        // A store whose cached reads of new shards are wrong and whose uncached reads are
        // right: a commit that reads its packs back uncached succeeds, and one that read them
        // cached would see the wrong bytes.
        let (vault, backend, root) = base();
        let opened = vault.open_root(&root, &LastAccepted::Nothing);
        let liar = ModeLiar::new(backend, ModeLie::CachedReads);
        let content = noise(500_000, 3);
        let file = committed(
            vault
                .commit_to(
                    &liar,
                    Base::After(&opened),
                    vec![
                        put("d/f", ObjectClass::Ordinary, &content),
                        Change::MakeDirectory(path("e")),
                    ],
                )
                .expect("every read-back of the commit is uncached"),
        );
        let after = vault.open_root(&file, &LastAccepted::Nothing);
        assert_eq!(
            vault
                .read_file(liar.inner(), &after, "d/f", ReadMode::Uncached, None)
                .expect("reads"),
            content
        );
    }

    #[test]
    fn the_final_check_reads_every_new_node_and_file_from_the_medium_again() {
        // The first uncached read of a new shard is right (its pack read-back), every later one
        // is wrong: the check before the root, which reads everything again, must see it. A
        // commit of directories only has no file to read, so only the walk of the trees can;
        // a commit of one file has data packs that only the read of the file reads again.
        for changes in [
            vec![
                Change::MakeDirectory(path("e")),
                Change::MakeDirectory(path("f")),
            ],
            vec![put(
                "only-a-file",
                ObjectClass::Ordinary,
                &noise(300_000, 4),
            )],
        ] {
            let (vault, backend, root) = base();
            let opened = vault.open_root(&root, &LastAccepted::Nothing);
            let liar = ModeLiar::new(backend, ModeLie::FirstShardAfterFirst);
            let result = vault.commit_to(&liar, Base::After(&opened), changes);
            assert_eq!(
                result.map(|_| ()),
                Err(WriteError::Format(FormatError::ShardHash)),
                "the check before the root sees the damaged shard"
            );
            // The pack read-back read the shard once and was answered rightly; the second read
            // is the final check's, so it, and not the read-back, stopped the commit.
            assert_eq!(liar.uncached_reads_of_first_put(), 2);
        }
    }
}

/// The counts and roots of a root's trees.
fn shape_of(
    vault: &TestVault,
    backend: &MemoryBackend,
    root: &OpenedRoot,
) -> (crypthix_core::read::TreeCounts, usize) {
    let reader = VaultReader::open(
        backend,
        &vault.ring,
        TreeRoots::from(root),
        ReadMode::Uncached,
        None,
    )
    .expect("opens");
    (
        reader.verify_trees().expect("reads"),
        vault.pack_records(backend, root).len(),
    )
}

/// Item 4 of part 7d2: nothing is removed from the location tree or the pack table by a commit
/// (see the backlog text for why and for what the local storage item must do), so what is
/// pinned is how fast they grow. A commit that changes nothing adds nothing: the four roots stay
/// and no pack is stored. A commit of one small file adds the entries of the blobs it stored and
/// the records of its own packs, a number that does not depend on the vault.
#[test]
fn growth_of_the_location_tree_and_the_pack_table_is_bounded_by_what_a_commit_stores() {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let names: Vec<String> = (0..200).map(|n| format!("d{:02}/f{n:03}", n % 5)).collect();
    let first = committed(
        vault
            .commit_to(
                &backend,
                Base::Empty,
                names
                    .iter()
                    .map(|n| put(n, ObjectClass::Ordinary, n.as_bytes()))
                    .collect::<Vec<_>>(),
            )
            .expect("commits"),
    );
    let mut root = vault.open_root(&first, &LastAccepted::Nothing);
    let (mut counts, mut packs) = shape_of(&vault, &backend, &root);
    // Commits that change nothing.
    for _ in 0..5 {
        let file = committed(
            vault
                .commit_to(&backend, Base::After(&root), vec![])
                .expect("commits"),
        );
        let next = vault.open_root(&file, &LastAccepted::Nothing);
        assert_eq!(next.index(), root.index());
        assert_eq!(next.key_table(), root.key_table());
        assert_eq!(next.location(), root.location());
        assert_eq!(next.pack_table(), root.pack_table());
        root = next;
    }
    assert_eq!(shape_of(&vault, &backend, &root), (counts, packs));
    // Commits that change one small file each.
    let mut worst_entries = 0;
    let mut worst_packs = 0;
    for round in 0u8..12 {
        let file = committed(
            vault
                .commit_to(
                    &backend,
                    Base::After(&root),
                    vec![put("d00/f000", ObjectClass::Ordinary, &[round; 40])],
                )
                .expect("commits"),
        );
        root = vault.open_root(&file, &LastAccepted::Nothing);
        let (now, now_packs) = shape_of(&vault, &backend, &root);
        worst_entries = worst_entries.max(now.location - counts.location);
        worst_packs = worst_packs.max(now_packs - packs);
        // The index and the key table do not grow: a version replaces the entry.
        assert_eq!(now.index, counts.index);
        assert_eq!(now.key_table, counts.key_table);
        (counts, packs) = (now, now_packs);
    }
    // A manifest, its index and key-table nodes (one per level), the chunk, and nothing else;
    // two packs: the shared meta pack with the data's, and the pack table's own.
    assert!(worst_entries <= 8, "{worst_entries} entries in a commit");
    assert!(worst_packs <= 3, "{worst_packs} packs in a commit");
}
