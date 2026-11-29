//! The whole write and read path through the public API: commit, open the root, read back.

mod vault;

use crypthix_core::blob::ObjectClass;
use crypthix_core::root::LastAccepted;
use crypthix_core::write::Base;
use crypthix_testkit::MemoryBackend;
use crypthix_types::backend::ReadMode;
use vault::{TestVault, committed, noise, put, shard_count};

#[test]
fn a_first_commit_of_every_kind_of_file_reads_back_whole() {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let big = noise(3 * 1024 * 1024 + 123, 1);
    let small = b"hello vault".to_vec();
    let secret = noise(2_500_000, 2);
    let compressible = b"abcdefgh".repeat(100_000);
    let root = committed(
        vault
            .commit_to(
                &backend,
                Base::Empty,
                vec![
                    put("empty", ObjectClass::Ordinary, b""),
                    put("docs/small.txt", ObjectClass::Ordinary, &small),
                    put("docs/big.bin", ObjectClass::Ordinary, &big),
                    put("docs/zeros.txt", ObjectClass::Ordinary, &compressible),
                    put("secret.key", ObjectClass::Secret, &secret),
                ],
            )
            .expect("commits"),
    );
    let opened = vault.open_root(&root, &LastAccepted::Nothing);
    for (name, content) in [
        ("empty", Vec::new()),
        ("docs/small.txt", small),
        ("docs/big.bin", big),
        ("docs/zeros.txt", compressible),
        ("secret.key", secret),
    ] {
        let read = vault
            .read_file(&backend, &opened, name, ReadMode::Cached, None)
            .expect("reads");
        assert_eq!(read, content, "{name}");
    }
    assert!(shard_count(&backend) > 0);
}

use std::collections::HashSet;

use crypthix_core::error::WriteError;
use crypthix_core::write::{Change, CommitOutcome};
use crypthix_types::format_error::FormatError;

fn ids(manifest: &crypthix_core::manifest::Manifest) -> Vec<[u8; 32]> {
    manifest
        .chunks
        .iter()
        .map(|c| *c.blob_id.as_bytes())
        .collect()
}

#[test]
fn a_new_version_reuses_the_unchanged_chunks_of_the_previous_one() {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let mut content = noise(4 * 1024 * 1024, 3);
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
    let shards_before = shard_count(&backend);
    content[2_000_000] ^= 0xff;
    let second = committed(
        vault
            .commit_to(
                &backend,
                Base::After(&root1),
                vec![put("f", ObjectClass::Ordinary, &content)],
            )
            .expect("commits"),
    );
    let root2 = vault.open_root(&second, &LastAccepted::Nothing);
    let (v1, v2) = (
        vault.manifest_of(&backend, &root1, "f"),
        vault.manifest_of(&backend, &root2, "f"),
    );
    assert_eq!((v1.object_version, v2.object_version), (1, 2));
    assert_eq!(v1.object_id, v2.object_id);
    assert_eq!(v1.dek_id, v2.dek_id);
    assert!(v1.chunks.len() >= 8, "{} chunks", v1.chunks.len());
    let old: HashSet<_> = ids(&v1).into_iter().collect();
    let shared = ids(&v2).iter().filter(|id| old.contains(*id)).count();
    assert!(
        shared >= v2.chunks.len() - 3,
        "{shared} of {} shared",
        v2.chunks.len()
    );
    assert!(shared < v2.chunks.len(), "the changed chunk is new");
    // The new data fits one data pack; the old chunks were not stored again.
    let new_shards = shard_count(&backend) - shards_before;
    assert!(new_shards <= 1 + 8, "{new_shards} new shards");
    assert_eq!(
        vault
            .read_file(&backend, &root2, "f", ReadMode::Cached, None)
            .expect("reads"),
        content
    );
    // The old version is still readable from the old root.
    assert_eq!(
        vault
            .read_file(&backend, &root1, "f", ReadMode::Cached, None)
            .expect("reads")
            .len(),
        content.len()
    );
}

#[test]
fn equal_chunks_of_one_version_are_stored_once() {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let zeros = vec![0u8; 5 * 1024 * 1024];
    let root = committed(
        vault
            .commit_to(
                &backend,
                Base::Empty,
                vec![put("z", ObjectClass::Ordinary, &zeros)],
            )
            .expect("commits"),
    );
    let opened = vault.open_root(&root, &LastAccepted::Nothing);
    let manifest = vault.manifest_of(&backend, &opened, "z");
    assert_eq!(manifest.chunks.len(), 5);
    let unique: HashSet<_> = ids(&manifest).into_iter().collect();
    assert_eq!(unique.len(), 1, "five equal chunks, one blob");
    assert_eq!(
        vault
            .read_file(&backend, &opened, "z", ReadMode::Cached, None)
            .expect("reads"),
        zeros
    );
}

#[test]
fn nothing_is_reused_across_objects_for_secret_files_or_single_chunk_files() {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let content = noise(2 * 1024 * 1024, 4);
    let small = noise(30_000, 5);
    let first = committed(
        vault
            .commit_to(
                &backend,
                Base::Empty,
                vec![
                    put("a", ObjectClass::Ordinary, &content),
                    put("b", ObjectClass::Ordinary, &content),
                    put("s1", ObjectClass::Secret, &content),
                    put("one", ObjectClass::Ordinary, &small),
                ],
            )
            .expect("commits"),
    );
    let root1 = vault.open_root(&first, &LastAccepted::Nothing);
    let (a, b, s1, one) = (
        vault.manifest_of(&backend, &root1, "a"),
        vault.manifest_of(&backend, &root1, "b"),
        vault.manifest_of(&backend, &root1, "s1"),
        vault.manifest_of(&backend, &root1, "one"),
    );
    let in_a: HashSet<_> = ids(&a).into_iter().collect();
    assert!(
        ids(&b).iter().all(|id| !in_a.contains(id)),
        "never across objects"
    );
    assert!(ids(&s1).iter().all(|id| !in_a.contains(id)));
    assert_ne!(a.dek_id, b.dek_id, "each object has its own DEK");
    // New versions of the secret file and the one-chunk file reuse nothing.
    let second = committed(
        vault
            .commit_to(
                &backend,
                Base::After(&root1),
                vec![
                    put("s1", ObjectClass::Secret, &content),
                    put("one", ObjectClass::Ordinary, &small),
                ],
            )
            .expect("commits"),
    );
    let root2 = vault.open_root(&second, &LastAccepted::Nothing);
    for (name, before) in [("s1", &s1), ("one", &one)] {
        let after = vault.manifest_of(&backend, &root2, name);
        assert_eq!(after.object_version, 2);
        let old: HashSet<_> = ids(before).into_iter().collect();
        assert!(ids(&after).iter().all(|id| !old.contains(id)), "{name}");
    }
    // A change of class needs a Remove first (FS-96 rule 8) and starts a new object.
    let third = committed(
        vault
            .commit_to(
                &backend,
                Base::After(&root2),
                vec![
                    Change::Remove(vault::path("a")),
                    put("a", ObjectClass::Secret, &content),
                ],
            )
            .expect("commits"),
    );
    let root3 = vault.open_root(&third, &LastAccepted::Nothing);
    let changed = vault.manifest_of(&backend, &root3, "a");
    assert_eq!(
        (changed.object_version, changed.class),
        (1, ObjectClass::Secret)
    );
    assert_ne!(changed.object_id, a.object_id);
}

#[test]
fn a_lost_root_race_is_its_own_outcome_and_the_winner_stays() {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let first = committed(
        vault
            .commit_to(
                &backend,
                Base::Empty,
                vec![put("a", ObjectClass::Ordinary, b"one")],
            )
            .expect("commits"),
    );
    let root1 = vault.open_root(&first, &LastAccepted::Nothing);
    let winner = committed(
        vault
            .commit_to(
                &backend,
                Base::After(&root1),
                vec![put("b", ObjectClass::Ordinary, b"two")],
            )
            .expect("commits"),
    );
    // A second writer, built on the same base root, loses.
    let loser = vault
        .commit_to(
            &backend,
            Base::After(&root1),
            vec![put("c", ObjectClass::Ordinary, b"three")],
        )
        .expect("a lost race is not an error");
    assert!(matches!(loser, CommitOutcome::LostRace), "{loser:?}");
    let current = vault.current(&backend).expect("a root");
    assert_eq!(vault.paths(&backend, &current), ["a", "b"]);
    let files = backend.files();
    let root_files: Vec<_> = files
        .iter()
        .filter(|(key, _)| matches!(key, crypthix_types::store_key::StoreKey::Root(_)))
        .collect();
    assert_eq!(root_files.len(), 2);
    assert_eq!(
        root_files[1].1, &winner,
        "the winner's root was not overwritten"
    );
}

#[test]
fn parents_are_made_and_the_rules_of_directories_hold() {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let first = committed(
        vault
            .commit_to(
                &backend,
                Base::Empty,
                vec![
                    put("a/b/c.txt", ObjectClass::Ordinary, b"c"),
                    put("a/d.txt", ObjectClass::Ordinary, b"d"),
                    Change::MakeDirectory(vault::path("empty")),
                ],
            )
            .expect("commits"),
    );
    let root1 = vault.open_root(&first, &LastAccepted::Nothing);
    assert_eq!(
        vault.paths(&backend, &root1),
        ["a", "a/b", "a/b/c.txt", "a/d.txt", "empty"]
    );
    let refused = |result: Result<CommitOutcome, WriteError>| {
        assert_eq!(
            result.map(|_| ()),
            Err(WriteError::Format(FormatError::Path))
        );
    };
    // A file with entries below it, a directory removed with contents, a missing rename source.
    refused(vault.commit_to(
        &backend,
        Base::After(&root1),
        vec![put("a/d.txt/x", ObjectClass::Ordinary, b"x")],
    ));
    refused(vault.commit_to(
        &backend,
        Base::After(&root1),
        vec![Change::Remove(vault::path("a"))],
    ));
    refused(vault.commit_to(
        &backend,
        Base::After(&root1),
        vec![Change::Rename {
            from: vault::path("nope"),
            to: vault::path("x"),
        }],
    ));
    refused(vault.commit_to(
        &backend,
        Base::After(&root1),
        vec![Change::Rename {
            from: vault::path("a"),
            to: vault::path("a/b/z"),
        }],
    ));
    refused(vault.commit_to(
        &backend,
        Base::After(&root1),
        vec![Change::Rename {
            from: vault::path("a/d.txt"),
            to: vault::path("empty"),
        }],
    ));
    renames_and_removals(&vault, &backend, &root1);
}

fn renames_and_removals(
    vault: &TestVault,
    backend: &MemoryBackend,
    root1: &crypthix_core::root::OpenedRoot,
) {
    // A rename moves a directory with the same objects, and nothing is written for the data.
    let shards = shard_count(backend);
    let second = committed(
        vault
            .commit_to(
                backend,
                Base::After(root1),
                vec![
                    Change::Rename {
                        from: vault::path("a"),
                        to: vault::path("z/moved"),
                    },
                    Change::RemoveTree(vault::path("empty")),
                ],
            )
            .expect("commits"),
    );
    let root2 = vault.open_root(&second, &LastAccepted::Nothing);
    assert_eq!(
        vault.paths(backend, &root2),
        [
            "z",
            "z/moved",
            "z/moved/b",
            "z/moved/b/c.txt",
            "z/moved/d.txt"
        ]
    );
    assert!(
        shard_count(backend) - shards <= 8,
        "only metadata was written"
    );
    assert_eq!(
        vault
            .read_file(backend, &root2, "z/moved/b/c.txt", ReadMode::Cached, None)
            .expect("reads"),
        b"c"
    );
    // Removal of a file.
    let third = committed(
        vault
            .commit_to(
                backend,
                Base::After(&root2),
                vec![Change::Remove(vault::path("z/moved/d.txt"))],
            )
            .expect("commits"),
    );
    let root3 = vault.open_root(&third, &LastAccepted::Nothing);
    assert_eq!(
        vault.paths(backend, &root3),
        ["z", "z/moved", "z/moved/b", "z/moved/b/c.txt"]
    );
    assert_eq!(
        vault.read_file(backend, &root3, "z/moved/d.txt", ReadMode::Cached, None),
        Err(crypthix_core::error::ReadError::NotFound)
    );
}

use crypthix_core::write::WriterLimits;

#[test]
fn an_object_whose_manifest_would_not_fit_one_pack_fails_with_limit_before_storing_more() {
    // The real cap is 212,313 chunks (about 52 GiB); the budget is scaled down to a few chunk
    // references to show the rule: the object is refused at the first chunk past it and no
    // shard has been written yet.
    let limits = WriterLimits {
        manifest_budget: 3 * 75,
        ..WriterLimits::DEFAULT
    };
    let vault = TestVault::new().with_limits(limits);
    let backend = MemoryBackend::new();
    let content = noise(3 * 1024 * 1024, 7);
    let result = vault.commit_to(
        &backend,
        Base::Empty,
        vec![put("big", ObjectClass::Ordinary, &content)],
    );
    assert_eq!(
        result.map(|_| ()),
        Err(WriteError::Format(FormatError::Limit))
    );
    assert_eq!(shard_count(&backend), 0, "nothing was stored for it");
    assert!(backend.files().is_empty());
    // An object at the budget is accepted.
    let ok = WriterLimits {
        manifest_budget: 40 * 75,
        ..WriterLimits::DEFAULT
    };
    let vault = TestVault::new().with_limits(ok);
    assert!(
        vault
            .commit_to(
                &backend,
                Base::Empty,
                vec![put("big", ObjectClass::Ordinary, &content)]
            )
            .is_ok()
    );
}

#[test]
fn a_file_larger_than_every_bound_is_written_in_many_small_packs() {
    // 256 KiB packs and room for one 1 MiB chunk of plaintext: a 6 MiB file crosses both bounds
    // many times, and still reads back whole.
    let limits = WriterLimits {
        data_pack_class: 18,
        held_plaintext: 1024 * 1024,
        ..WriterLimits::DEFAULT
    };
    let vault = TestVault::new().with_limits(limits);
    let backend = MemoryBackend::new();
    let content = noise(6 * 1024 * 1024 + 17, 8);
    let file = committed(
        vault
            .commit_to(
                &backend,
                Base::Empty,
                vec![put("big", ObjectClass::Ordinary, &content)],
            )
            .expect("commits"),
    );
    let root = vault.open_root(&file, &LastAccepted::Nothing);
    assert!(
        shard_count(&backend) >= 10,
        "{} shards",
        shard_count(&backend)
    );
    let read = vault
        .read_file(&backend, &root, "big", ReadMode::Cached, None)
        .expect("reads");
    assert_eq!(read, content);
}
