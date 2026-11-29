//! The pack cache (F-014): fewer pack opens for the same reads, bounded in bytes, never
//! answering what it must not.

mod vault;

use crypthix_core::blob::ObjectClass;
use crypthix_core::index::EntryKind;
use crypthix_core::manifest::ManifestSigner;
use crypthix_core::read::{TreeRoots, VaultReader};
use crypthix_core::root::LastAccepted;
use crypthix_core::table::PackCache;
use crypthix_core::write::Base;
use crypthix_testkit::{Fault, FaultBackend, MemoryBackend};
use crypthix_types::backend::ReadMode;
use std::io::Write;

use vault::{TestVault, committed, noise, put};

fn reads(backend: &FaultBackend<MemoryBackend>) -> u64 {
    backend.ops()
}

/// Shard fetches of a DEK lookup (three of them) and of one whole read of a file of many
/// chunks, without a cache and with one. Run with `--nocapture` for the numbers.
#[test]
fn a_cache_cuts_the_pack_opens_of_a_dek_lookup_and_of_a_whole_read() {
    let vault = TestVault::new();
    let plain = MemoryBackend::new();
    let content = noise(6 * 1024 * 1024, 1);
    let file = committed(
        vault
            .commit_to(
                &plain,
                Base::Empty,
                vec![put("f", ObjectClass::Ordinary, &content)],
            )
            .expect("commits"),
    );
    let root = vault.open_root(&file, &LastAccepted::Nothing);
    let verifying = vault.signer.verifying_key();
    let signers = [ManifestSigner::from_verified(&verifying, vault.device_id)];
    let measure = |cache: Option<&PackCache>| {
        let backend = FaultBackend::new(MemoryBackend::from_files(plain.files()), Fault::None);
        let reader = VaultReader::open(
            &backend,
            &vault.ring,
            TreeRoots::from(&root),
            ReadMode::Cached,
            cache,
        )
        .expect("opens");
        let opened = reads(&backend);
        let entry = reader.entry(b"f").expect("reads").expect("there");
        let EntryKind::File(file) = entry.kind() else {
            panic!("a file")
        };
        let before = reads(&backend);
        for _ in 0..3 {
            reader
                .dek(&file.object_id, &file.manifest_ref.dek_id)
                .expect("dek");
        }
        let dek = reads(&backend) - before;
        let before = reads(&backend);
        let mut read = reader.open_file(file, &signers).expect("opens");
        let mut chunks = 0u64;
        while read.next_chunk().expect("a chunk").is_some() {
            chunks += 1;
        }
        let _complete = read.finish().expect("complete");
        (opened, dek, reads(&backend) - before, chunks)
    };
    let (open_plain, dek_plain, read_plain, chunks) = measure(None);
    let cache = PackCache::default();
    let (open_cached, dek_cached, read_cached, _) = measure(Some(&cache));
    writeln!(
        std::io::stderr(),
        "shard fetches: open {open_plain} -> {open_cached}; 3 DEK lookups {dek_plain} -> {dek_cached}; \
         whole read of {chunks} chunks {read_plain} -> {read_cached}; cache {} bytes of {} in {} packs, {:?}",
        cache.bytes(),
        cache.limit(),
        cache.len(),
        cache.stats()
    )
    .expect("stderr");
    assert!(dek_cached * 2 <= dek_plain, "{dek_plain} -> {dek_cached}");
    assert!(
        read_cached * 2 < read_plain,
        "{read_plain} -> {read_cached}"
    );
    assert!(chunks >= 10);
    assert!(cache.bytes() <= cache.limit());
}

#[test]
fn a_cache_smaller_than_a_pack_still_reads_and_keeps_nothing() {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let content = noise(1_500_000, 2);
    let file = committed(
        vault
            .commit_to(
                &backend,
                Base::Empty,
                vec![put("f", ObjectClass::Ordinary, &content)],
            )
            .expect("commits"),
    );
    let root = vault.open_root(&file, &LastAccepted::Nothing);
    let tiny = PackCache::new(1000);
    let read = vault
        .read_file(&backend, &root, "f", ReadMode::Cached, Some(&tiny))
        .expect("reads");
    assert_eq!(read, content);
    assert!(tiny.is_empty());
    assert_eq!(tiny.bytes(), 0);
    // A bound of a few packs holds only what fits and evicts the rest.
    let small = PackCache::new(6 * 1024 * 1024);
    let again = vault
        .read_file(&backend, &root, "f", ReadMode::Cached, Some(&small))
        .expect("reads");
    assert_eq!(again, content);
    assert!(small.bytes() <= small.limit());
    assert!(!small.is_empty());
}

#[test]
fn what_one_root_verified_is_not_answered_to_another_vault_key() {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let file = committed(
        vault
            .commit_to(
                &backend,
                Base::Empty,
                vec![put("f", ObjectClass::Ordinary, &noise(400_000, 3))],
            )
            .expect("commits"),
    );
    let root = vault.open_root(&file, &LastAccepted::Nothing);
    let cache = PackCache::default();
    vault
        .read_file(&backend, &root, "f", ReadMode::Cached, Some(&cache))
        .expect("reads");
    assert!(!cache.is_empty());
    // The same cache, offered to a reader whose keyring holds the epoch under another KEK.
    let mut other = crypthix_core::table::EpochKeyring::new(vault.vault_id);
    other
        .insert(
            crypthix_core::table::EpochKeys::derive(
                &crypthix_crypto::key::KdfKey::from_bytes([0x66; 32]).expect("non-zero"),
                vault.vault_id,
                vault.epoch,
            )
            .expect("derives"),
        )
        .expect("inserts");
    let wrong = VaultReader::open(
        &backend,
        &other,
        TreeRoots::from(&root),
        ReadMode::Cached,
        Some(&cache),
    );
    assert!(
        wrong.is_err(),
        "a pack kept under one key is not opened with another"
    );
}
