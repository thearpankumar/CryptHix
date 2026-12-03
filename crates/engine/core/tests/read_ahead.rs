//! `ObjectRead::read_ahead`: chunks opened on several threads, handed over in order, every
//! check kept (FS-56, FS-69, FS-93), memory bounded by the window, a clean stop on the first
//! failure.

mod vault;

use crypthix_core::blob::ObjectClass;
use crypthix_core::error::ReadError;
use crypthix_core::index::EntryKind;
use crypthix_core::manifest::ManifestSigner;
use crypthix_core::read::{ParallelStop, TreeRoots, VaultReader};
use crypthix_core::root::{LastAccepted, OpenedRoot};
use crypthix_core::write::Base;
use crypthix_testkit::MemoryBackend;
use crypthix_types::backend::ReadMode;
use crypthix_types::format_error::FormatError;
use crypthix_types::store_key::StoreKey;
use vault::{TestVault, committed, noise, put_owned};

/// A file of about 40 chunks, so the order and the window both matter.
fn vault_with_a_big_file() -> (TestVault, MemoryBackend, OpenedRoot, Vec<u8>) {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let data = noise(10_000_000, 77);
    let file = committed(
        vault
            .commit_to(
                &backend,
                Base::Empty,
                vec![put_owned("big", ObjectClass::Ordinary, data.clone())],
            )
            .expect("commits"),
    );
    let root = vault.open_root(&file, &LastAccepted::Nothing);
    (vault, backend, root, data)
}

fn read_ahead(
    vault: &TestVault,
    backend: &MemoryBackend,
    root: &OpenedRoot,
    threads: usize,
    window: usize,
    mut sink: impl FnMut(&[u8]) -> Result<(), &'static str> + Send,
) -> Result<crypthix_core::read::ReadComplete, ParallelStop<&'static str>> {
    let reader = VaultReader::open(
        backend,
        &vault.ring,
        TreeRoots::from(root),
        ReadMode::Uncached,
        None,
    )
    .expect("opens");
    let entry = reader.entry(b"big").expect("reads").expect("there");
    let EntryKind::File(file) = entry.kind() else {
        panic!("a file");
    };
    let verifying = vault.signer.verifying_key();
    let signers = [ManifestSigner::from_verified(&verifying, vault.device_id)];
    reader
        .open_file(file, &signers)
        .expect("opens the file")
        .read_ahead(threads, window, |bytes| sink(bytes))
}

#[test]
fn every_chunk_arrives_in_order_whatever_the_threads_and_the_window() {
    let (vault, backend, root, data) = vault_with_a_big_file();
    for (threads, window) in [(1, 1), (2, 1), (4, 2), (4, 16), (8, 3), (3, 64)] {
        let mut got = Vec::new();
        let complete = read_ahead(&vault, &backend, &root, threads, window, |bytes| {
            got.extend_from_slice(bytes);
            Ok(())
        })
        .expect("reads");
        assert_eq!(got, data, "{threads} threads, window {window}");
        assert_eq!(complete.plaintext_len, data.len() as u64);
        assert!(complete.chunks > 10, "{}", complete.chunks);
        assert!(
            complete.peak_in_flight <= window.max(1),
            "{} chunks in flight for a window of {window}",
            complete.peak_in_flight
        );
    }
}

#[test]
fn a_damaged_pack_is_the_error_and_no_byte_after_it_reaches_the_sink() {
    let (vault, backend, root, data) = vault_with_a_big_file();
    let data_shards: Vec<StoreKey> = vault
        .pack_records(&backend, &root)
        .iter()
        .filter(|record| record.pack_kind == crypthix_core::pack::PackKind::Data)
        .flat_map(|record| record.shard_ids.iter().map(|id| StoreKey::Shard(*id)))
        .collect();
    assert!(!data_shards.is_empty(), "data packs");
    for key in &data_shards {
        let mut stored = backend.files();
        let file = stored.get_mut(key).expect("stored");
        let middle = file.len() / 2;
        file[middle] ^= 1;
        let damaged = MemoryBackend::from_files(stored);
        for (threads, window) in [(1, 1), (4, 8)] {
            let mut got = Vec::new();
            let result = read_ahead(&vault, &damaged, &root, threads, window, |bytes| {
                got.extend_from_slice(bytes);
                Ok(())
            });
            assert!(
                matches!(
                    result,
                    Err(ParallelStop::Read(ReadError::Format(
                        FormatError::ShardHash
                    )))
                ),
                "{result:?}"
            );
            assert!(
                data.starts_with(&got),
                "what the sink got is a prefix of the file and never anything else"
            );
            assert!(got.len() < data.len(), "the read did not complete");
        }
    }
}

#[test]
fn a_sink_that_fails_stops_the_read_with_its_error() {
    let (vault, backend, root, _) = vault_with_a_big_file();
    for (threads, window) in [(1, 1), (4, 8)] {
        let mut calls = 0;
        let result = read_ahead(&vault, &backend, &root, threads, window, |_| {
            calls += 1;
            if calls == 3 { Err("disk full") } else { Ok(()) }
        });
        assert!(
            matches!(result, Err(ParallelStop::Sink("disk full"))),
            "{result:?}"
        );
        assert_eq!(calls, 3, "no chunk is handed over after the failure");
    }
}

#[test]
fn a_file_whose_chunk_is_not_the_one_the_manifest_signs_is_refused() {
    // A pack from another file of the vault in place of the damaged one: its shard hash is a
    // different shard's, so the name check fails before anything else.
    let (vault, backend, root, _) = vault_with_a_big_file();
    let records = vault.pack_records(&backend, &root);
    let data: Vec<_> = records
        .iter()
        .filter(|record| record.pack_kind == crypthix_core::pack::PackKind::Data)
        .collect();
    let meta = records
        .iter()
        .find(|record| record.pack_kind == crypthix_core::pack::PackKind::Meta)
        .expect("a meta pack");
    let mut stored = backend.files();
    let swap = stored
        .get(&StoreKey::Shard(meta.shard_ids[0]))
        .expect("stored")
        .clone();
    stored.insert(StoreKey::Shard(data[0].shard_ids[0]), swap);
    let swapped = MemoryBackend::from_files(stored);
    let result = read_ahead(&vault, &swapped, &root, 4, 8, |_| Ok(()));
    assert!(
        matches!(
            result,
            Err(ParallelStop::Read(ReadError::Format(
                FormatError::ShardHash
            )))
        ),
        "{result:?}"
    );
}

#[test]
fn a_read_that_ends_early_or_is_read_twice_is_not_complete() {
    let (vault, backend, root, _) = vault_with_a_big_file();
    let reader = VaultReader::open(
        &backend,
        &vault.ring,
        TreeRoots::from(&root),
        ReadMode::Uncached,
        None,
    )
    .expect("opens");
    let entry = reader.entry(b"big").expect("reads").expect("there");
    let EntryKind::File(file) = entry.kind() else {
        panic!("a file");
    };
    let verifying = vault.signer.verifying_key();
    let signers = [ManifestSigner::from_verified(&verifying, vault.device_id)];
    let mut read = reader.open_file(file, &signers).expect("opens");
    let _first = read.next_chunk().expect("one chunk").expect("there");
    let result = read.read_ahead(4, 8, |_| Ok::<(), &str>(()));
    assert!(
        matches!(result, Err(ParallelStop::Read(_))),
        "read_ahead starts from the first chunk only: {result:?}"
    );
}

/// Counts the shard reads, to see how far ahead of the sink the fetching runs.
struct Counting<'a> {
    inner: &'a MemoryBackend,
    gets: std::sync::atomic::AtomicUsize,
}

impl crypthix_types::backend::Backend for Counting<'_> {
    fn capabilities(&self) -> crypthix_types::backend::Capabilities {
        self.inner.capabilities()
    }
    fn get(
        &self,
        key: &StoreKey,
        range: crypthix_types::backend::ByteRange,
        read: ReadMode,
    ) -> Result<Vec<u8>, crypthix_types::backend::BackendError> {
        if matches!(key, StoreKey::Shard(_)) {
            self.gets.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        self.inner.get(key, range, read)
    }
    fn stat(
        &self,
        key: &StoreKey,
    ) -> Result<Option<crypthix_types::backend::ObjectMeta>, crypthix_types::backend::BackendError>
    {
        self.inner.stat(key)
    }
    fn put(
        &self,
        key: &StoreKey,
        bytes: &[u8],
        mode: crypthix_types::backend::PutMode,
    ) -> Result<crypthix_types::backend::PutOutcome, crypthix_types::backend::BackendError> {
        self.inner.put(key, bytes, mode)
    }
    fn list(
        &self,
        prefix: crypthix_types::store_key::StorePrefix,
        visit: &mut dyn FnMut(crypthix_types::backend::ListEntry) -> std::ops::ControlFlow<()>,
    ) -> Result<(), crypthix_types::backend::BackendError> {
        self.inner.list(prefix, visit)
    }
    fn delete(
        &self,
        key: &StoreKey,
    ) -> Result<crypthix_types::backend::DeleteOutcome, crypthix_types::backend::BackendError> {
        self.inner.delete(key)
    }
}

#[test]
fn the_fetching_never_runs_more_than_the_window_ahead_of_the_sink() {
    use std::sync::atomic::Ordering;
    let (vault, memory, root, _) = vault_with_a_big_file();
    let backend = Counting {
        inner: &memory,
        gets: std::sync::atomic::AtomicUsize::new(0),
    };
    let reader = VaultReader::open(
        &backend,
        &vault.ring,
        TreeRoots::from(&root),
        ReadMode::Uncached,
        None,
    )
    .expect("opens");
    let entry = reader.entry(b"big").expect("reads").expect("there");
    let EntryKind::File(file) = entry.kind() else {
        panic!("a file");
    };
    let verifying = vault.signer.verifying_key();
    let signers = [ManifestSigner::from_verified(&verifying, vault.device_id)];
    // What one chunk costs in shard reads with no cache (the locations of its blob and its
    // pack), from a serial read.
    let before = backend.gets.load(Ordering::SeqCst);
    let serial = reader.open_file(file, &signers).expect("opens the file");
    let complete = serial
        .read_ahead(1, 1, |_| Ok::<(), &str>(()))
        .expect("reads");
    let per_chunk = (backend.gets.load(Ordering::SeqCst) - before)
        .div_ceil(usize::try_from(complete.chunks).expect("small"));
    let read = reader.open_file(file, &signers).expect("opens the file");
    let window = 3;
    let before = backend.gets.load(Ordering::SeqCst);
    let mut delivered = 0usize;
    let mut worst = 0usize;
    let complete = read
        .read_ahead(4, window, |_| {
            // A slow sink: the fetching would run far ahead if nothing held it back.
            std::thread::sleep(std::time::Duration::from_millis(20));
            let fetched = backend.gets.load(Ordering::SeqCst) - before;
            worst = worst.max(fetched.saturating_sub(per_chunk * (delivered + 1)));
            delivered += 1;
            Ok::<(), &str>(())
        })
        .expect("reads");
    // Chunk `i` is handed over after at most chunks `0..i + window` were fetched.
    assert!(
        worst <= per_chunk * window,
        "the fetching ran {worst} reads ahead of the sink for a window of {window} and {per_chunk} reads a chunk"
    );
    assert!(delivered > 10);
    // With a slow sink the window is full, and never more than full.
    assert_eq!(complete.peak_in_flight, window, "read ahead by the window");
}

/// How a read of a file of 128 MiB scales with the threads, to a sink that does nothing, from a
/// memory backend: the work of fetching, hashing and opening, without a disk. Prints the times.
#[test]
#[ignore = "slow: commits 128 MiB and reads it five times; run in release"]
fn the_pipeline_scales_with_the_threads() {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let file = committed(
        vault
            .commit_to(
                &backend,
                Base::Empty,
                vec![put_owned("big", ObjectClass::Ordinary, noise(128 << 20, 5))],
            )
            .expect("commits"),
    );
    let root = vault.open_root(&file, &LastAccepted::Nothing);
    let mut seconds = Vec::new();
    for (threads, window) in [(1, 1), (2, 4), (4, 8), (8, 16), (8, 64)] {
        let start = std::time::Instant::now();
        let _complete =
            read_ahead(&vault, &backend, &root, threads, window, |_| Ok(())).expect("reads");
        seconds.push((threads, window, start.elapsed().as_secs_f64()));
    }
    std::io::Write::write_fmt(
        &mut std::io::stdout(),
        format_args!("threads, window, seconds: {seconds:.3?}\n"),
    )
    .expect("stdout");
    let (serial, parallel) = (seconds[0].2, seconds[3].2);
    assert!(parallel * 2.0 <= serial, "{seconds:.3?}");
}

/// The chunks of one file are located in key order, each leaf of the location tree read once:
/// a read of a file of about 40 chunks makes fewer shard reads than it has chunks, where one
/// lookup for each chunk, in the order of the manifest (random blob IDs), went back to the
/// leaves again and again with no cache: that was the whole time of a read of 1 GiB (0.55 ms a
/// chunk, 2 s).
#[test]
fn a_files_chunks_are_located_in_key_order_so_each_leaf_is_read_once() {
    use std::sync::atomic::Ordering;
    let (vault, memory, root, data) = vault_with_a_big_file();
    let backend = Counting {
        inner: &memory,
        gets: std::sync::atomic::AtomicUsize::new(0),
    };
    let reader = VaultReader::open(
        &backend,
        &vault.ring,
        TreeRoots::from(&root),
        ReadMode::Uncached,
        None,
    )
    .expect("opens");
    let entry = reader.entry(b"big").expect("reads").expect("there");
    let EntryKind::File(file) = entry.kind() else {
        panic!("a file");
    };
    let verifying = vault.signer.verifying_key();
    let signers = [ManifestSigner::from_verified(&verifying, vault.device_id)];
    let before = backend.gets.load(Ordering::SeqCst);
    let complete = reader
        .open_file(file, &signers)
        .expect("opens the file")
        .read_ahead(4, 8, |_| Ok::<(), &str>(()))
        .expect("reads");
    let gets = backend.gets.load(Ordering::SeqCst) - before;
    assert!(complete.chunks > 30 && complete.plaintext_len == data.len() as u64);
    assert!(
        (gets as u64) < complete.chunks / 2,
        "{gets} shard reads for {} chunks",
        complete.chunks
    );
}
