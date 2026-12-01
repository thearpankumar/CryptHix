//! The cache of verified nodes: fewer backend reads for the same answers, bounded in bytes,
//! and never the answer to what must read the medium (FS-88).

mod vault;

use crypthix_core::blob::ObjectClass;
use crypthix_core::read::{TreeRoots, VaultReader};
use crypthix_core::root::{LastAccepted, OpenedRoot};
use crypthix_core::tree::NodeCache;
use crypthix_core::write::Base;
use crypthix_testkit::{Fault, FaultBackend, MemoryBackend};
use crypthix_types::backend::ReadMode;
use crypthix_types::store_key::StoreKey;
use vault::{TestVault, committed, put_owned};

/// A vault of `files` small files in one commit.
fn world(files: usize) -> (TestVault, MemoryBackend, OpenedRoot) {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let changes = (0..files)
        .map(|i| {
            put_owned(
                &format!("d{}/f{i:05}", i % 7),
                ObjectClass::Ordinary,
                vec![u8::try_from(i % 251).expect("a byte"); 40],
            )
        })
        .collect();
    let file = committed(
        vault
            .commit_to(&backend, Base::Empty, changes)
            .expect("commits"),
    );
    let root = vault.open_root(&file, &LastAccepted::Nothing);
    (vault, backend, root)
}

fn open<'a>(
    vault: &'a TestVault,
    backend: &'a FaultBackend<MemoryBackend>,
    root: &OpenedRoot,
    nodes: Option<&'a NodeCache>,
) -> VaultReader<'a> {
    let reader = VaultReader::open(
        backend,
        &vault.ring,
        TreeRoots::from(root),
        ReadMode::Cached,
        None,
    )
    .expect("opens");
    match nodes {
        Some(nodes) => reader.with_node_cache(nodes),
        None => reader,
    }
}

#[test]
fn a_warm_cache_answers_a_lookup_without_one_backend_read_and_with_the_same_answer() {
    let (vault, plain, root) = world(1_500);
    let backend = FaultBackend::new(MemoryBackend::from_files(plain.files()), Fault::None);
    let cache = NodeCache::default();
    let cached = open(&vault, &backend, &root, Some(&cache));
    let bare_backend = FaultBackend::new(MemoryBackend::from_files(plain.files()), Fault::None);
    let bare = open(&vault, &bare_backend, &root, None);
    let path = b"d3/f00717";
    let before = backend.ops();
    let first = cached.entry(path).expect("reads");
    let cold = backend.ops() - before;
    assert!(cold > 0, "the first lookup reads the nodes");
    let before = backend.ops();
    let second = cached.entry(path).expect("reads");
    assert_eq!(backend.ops() - before, 0, "a warm lookup reads nothing");
    assert_eq!(first, second);
    assert_eq!(first, bare.entry(path).expect("reads"));
    // A path the index does not hold is a checked leaf, with and without the cache.
    for missing in [&b"d3/f99999"[..], b"a", b"zzz"] {
        assert_eq!(
            cached.entry(missing).expect("reads"),
            bare.entry(missing).expect("reads")
        );
        assert_eq!(cached.entry(missing).expect("reads"), None);
    }
    let stats = cache.stats();
    assert!(stats.hits > 0 && stats.misses > 0, "{stats:?}");
    assert!(cache.bytes() > 0 && cache.bytes() <= cache.limit());
    assert!(!cache.is_empty());
}

#[test]
fn the_bound_is_never_passed_zero_turns_the_cache_off_and_an_item_over_it_is_not_kept() {
    let (vault, plain, root) = world(1_500);
    let backend = FaultBackend::new(MemoryBackend::from_files(plain.files()), Fault::None);
    for limit in [0usize, 1, 5_000, 40_000, 300_000] {
        let cache = NodeCache::new(limit);
        let reader = open(&vault, &backend, &root, Some(&cache));
        for i in (0..1_500).step_by(37) {
            let path = format!("d{}/f{i:05}", i % 7);
            assert!(reader.entry(path.as_bytes()).expect("reads").is_some());
            assert!(
                cache.bytes() <= limit,
                "limit {limit}: {} bytes",
                cache.bytes()
            );
        }
        if limit == 0 || limit == 1 {
            assert!(cache.is_empty(), "limit {limit}");
            assert_eq!(cache.stats().hits, 0);
        }
    }
}

#[test]
fn a_scrub_is_never_answered_by_a_cache_filled_before_and_a_hit_is_what_was_verified() {
    use crypthix_types::backend::{Backend, PutMode};
    let (vault, plain, root) = world(600);
    let backend = MemoryBackend::from_files(plain.files());
    let packs = crypthix_core::table::PackCache::default();
    let reader = VaultReader::open(
        &backend,
        &vault.ring,
        TreeRoots::from(&root),
        ReadMode::Cached,
        Some(&packs),
    )
    .expect("opens");
    let cache = NodeCache::default();
    let reader = reader.with_node_cache(&cache);
    let before = reader.entry(b"d1/f00001").expect("reads");
    assert!(before.is_some());
    reader.verify_trees().expect("the trees verify");
    // A lie in every shard after the reader opened and the cache was filled.
    for (key, bytes) in plain.files() {
        if matches!(key, StoreKey::Shard(_)) {
            let mut lie = bytes;
            let mid = lie.len() / 2;
            lie[mid] ^= 1;
            let _outcome = backend.put(&key, &lie, PutMode::Replace).expect("replaces");
        }
    }
    // What was verified is still what the root commits to: a hit returns it, though the store no
    // longer holds the pack (the answer is the signed root's, not the store's).
    assert_eq!(reader.entry(b"d1/f00001").expect("a hit"), before);
    // A scrub reads the medium and must see the damage.
    assert!(
        reader.verify_trees().is_err(),
        "the scrub was answered by the cache"
    );
    // A reader without the cache sees the lie too.
    let bare = VaultReader::open(
        &backend,
        &vault.ring,
        TreeRoots::from(&root),
        ReadMode::Cached,
        None,
    );
    assert!(bare.is_err() || bare.expect("opens").entry(b"d1/f00001").is_err());
}

mod late_lie {
    use std::collections::BTreeSet;
    use std::ops::ControlFlow;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crypthix_testkit::MemoryBackend;
    use crypthix_types::backend::{
        Backend, BackendError, ByteRange, Capabilities, DeleteOutcome, ListEntry, ObjectMeta,
        PutMode, PutOutcome, ReadMode,
    };
    use crypthix_types::store_key::{StoreKey, StorePrefix};

    /// A store that tells the truth until a commit has put `after_puts` shards, and then returns
    /// every read of a shard that was there before the commit with one byte changed: the lie
    /// arrives after the commit's own reads of the base trees, so a cache filled by them could
    /// hide it from the final check.
    pub(crate) struct LateLie {
        pub(crate) inner: MemoryBackend,
        pub(crate) base: BTreeSet<StoreKey>,
        pub(crate) after_puts: usize,
        pub(crate) puts: AtomicUsize,
    }

    impl Backend for LateLie {
        fn capabilities(&self) -> Capabilities {
            self.inner.capabilities()
        }

        fn get(
            &self,
            key: &StoreKey,
            range: ByteRange,
            read: ReadMode,
        ) -> Result<Vec<u8>, BackendError> {
            let mut bytes = self.inner.get(key, range, read)?;
            if self.puts.load(Ordering::SeqCst) >= self.after_puts
                && self.base.contains(key)
                && !bytes.is_empty()
            {
                let mid = bytes.len() / 2;
                bytes[mid] ^= 1;
            }
            Ok(bytes)
        }

        fn stat(&self, key: &StoreKey) -> Result<Option<ObjectMeta>, BackendError> {
            self.inner.stat(key)
        }

        fn put(
            &self,
            key: &StoreKey,
            bytes: &[u8],
            mode: PutMode,
        ) -> Result<PutOutcome, BackendError> {
            if matches!(key, StoreKey::Shard(_)) {
                self.puts.fetch_add(1, Ordering::SeqCst);
            }
            self.inner.put(key, bytes, mode)
        }

        fn list(
            &self,
            prefix: StorePrefix,
            visit: &mut dyn FnMut(ListEntry) -> ControlFlow<()>,
        ) -> Result<(), BackendError> {
            self.inner.list(prefix, visit)
        }

        fn delete(&self, key: &StoreKey) -> Result<DeleteOutcome, BackendError> {
            self.inner.delete(key)
        }
    }
}

#[test]
fn a_lie_that_comes_after_the_commits_own_reads_is_found_by_its_final_check() {
    use late_lie::LateLie;
    use std::sync::atomic::AtomicUsize;
    let (vault, plain, root) = world(400);
    let changes = || {
        vec![
            put_owned("d1/new", ObjectClass::Ordinary, b"new file".to_vec()),
            crypthix_core::write::Change::Remove(vault::path("d2/f00002")),
        ]
    };
    let make = |after_puts: usize| LateLie {
        inner: MemoryBackend::from_files(plain.files()),
        base: plain.files().keys().copied().collect(),
        after_puts,
        puts: AtomicUsize::new(0),
    };
    // A dry run counts the shards the commit puts.
    let dry = make(usize::MAX);
    let _outcome = vault
        .commit_to(&dry, Base::After(&root), changes())
        .expect("commits");
    let puts = dry.puts.load(std::sync::atomic::Ordering::SeqCst);
    assert!(puts >= 3, "{puts}");
    // The same commit with the lie from the last put on: its final check reads the base trees
    // from the medium and fails; it would pass if a node kept earlier answered it.
    let lying = make(puts);
    let outcome = vault.commit_to(&lying, Base::After(&root), changes());
    assert!(
        outcome.is_err(),
        "the final check missed a lie in the base trees"
    );
}
