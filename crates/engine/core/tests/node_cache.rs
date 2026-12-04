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

/// The tests here count what the caches hold, which needs the caches' share of locked memory (a
/// share of `RLIMIT_MEMLOCK` that every buffer of the process draws from), and a commit's working
/// buffers hold most of it while they live: so the tests run one after the other.
fn serial() -> std::sync::MutexGuard<'static, ()> {
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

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

#[cfg(target_os = "linux")]
#[test]
fn a_warm_cache_answers_a_lookup_without_one_backend_read_and_with_the_same_answer() {
    let _serial = serial();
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
    let _serial = serial();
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
        if limit == 0 {
            // Off is no cache: the reader never asks it, so it counts no miss either.
            assert_eq!(
                cache.stats(),
                crypthix_core::tree::NodeCacheStats::default()
            );
        }
    }
}

#[test]
fn a_scrub_is_never_answered_by_a_cache_filled_before_and_a_hit_is_what_was_verified() {
    use crypthix_types::backend::{Backend, PutMode};
    let _serial = serial();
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
    let _serial = serial();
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

#[test]
fn a_located_reference_that_names_another_place_is_not_answered_from_the_cache() {
    let _serial = serial();
    let (vault, plain, root) = world(600);
    let backend = FaultBackend::new(MemoryBackend::from_files(plain.files()), Fault::None);
    let cache = NodeCache::default();
    let reader = open(&vault, &backend, &root, Some(&cache));
    assert!(reader.entry(b"d1/f00001").expect("reads").is_some());
    // The same location tree under a root whose reference puts its root node one byte further in
    // its pack: what the cache holds was verified at the place the true root names.
    for (what, change) in [("offset", 1u64), ("length", 2u64)] {
        let mut roots = TreeRoots::from(&root);
        if what == "offset" {
            roots.location.reference.offset += change;
        } else {
            roots.location.reference.length += change;
        }
        let liar = VaultReader::open(&backend, &vault.ring, roots, ReadMode::Cached, None)
            .expect("opens")
            .with_node_cache(&cache);
        assert!(
            liar.entry(b"d1/f00001").is_err(),
            "a node verified at one place was answered for {what} another"
        );
    }
}

#[test]
fn a_node_the_location_tree_of_this_root_does_not_name_is_not_answered_from_the_cache() {
    let _serial = serial();
    let (vault, plain, first) = world(300);
    let backend = FaultBackend::new(MemoryBackend::from_files(plain.files()), Fault::None);
    let second = {
        let file = committed(
            vault
                .commit_to(
                    &backend,
                    Base::After(&first),
                    vec![put_owned("zz/new", ObjectClass::Ordinary, b"new".to_vec())],
                )
                .expect("commits"),
        );
        vault.open_root(&file, &LastAccepted::Root(first.accepted()))
    };
    let cache = NodeCache::default();
    let reader = open(&vault, &backend, &second, Some(&cache));
    assert!(reader.entry(b"zz/new").expect("reads").is_some());
    // The new index with the old root's location tree and pack table: the new index root is not
    // in that location tree, so this root cannot find it, whatever the cache holds.
    let mut roots = TreeRoots::from(&first);
    roots.index = *second.index();
    let liar = VaultReader::open(&backend, &vault.ring, roots, ReadMode::Cached, None)
        .expect("opens")
        .with_node_cache(&cache);
    assert!(
        liar.entry(b"zz/new").is_err(),
        "a node this root's location tree does not name was answered from the cache"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn a_scrub_reads_every_node_from_the_medium_whatever_the_cache_holds() {
    let _serial = serial();
    let (vault, plain, root) = world(900);
    let count_reads = |nodes: Option<&NodeCache>| {
        let backend = FaultBackend::new(MemoryBackend::from_files(plain.files()), Fault::None);
        let reader = open(&vault, &backend, &root, nodes);
        if nodes.is_some() {
            // Warm: every path the index lists, so the index and location nodes are kept.
            let _all = reader.below(b"").expect("walks");
            for i in (0..900).step_by(7) {
                let name = format!("d{}/f{i:05}", i % 7);
                assert!(reader.entry(name.as_bytes()).expect("reads").is_some());
            }
        }
        let before = backend.ops();
        reader.verify_trees().expect("the trees verify");
        backend.ops() - before
    };
    let cache = NodeCache::default();
    let (cold, warm) = (count_reads(None), count_reads(Some(&cache)));
    assert!(!cache.is_empty());
    assert_eq!(warm, cold, "the scrub read less with a cache than without");
}

#[test]
fn a_reader_of_the_uncached_mode_is_never_given_the_cache() {
    let _serial = serial();
    let (vault, plain, root) = world(600);
    let backend = FaultBackend::new(MemoryBackend::from_files(plain.files()), Fault::None);
    let cache = NodeCache::default();
    let warm = open(&vault, &backend, &root, Some(&cache));
    assert!(warm.entry(b"d1/f00001").expect("reads").is_some());
    // The read-back reads the medium: a reader that asks the backend to bypass its caches keeps
    // nothing and answers from nothing, even when a cache is offered.
    let reader = VaultReader::open(
        &backend,
        &vault.ring,
        TreeRoots::from(&root),
        ReadMode::Uncached,
        None,
    )
    .expect("opens")
    .with_node_cache(&cache);
    let before = backend.ops();
    assert!(reader.entry(b"d1/f00001").expect("reads").is_some());
    assert!(
        backend.ops() > before,
        "an uncached reader was answered from the cache"
    );
}

/// Reads and commits with the default cache while the process may lock almost nothing: the
/// cache holds no locked memory, and a full one never makes a commit or a read fail. The body
/// runs in a child of this test binary whose `RLIMIT_MEMLOCK` is 64 KiB (the soft limit, which
/// only lowers).
#[cfg(target_os = "linux")]
#[test]
fn a_full_cache_never_fails_a_commit_or_a_read_under_a_small_lock_limit() {
    const CHILD: &str = "CRYPTHIX_TEST_SMALL_MEMLOCK_CHILD";
    let _serial = serial();
    if std::env::var_os(CHILD).is_none() {
        let exe = std::env::current_exe().expect("this test binary");
        let status = std::process::Command::new("sh")
            .arg("-c")
            .arg(
                "ulimit -S -l 64 && exec \"$0\" --exact \
                 a_full_cache_never_fails_a_commit_or_a_read_under_a_small_lock_limit --nocapture",
            )
            .arg(exe)
            .env(CHILD, "1")
            .status()
            .expect("runs sh");
        assert!(
            status.success(),
            "the child with a small lock limit failed: {status}"
        );
        return;
    }
    let (vault, plain, root) = world(1_200);
    let backend = FaultBackend::new(MemoryBackend::from_files(plain.files()), Fault::None);
    let cache = NodeCache::default();
    let reader = open(&vault, &backend, &root, Some(&cache));
    for i in (0..1_200).step_by(7) {
        let path = format!("d{}/f{i:05}", i % 7);
        assert!(reader.entry(path.as_bytes()).expect("reads").is_some());
    }
    // With 64 KiB nothing can be locked in the caches' share: the nodes were read and not kept
    // (off Linux nothing is locked either, so nothing is kept there).
    assert!(cache.is_empty(), "{:?}", cache.stats());
    assert_eq!(cache.weakest_level(), None);
    assert!(cache.stats().refused > 0);
    // A commit and a file read still work with the cache full.
    let file = committed(
        vault
            .commit_to(
                &backend,
                Base::After(&root),
                vec![put_owned("d1/new", ObjectClass::Ordinary, vec![7; 5_000])],
            )
            .expect("commits"),
    );
    let second = vault.open_root(&file, &LastAccepted::Root(root.accepted()));
    let bytes = vault
        .read_file(&backend, &second, "d1/new", ReadMode::Cached, None)
        .expect("reads");
    assert_eq!(bytes, vec![7; 5_000]);
}
