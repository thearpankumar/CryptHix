//! How a commit of many new objects scales: the shard bytes it fetches and the time it takes.
//! The read-back of a commit must fetch each pack about once, not once per file.

mod vault;

use std::ops::ControlFlow;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use crypthix_core::blob::ObjectClass;
use crypthix_core::write::{Base, Change};
use crypthix_testkit::MemoryBackend;
use crypthix_types::backend::{Backend, BackendError, ByteRange, Capabilities, DeleteOutcome};
use crypthix_types::backend::{ListEntry, ObjectMeta, PutMode, PutOutcome, ReadMode};
use crypthix_types::store_key::{StoreKey, StorePrefix};
use vault::{TestVault, committed, put_owned};

/// Counts what is read from the store, by kind.
struct Counting<'a> {
    inner: &'a MemoryBackend,
    shard_gets: AtomicU64,
    shard_bytes: AtomicU64,
}

impl Backend for Counting<'_> {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }
    fn get(
        &self,
        key: &StoreKey,
        range: ByteRange,
        read: ReadMode,
    ) -> Result<Vec<u8>, BackendError> {
        let bytes = self.inner.get(key, range, read)?;
        if matches!(key, StoreKey::Shard(_)) && read == ReadMode::Uncached {
            self.shard_gets.fetch_add(1, Ordering::Relaxed);
            self.shard_bytes
                .fetch_add(bytes.len() as u64, Ordering::Relaxed);
        }
        Ok(bytes)
    }
    fn stat(&self, key: &StoreKey) -> Result<Option<ObjectMeta>, BackendError> {
        self.inner.stat(key)
    }
    fn put(&self, key: &StoreKey, bytes: &[u8], mode: PutMode) -> Result<PutOutcome, BackendError> {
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

/// `(uncached shard reads, bytes, seconds, bytes written)` of one commit of `n` new objects.
fn one_commit(n: usize) -> (u64, u64, f64, u64) {
    let vault = TestVault::new();
    let memory = MemoryBackend::new();
    let backend = Counting {
        inner: &memory,
        shard_gets: AtomicU64::new(0),
        shard_bytes: AtomicU64::new(0),
    };
    let changes: Vec<Change<'static>> = (0..n)
        .map(|i| {
            put_owned(
                &format!("d{}/f{i:06}", i % 97),
                ObjectClass::Ordinary,
                vec![3u8; 64],
            )
        })
        .collect();
    let start = Instant::now();
    committed(
        vault
            .commit_to(&backend, Base::Empty, changes)
            .expect("commits"),
    );
    let seconds = start.elapsed().as_secs_f64();
    let written: u64 = memory
        .files()
        .iter()
        .filter(|(k, _)| matches!(k, StoreKey::Shard(_)))
        .map(|(_, v)| v.len() as u64)
        .sum();
    (
        backend.shard_gets.load(Ordering::Relaxed),
        backend.shard_bytes.load(Ordering::Relaxed),
        seconds,
        written,
    )
}

/// A commit of three times the objects fetches at most four times the shard bytes (a group of
/// 16,384 files reads the trees once, so a second group reads them again), whatever the size of
/// the caches: the lookups of the key table and the location tree of the read-back go in
/// key order, so each of their packs is fetched about once and not once for each file (the
/// whole read-back opened each file alone, and past about 25,000 objects fetched a 4 MiB pack
/// for nearly every lookup: 53 GiB for 30,000 objects against 210 MiB for 20,000).
#[test]
fn the_read_back_of_a_commit_fetches_each_pack_about_once_whatever_the_number_of_objects() {
    let (small_gets, small_bytes, ..) = one_commit(10_000);
    let (large_gets, large_bytes, ..) = one_commit(30_000);
    assert!(
        large_gets <= small_gets * 4,
        "3 times the objects, {small_gets} then {large_gets} uncached shard reads"
    );
    assert!(
        large_bytes <= small_bytes * 4,
        "3 times the objects, {} then {} MiB fetched",
        small_bytes >> 20,
        large_bytes >> 20
    );
}

/// The time of one commit of 50,000 objects against one of 20,000: at most 2.5 times, which is
/// linear for 2.5 times the objects (it was about 30 times: 400 s against 13 s in the debug test
/// profile). **Not met today**: on a quiet machine three pairs gave 2.63, 2.65 and 2.66 (9.9 s and
/// 26.1 s), and every phase of the commit grows 2.5 to 2.9 times, so this test fails (the target
/// is kept as it was given; the backlog has the figures by phase). Three pairs, one after the
/// other, and the median ratio decides; the pairs are printed, so the spread is recorded. The
/// counter test above is the gate of every run; this one is the scheduled deep-test job's
/// (`cargo test -- --ignored`), since a time moves with the machine.
#[test]
#[ignore = "slow: three pairs of commits of 20,000 and 50,000 objects take several minutes"]
fn fifty_thousand_objects_take_at_most_two_and_a_half_times_as_long_as_twenty_thousand() {
    let mut ratios = Vec::new();
    for _ in 0..3 {
        let (.., small, _) = one_commit(20_000);
        let (.., large, _) = one_commit(50_000);
        std::io::Write::write_fmt(
            &mut std::io::stdout(),
            format_args!("20,000 objects {small:.1} s, 50,000 objects {large:.1} s\n"),
        )
        .expect("stdout");
        ratios.push(large / small);
    }
    ratios.sort_by(f64::total_cmp);
    assert!(ratios[1] <= 2.5, "the ratios of three runs: {ratios:.2?}");
}
