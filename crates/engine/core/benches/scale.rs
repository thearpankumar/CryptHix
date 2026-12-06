//! What reads and commits cost as a vault grows, with the caches off and on, cold and warm:
//! `cargo bench -p crypthix-core --bench scale --features vectors`. Last measured 2026-12-06 at 50,000
//! files, removal of all but 20: node cache off 350 s (123,771 reads), with candidates 39 s, node
//! cache on 21 s and 10 s; no target. The hole scan of the overlay is no longer quadratic. The
//! reads of the cache-off row are the commit's 16 MiB pack cache missing: at 20,000 files 6,358
//! reads become 35 with `CRYPTHIX_PACK_CACHE_MB=256`.
//!
//! Environment: `CRYPTHIX_SCALE=quick` (vaults of 100 and 400 files, a 2 MiB file, 3 repeats:
//! a few seconds, for CI to build and for a quick try), `full` (100, 2,000, 8,000 and 50,000
//! files, a 16 MiB file, 7 repeats: minutes; the default), `CRYPTHIX_SIZES=100,2000` and
//! `CRYPTHIX_REPS=n` to choose, and `CRYPTHIX_PACK_CACHE_MB=n` to set the commit's pack caches
//! (16 MiB by default). Every figure is the median of the repeats with their minimum
//! and maximum. Files are 64 bytes. The backend is in memory, so times are the CPU and memory
//! cost of the code, not of a disk or a network; backend reads are counted exactly. A commit
//! always has its own pack cache for the base trees; "caches off" turns off its cache of
//! verified nodes only.

#[path = "../tests/vault/mod.rs"]
mod vault;

use std::io::Write;
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use crypthix_core::blob::ObjectClass;
use crypthix_core::index::EntryKind;
use crypthix_core::manifest::ManifestSigner;
use crypthix_core::read::{TreeRoots, VaultReader};
use crypthix_core::root::{LastAccepted, OpenedRoot};
use crypthix_core::table::{CandidateEntry, PackCache};
use crypthix_core::tree::NodeCache;
use crypthix_core::write::{Base, Change, WriterLimits};
use crypthix_testkit::MemoryBackend;
use crypthix_types::backend::{
    Backend, BackendError, ByteRange, Capabilities, DeleteOutcome, ListEntry, ObjectMeta, PutMode,
    PutOutcome, ReadMode,
};
use crypthix_types::id::ShardId;
use crypthix_types::store_key::{StoreKey, StorePrefix};
use vault::{TestVault, committed, noise, path, put_owned};

/// A memory backend that counts the reads.
struct Counting {
    inner: MemoryBackend,
    reads: AtomicU64,
}

impl Counting {
    fn new(files: std::collections::BTreeMap<StoreKey, Vec<u8>>) -> Self {
        Self {
            inner: MemoryBackend::from_files(files),
            reads: AtomicU64::new(0),
        }
    }

    fn reads(&self) -> u64 {
        self.reads.load(Ordering::Relaxed)
    }
}

impl Backend for Counting {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    fn get(
        &self,
        key: &StoreKey,
        range: ByteRange,
        read: ReadMode,
    ) -> Result<Vec<u8>, BackendError> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        self.inner.get(key, range, read)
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

/// Prints a line of the table.
fn say(line: &str) {
    writeln!(std::io::stdout(), "{line}").expect("stdout");
}

struct Config {
    sizes: Vec<usize>,
    big: usize,
    reps: usize,
}

fn config() -> Config {
    let quick = std::env::var("CRYPTHIX_SCALE").is_ok_and(|value| value == "quick");
    let sizes = std::env::var("CRYPTHIX_SIZES").map_or_else(
        |_| {
            if quick {
                vec![100, 400]
            } else {
                vec![100, 2_000, 8_000, 50_000]
            }
        },
        |text| {
            text.split(',')
                .filter_map(|part| part.trim().parse().ok())
                .collect()
        },
    );
    let reps = std::env::var("CRYPTHIX_REPS")
        .ok()
        .and_then(|text| text.parse().ok())
        .unwrap_or(if quick { 3 } else { 7 });
    Config {
        sizes,
        big: if quick { 2 << 20 } else { 16 << 20 },
        reps,
    }
}

fn file_name(i: usize) -> String {
    format!("d{:03}/f{i:06}", i % 97)
}

/// A vault of `files` files of 64 bytes and one big file, built in commits of 4,000.
fn build(vault: &TestVault, backend: &MemoryBackend, files: usize, big: usize) -> OpenedRoot {
    let mut root: Option<OpenedRoot> = None;
    let mut next = 0;
    while next < files || root.is_none() {
        let end = (next + 4_000).min(files);
        let mut changes: Vec<Change<'static>> = (next..end)
            .map(|i| {
                let mut bytes = vec![0u8; 64];
                bytes[..8].copy_from_slice(&(i as u64).to_be_bytes());
                put_owned(&file_name(i), ObjectClass::Ordinary, bytes)
            })
            .collect();
        if root.is_none() {
            changes.push(put_owned("big", ObjectClass::Ordinary, noise(big, 9)));
        }
        let (base, last) = root
            .as_ref()
            .map_or((Base::Empty, LastAccepted::Nothing), |r| {
                (Base::After(r), LastAccepted::Root(r.accepted()))
            });
        let file = committed(vault.commit_to(backend, base, changes).expect("commits"));
        root = Some(vault.open_root(&file, &last));
        next = end.max(next + 1);
        if end == files && root.is_some() {
            break;
        }
    }
    root.expect("a root")
}

/// The same vault with `candidates` unrelated shards listed in its root.
fn with_candidates(
    vault: &TestVault,
    backend: &MemoryBackend,
    root: &OpenedRoot,
    candidates: u32,
) -> (MemoryBackend, OpenedRoot) {
    let backend = MemoryBackend::from_files(backend.files());
    let list: Vec<CandidateEntry> = (0..candidates)
        .map(|n| {
            let mut bytes = [0u8; 32];
            bytes[..4].copy_from_slice(&(n + 1).to_be_bytes());
            bytes[31] = 0xcd;
            CandidateEntry {
                shard_id: ShardId::try_from_bytes(bytes).expect("non-zero"),
                marked_at_seq: 2,
                marked_at_time: 1_700_000_000,
            }
        })
        .collect();
    let file = committed(
        vault
            .commit_marked(&backend, Base::After(root), vec![], &list)
            .expect("marks"),
    );
    let marked = vault.open_root(&file, &LastAccepted::Root(root.accepted()));
    (backend, marked)
}

struct Sample {
    ms: f64,
    reads: u64,
    packs: usize,
    kib: u64,
    cache_kib: u64,
}

fn summary(label: &str, samples: &[Sample]) {
    let mut times: Vec<f64> = samples.iter().map(|s| s.ms).collect();
    times.sort_by(f64::total_cmp);
    let median = times[times.len() / 2];
    let last = samples.last().expect("a sample");
    say(&format!(
        "{label:<58} {median:>10.3} ms  [{:>9.3} .. {:>9.3}]  reads {:>5}  listed packs {:>3}  stored {:>8} KiB  cache {:>6} KiB",
        times[0],
        times[times.len() - 1],
        last.reads,
        last.packs,
        last.kib,
        last.cache_kib,
    ));
}

fn total_bytes(backend: &MemoryBackend) -> u64 {
    backend
        .files()
        .iter()
        .filter(|(key, _)| matches!(key, StoreKey::Shard(_)))
        .map(|(_, bytes)| bytes.len() as u64)
        .sum()
}

/// Runs `change` on a copy of the store `reps` times and reports.
fn commit_run(
    label: &str,
    vault: &TestVault,
    backend: &MemoryBackend,
    root: &OpenedRoot,
    reps: usize,
    change: impl Fn() -> Vec<Change<'static>>,
) {
    let before_packs = vault.pack_records(backend, root).len();
    let before_bytes = total_bytes(backend);
    let mut samples = Vec::new();
    for _ in 0..reps {
        let copy = Counting::new(backend.files());
        let start = Instant::now();
        let outcome = vault.commit_to(&copy, Base::After(root), change());
        let ms = start.elapsed().as_secs_f64() * 1e3;
        let file = committed(outcome.expect("commits"));
        let after = vault.open_root(&file, &LastAccepted::Root(root.accepted()));
        samples.push(Sample {
            ms,
            reads: copy.reads(),
            packs: vault.pack_records(&copy.inner, &after).len() - before_packs,
            kib: (total_bytes(&copy.inner) - before_bytes) / 1024,
            cache_kib: 0,
        });
    }
    summary(label, &samples);
}

fn open_reader<'a>(
    counting: &'a Counting,
    vault: &'a TestVault,
    root: &OpenedRoot,
    cached: bool,
    packs: &'a PackCache,
    nodes: &'a NodeCache,
) -> VaultReader<'a> {
    let reader = VaultReader::open(
        counting,
        &vault.ring,
        TreeRoots::from(root),
        if cached {
            ReadMode::Cached
        } else {
            ReadMode::Uncached
        },
        cached.then_some(packs),
    )
    .expect("opens");
    if cached {
        reader.with_node_cache(nodes)
    } else {
        reader
    }
}

/// Whether a read run has the caches on and whether they are warm.
#[derive(Clone, Copy)]
struct Case {
    cached: bool,
    warm: bool,
}

type Work<'w> = &'w dyn Fn(&VaultReader<'_>, &[ManifestSigner<'_>]);

/// What every run of one vault shares.
struct World<'w> {
    vault: &'w TestVault,
    backend: &'w MemoryBackend,
    root: &'w OpenedRoot,
    reps: usize,
}

fn read_run(label: &str, world: &World<'_>, case: Case, work: Work<'_>) {
    let verifying = world.vault.signer.verifying_key();
    let signers = [ManifestSigner::from_verified(
        &verifying,
        world.vault.device_id,
    )];
    let mut samples = Vec::new();
    for _ in 0..world.reps {
        let counting = Counting::new(world.backend.files());
        let packs = PackCache::default();
        let nodes = NodeCache::default();
        let open = || {
            open_reader(
                &counting,
                world.vault,
                world.root,
                case.cached,
                &packs,
                &nodes,
            )
        };
        if case.warm {
            work(&open(), &signers);
        }
        let reader = open();
        let before = counting.reads();
        let start = Instant::now();
        work(&reader, &signers);
        let ms = start.elapsed().as_secs_f64() * 1e3;
        samples.push(Sample {
            ms,
            reads: counting.reads() - before,
            packs: 0,
            kib: 0,
            cache_kib: ((packs.bytes() + nodes.bytes()) / 1024) as u64,
        });
    }
    summary(label, &samples);
}

fn run_reads(world: &World<'_>, files: usize) {
    let target = file_name(files / 2);
    let lookup = |reader: &VaultReader<'_>, _: &[ManifestSigner<'_>]| {
        assert!(reader.entry(target.as_bytes()).expect("reads").is_some());
    };
    let listing = |reader: &VaultReader<'_>, _: &[ManifestSigner<'_>]| {
        let _entries = reader.below(b"d042").expect("lists");
    };
    let one_chunk = |reader: &VaultReader<'_>, signers: &[ManifestSigner<'_>]| {
        let entry = reader.entry(b"big").expect("reads").expect("there");
        let EntryKind::File(file) = entry.kind() else {
            panic!("a file")
        };
        let mut read = reader.open_file(file, signers).expect("opens");
        assert!(read.next_chunk().expect("a chunk").is_some());
    };
    let whole = |reader: &VaultReader<'_>, signers: &[ManifestSigner<'_>]| {
        let entry = reader.entry(b"big").expect("reads").expect("there");
        let EntryKind::File(file) = entry.kind() else {
            panic!("a file")
        };
        let mut read = reader.open_file(file, signers).expect("opens");
        while read.next_chunk().expect("a chunk").is_some() {}
        let _complete = read.finish().expect("complete");
    };
    let works: [(&str, Work<'_>); 4] = [
        ("path lookup", &lookup),
        ("listing of one directory", &listing),
        ("find and read one chunk", &one_chunk),
        ("the whole big file", &whole),
    ];
    for cached in [false, true] {
        for warm in [false, true] {
            let state = format!(
                "caches {} {}",
                if cached { "on " } else { "off" },
                if warm { "warm" } else { "cold" }
            );
            for (name, work) in works {
                read_run(
                    &format!("{files}: {name}, {state}"),
                    world,
                    Case { cached, warm },
                    work,
                );
            }
        }
    }
}

type Change3 = (&'static str, Box<dyn Fn() -> Vec<Change<'static>>>);

fn run_commits(world: &World<'_>, files: usize) {
    let changes: [Change3; 4] = [
        (
            "one mkdir",
            Box::new(|| vec![Change::MakeDirectory(path("zz-new-directory"))]),
        ),
        (
            "one small put",
            Box::new(|| vec![put_owned("zz/new-file", ObjectClass::Ordinary, vec![5; 64])]),
        ),
        (
            "one removal",
            Box::new({
                let name = path(&file_name(files / 3));
                move || vec![Change::Remove(name.clone())]
            }),
        ),
        (
            "removal of all but 20 files",
            Box::new(move || {
                (20..files)
                    .map(|i| Change::Remove(path(&file_name(i))))
                    .collect()
            }),
        ),
    ];
    for node_cache in [0, crypthix_core::tree::DEFAULT_NODE_CACHE_BYTES] {
        let mut vault = TestVault::new();
        vault.limits = WriterLimits::DEFAULT.with_node_cache_bytes(node_cache);
        if let Some(megabytes) = std::env::var("CRYPTHIX_PACK_CACHE_MB")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
        {
            vault.limits.pack_cache_bytes = megabytes << 20;
        }
        let state = if node_cache == 0 {
            "node cache off"
        } else {
            "node cache on "
        };
        for (name, change) in &changes {
            commit_run(
                &format!("{files}: {name}, {state}"),
                &vault,
                world.backend,
                world.root,
                world.reps,
                change,
            );
        }
        for candidates in [1u32, 10_000] {
            let (marked_backend, marked) =
                with_candidates(&vault, world.backend, world.root, candidates);
            for (name, change) in &changes {
                commit_run(
                    &format!("{files}: {name}, {candidates} candidates, {state}"),
                    &vault,
                    &marked_backend,
                    &marked,
                    world.reps,
                    change,
                );
            }
        }
    }
}

fn run_vault(config: &Config, files: usize) {
    say(&format!(
        "\n== vault of {files} files and one of {} MiB",
        config.big >> 20
    ));
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let start = Instant::now();
    let root = build(&vault, &backend, files, config.big);
    say(&format!(
        "built in {:.1} s: {} packs, {} MiB stored",
        start.elapsed().as_secs_f64(),
        vault.pack_records(&backend, &root).len(),
        total_bytes(&backend) >> 20
    ));
    let world = World {
        vault: &vault,
        backend: &backend,
        root: &root,
        reps: config.reps,
    };
    run_reads(&world, files);
    run_commits(&world, files);
}

fn main() {
    let config = config();
    for files in &config.sizes {
        run_vault(&config, *files);
    }
}
