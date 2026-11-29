//! The write and read path end to end, and the cost of one `SecretBuf` (its own mapping) per
//! chunk against one reused buffer (backlog: `SecretBuf` reuse). Run with
//! `cargo bench -p crypthix-core --bench pipeline`.

#[path = "../tests/vault/mod.rs"]
mod vault;

use std::hint::black_box;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use crypthix_core::blob::ObjectClass;
use crypthix_core::root::LastAccepted;
use crypthix_core::table::PackCache;
use crypthix_core::write::{Base, Change};
use crypthix_crypto::secure_mem::SecretBuf;
use crypthix_testkit::MemoryBackend;
use crypthix_types::backend::ReadMode;
use vault::{TestVault, committed, noise, put_owned};

const SIZES: [(usize, &str); 3] = [
    (4 * 1024, "4KiB"),
    (64 * 1024, "64KiB"),
    (1024 * 1024, "1MiB"),
];

/// One mapping per chunk, as `OpenedChunk` and a copy of a chunk make, against one buffer that
/// is reused and wiped between uses.
fn secret_buf(c: &mut Criterion) {
    let mut group = c.benchmark_group("secretbuf");
    for (len, name) in SIZES {
        let chunk = noise(len, 1);
        group.throughput(Throughput::Bytes(len as u64));
        group.bench_with_input(
            BenchmarkId::new("one-mapping-per-chunk", name),
            &chunk,
            |b, chunk| {
                b.iter(|| black_box(SecretBuf::try_copy_from(chunk).expect("maps")));
            },
        );
        let mut arena = SecretBuf::try_zeroed(len).expect("maps");
        group.bench_with_input(
            BenchmarkId::new("reused-and-wiped", name),
            &chunk,
            |b, chunk| {
                b.iter(|| {
                    arena.as_mut_slice().copy_from_slice(chunk);
                    black_box(arena.as_slice());
                    arena.as_mut_slice().fill(0);
                });
            },
        );
    }
    group.finish();
}

/// Whole commits and whole reads: many small files (one chunk each) and a few 1 MiB-chunk files.
fn path_end_to_end(c: &mut Criterion) {
    let mut group = c.benchmark_group("path");
    group.sample_size(10);
    let vault = TestVault::new();
    let cases: [(&str, usize, usize); 3] = [
        ("200x4KiB", 200, 4 * 1024),
        ("4x2MiB", 4, 2 * 1024 * 1024),
        // About 256 chunks of the average size: what the location lookups per chunk cost.
        ("1x64MiB", 1, 64 * 1024 * 1024),
    ];
    for (name, count, len) in cases {
        let files: Vec<Vec<u8>> = (0..count).map(|n| noise(len, n as u64)).collect();
        let changes = || -> Vec<Change<'static>> {
            files
                .iter()
                .enumerate()
                .map(|(n, bytes)| {
                    put_owned(&format!("f{n:04}"), ObjectClass::Ordinary, bytes.clone())
                })
                .collect()
        };
        group.throughput(Throughput::Bytes((count * len) as u64));
        group.bench_function(BenchmarkId::new("commit", name), |b| {
            b.iter(|| {
                let backend = MemoryBackend::new();
                let _outcome = black_box(
                    vault
                        .commit_to(&backend, Base::Empty, changes())
                        .expect("commits"),
                );
            });
        });
        let backend = MemoryBackend::new();
        let root = vault.open_root(
            &committed(
                vault
                    .commit_to(&backend, Base::Empty, changes())
                    .expect("commits"),
            ),
            &LastAccepted::Nothing,
        );
        group.bench_function(BenchmarkId::new("read", name), |b| {
            b.iter(|| {
                for n in 0..count {
                    let read = vault
                        .read_file(&backend, &root, &format!("f{n:04}"), ReadMode::Cached, None)
                        .expect("reads");
                    black_box(read);
                }
            });
        });
        // The same reads with the default pack cache: what is left is the work on nodes (a
        // hash, an AEAD open and a decode of each node on the way), which a cache of verified
        // nodes would remove (F-014).
        let cache = PackCache::default();
        group.bench_function(BenchmarkId::new("read-pack-cache", name), |b| {
            b.iter(|| {
                for n in 0..count {
                    let read = vault
                        .read_file(
                            &backend,
                            &root,
                            &format!("f{n:04}"),
                            ReadMode::Cached,
                            Some(&cache),
                        )
                        .expect("reads");
                    black_box(read);
                }
            });
        });
    }
    group.finish();
}

criterion_group!(benches, secret_buf, path_end_to_end);
criterion_main!(benches);
