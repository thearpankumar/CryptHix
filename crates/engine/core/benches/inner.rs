//! Benchmarks of a chunk's inner plaintext: compress and pad, then check and decompress, for a
//! 256 KiB chunk that compresses and one that does not.

use std::hint::black_box;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use crypthix_core::blob::ObjectClass;
use crypthix_core::compress::{Compressor, Decompressor};
use crypthix_core::inner::{self, Comp};
use crypthix_crypto::key::XofKey;
use crypthix_crypto::mac;

/// Chunk sizes: small ones, where per-call costs show, the 256 KiB average and the 1 MiB maximum.
const LENS: [usize; 4] = [4 << 10, 64 << 10, 256 << 10, 1 << 20];

/// Mappings of the process and bytes it has locked, from procfs, to see what a context costs.
#[expect(clippy::print_stderr, reason = "a benchmark reports what it measured")]
fn report(label: &str) {
    let maps = std::fs::read_to_string("/proc/self/maps").map_or(0, |maps| maps.lines().count());
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let locked = status
        .lines()
        .find(|line| line.starts_with("VmLck:"))
        .unwrap_or("VmLck: n/a");
    eprintln!("memory/{label}: {maps} mappings, {locked}");
}

fn inner(c: &mut Criterion) {
    report("start");
    let mut compressor = Compressor::new().expect("context");
    let mut decompressor = Decompressor::new();
    report("compressor made");
    let mut group = c.benchmark_group("inner");
    for len in LENS {
        let text: Vec<u8> = b"the quick brown fox jumps over the lazy dog "
            .iter()
            .copied()
            .cycle()
            .take(len)
            .collect();
        let mut random = vec![0u8; len];
        mac::xof(&XofKey::random().expect("getrandom works"), &mut random);
        group.throughput(Throughput::Bytes(len as u64));
        for (name, chunk) in [("compressible", &text), ("random", &random)] {
            group.bench_function(format!("encode/{name}/{len}"), |b| {
                b.iter(|| compressor.encode_chunk(black_box(chunk), ObjectClass::Ordinary));
            });
            let encoded = compressor
                .encode_chunk(chunk, ObjectClass::Ordinary)
                .expect("encodes");
            group.bench_function(format!("decode/{name}/{len}"), |b| {
                b.iter(|| {
                    let view = inner::decode_inner(black_box(&encoded)).expect("well formed");
                    match view.comp() {
                        Comp::Zstd => decompressor
                            .decode(view.payload(), len as u64)
                            .map(|plain| plain.len())
                            .expect("decodes"),
                        _ => view.payload().len(),
                    }
                });
            });
        }
    }
    group.finish();
    report("after 1 MiB chunks, both contexts live");
    drop((compressor, decompressor));
    report("contexts dropped");
}

criterion_group!(benches, inner);
criterion_main!(benches);
