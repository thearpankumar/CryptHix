//! Benchmarks of a chunk's inner plaintext: compress and pad, then check and decompress, for
//! chunks that compress and chunks that do not, at 4 KiB, 64 KiB, 256 KiB and 1 MiB.
//!
//! `zstd` compares one libzstd call on a context from libzstd's own allocator (the C heap, what
//! `zstd-safe` gives) with the same call on the protected context `crypthix-crypto` gives
//! (R-26), so the cost of the allocator alone is measured. `wipe` is the cost of wiping the
//! context after every chunk instead of when work pauses (`Compressor::wipe`). The memory lines
//! on standard error give mappings and locked bytes after each chunk size.

use std::hint::black_box;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use crypthix_core::blob::ObjectClass;
use crypthix_core::compress::{Compressor, Decompressor};
use crypthix_core::inner::{self, Comp};
use crypthix_crypto::key::XofKey;
use crypthix_crypto::mac;
use crypthix_crypto::secure_mem::{ZstdCParameter, ZstdCctx, ZstdDParameter, ZstdDctx};
use zstd_safe::{CCtx, CParameter, DCtx, DParameter, InBuffer, OutBuffer};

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

/// The same compression one libzstd call makes on the C heap and in protected memory.
fn zstd(c: &mut Criterion) {
    let mut heap = CCtx::create();
    let mut protected = ZstdCctx::new().expect("context");
    for parameter in [
        CParameter::CompressionLevel(3),
        CParameter::ContentSizeFlag(true),
        CParameter::ChecksumFlag(false),
        CParameter::DictIdFlag(false),
        CParameter::WindowLog(20),
    ] {
        heap.set_parameter(parameter).expect("sets");
    }
    for parameter in [
        ZstdCParameter::CompressionLevel(3),
        ZstdCParameter::ContentSizeFlag(true),
        ZstdCParameter::ChecksumFlag(false),
        ZstdCParameter::DictIdFlag(false),
        ZstdCParameter::WindowLog(20),
    ] {
        protected.set_parameter(parameter).expect("sets");
    }
    let mut heap_dctx = DCtx::create();
    heap_dctx
        .set_parameter(DParameter::WindowLogMax(20))
        .expect("sets");
    let mut protected_dctx = ZstdDctx::new().expect("context");
    protected_dctx
        .set_parameter(ZstdDParameter::WindowLogMax(20))
        .expect("sets");
    let mut group = c.benchmark_group("zstd");
    for len in LENS {
        let text: Vec<u8> = b"the quick brown fox jumps over the lazy dog "
            .iter()
            .copied()
            .cycle()
            .take(len)
            .collect();
        let mut frame = vec![0u8; zstd_safe::compress_bound(len)];
        group.throughput(Throughput::Bytes(len as u64));
        group.bench_function(format!("compress/c-heap/{len}"), |b| {
            b.iter(|| heap.compress2(frame.as_mut_slice(), black_box(&text)));
        });
        group.bench_function(format!("compress/protected/{len}"), |b| {
            b.iter(|| protected.compress2(frame.as_mut_slice(), black_box(&text)));
        });
        let written = protected
            .compress2(frame.as_mut_slice(), &text)
            .expect("compresses");
        let frame = &frame[..written];
        let mut out = vec![0u8; len];
        group.bench_function(format!("decompress/c-heap/{len}"), |b| {
            b.iter(|| {
                heap_dctx
                    .reset(zstd_safe::ResetDirective::SessionOnly)
                    .expect("resets");
                let mut output = OutBuffer::around(out.as_mut_slice());
                let mut input = InBuffer::around(black_box(frame));
                while heap_dctx
                    .decompress_stream(&mut output, &mut input)
                    .expect("decodes")
                    != 0
                {}
            });
        });
        group.bench_function(format!("decompress/protected/{len}"), |b| {
            b.iter(|| {
                protected_dctx.reset_session().expect("resets");
                let (mut out_pos, mut in_pos) = (0, 0);
                while protected_dctx
                    .decompress_stream(
                        out.as_mut_slice(),
                        &mut out_pos,
                        black_box(frame),
                        &mut in_pos,
                    )
                    .expect("decodes")
                    != 0
                {}
            });
        });
    }
    group.finish();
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
                b.iter(|| {
                    compressor
                        .encode_chunk(black_box(chunk), ObjectClass::Ordinary)
                        .map(|inner| inner.len())
                });
            });
            group.bench_function(format!("encode+wipe/{name}/{len}"), |b| {
                b.iter(|| {
                    let inner = compressor
                        .encode_chunk(black_box(chunk), ObjectClass::Ordinary)
                        .map(|inner| inner.len());
                    compressor.wipe();
                    inner
                });
            });
            let encoded = compressor
                .encode_chunk(chunk, ObjectClass::Ordinary)
                .expect("encodes")
                .to_vec();
            group.bench_function(format!("decode+wipe/{name}/{len}"), |b| {
                b.iter(|| {
                    let view = inner::decode_inner(black_box(&encoded)).expect("well formed");
                    let size = match view.comp() {
                        Comp::Zstd => decompressor
                            .decode(view.payload(), len as u64)
                            .map(|plain| plain.len())
                            .expect("decodes"),
                        _ => view.payload().len(),
                    };
                    decompressor.wipe();
                    size
                });
            });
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
        report(&format!("after {len}-byte chunks, both contexts live"));
    }
    group.finish();
    drop((compressor, decompressor));
    report("contexts dropped");
}

criterion_group!(benches, inner, zstd);
criterion_main!(benches);
