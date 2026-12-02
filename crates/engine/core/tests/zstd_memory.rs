//! The working memory of the compressor and decompressor, seen from outside (R-26): every live
//! zstd allocation is a protected mapping, whatever the pipeline did to make it.
#![cfg(all(target_os = "linux", not(miri)))]

use std::fs::File;
use std::ops::Range;
use std::os::unix::fs::FileExt;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use crypthix_core::blob::ObjectClass;
use crypthix_core::compress::{Compressor, Decompressor};
use crypthix_core::inner::{self, Comp};
use crypthix_crypto::secure_mem::zstd_probe;

/// The `VmFlags` of the mapping that holds `addr`, its permissions and the permissions of the
/// mappings before and after it, from `/proc/self/smaps`.
fn mapping(addr: usize) -> (Vec<String>, String, String, String) {
    let text = std::fs::read_to_string("/proc/self/smaps").expect("procfs");
    let mut ranges: Vec<(usize, usize, String, Vec<String>)> = Vec::new();
    for line in text.lines() {
        let first = line.split_whitespace().next().unwrap_or("");
        if let Some((start, end)) = first.split_once('-')
            && let (Ok(start), Ok(end)) = (
                usize::from_str_radix(start, 16),
                usize::from_str_radix(end, 16),
            )
        {
            let perms = line.split_whitespace().nth(1).unwrap_or("").to_owned();
            ranges.push((start, end, perms, Vec::new()));
        } else if let (Some(flags), Some(last)) = (line.strip_prefix("VmFlags:"), ranges.last_mut())
        {
            last.3 = flags.split_whitespace().map(str::to_owned).collect();
        }
    }
    let at = ranges
        .iter()
        .position(|(start, end, ..)| *start <= addr && addr < *end)
        .expect("a mapping holds the block");
    let perms = |index: usize| ranges[index].2.clone();
    (
        ranges[at].3.clone(),
        perms(at),
        perms(at - 1),
        perms(at + 1),
    )
}

#[test]
fn every_live_zstd_allocation_is_protected_after_a_write_and_a_read() {
    let chunk: Vec<u8> = b"the quick brown fox jumps over the lazy dog. "
        .iter()
        .copied()
        .cycle()
        .take(200_000)
        .collect();
    let mut compressor = Compressor::new().expect("context");
    let encoded = compressor
        .encode_chunk(&chunk, ObjectClass::Ordinary)
        .expect("encodes");
    let view = inner::decode_inner(&encoded).expect("well formed");
    assert_eq!(view.comp(), Comp::Zstd);
    let mut decompressor = Decompressor::new();
    let plain = decompressor
        .decode(view.payload(), chunk.len() as u64)
        .expect("decodes");
    assert_eq!(plain.as_slice(), chunk.as_slice());
    let blocks = zstd_probe::live_blocks();
    assert!(blocks.len() >= 3, "{blocks:?}");
    for block in blocks {
        let (flags, perms, before, after) = mapping(block.addr);
        assert!(perms.starts_with("rw"), "{perms}");
        for flag in ["dd", "dc"] {
            assert!(flags.iter().any(|f| f == flag), "{flag} missing: {flags:?}");
        }
        assert!(
            before.starts_with("---") && after.starts_with("---"),
            "guard pages"
        );
    }
    drop(encoded);
    drop((compressor, decompressor));
    assert_eq!(zstd_probe::live_blocks().len(), 0);
}

/// One scan at a time: a scan copies what it reads into its own buffer, so another test's scan
/// running at the same moment would find its marker in that copy.
static SCAN: Mutex<()> = Mutex::new(());

/// Every address in `/proc/self/mem` where `marker` starts, but for the scan's own buffer.
fn find(marker: &[u8]) -> Vec<usize> {
    let _one_at_a_time = SCAN
        .lock()
        .expect("no scan panicked while holding the lock");
    let mem = File::open("/proc/self/mem").expect("own memory");
    let maps = std::fs::read_to_string("/proc/self/maps").expect("procfs");
    let mut hits = Vec::new();
    let mut buffer = vec![0u8; (1 << 20) + marker.len()];
    let own = buffer.as_ptr().addr()..buffer.as_ptr().addr() + buffer.len();
    for line in maps.lines() {
        let mut fields = line.split_whitespace();
        let (start, end) = fields
            .next()
            .and_then(|range| range.split_once('-'))
            .expect("range");
        let perms = fields.next().expect("perms");
        let name = fields.nth(3).unwrap_or("");
        if !perms.starts_with('r') || name.starts_with("[vvar") || name.starts_with("[vsyscall") {
            continue;
        }
        let (start, end) = (
            usize::from_str_radix(start, 16).expect("hex"),
            usize::from_str_radix(end, 16).expect("hex"),
        );
        let mut at = start;
        while at < end {
            let len = (end - at).min(1 << 20);
            let want = (len + marker.len() - 1).min(end - at);
            let (read, step) = match mem.read_at(&mut buffer[..want], at as u64) {
                Ok(read) if read > 0 => (read, len.min(read)),
                // A page another thread unmapped since the maps were read (a mapping that it
                // had merged with this one): go on after it, never skip the rest.
                _ => {
                    at += 4096;
                    continue;
                }
            };
            for (index, window) in buffer[..read].windows(marker.len()).enumerate() {
                if index < len && window == marker && !own.contains(&(at + index)) {
                    hits.push(at + index);
                }
            }
            buffer[..read].fill(0);
            at += step;
        }
    }
    hits
}

/// A 32-byte marker that is in no binary and no earlier test: made at run time.
static COUNT: AtomicU64 = AtomicU64::new(1);

fn marker() -> Vec<u8> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_nanos();
    // The counter makes two markers made in the same instant differ: threads starting together
    // can read the same clock value.
    let count = COUNT.fetch_add(1, Ordering::Relaxed);
    let mut state = (u64::try_from(nanos % (1 << 62)).expect("reduced") ^ 0x9E37_79B9) << 1
        ^ count.wrapping_mul(0x9E37_79B9_7F4A_7C15)
        | 1;
    (0..32)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            b'A' + (state % 26) as u8
        })
        .collect()
}

/// Random letters, so zstd's literals are Huffman coded and the chunk compresses, with `marker`
/// in the last block, the one zstd's buffers still hold when the chunk is done.
fn letters_with(marker: &[u8], len: usize) -> Vec<u8> {
    let mut state = 0x2545_F491_4F6C_DD1D_u64;
    let mut data: Vec<u8> = (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            b'a' + (state % 26) as u8
        })
        .collect();
    let at = len - 1000 - marker.len();
    data[at..at + marker.len()].copy_from_slice(marker);
    data
}

fn copies_outside(marker: &[u8], baseline: &[usize], known: &[Range<usize>]) -> Vec<usize> {
    find(marker)
        .into_iter()
        .filter(|at| !baseline.contains(at) && !known.iter().any(|range| range.contains(at)))
        .collect()
}

/// The `/proc/self/maps` line of the mapping that holds `at`, for a failure message.
fn mapping_line(at: usize) -> String {
    std::fs::read_to_string("/proc/self/maps")
        .expect("procfs")
        .lines()
        .find(|line| {
            line.split_whitespace()
                .next()
                .and_then(|range| range.split_once('-'))
                .is_some_and(|(start, end)| {
                    usize::from_str_radix(start, 16).is_ok_and(|start| start <= at)
                        && usize::from_str_radix(end, 16).is_ok_and(|end| at < end)
                })
        })
        .unwrap_or("not mapped")
        .to_owned()
}

fn range_of(bytes: &[u8]) -> Range<usize> {
    bytes.as_ptr().addr()..bytes.as_ptr().addr() + bytes.len().max(1)
}

/// What the compressor's `wipe` does for plaintext, seen in the process's memory (R-26): while it
/// lives zstd keeps copies of the chunk in protected blocks, and after `wipe` there are none.
#[test]
fn a_wiped_compressor_leaves_no_copy_of_its_last_chunk() {
    let marker = marker();
    let chunk = letters_with(&marker, 300_000);
    let baseline = find(&marker);
    let mut compressor = Compressor::new().expect("context");
    let encoded = compressor
        .encode_chunk(&chunk, ObjectClass::Ordinary)
        .expect("encodes");
    assert_eq!(
        inner::decode_inner(&encoded).map(|view| view.comp()),
        Ok(Comp::Zstd)
    );
    let known = [range_of(&encoded)];
    let blocks = zstd_probe::live_blocks();
    let kept = copies_outside(&marker, &baseline, &known);
    assert!(
        !kept.is_empty(),
        "zstd kept the literals while the context lived"
    );
    for at in &kept {
        assert!(
            blocks.iter().any(|b| b.addr <= *at && *at < b.addr + b.len),
            "a copy at {at:#x} outside protected memory: {}",
            mapping_line(*at)
        );
    }
    drop(encoded);
    compressor.wipe();
    let after = copies_outside(&marker, &baseline, &known);
    assert!(after.is_empty(), "plaintext left after wipe: {after:x?}");
}

#[test]
fn a_wiped_decompressor_leaves_no_copy_of_its_last_frame() {
    let marker = marker();
    let chunk = letters_with(&marker, 300_000);
    let mut compressor = Compressor::new().expect("context");
    let encoded = compressor
        .encode_chunk(&chunk, ObjectClass::Ordinary)
        .expect("encodes");
    let view = inner::decode_inner(&encoded).expect("well formed");
    let baseline = find(&marker);
    let mut decompressor = Decompressor::new();
    let plain = decompressor
        .decode(view.payload(), chunk.len() as u64)
        .expect("decodes");
    let known = [range_of(plain.as_slice()), range_of(&encoded)];
    let blocks = zstd_probe::live_blocks();
    let kept = copies_outside(&marker, &baseline, &known);
    assert!(
        !kept.is_empty(),
        "zstd kept decoded bytes while the context lived"
    );
    for at in &kept {
        assert!(
            blocks.iter().any(|b| b.addr <= *at && *at < b.addr + b.len),
            "a copy at {at:#x} outside protected memory: {}",
            mapping_line(*at)
        );
    }
    decompressor.wipe();
    let after = copies_outside(&marker, &baseline, &known);
    assert!(after.is_empty(), "plaintext left after wipe: {after:x?}");
}
