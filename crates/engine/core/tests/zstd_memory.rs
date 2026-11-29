//! The working memory of the compressor and decompressor, seen from outside (R-26): every live
//! zstd allocation is a protected mapping, whatever the pipeline did to make it.
#![cfg(all(target_os = "linux", not(miri)))]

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
    drop((compressor, decompressor));
    assert_eq!(zstd_probe::live_blocks().len(), 0);
}
