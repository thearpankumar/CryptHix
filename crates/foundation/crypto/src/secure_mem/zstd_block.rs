//! The allocator libzstd's `ZSTD_customMem` calls: one protected mapping per allocation (R-26).
#![expect(
    unsafe_code,
    reason = "callbacks called from C, which hand memory out and take it back as raw pointers"
)]

use std::cell::Cell;
use std::ffi::c_void;
use std::mem;
use std::ptr;

use crate::secure_mem::MemError;
use crate::secure_mem::secret_vec::SecretVec;
#[cfg(any(test, feature = "vectors"))]
use crate::secure_mem::zstd_probe;

#[cfg(fuzzing)]
unsafe extern "C" {
    /// The address sanitizer runtime's, linked by `cargo fuzz`; declared only under `cfg(fuzzing)`,
    /// which `cargo fuzz` sets, so no other build refers to it.
    fn __asan_unpoison_memory_region(addr: *const c_void, size: usize);
}

/// What precedes every block, in the block's own mapping: the owning vector, which wipes the
/// whole mapping and unmaps it when it is dropped. Aligned to 64 bytes, the alignment libzstd's
/// workspace asks of its own pieces, and so a multiple of 64 bytes long.
#[repr(C, align(64))]
struct Header {
    mapping: SecretVec<u8>,
}

/// Bytes between the start of a mapping and the block handed to libzstd.
const HEADER: usize = mem::size_of::<Header>();

std::thread_local! {
    /// Why the latest allocation on this thread returned null. libzstd reports a null only as
    /// `ZSTD_error_memory_allocation`, so the callback keeps the cause for [`take_refusal`].
    static REFUSED: Cell<Option<MemError>> = const { Cell::new(None) };
}

fn refuse(error: MemError) -> *mut u8 {
    // No destructor, so the local is there whenever a callback runs.
    let _ = REFUSED.try_with(|refused| refused.set(Some(error)));
    ptr::null_mut()
}

/// The cause of the latest refusal on this thread, cleared: [`MemError::MapFailed`] when none was
/// recorded, as when the error did not come from a refusal of this allocator.
pub(super) fn take_refusal() -> MemError {
    REFUSED
        .try_with(Cell::take)
        .ok()
        .flatten()
        .unwrap_or(MemError::MapFailed)
}

/// A block of `size` bytes, aligned to 64 bytes, or null.
///
/// Never panics and never aborts: a size that cannot be added to the header, a mapping the
/// kernel refuses and an injected failure all give null, which libzstd reports as its own
/// allocation error; [`take_refusal`] then says which it was.
pub(super) fn allocate(size: usize) -> *mut u8 {
    #[cfg(any(test, feature = "vectors"))]
    if zstd_probe::should_fail() {
        return refuse(MemError::MapFailed);
    }
    let Some(total) = size.checked_add(HEADER) else {
        return refuse(MemError::TooLarge);
    };
    let mut mapping = match SecretVec::<u8>::try_new(total) {
        Ok(mapping) => mapping,
        Err(error) => return refuse(error),
    };
    // A fresh, non-empty mapping of this process, so its pointer is there and can be taken.
    let base = mapping.as_mut_slice().as_mut_ptr();
    // SAFETY (this and the write below): `base` is the start of `total >= HEADER` bytes this
    // vector owns, page-aligned and so aligned for `Header`; the bytes live as long as the
    // vector, which moves into them. Nothing else refers to them yet.
    #[expect(
        clippy::cast_ptr_alignment,
        reason = "a mapping starts on a page, aligned for `Header`"
    )]
    let header = base.cast::<Header>();
    // SAFETY: as above.
    unsafe { header.write(Header { mapping }) };
    // SAFETY: `HEADER <= total`, so this stays inside the mapping.
    let block = unsafe { base.add(HEADER) };
    #[cfg(any(test, feature = "vectors"))]
    zstd_probe::made(zstd_probe::LiveBlock {
        addr: block.addr(),
        len: size,
    });
    block
}

/// Wipes and frees a block from [`allocate`]. Null is ignored.
///
/// # Safety
///
/// `block` is null or came from `allocate` in this process and is not used again.
pub(super) unsafe fn release(block: *mut u8) {
    if block.is_null() {
        return;
    }
    #[cfg(any(test, feature = "vectors"))]
    zstd_probe::freed(block.addr());
    // SAFETY: `allocate` put a `Header` `HEADER` bytes before every block it returned, and the
    // caller gives each block back once, so it is there and still initialised.
    #[expect(
        clippy::cast_ptr_alignment,
        reason = "a mapping starts on a page, aligned for `Header`"
    )]
    // SAFETY: as above, the header is `HEADER` bytes before the block, in the same mapping.
    let at = unsafe { block.sub(HEADER) }.cast::<Header>();
    // SAFETY: as above.
    let header = unsafe { at.read() };
    // libzstd, built with the address sanitizer under cargo-fuzz, poisons redzones inside its
    // workspace (the block) and never unpoisons it before freeing: it expects `free` to, as the
    // sanitizer's own `free` does. This allocator is not that `free`, and the wipe below writes
    // every byte, so it would trip use-after-poison. Normal builds have no such call.
    #[cfg(fuzzing)]
    {
        let mapping = header.mapping.as_slice();
        // SAFETY: the range is the vector's own live mapping; unpoisoning only edits shadow memory.
        unsafe { __asan_unpoison_memory_region(mapping.as_ptr().cast(), mapping.len()) };
    }
    // Wipes the whole mapping, header and block, then unmaps it.
    drop(header);
    #[cfg(test)]
    zstd_probe::wiped(
        crate::secure_mem::region::WIPED_AT_FREE
            .try_with(Cell::get)
            .is_ok_and(|wiped| wiped == Some(true)),
    );
}

/// `ZSTD_allocFunction`.
///
/// `extern "C"`, so a panic in it aborts instead of unwinding into C; it has none by
/// construction.
pub(super) extern "C" fn alloc_callback(_opaque: *mut c_void, size: usize) -> *mut c_void {
    allocate(size).cast::<c_void>()
}

/// `ZSTD_freeFunction`.
///
/// libzstd calls it only with blocks `alloc_callback` returned (it never passes null, and null is
/// ignored anyway), and the context's wrapper never lets it run in a forked child.
pub(super) extern "C" fn free_callback(_opaque: *mut c_void, block: *mut c_void) {
    // SAFETY: as above.
    unsafe { release(block.cast::<u8>()) };
}

#[cfg(test)]
mod tests {
    use std::thread;

    use super::*;
    use crate::secure_mem::region::{Region, WIPED_AT_FREE};

    fn edge_sizes() -> Vec<usize> {
        let page = Region::page_size();
        let mut sizes = vec![
            0,
            1,
            63,
            64,
            65,
            page - HEADER - 1,
            page - HEADER,
            page - HEADER + 1,
            page,
            page + 1,
            3 * page + 7,
        ];
        // Miri takes minutes to fill and wipe a megabyte, and the page edges above are the
        // ones that matter to the header and the mapping; native runs keep the large block.
        if !cfg!(miri) {
            sizes.push((1 << 20) + 1);
        }
        sizes
    }

    #[test]
    fn the_header_keeps_blocks_aligned_to_64_bytes() {
        assert_eq!(HEADER % 64, 0);
        assert!(HEADER >= mem::size_of::<SecretVec<u8>>());
    }

    #[test]
    fn every_edge_size_is_aligned_whole_and_writable() {
        for size in edge_sizes() {
            let block = allocate(size);
            assert!(!block.is_null(), "{size}");
            assert_eq!(block.addr() % 64, 0, "{size}");
            // SAFETY: `block` holds `size` writable bytes, as the allocator promises.
            let bytes = unsafe { std::slice::from_raw_parts_mut(block, size) };
            bytes.fill(0xA5);
            assert!(bytes.iter().all(|byte| *byte == 0xA5), "{size}");
            // SAFETY: from `allocate`, used no more.
            unsafe { release(block) };
        }
    }

    #[test]
    fn a_size_that_cannot_be_mapped_is_null_not_an_abort() {
        for size in [
            usize::MAX,
            usize::MAX - HEADER + 1,
            isize::MAX.unsigned_abs(),
            isize::MAX.unsigned_abs() - Region::page_size(),
        ] {
            assert!(allocate(size).is_null(), "{size}");
        }
    }

    #[test]
    fn freeing_null_does_nothing() {
        // SAFETY: null is allowed.
        unsafe { release(ptr::null_mut()) };
        free_callback(ptr::null_mut(), ptr::null_mut());
    }

    #[test]
    fn blocks_are_freed_in_any_order_without_touching_each_other() {
        for order in [[0, 1, 2, 3], [3, 2, 1, 0], [1, 3, 0, 2], [2, 0, 3, 1]] {
            let sizes = [10_000, 1, 70_000, 4096];
            let blocks: Vec<*mut u8> = sizes.iter().map(|size| allocate(*size)).collect();
            for (index, block) in blocks.iter().enumerate() {
                assert!(!block.is_null());
                // SAFETY: `sizes[index]` bytes, live.
                unsafe {
                    block.write_bytes(u8::try_from(index + 1).expect("four blocks"), sizes[index]);
                }
            }
            for index in order {
                // SAFETY: live, and read only before its own release.
                let bytes = unsafe { std::slice::from_raw_parts(blocks[index], sizes[index]) };
                assert!(
                    bytes
                        .iter()
                        .all(|byte| *byte == u8::try_from(index + 1).expect("four blocks"))
                );
                // SAFETY: from `allocate`, released once.
                unsafe { release(blocks[index]) };
            }
        }
    }

    #[test]
    fn a_block_is_wiped_before_it_is_freed() {
        for size in [1, 4096, 100_000] {
            let block = allocate(size);
            assert!(!block.is_null());
            // SAFETY: `size` bytes, live.
            unsafe { block.write_bytes(0xA5, size) };
            WIPED_AT_FREE.set(None);
            // SAFETY: from `allocate`, released once.
            unsafe { release(block) };
            assert_eq!(WIPED_AT_FREE.get(), Some(true), "{size}");
        }
    }

    #[test]
    fn the_c_callbacks_hand_out_and_take_back_the_same_blocks() {
        let block = alloc_callback(ptr::null_mut(), 1000);
        assert!(!block.is_null());
        assert_eq!(block.addr() % 64, 0);
        free_callback(ptr::null_mut(), block);
        assert!(alloc_callback(ptr::null_mut(), usize::MAX).is_null());
    }

    #[test]
    fn an_injected_failure_is_null_once_and_leaves_nothing_live() {
        for after in [0, 1, 3] {
            let guard = zstd_probe::fail_allocation(after);
            let mut blocks = Vec::new();
            for _ in 0..after {
                blocks.push(allocate(100));
                assert!(!blocks[blocks.len() - 1].is_null());
            }
            assert!(allocate(100).is_null(), "allocation {after} fails");
            assert_eq!(zstd_probe::failures(), 1);
            let next = allocate(100);
            assert!(!next.is_null(), "only that one fails");
            blocks.push(next);
            assert_eq!(zstd_probe::live_blocks().len(), blocks.len());
            drop(guard);
            for block in blocks {
                // SAFETY: from `allocate`, released once.
                unsafe { release(block) };
            }
            assert_eq!(zstd_probe::live_blocks().len(), 0);
        }
    }

    /// Off Linux and under Miri a block is wiped heap memory and `status` says why, as for any
    /// plaintext buffer (R-26): the fallback is reported, never silent.
    #[cfg(not(all(target_os = "linux", not(miri))))]
    #[test]
    fn without_protected_memory_a_block_says_why_it_is_on_the_heap() {
        let block = allocate(100);
        assert!(!block.is_null());
        assert_eq!(block.addr() % 64, 0, "aligned on the heap too");
        let status = crate::secure_mem::status();
        assert_eq!(status.buffer_level, Some(crate::secure_mem::Level::Heap));
        assert_eq!(
            status.buffer_reason,
            Some(crate::secure_mem::Fallback::Platform)
        );
        WIPED_AT_FREE.set(None);
        // SAFETY: from `allocate`, released once.
        unsafe { release(block) };
        assert_eq!(WIPED_AT_FREE.get(), Some(true), "wiped on free");
    }

    #[test]
    fn a_refusal_records_its_cause_once() {
        let _ = take_refusal();
        assert!(allocate(usize::MAX).is_null());
        assert_eq!(take_refusal(), MemError::TooLarge);
        assert_eq!(take_refusal(), MemError::MapFailed, "taken, and none left");
        let guard = zstd_probe::fail_allocation(0);
        assert!(allocate(10).is_null());
        drop(guard);
        assert_eq!(take_refusal(), MemError::MapFailed);
    }

    #[test]
    fn many_threads_allocate_and_free_at_once() {
        // Miri runs the threads on one core and every byte costs about 100 us there: a few
        // rounds still interleave allocations and frees across threads.
        let (threads, rounds) = if cfg!(miri) { (4u8, 6usize) } else { (8, 100) };
        let workers: Vec<_> = (0..threads)
            .map(|worker| {
                thread::spawn(move || {
                    for round in 0..rounds {
                        let size = 1 + (round * 977 + usize::from(worker) * 131) % 9000;
                        let block = allocate(size);
                        assert!(!block.is_null());
                        // SAFETY: `size` bytes, live, ours alone.
                        let bytes = unsafe { std::slice::from_raw_parts_mut(block, size) };
                        bytes.fill(worker);
                        assert!(bytes.iter().all(|byte| *byte == worker));
                        // SAFETY: from `allocate`, released once.
                        unsafe { release(block) };
                    }
                })
            })
            .collect();
        for worker in workers {
            worker.join().expect("no panic");
        }
    }
}
