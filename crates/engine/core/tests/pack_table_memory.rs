//! A pack table that was read holds an index and a bounded cache of records, not the records
//! (FS-87, R-27): the bytes a reader holds after it opens a vault of many packs and looks every
//! pack up are counted by an allocator, so a table that went back to holding every record fails
//! here. Alone in its process, so no other test's allocations are counted.
#![expect(unsafe_code, reason = "a counting allocator wraps the system's")]

mod vault;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use crypthix_core::read::{TreeRoots, VaultReader};
use crypthix_core::root::LastAccepted;
use crypthix_testkit::MemoryBackend;
use crypthix_types::backend::ReadMode;
use vault::{TestVault, committed};

/// The bytes allocated and not yet freed.
static LIVE: AtomicUsize = AtomicUsize::new(0);

struct Counting;

// SAFETY: every call is passed on to the system allocator unchanged, and the counter is only
// read and written atomically beside it.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        LIVE.fetch_add(layout.size(), Ordering::Relaxed);
        // SAFETY: the caller's contract is passed on.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: the caller's contract is passed on.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        LIVE.fetch_add(new_size, Ordering::Relaxed);
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: the caller's contract is passed on.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// 40,000 packs of one object each: the table held whole would be about 270 bytes a record,
/// 10.8 MB; a table that was read is the 24-byte index (0.96 MB) and at most 2 MiB of records.
#[test]
#[ignore = "slow: builds a synthetic vault of 40,000 packs (about 45 s)"]
fn a_reader_holds_an_index_and_a_bounded_cache_where_the_whole_table_was_ten_megabytes() {
    const PACKS: u64 = 40_000;
    let mut vault = TestVault::new();
    vault.learn_epoch(3, 6);
    let backend = MemoryBackend::new();
    let file = committed(
        vault
            .synthetic_to(&backend, PACKS, 1)
            .expect("builds a synthetic vault"),
    );
    let root = vault.open_root(&file, &LastAccepted::Nothing);
    let before = LIVE.load(Ordering::Relaxed);
    let reader = VaultReader::open(
        &backend,
        &vault.ring,
        TreeRoots::from(&root),
        ReadMode::Cached,
        None,
    )
    .expect("opens");
    assert!(
        reader.pack_table().len() as u64 >= PACKS,
        "{} packs",
        reader.pack_table().len()
    );
    let ids: Vec<_> = reader
        .pack_records()
        .step_by(3)
        .map(|record| record.expect("reads").pack_id)
        .collect();
    for at in 0..ids.len() {
        let id = &ids[(at * 7919) % ids.len()];
        assert!(reader.pack_record(id).expect("reads").is_some());
    }
    let held = LIVE.load(Ordering::Relaxed).saturating_sub(before);
    let whole = reader.pack_table().len() * 270;
    // Measured 5.3 MB: the index, the 2 MiB of records, the reader's other state and the list
    // of IDs; a table that held its records would add the 10.8 MB.
    assert!(
        held < 8_000_000 && held < whole,
        "the reader holds {held} bytes after {} lookups, against about {whole} for the whole table",
        ids.len()
    );
    assert!(
        reader.pack_table().held_bytes() <= reader.pack_table().len() * 24 + (2 << 20) + 4_096,
        "the table's own count: {}",
        reader.pack_table().held_bytes()
    );
}
