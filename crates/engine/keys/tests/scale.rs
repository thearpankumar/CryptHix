//! What a vault of many objects costs the key hierarchy: the DEK lookup (target 1), the locked
//! memory the provider holds (target 2) and what a root rotation writes (target 3).
//!
//! Slow, so `#[ignore]`d: `cargo test -p crypthix-keys --test scale --release -- --ignored
//! --nocapture`. `CRYPTHIX_OBJECTS` sets the size of the big vault (default 1,000,000); the
//! figures are printed, the targets asserted. The backend is in memory, so a lookup is the CPU
//! and memory cost of the code, not of a disk.

use std::cell::RefCell;
use std::collections::HashMap;
use std::io::Write;
use std::time::{Duration, Instant};

use crypthix_core::blob::{MetaContext, MetaKey, MetaKind};
use crypthix_core::error::ReadError;
use crypthix_core::table::{BlobRef, EpochKeyring, EpochKeys, KeyEntry};
use crypthix_core::tree::{NodeCache, TreeReader, TreeRoot, write_sealed_tree};
use crypthix_crypto::key::{KdfKey, KeyError};
use crypthix_crypto::key_provider::KeyProvider;
use crypthix_crypto::secure_mem;
use crypthix_keys::{DEK_CACHE_ENTRIES, DekWrap, VaultKeyProvider, VaultKeys, WrapSource};
use crypthix_types::id::{DekId, Epoch, ObjectId, PackId, VaultId};

fn vault() -> VaultId {
    VaultId::try_from_bytes([1; 16]).expect("id")
}

fn epoch() -> Epoch {
    Epoch::try_new(2).expect("epoch")
}

fn kek() -> KdfKey {
    KdfKey::from_bytes([5; 32]).expect("kek")
}

fn object(n: u64) -> ObjectId {
    let mut id = [0u8; 16];
    id[8..].copy_from_slice(&(n + 1).to_be_bytes());
    ObjectId::try_from_bytes(id).expect("id")
}

fn dek_id() -> DekId {
    DekId::try_from_bytes([4; 16]).expect("id")
}

/// A key table of `objects` entries held in memory, sorted by object ID.
struct Table {
    root: TreeRoot<BlobRef>,
    blobs: HashMap<[u8; 32], Vec<u8>>,
    ring: EpochKeyring,
    build: Duration,
}

fn build(objects: u64) -> Table {
    let started = Instant::now();
    let keys = EpochKeys::derive(&kek(), vault(), epoch()).expect("keys");
    let dek = KdfKey::from_bytes([9; 32]).expect("dek");
    let entries = (0..objects).map(|n| {
        let mut salt = [0u8; 32];
        salt[..8].copy_from_slice(&(n + 1).to_be_bytes());
        keys.wrap_dek(object(n), dek_id(), salt, &dek)
            .expect("wraps")
    });
    let key = MetaKey::derive(
        &kek(),
        MetaContext::new(vault(), MetaKind::KeyTable, epoch()),
    )
    .expect("key");
    let (blobs, root) = write_sealed_tree(entries, &key).expect("builds");
    let blobs = blobs
        .into_iter()
        .map(|blob| (*blob.blob_id().as_bytes(), blob.into_sealed()))
        .collect();
    let mut ring = EpochKeyring::new(vault());
    ring.insert(keys).expect("inserts");
    Table {
        root,
        blobs,
        ring,
        build: started.elapsed(),
    }
}

fn percentile(sorted: &[Duration], per_mille: usize) -> Duration {
    sorted[(sorted.len() * per_mille / 1000).min(sorted.len() - 1)]
}

/// Target 1: opening a table of a million objects and looking DEKs up in it.
#[test]
#[ignore = "slow: builds a key table of 1,000,000 objects"]
fn a_dek_lookup_in_a_million_objects() {
    let objects: u64 = std::env::var("CRYPTHIX_OBJECTS")
        .ok()
        .and_then(|text| text.parse().ok())
        .unwrap_or(1_000_000);
    let table = build(objects);
    let source = |reference: &BlobRef| -> Result<Vec<u8>, ReadError> {
        table
            .blobs
            .get(reference.blob_id.as_bytes())
            .cloned()
            .ok_or(ReadError::NotFound)
    };
    // Open: the reader and the first lookup, which reads the root and one node a level.
    let cache = NodeCache::new(64 << 20);
    let started = Instant::now();
    let mut reader = TreeReader::new(table.root, &table.ring, source)
        .expect("opens")
        .with_nodes(Some(&cache));
    reader
        .dek(&table.ring, &object(objects / 2), &dek_id())
        .expect("first lookup");
    let open = started.elapsed();
    // Lookups of pseudo-random objects. Cold: each one reads a leaf the cache does not hold
    // (a million objects are about 20,000 leaves of 9 KB, over the cache). Warm: a working set
    // of 20 objects looked up again, whose leaves the cache holds (the cache's nodes are locked memory, which `RLIMIT_MEMLOCK` of 8 MiB here limits to a share of 2.5 MiB, about 40 leaves; a daemon raises the limit).
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut random = |objects: u64| {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        (state >> 11) % objects
    };
    let time = |reader: &mut TreeReader<'_, KeyEntry, BlobRef, _>, n: u64| {
        let started = Instant::now();
        reader
            .dek(&table.ring, &object(n), &dek_id())
            .expect("found");
        started.elapsed()
    };
    let mut cold: Vec<Duration> = (0..20_000)
        .map(|_| {
            let n = random(objects);
            time(&mut reader, n)
        })
        .collect();
    let working: Vec<u64> = (0..20).map(|_| random(objects)).collect();
    for n in &working {
        time(&mut reader, *n);
    }
    let mut warm: Vec<Duration> = (0..5)
        .flat_map(|_| {
            working
                .iter()
                .map(|n| time(&mut reader, *n))
                .collect::<Vec<_>>()
        })
        .collect();
    cold.sort_unstable();
    warm.sort_unstable();
    let (cold_median, cold_p99) = (percentile(&cold, 500), percentile(&cold, 990));
    let (median, p99) = (percentile(&warm, 500), percentile(&warm, 990));
    writeln!(
        std::io::stdout(),

        "{objects} objects: built in {:.1?}; open {open:.2?}; DEK lookup, working set in the node cache: median {median:.1?}, p99 {p99:.1?}; every lookup cold: median {cold_median:.1?}, p99 {cold_p99:.1?}",
        table.build
    ).expect("stdout");
    writeln!(
        std::io::stdout(),
        "node cache: {:?}; cache share of locked memory {} bytes",
        cache.stats(),
        secure_mem::status().cache_share
    )
    .expect("stdout");
    assert!(open < Duration::from_millis(50), "open took {open:?}");
    assert!(p99 < Duration::from_micros(500), "p99 {p99:?}");
    assert!(
        cold_p99 < Duration::from_micros(500),
        "cold p99 {cold_p99:?}"
    );
    if objects >= 1_000_000 {
        assert!(median < Duration::from_micros(50), "median {median:?}");
    }
}

/// A key table the provider reads through one reader.
struct TableSource<'a, S: FnMut(&BlobRef) -> Result<Vec<u8>, ReadError>> {
    reader: RefCell<TreeReader<'a, KeyEntry, BlobRef, S>>,
}

impl<S: FnMut(&BlobRef) -> Result<Vec<u8>, ReadError>> WrapSource for TableSource<'_, S> {
    fn dek_wrap(&self, object_id: &ObjectId, dek_id: &DekId) -> Result<Option<DekWrap>, KeyError> {
        let key = KeyEntry::key_of(object_id, dek_id);
        match self.reader.borrow_mut().get(&key) {
            Ok(Some(entry)) => Ok(Some(DekWrap {
                dek_salt: entry.dek_salt,
                wrap_epoch: entry.wrap_epoch,
                wrap: entry.wrap,
            })),
            Ok(None) => Ok(None),
            Err(ReadError::Format(format)) => Err(KeyError::Format(format)),
            Err(other) => panic!("{other:?}"),
        }
    }

    fn pack_key_wrap(&self, _: &PackId) -> Result<Option<(Epoch, [u8; 104])>, KeyError> {
        Ok(None)
    }
}

/// Target 2: the locked memory the provider holds does not grow with the objects: key slots in
/// use after many lookups are the same, within the bound of its caches, in a vault of 10 and
/// one of a million (a smaller one when `CRYPTHIX_OBJECTS` says).
#[test]
#[ignore = "slow: builds a key table of 1,000,000 objects"]
fn the_providers_locked_memory_does_not_grow_with_the_objects() {
    let big: u64 = std::env::var("CRYPTHIX_OBJECTS")
        .ok()
        .and_then(|text| text.parse().ok())
        .unwrap_or(1_000_000);
    let slots_after = |objects: u64, lookups: u64| {
        let table = build(objects);
        let source = |reference: &BlobRef| -> Result<Vec<u8>, ReadError> {
            table
                .blobs
                .get(reference.blob_id.as_bytes())
                .cloned()
                .ok_or(ReadError::NotFound)
        };
        let reader = TreeReader::new(table.root, &table.ring, source).expect("opens");
        let mut keys = VaultKeys::new(vault());
        keys.insert(epoch(), kek());
        let provider = VaultKeyProvider::new(
            keys,
            TableSource {
                reader: RefCell::new(reader),
            },
        );
        let before = secure_mem::status().key_slots_used;
        for n in 0..lookups {
            provider
                .dek(&object(n % objects), &dek_id())
                .expect("found");
        }
        let held = provider.cached().0;
        let used = secure_mem::status().key_slots_used;
        (held, used.saturating_sub(before))
    };
    let (small_held, small_slots) = slots_after(10, 3_000);
    let (big_held, big_slots) = slots_after(big, 3_000);
    writeln!(
        std::io::stdout(),

        "key slots held by the provider after 3,000 lookups: {small_held} DEKs ({small_slots} slots) in a vault of 10; {big_held} DEKs ({big_slots} slots) in a vault of {big}; bound {DEK_CACHE_ENTRIES}"
    ).expect("stdout");
    assert_eq!(small_held, 10, "every DEK of the small vault is cached");
    assert_eq!(
        big_held, DEK_CACHE_ENTRIES,
        "the big vault fills the cache and no more"
    );
    assert!(
        big_slots <= DEK_CACHE_ENTRIES + 8,
        "{big_slots} key slots for a bound of {DEK_CACHE_ENTRIES}"
    );
}
