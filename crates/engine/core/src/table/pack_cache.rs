//! A cache of verified packs, bounded in bytes (T-39).

use std::cell::RefCell;
use std::collections::HashMap;

use crypthix_types::id::VaultId;

use crate::pack::PackEntry;
use crate::table::PackRecord;

/// The default bound of a [`PackCache`]: 64 MiB, four of the largest packs.
pub const DEFAULT_PACK_CACHE_BYTES: usize = 64 * 1024 * 1024;

/// What a cached entry costs beyond its file: the map slot, the key, the vectors' headers.
const PACK_OVERHEAD: usize = 512;
/// What a header entry costs beyond its location key: offset, length and the key's heap block.
const ENTRY_OVERHEAD: usize = 64;

/// What was verified about a pack: the vault and every field of the pack record the checks of
/// FS-62 to FS-64 compared against (shard ID, pack hash, size class, kind, and the pack-key wrap
/// with its epoch), so a pack verified for one record is never answered for another.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct PackCacheKey(Vec<u8>);

impl PackCacheKey {
    /// The key of the pack `record` describes, in the vault `vault_id`.
    #[must_use]
    pub fn new(vault_id: &VaultId, record: &PackRecord) -> Self {
        let mut bytes = Vec::with_capacity(210);
        bytes.extend_from_slice(vault_id.as_bytes());
        bytes.extend_from_slice(record.pack_id.as_bytes());
        for shard in &record.shard_ids {
            bytes.extend_from_slice(shard.as_bytes());
        }
        bytes.extend_from_slice(record.pack_hash.as_bytes());
        bytes.extend_from_slice(&[
            record.size_class,
            record.k,
            record.m,
            record.pack_kind.code(),
        ]);
        bytes.extend_from_slice(&record.wrap_epoch.get().to_be_bytes());
        bytes.extend_from_slice(&record.wrap);
        Self(bytes)
    }
}

/// A pack that passed every check: its whole shard file (hashed, opened) and its header's
/// entries. Nothing in it is plaintext.
#[derive(Debug)]
pub struct CachedPack {
    pub(crate) file: Vec<u8>,
    pub(crate) pack_start: usize,
    pub(crate) size_class: u8,
    pub(crate) entries: Vec<PackEntry>,
}

impl CachedPack {
    /// The bytes this entry counts against the bound: the file, every header entry with its
    /// key, and a fixed overhead for the entry itself and its key.
    #[must_use]
    pub fn weight(&self) -> usize {
        let entries: usize = self
            .entries
            .iter()
            .map(|entry| ENTRY_OVERHEAD + entry.loc_key().as_bytes().len())
            .sum();
        self.file.len() + entries + PACK_OVERHEAD
    }
}

/// Counts of a cache's work, for measuring.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct PackCacheStats {
    /// Lookups answered from the cache.
    pub hits: u64,
    /// Lookups that were not.
    pub misses: u64,
    /// Entries dropped to make room.
    pub evictions: u64,
}

/// Verified packs kept for reuse, with a bound in bytes.
#[derive(Debug)]
pub struct PackCache {
    limit: usize,
    inner: RefCell<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    map: HashMap<PackCacheKey, (u64, CachedPack)>,
    tick: u64,
    bytes: usize,
    stats: PackCacheStats,
}

impl Default for PackCache {
    fn default() -> Self {
        Self::new(DEFAULT_PACK_CACHE_BYTES)
    }
}

impl PackCache {
    /// A cache that holds at most `limit` bytes.
    #[must_use]
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            inner: RefCell::new(Inner::default()),
        }
    }

    /// The bound in bytes.
    #[must_use]
    pub const fn limit(&self) -> usize {
        self.limit
    }

    /// Bytes held now, by [`CachedPack::weight`].
    #[must_use]
    pub fn bytes(&self) -> usize {
        self.inner.borrow().bytes
    }

    /// Packs held now.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.borrow().map.len()
    }

    /// Whether nothing is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Hits, misses and evictions so far.
    #[must_use]
    pub fn stats(&self) -> PackCacheStats {
        self.inner.borrow().stats
    }

    /// Drops everything.
    pub fn clear(&self) {
        let mut inner = self.inner.borrow_mut();
        inner.map.clear();
        inner.bytes = 0;
    }

    /// Runs `read` on the pack kept under `key`, if there is one, and marks it as used.
    pub fn with<R>(&self, key: &PackCacheKey, read: impl FnOnce(&CachedPack) -> R) -> Option<R> {
        let mut inner = self.inner.borrow_mut();
        inner.tick += 1;
        let tick = inner.tick;
        if let Some((used, pack)) = inner.map.get_mut(key) {
            *used = tick;
            let found = read(pack);
            inner.stats.hits += 1;
            Some(found)
        } else {
            inner.stats.misses += 1;
            None
        }
    }

    /// Keeps `pack` under `key` if it fits the bound by itself, dropping the least recently used
    /// packs to make room, and says whether it was kept. A pack larger than the bound is never
    /// kept, and nothing is dropped for it.
    pub fn insert(&self, key: PackCacheKey, mut pack: CachedPack) -> bool {
        let weight = pack.weight();
        let mut inner = self.inner.borrow_mut();
        if weight > self.limit {
            return false;
        }
        // The bound counts bytes, so the pack is kept at the size of its bytes: a backend may
        // hand over a vector with room to spare (one filled by growing holds up to twice its
        // bytes), and that room would be memory the bound never counts.
        pack.file.shrink_to_fit();
        pack.entries.shrink_to_fit();
        if let Some((_, old)) = inner.map.remove(&key) {
            inner.bytes -= old.weight();
        }
        while inner.bytes + weight > self.limit {
            let Some(oldest) = inner
                .map
                .iter()
                .min_by_key(|(_, (used, _))| *used)
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            if let Some((_, gone)) = inner.map.remove(&oldest) {
                inner.bytes -= gone.weight();
                inner.stats.evictions += 1;
            }
        }
        inner.tick += 1;
        let tick = inner.tick;
        inner.bytes += weight;
        inner.map.insert(key, (tick, pack));
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pack::LocKey;
    use crate::pack::PackKind;
    use crate::table::test_support::{blob_id, record};

    fn pack(len: usize, entries: usize) -> CachedPack {
        CachedPack {
            file: vec![7; len],
            pack_start: 188,
            size_class: 18,
            entries: (0..entries)
                .map(|n| {
                    PackEntry::new(
                        LocKey::meta(0x05, &blob_id(u8::try_from(n + 1).expect("few")))
                            .expect("kind"),
                        0,
                        72,
                    )
                })
                .collect(),
        }
    }

    fn key(n: u8) -> PackCacheKey {
        PackCacheKey::new(&crate::table::epoch_keys_tests::vault(), &record(n, 1))
    }

    #[test]
    fn the_bytes_held_never_pass_the_limit_and_count_the_overhead() {
        let weight = pack(1000, 2).weight();
        assert!(
            weight > 1000 + 2 * 33,
            "entries and overhead count: {weight}"
        );
        let cache = PackCache::new(weight * 3);
        for n in 1..=10u8 {
            assert!(cache.insert(key(n), pack(1000, 2)));
            assert!(cache.bytes() <= cache.limit(), "after {n}");
        }
        assert_eq!(cache.len(), 3);
        assert_eq!(cache.bytes(), 3 * weight);
        assert_eq!(cache.stats().evictions, 7);
    }

    /// A backend may hand over a vector with room to spare (one that grew by doubling holds up to
    /// twice its bytes), and the bound counts bytes: a pack is kept at the size of its bytes, so
    /// the memory the cache holds is what it counts, whichever backend filled it.
    #[test]
    fn a_pack_is_kept_at_the_size_of_its_bytes() {
        let cache = PackCache::new(usize::MAX);
        let mut roomy = pack(1000, 2);
        roomy.file = {
            let mut file = Vec::with_capacity(16_000);
            file.extend_from_slice(&[7; 1000]);
            file
        };
        assert!(cache.insert(key(1), roomy));
        let capacity = cache
            .with(&key(1), |kept| kept.file.capacity())
            .expect("kept");
        assert!(
            capacity < 2_000,
            "the pack holds room for {capacity} bytes of 1000"
        );
    }

    #[test]
    fn the_least_recently_used_pack_goes_first() {
        let weight = pack(1000, 1).weight();
        let cache = PackCache::new(weight * 2);
        assert!(cache.insert(key(1), pack(1000, 1)));
        assert!(cache.insert(key(2), pack(1000, 1)));
        assert_eq!(cache.with(&key(1), |_| ()), Some(()));
        assert!(cache.insert(key(3), pack(1000, 1)));
        assert!(
            cache.with(&key(2), |_| ()).is_none(),
            "2 was the oldest use"
        );
        assert!(cache.with(&key(1), |_| ()).is_some());
        assert!(cache.with(&key(3), |_| ()).is_some());
    }

    #[test]
    fn a_pack_larger_than_the_bound_is_not_kept_and_costs_nothing_else() {
        let small = pack(100, 0);
        let cache = PackCache::new(small.weight() * 2);
        assert!(cache.insert(key(1), small));
        let held = cache.bytes();
        assert!(!cache.insert(key(2), pack(10_000, 0)));
        assert_eq!(
            cache.bytes(),
            held,
            "nothing was dropped to make room for it"
        );
        assert!(cache.with(&key(1), |_| ()).is_some());
        assert!(cache.with(&key(2), |_| ()).is_none());
        assert!(!PackCache::new(0).insert(key(1), pack(0, 0)));
    }

    #[test]
    fn a_key_is_everything_that_was_verified() {
        let vault = crate::table::epoch_keys_tests::vault();
        let base = record(3, 1);
        let same = PackCacheKey::new(&vault, &base);
        assert_eq!(same, PackCacheKey::new(&vault, &base.clone()));
        let mut changed = Vec::new();
        let mut r = base.clone();
        r.pack_hash = crate::table::test_support::hash(77);
        changed.push(r);
        let mut r = base.clone();
        r.shard_ids = vec![crypthix_types::id::ShardId::try_from_bytes([9; 32]).expect("nz")];
        changed.push(r);
        let mut r = base.clone();
        r.wrap[0] ^= 1;
        changed.push(r);
        let mut r = base.clone();
        r.wrap_epoch = crate::table::test_support::epoch(99);
        changed.push(r);
        let mut r = base.clone();
        r.size_class += 1;
        changed.push(r);
        let mut r = base.clone();
        r.pack_kind = PackKind::Data;
        changed.push(r);
        let mut r = base.clone();
        r.pack_id = crate::table::test_support::pack_id(200);
        changed.push(r);
        for (n, record) in changed.iter().enumerate() {
            assert_ne!(same, PackCacheKey::new(&vault, record), "field {n}");
        }
        let other_vault = VaultId::try_from_bytes([0x55; 16]).expect("non-zero");
        assert_ne!(same, PackCacheKey::new(&other_vault, &base), "vault");
    }

    #[test]
    fn clearing_drops_everything() {
        let cache = PackCache::default();
        assert_eq!(cache.limit(), DEFAULT_PACK_CACHE_BYTES);
        assert!(cache.insert(key(1), pack(10, 0)));
        cache.clear();
        assert_eq!((cache.is_empty(), cache.bytes()), (true, 0));
    }
}
