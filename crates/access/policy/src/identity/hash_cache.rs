//! The cache of executable hashes (M-3, T-63).

use std::collections::HashMap;

use crate::identity::{ExeHash, FileId};

/// The most entries a cache keeps.
pub const MAX_CACHE_ENTRIES: usize = 4096;

/// How recent a change must be for a hash taken now to be untrusted: a write in the same clock
/// tick as the hash would leave the same times behind (the racy-entry rule of Git's index).
pub const RACY_NANOS: i128 = 2_000_000_000;

/// What `fstat` says about an executable. The cache key is the file; the rest must all be equal
/// for a hash to be reused. `ctime` cannot be set by a user, `mtime` can (T-63), so a rewrite
/// that restores `mtime` still changes `ctime`.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ExeStat {
    /// Which file.
    pub file: FileId,
    /// Its size in bytes.
    pub size: u64,
    /// Its last modification, in nanoseconds since the epoch.
    pub mtime_nanos: i128,
    /// Its last inode change, in nanoseconds since the epoch.
    pub ctime_nanos: i128,
}

/// Hashes of executables, by file, reused only while the file's size, `mtime` and `ctime` are
/// the ones seen when it was hashed.
#[derive(Debug)]
pub struct HashCache {
    entries: HashMap<FileId, (ExeStat, ExeHash)>,
    racy_nanos: i128,
}

impl Default for HashCache {
    fn default() -> Self {
        Self::with_racy_nanos(RACY_NANOS)
    }
}

impl HashCache {
    /// An empty cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// An empty cache with another racy window, for tests that cannot wait for the real one.
    #[must_use]
    pub(crate) fn with_racy_nanos(racy_nanos: i128) -> Self {
        Self {
            entries: HashMap::new(),
            racy_nanos,
        }
    }

    /// The hash taken for exactly this state of the file, if any.
    #[must_use]
    pub fn get(&self, stat: &ExeStat) -> Option<ExeHash> {
        match self.entries.get(&stat.file) {
            Some((kept, hash)) if kept == stat => Some(*hash),
            _ => None,
        }
    }

    /// Keeps `hash` for `stat`, taken at `now_nanos`. Returns whether it was kept: a file changed
    /// within [`RACY_NANOS`] of `now_nanos`, or at a time after it, may change again without
    /// leaving other times behind, so it is hashed again next time.
    pub fn insert(&mut self, stat: ExeStat, hash: ExeHash, now_nanos: i128) -> bool {
        let newest = stat.mtime_nanos.max(stat.ctime_nanos);
        if now_nanos.saturating_sub(newest) < self.racy_nanos {
            return false;
        }
        if self.entries.len() >= MAX_CACHE_ENTRIES && !self.entries.contains_key(&stat.file) {
            // Nothing is worth ranking: a full cache starts again, and the next lookups hash.
            self.entries.clear();
        }
        self.entries.insert(stat.file, (stat, hash));
        true
    }

    /// How many hashes are kept.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether nothing is kept.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEC: i128 = 1_000_000_000;

    fn stat(ino: u64) -> ExeStat {
        ExeStat {
            file: FileId { dev: 7, ino },
            size: 100,
            mtime_nanos: 1_000 * SEC,
            ctime_nanos: 1_000 * SEC,
        }
    }

    fn hash(byte: u8) -> ExeHash {
        ExeHash::from_hex(&format!("{byte:02x}").repeat(32)).expect("hex")
    }

    const LATER: i128 = 2_000 * SEC;

    #[test]
    fn an_unchanged_file_hits() {
        let mut cache = HashCache::new();
        assert!(cache.insert(stat(1), hash(1), LATER));
        assert_eq!(cache.get(&stat(1)), Some(hash(1)));
    }

    #[test]
    fn any_change_of_the_file_or_its_times_misses() {
        let mut cache = HashCache::new();
        assert!(cache.insert(stat(1), hash(1), LATER));
        let base = stat(1);
        let changed = [
            ExeStat {
                file: FileId { dev: 8, ino: 1 },
                ..base
            },
            ExeStat {
                file: FileId { dev: 7, ino: 2 },
                ..base
            },
            ExeStat { size: 101, ..base },
            ExeStat {
                mtime_nanos: base.mtime_nanos + 1,
                ..base
            },
            ExeStat {
                ctime_nanos: base.ctime_nanos + 1,
                ..base
            },
            ExeStat {
                mtime_nanos: base.mtime_nanos - 1,
                ..base
            },
        ];
        for stat in changed {
            assert_eq!(cache.get(&stat), None, "{stat:?}");
        }
    }

    #[test]
    fn a_change_that_may_share_a_clock_tick_with_the_hash_is_not_kept() {
        let mut cache = HashCache::new();
        let fresh = stat(1);
        // Changed 1 s before the hash: racy. Exactly RACY_NANOS before: kept.
        assert!(!cache.insert(fresh, hash(1), fresh.ctime_nanos + SEC));
        assert!(!cache.insert(fresh, hash(1), fresh.ctime_nanos));
        assert!(cache.insert(fresh, hash(1), fresh.ctime_nanos + RACY_NANOS));
        // A time after the hash cannot be trusted either, whichever of the two it is.
        let mut cache = HashCache::new();
        let mtime_ahead = ExeStat {
            mtime_nanos: LATER + 1,
            ..fresh
        };
        assert!(!cache.insert(mtime_ahead, hash(1), LATER));
        let ctime_ahead = ExeStat {
            ctime_nanos: LATER + 1,
            ..fresh
        };
        assert!(!cache.insert(ctime_ahead, hash(1), LATER));
        assert!(cache.is_empty());
    }

    #[test]
    fn the_cache_is_bounded_and_a_new_hash_replaces_the_old_one_of_a_file() {
        let mut cache = HashCache::new();
        for ino in 0..(MAX_CACHE_ENTRIES as u64 + 10) {
            assert!(cache.insert(stat(ino), hash(1), LATER));
            assert!(cache.len() <= MAX_CACHE_ENTRIES);
        }
        let mut cache = HashCache::new();
        assert!(cache.insert(stat(1), hash(1), LATER));
        let rewritten = ExeStat { size: 5, ..stat(1) };
        assert!(cache.insert(rewritten, hash(2), LATER));
        assert_eq!(cache.get(&stat(1)), None);
        assert_eq!(cache.get(&rewritten), Some(hash(2)));
        assert_eq!(cache.len(), 1);
    }
}
