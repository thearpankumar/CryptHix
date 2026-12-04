//! A cache of verified tree nodes, bounded in bytes (T-31, T-39).
//!
//! What it holds is a node that passed every check of a read: its hash against its reference, its
//! seal under the epoch's key, its CBOR and structure, and its place (level, leaf count, first
//! key and upper bound) under the parent that named it. The decrypted bytes (paths, wrapped keys)
//! live in protected memory, one locked buffer for each node, between guard pages and wiped when
//! the entry leaves, on every path. A node is cached only if its buffer is locked within the one
//! share of the process's `RLIMIT_MEMLOCK` that all node caches together may take, which
//! `crypthix-crypto` counts and reserves before it locks anything (`SecretBuf::try_copy_for_cache`)
//! and which leaves `WORKING_RESERVE` of the buffers' share to plaintext, the chunker window,
//! zstd's contexts and passphrases without any cache giving anything back. A working buffer
//! larger than what is left (Argon2id's blocks, 256 MiB to 4 GiB) is not refused for a cache:
//! the cache is registered with `secure_mem::register_reclaimer` and lets go of the nodes no
//! reader holds when a working charge would not fit (`Shared::reclaim`), so the buffer is locked
//! wherever it would fit without the cache; a node a reader still holds frees nothing and stays.
//! Where that share has no room
//! (a small or zero limit, a limit below the reserve, other caches or buffers holding it), or
//! nothing can be locked (off Linux, under Miri), the node is read and not cached: slower, never
//! weaker, and nothing in the cache is ever below `Locked`. The rest
//! of an entry is its item offsets, the pack record of a located reference and the bookkeeping,
//! none of it secret. A hit is searched in place: only the entries a binary search probes are
//! decoded, never the node.
//!
//! The key is the vault, the kind of tree, the blob ID, the blob hash and the epoch. What differs
//! with the parent (level, count, first key, upper bound) and with a located reference (its pack
//! record, offset and length) is checked again on every hit, so nothing is answered for another
//! vault, kind, epoch or reference. A reader checks on every hit that its keyring still holds
//! the epoch's key.
//!
//! A hit returns the node as it was verified, even if the store has since lost or changed the
//! pack: the reference's hash commits to the bytes, so the answer is the one the signed root names
//! and not what the store holds now. That is right for reading and for the lookups of a commit;
//! it is wrong for anything whose purpose is to look at the store: the read-back and the final
//! check of a commit (FS-88), `verify_trees` and a scrub never get a cache, and the commit's own
//! cache starts empty in the commit, so what decides reuse is read and verified in it (FS-91).
//!
//! The bound counts, for each entry, the pages of its protected buffer and its two guard pages,
//! its offsets, its pack record and a fixed estimate for the map slots, the key and the headers
//! (`OVERHEAD`, 512 bytes: about what the map slot, the key, the recency entry and the headers
//! take; not measured by an allocator, since a counting allocator needs `unsafe`, which this crate
//! does not have; the protected pages, which dominate, are exact). Entries held by a reader that has not yet let go of a hit are not counted
//! (they left the map): at most one node for each reader thread beyond the bound. An entry whose weight passes the bound is read and not kept. Eviction is least
//! recently used, one entry at a time, only when an entry that passed every check is about to be
//! kept, so a failed read evicts nothing, and when the caches' share has no room only nodes that no
//! reader holds are let go (a held one would free nothing), and none if those would not cover the
//! node, once for each insert; a reader who picks what to read can only replace the
//! cache's content, never grow it or slow a read below what it costs without the cache. A memory
//! failure while keeping an entry is not an error: the entry is not kept.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::{Arc, Mutex};

use crypthix_crypto::secure_mem::{Reclaim, SecretBuf};
use crypthix_types::cbor::{Document, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{BlobId, Epoch, VaultId};

use crate::error::ReadError;
use crate::table::PackRecord;
use crate::tree::node::Child;
use crate::tree::{TreeEntry, TreeRef};

/// The default bound of a [`NodeCache`]: 16 MiB.
pub const DEFAULT_NODE_CACHE_BYTES: usize = 16 * 1024 * 1024;

/// What an entry costs beyond its pages, offsets and record: the map slots, the key, the headers,
/// the recency list.
const OVERHEAD: usize = 512;

/// What a [`NodeCache`] did.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct NodeCacheStats {
    /// Reads answered from the cache.
    pub hits: u64,
    /// Reads that went to the source.
    pub misses: u64,
    /// Nodes kept.
    pub inserts: u64,
    /// Nodes that left to make room.
    pub evictions: u64,
    /// Nodes read and not kept: over the bound, or no protected memory.
    pub refused: u64,
}

/// What was verified about a node: the vault, the kind of tree, the blob, its hash and its epoch.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub(crate) struct NodeKey {
    pub(crate) vault: VaultId,
    pub(crate) kind: u8,
    pub(crate) blob_id: BlobId,
    pub(crate) blob_hash: [u8; 32],
    pub(crate) epoch: Epoch,
}

/// Where a located reference said its node lies: its pack record, offset and length, which a
/// cached node is compared with on every hit.
#[derive(Clone, PartialEq, Eq)]
pub struct Locator {
    pub(crate) record: PackRecord,
    pub(crate) offset: u64,
    pub(crate) length: u64,
}

/// Prints no record: it holds the wrapped pack key and the shard IDs.
impl fmt::Debug for Locator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Locator")
            .field("offset", &self.offset)
            .field("length", &self.length)
            .finish_non_exhaustive()
    }
}

impl Locator {
    fn weight(&self) -> usize {
        std::mem::size_of::<Self>() + self.record.shard_ids.len() * 32 + self.record.wrap.len()
    }
}

/// A node that passed every check, kept as its verified CBOR plus where its items lie.
pub(crate) struct CachedNode {
    plain: SecretBuf,
    /// The byte range of each item of the node's array.
    items: Vec<(u32, u32)>,
    level: u8,
    count: u64,
    locator: Option<Locator>,
    weight: usize,
    /// The bytes of the lock limit the node's buffer holds.
    locked: usize,
}

/// How many first misses a cache remembers.
const GHOSTS: usize = 4096;

/// The nodes that missed once while the share was full, by a hash of their keys.
#[derive(Default)]
struct Ghosts {
    hasher: std::hash::RandomState,
    seen: std::collections::HashSet<u64>,
    order: std::collections::VecDeque<u64>,
}

impl Ghosts {
    /// Whether `key` missed before (and forgets it), else remembers it.
    fn seen_before(&mut self, key: &NodeKey) -> bool {
        use std::hash::BuildHasher;
        let hash = self.hasher.hash_one(key);
        if self.seen.remove(&hash) {
            return true;
        }
        if self.order.len() >= GHOSTS
            && let Some(oldest) = self.order.pop_front()
        {
            self.seen.remove(&oldest);
        }
        self.seen.insert(hash);
        self.order.push_back(hash);
        false
    }
}

struct Slot {
    node: Arc<CachedNode>,
    tick: u64,
}

struct State {
    map: HashMap<NodeKey, Slot>,
    /// Entries from the least recently used (smallest tick) to the most.
    recency: BTreeMap<u64, NodeKey>,
    tick: u64,
    bytes: usize,
    /// The bytes of the lock limit the held nodes take from the caches' share.
    locked: usize,
    stats: NodeCacheStats,
    /// Hashes of the nodes that missed when the share was full and were not kept.
    ghosts: Ghosts,
}

/// A cache of verified tree nodes, bounded in bytes: see the module documentation for what it holds,
/// what it never answers and what it counts. It is shared by threads (`&NodeCache`); no lock is
/// held while a backend is read or a caller's code runs.
///
/// While the caches' share of locked memory has room a node is kept at its first read. When the
/// share is full a node is kept at its second miss only (the first is remembered by a hash of
/// its key, up to 4,096 of them): a read of a node that is not asked for again would otherwise
/// map a buffer and let another node go for nothing.
pub struct NodeCache {
    limit: usize,
    shared: Arc<Shared>,
    alloc: Allocator,
}

/// What the process's caches may ask this cache to give back (`secure_mem::Reclaim`): its state.
struct Shared {
    state: Mutex<State>,
}

/// What a test uses to look at a cache from outside: whether its lock is free, and the reclaim
/// the process's other caches would ask of it.
#[cfg(test)]
#[derive(Clone)]
pub(super) struct Probe(Arc<Shared>);

#[cfg(test)]
impl Probe {
    pub(super) fn lock_is_free(&self) -> bool {
        self.0.state.try_lock().is_ok()
    }

    pub(super) fn reclaim(&self, bytes: usize) -> usize {
        Reclaim::reclaim(&*self.0, bytes)
    }
}

#[cfg(test)]
impl NodeCache {
    pub(super) fn probe(&self) -> Probe {
        Probe(Arc::clone(&self.shared))
    }
}

/// What gives a node its buffer: a locked one within the caches' share, `Ok(None)` if the share
/// has no room or nothing can be locked, `Err` if memory failed. The cache's own accounting (the
/// eviction that makes room, the bytes it counts, the refusals) is the same whatever fills this
/// place; a unit test puts a model of the share here, because unit tests run side by side in
/// one process whose working buffers hold the share at any moment, and the real allocator is
/// run by `tests/node_cache_share.rs`, in processes of their own with their own limits.
pub(crate) type Allocator = Box<dyn Fn(&[u8]) -> Result<Option<SecretBuf>, ()> + Send + Sync>;

impl NodeCache {
    /// The most entries any limit allows: each entry is three memory areas (two guard pages and
    /// its data) of the process's `vm.max_map_count` (65,530 by default), so a cache is clamped to
    /// the bytes of this many of the smallest entries (about 26 MB), and a commit's three caches
    /// can never use up the areas that later buffers need.
    pub(crate) const MAX_ENTRIES: usize = 2048;

    /// A cache of at most `limit` bytes, every overhead counted; 0 turns it off. A limit above
    /// what 2,048 of the smallest entries weigh is clamped to it.
    #[must_use]
    pub fn new(limit: usize) -> Self {
        let cache = Self::with_allocator(limit, Self::default_allocator());
        // Only a cache whose buffers are counted in the caches' share can give share back; the
        // unit tests' uncounted buffers are not asked to (they would lose entries at random).
        #[cfg(not(test))]
        {
            let weak: std::sync::Weak<Shared> = Arc::downgrade(&cache.shared);
            crypthix_crypto::secure_mem::register_reclaimer(weak);
        }
        cache
    }

    /// A cache whose nodes get their buffers from `alloc`.
    pub(crate) fn with_allocator(limit: usize, alloc: Allocator) -> Self {
        let limit = limit.min(Self::MAX_ENTRIES * Self::weight(1, 1, None));
        Self {
            alloc,
            limit,
            shared: Arc::new(Shared {
                state: Mutex::new(State {
                    map: HashMap::new(),
                    recency: BTreeMap::new(),
                    tick: 0,
                    bytes: 0,
                    locked: 0,
                    stats: NodeCacheStats::default(),
                    ghosts: Ghosts::default(),
                }),
            }),
        }
    }

    /// The bound.
    #[must_use]
    pub const fn limit(&self) -> usize {
        self.limit
    }

    /// The bytes held, every overhead counted: never more than [`limit`](Self::limit).
    #[must_use]
    pub fn bytes(&self) -> usize {
        self.shared.state.lock().map_or(0, |state| state.bytes)
    }

    /// The nodes held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.shared.state.lock().map_or(0, |state| state.map.len())
    }

    /// Whether nothing is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// What the cache did so far.
    #[must_use]
    pub fn stats(&self) -> NodeCacheStats {
        self.shared
            .state
            .lock()
            .map_or_else(|_| NodeCacheStats::default(), |state| state.stats)
    }

    /// The weakest protection level of the nodes held, `None` if it holds none: a node's bytes
    /// are in a protected buffer, never on the heap (T-31).
    #[must_use]
    pub fn weakest_level(&self) -> Option<crypthix_crypto::secure_mem::Level> {
        let state = self.shared.state.lock().ok()?;
        state
            .map
            .values()
            .filter_map(|slot| slot.node.plain.level())
            .min()
    }

    /// The bytes of locked memory the held nodes take from the caches' share.
    #[must_use]
    pub fn locked_bytes(&self) -> usize {
        self.shared.state.lock().map_or(0, |state| state.locked)
    }

    /// Drops every node; each is wiped as its last holder lets it go.
    pub fn clear(&self) {
        let dropped = self.shared.state.lock().map(|mut state| {
            state.recency.clear();
            state.bytes = 0;
            state.locked = 0;
            std::mem::take(&mut state.map)
        });
        drop(dropped);
    }

    /// The bytes an entry of `len` bytes of CBOR with `items` items and `locator` counts.
    pub(crate) fn weight(len: usize, items: usize, locator: Option<&Locator>) -> usize {
        Self::weight_on(SecretBuf::page_size(), len, items, locator)
    }

    /// [`weight`](Self::weight) on pages of `page` bytes: what an entry costs where the system's
    /// pages are that size, so the arithmetic is tested for 4, 16 and 64 KiB on any machine.
    pub(crate) fn weight_on(
        page: usize,
        len: usize,
        items: usize,
        locator: Option<&Locator>,
    ) -> usize {
        SecretBuf::mapped_bytes_on(page, len.max(1))
            .unwrap_or(usize::MAX)
            .saturating_add(items.saturating_mul(std::mem::size_of::<(u32, u32)>()))
            .saturating_add(locator.map_or(0, Locator::weight))
            .saturating_add(OVERHEAD)
    }

    /// The node for `key`, marked as used; `None` for a miss. No lock is held afterwards.
    pub(crate) fn lookup(&self, key: &NodeKey) -> Option<Arc<CachedNode>> {
        let mut state = self.shared.state.lock().ok()?;
        state.tick += 1;
        let tick = state.tick;
        let State {
            map,
            recency,
            stats,
            ..
        } = &mut *state;
        if let Some(slot) = map.get_mut(key) {
            recency.remove(&slot.tick);
            recency.insert(tick, key.clone());
            slot.tick = tick;
            stats.hits += 1;
            return Some(Arc::clone(&slot.node));
        }
        stats.misses += 1;
        None
    }

    /// Keeps a node that passed every check: `plain` is its verified CBOR. Nothing is kept, and
    /// nothing is evicted, if it is over the bound, if protected memory cannot be had or if the
    /// node cannot be indexed; none of that is an error.
    pub(crate) fn insert(
        &self,
        key: NodeKey,
        plain: &[u8],
        level: u8,
        count: u64,
        locator: Option<Locator>,
    ) {
        let refuse = |this: &Self| {
            if let Ok(mut state) = this.shared.state.lock() {
                state.stats.refused += 1;
            }
        };
        // What the entry weighs at least, before the node is parsed for its items: a cache that
        // is off (0) or too small for a node costs a read nothing more.
        if Self::weight(plain.len(), 0, locator.as_ref()) > self.limit {
            refuse(self);
            return;
        }
        // A node already kept costs nothing: no buffer is made, and nothing is let go for it.
        if self
            .shared
            .state
            .lock()
            .is_ok_and(|state| state.map.contains_key(&key))
        {
            return;
        }
        // The buffer first, so that a node that is not admitted (below) costs no parsing.
        let Some(secret) = self.allocate(&key, plain) else {
            refuse(self);
            return;
        };
        let Ok(items) = item_ranges(plain) else {
            return;
        };
        let weight = Self::weight(plain.len(), items.len(), locator.as_ref());
        if weight > self.limit {
            refuse(self);
            return;
        }
        let locked = Self::locked_of(&secret);
        let Ok(mut state) = self.shared.state.lock() else {
            return;
        };
        if state.map.contains_key(&key) {
            // `secret` is dropped here and gives its share back.
            return;
        }
        let mut evicted = Vec::new();
        while state.bytes + weight > self.limit {
            let Some((_, oldest)) = state.recency.pop_first() else {
                break;
            };
            if let Some(slot) = state.map.remove(&oldest) {
                state.bytes -= slot.node.weight;
                state.locked -= slot.node.locked;
                state.stats.evictions += 1;
                evicted.push(slot.node);
            }
        }
        state.tick += 1;
        let tick = state.tick;
        state.bytes += weight;
        state.locked += locked;
        state.stats.inserts += 1;
        state.recency.insert(tick, key.clone());
        state.map.insert(
            key,
            Slot {
                node: Arc::new(CachedNode {
                    plain: secret,
                    items,
                    level,
                    count,
                    locator,
                    weight,
                    locked,
                }),
                tick,
            },
        );
        // The evicted nodes are wiped here, outside the lock.
        drop(state);
        drop(evicted);
    }
}

impl NodeCache {
    /// A locked buffer for `plain` within the caches' share of the lock limit, or `None`: the
    /// share has no room, nothing can be locked here, or memory failed. When the share has no
    /// room, this cache lets go of its least recently used nodes that no reader holds, if those
    /// free enough, and tries once more; a node a reader still holds frees nothing when it
    /// leaves the map, so none is let go for nothing, and nothing is evicted at all when the
    /// unheld nodes would not cover the need. Nothing is ever kept below `Locked`.
    fn allocate(&self, key: &NodeKey, plain: &[u8]) -> Option<SecretBuf> {
        // `Err` is memory failing, which letting go of nodes does not cure; `Ok(None)` is a
        // share with no room.
        match (self.alloc)(plain) {
            Ok(Some(secret)) => return Some(secret),
            Ok(None) => {
                // The share is full: a node that nobody has asked for twice is not worth the
                // nodes it would push out (a lookup of a random object reads a leaf it will not
                // read again, and keeping it costs the buffers of two nodes, one mapped and one
                // let go, for nothing). It is kept at its second miss.
                if !self.admit(key) {
                    return None;
                }
            }
            Err(()) => return None,
        }
        let need = SecretBuf::locked_len_for(plain.len());
        let freed = {
            let mut state = self.shared.state.lock().ok()?;
            let mut chosen = Vec::new();
            let mut got = 0_usize;
            for (tick, key) in &state.recency {
                if got >= need {
                    break;
                }
                if let Some(slot) = state.map.get(key)
                    && Arc::strong_count(&slot.node) == 1
                {
                    got += slot.node.locked;
                    chosen.push((*tick, key.clone()));
                }
            }
            if got < need {
                return None;
            }
            let mut freed = Vec::new();
            for (tick, key) in chosen {
                state.recency.remove(&tick);
                if let Some(slot) = state.map.remove(&key) {
                    state.bytes -= slot.node.weight;
                    state.locked -= slot.node.locked;
                    state.stats.evictions += 1;
                    freed.push(slot.node);
                }
            }
            freed
        };
        // Wiped and unlocked here, outside the lock.
        drop(freed);
        (self.alloc)(plain).ok().flatten()
    }

    /// Whether a node that found the share full is kept: not at its first miss, which is
    /// remembered (by a hash of its key, at most [`GHOSTS`] of them, the oldest forgotten first),
    /// but at the next.
    fn admit(&self, key: &NodeKey) -> bool {
        let Ok(mut state) = self.shared.state.lock() else {
            return false;
        };
        state.ghosts.seen_before(key)
    }

    /// The bytes of the lock limit `secret` holds: every buffer the allocator gives is locked,
    /// so its data pages.
    fn locked_of(secret: &SecretBuf) -> usize {
        SecretBuf::locked_len_for(secret.len())
    }

    /// What the caches' share would get back if `bytes` were asked for (the call of
    /// `Reclaim::reclaim` a refused working buffer makes), for the tests that run where memory is
    /// locked.
    #[cfg(all(test, target_os = "linux", not(miri)))]
    pub(crate) fn give_back(&self, bytes: usize) -> usize {
        Reclaim::reclaim(&*self.shared, bytes)
    }

    /// The bytes of the nodes held, counted again from the nodes: what `locked_bytes` must equal.
    #[cfg(test)]
    pub(crate) fn recount_locked(&self) -> usize {
        self.shared.state.lock().map_or(0, |state| {
            state.map.values().map(|slot| slot.node.locked).sum()
        })
    }

    /// The real allocation: a copy locked within the caches' share.
    #[cfg(not(test))]
    fn default_allocator() -> Allocator {
        Box::new(|plain| SecretBuf::try_copy_for_cache(plain).map_err(|_| ()))
    }

    /// The unit tests of this crate run side by side in one process, where working buffers of
    /// other tests hold the caches' share at any moment, so what they assert about hits and
    /// reads must not depend on it: they get a buffer that is not counted in the share. The
    /// real allocation, with the share, is what `tests/node_cache_share.rs` runs, in processes
    /// of their own with the limits set for them.
    #[cfg(test)]
    fn default_allocator() -> Allocator {
        Box::new(|plain| {
            crate::fault::allocation().map_err(|_| ())?;
            SecretBuf::try_copy_from(plain).map(Some).map_err(|_| ())
        })
    }
}

impl Default for NodeCache {
    fn default() -> Self {
        Self::new(DEFAULT_NODE_CACHE_BYTES)
    }
}

/// Prints the sizes, never a node.
impl fmt::Debug for NodeCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeCache")
            .field("limit", &self.limit)
            .field("bytes", &self.bytes())
            .field("nodes", &self.len())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for CachedNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedNode")
            .field("level", &self.level)
            .field("items", &self.items.len())
            .finish_non_exhaustive()
    }
}

/// The byte range of each item of the array of the node `plain`: one parse, at insertion.
fn item_ranges(plain: &[u8]) -> Result<Vec<(u32, u32)>, FormatError> {
    let document = Document::parse(plain, &Limits::FORMAT_0)?;
    let mut map = document.root().map()?;
    let _level = map.required(-1)?.uint()?;
    let items = map.required(-2)?.array()?;
    let base = plain.as_ptr() as usize;
    let mut ranges = Vec::with_capacity(items.len());
    for item in items {
        let bytes = item?.raw().as_bytes();
        let start = (bytes.as_ptr() as usize)
            .checked_sub(base)
            .ok_or(FormatError::Layout)?;
        let end = start.checked_add(bytes.len()).ok_or(FormatError::Layout)?;
        if end > plain.len() {
            return Err(FormatError::Layout);
        }
        ranges.push((
            u32::try_from(start).map_err(|_| FormatError::Limit)?,
            u32::try_from(end).map_err(|_| FormatError::Limit)?,
        ));
    }
    Ok(ranges)
}

impl CachedNode {
    pub(crate) const fn level(&self) -> u8 {
        self.level
    }

    pub(crate) const fn count(&self) -> u64 {
        self.count
    }

    /// The items the node holds.
    pub(crate) const fn width(&self) -> usize {
        self.items.len()
    }

    pub(crate) const fn locator(&self) -> Option<&Locator> {
        self.locator.as_ref()
    }

    /// The verified CBOR.
    pub(crate) fn bytes(&self) -> &[u8] {
        self.plain.as_slice()
    }

    fn item(&self, at: usize) -> Result<Document<'_>, FormatError> {
        let (start, end) = *self.items.get(at).ok_or(FormatError::Merkle)?;
        let bytes = self
            .bytes()
            .get(start as usize..end as usize)
            .ok_or(FormatError::Merkle)?;
        Document::parse(bytes, &Limits::FORMAT_0)
    }

    /// The first key of child `at` of an inner node.
    fn child_key(&self, at: usize) -> Result<Vec<u8>, FormatError> {
        let item = self.item(at)?;
        let mut fields = item.root().map()?;
        Ok(fields.required(-1)?.bytes()?.to_vec())
    }

    /// The key of entry `at` of a leaf.
    fn entry_key<E: TreeEntry>(&self, at: usize) -> Result<Vec<u8>, FormatError> {
        let item = self.item(at)?;
        Ok(E::read(item.root())?.key().into_owned())
    }

    /// The first key of the node: its first item's key; `None` for an empty leaf.
    pub(crate) fn first_key<E: TreeEntry>(&self) -> Result<Option<Vec<u8>>, FormatError> {
        self.edge_key::<E>(0)
    }

    /// The last key of a leaf, or the first key of the last child: what the node shows without
    /// reading a child.
    pub(crate) fn last_key<E: TreeEntry>(&self) -> Result<Option<Vec<u8>>, FormatError> {
        match self.items.len() {
            0 => Ok(None),
            len => self.edge_key::<E>(len - 1),
        }
    }

    fn edge_key<E: TreeEntry>(&self, at: usize) -> Result<Option<Vec<u8>>, FormatError> {
        if self.items.is_empty() {
            return Ok(None);
        }
        if self.level == 0 {
            self.entry_key::<E>(at).map(Some)
        } else {
            self.child_key(at).map(Some)
        }
    }

    /// The entry of a leaf with `key`, searched in place.
    pub(crate) fn find_entry<E: TreeEntry>(&self, key: &[u8]) -> Result<Option<E>, ReadError> {
        let (mut lo, mut hi) = (0usize, self.items.len());
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let item = self.item(mid)?;
            let entry = E::read(item.root())?;
            match entry.key().as_ref().cmp(key) {
                std::cmp::Ordering::Equal => return Ok(Some(entry)),
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        Ok(None)
    }

    /// The child of an inner node under which `key` lies (a key below the first child's goes to
    /// the first child), and the first key of the next child if there is one: searched in place.
    pub(crate) fn find_child<R: TreeRef>(
        &self,
        key: &[u8],
        parent: &R,
    ) -> Result<(Child<R>, Option<Vec<u8>>), ReadError> {
        // The number of children whose first key is at most `key`.
        let (mut lo, mut hi) = (0usize, self.items.len());
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.child_key(mid)?.as_slice() <= key {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let index = lo.saturating_sub(1);
        let item = self.item(index)?;
        let mut fields = item.root().map()?;
        let first_key = fields.required(-1)?.bytes()?.to_vec();
        let reference = R::read_child(fields.required(-2)?, Some(parent))?;
        let count = fields.required(-3)?.uint()?;
        let next = if index + 1 < self.items.len() {
            Some(self.child_key(index + 1)?)
        } else {
            None
        };
        Ok((
            Child {
                first_key,
                reference,
                count,
            },
            next,
        ))
    }
}

impl Reclaim for Shared {
    /// Lets go of the least recently used nodes that no reader holds until `bytes` of locked
    /// memory are free; a node a reader holds frees nothing when it leaves the map, so it stays.
    /// The nodes are wiped and unlocked after the lock is released.
    fn reclaim(&self, bytes: usize) -> usize {
        let freed = {
            let Ok(mut state) = self.state.lock() else {
                return 0;
            };
            let mut chosen = Vec::new();
            let mut got = 0_usize;
            for (tick, key) in &state.recency {
                if got >= bytes {
                    break;
                }
                if let Some(slot) = state.map.get(key)
                    && Arc::strong_count(&slot.node) == 1
                {
                    got += slot.node.locked;
                    chosen.push((*tick, key.clone()));
                }
            }
            let mut freed = Vec::new();
            for (tick, key) in chosen {
                state.recency.remove(&tick);
                if let Some(slot) = state.map.remove(&key) {
                    state.bytes -= slot.node.weight;
                    state.locked -= slot.node.locked;
                    state.stats.evictions += 1;
                    freed.push(slot.node);
                }
            }
            freed
        };
        let given = freed.iter().map(|node| node.locked).sum();
        drop(freed);
        given
    }
}
