//! Reading a tree.

use std::marker::PhantomData;
use std::sync::Arc;
use std::vec;

use crypthix_crypto::cx_aead::OVERHEAD;
use crypthix_types::format_error::FormatError;

use crate::blob::open_meta_blob;
use crate::error::ReadError;
use crate::table::EpochKeyring;
use crate::tree::node::{Body, Child, Node};
use crate::tree::node_cache::{CachedNode, NodeCache, NodeKey};
use crate::tree::{MAX_DEPTH, NodeLimits, NodeSource, TreeEntry, TreeRef, TreeRoot};

/// The nodes this thread opened (hash checked, sealed, decoded) since it started: the tests of
/// cost count them.
#[cfg(test)]
pub(crate) fn node_opens() -> u64 {
    OPENS.with(std::cell::Cell::get)
}

#[cfg(test)]
thread_local! {
    static OPENS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Reads a tree through a source of sealed nodes, checking every node it reads (FS-72).
///
/// A node is checked before it is trusted, in this order: its epoch's key is held
/// (`MissingKey`, before the source is asked), the sealed bytes against `blob_hash`
/// (`Binding`, before anything is decrypted), the size from the length (`Limit`, 2 MiB and the
/// seal's overhead), the seal (`Decrypt`), then the node itself
/// (`Node::decode`: level, width, key order, child counts) and its place in the tree: its
/// leaf count equals the one its parent declares, its first key equals the parent's first key
/// for it, and no key reaches the next sibling's first key (`Merkle`). A lookup reads one node
/// per level; iteration reads every node once. Nothing is cached.
pub struct TreeReader<'keys, E, R, S> {
    root: TreeRoot<R>,
    keys: &'keys EpochKeyring,
    source: S,
    limits: NodeLimits,
    nodes: Option<&'keys NodeCache>,
    marker: PhantomData<E>,
}

/// A node being walked.
struct Frame<E, R> {
    level: u8,
    /// The first key of the next sibling, or of the parent's: every key here is below it.
    hi: Option<Vec<u8>>,
    items: Items<E, R>,
}

enum Items<E, R> {
    Leaf(vec::IntoIter<E>),
    Inner(Vec<Child<R>>, usize),
}

/// A leaf with the range of keys it covers: the entries, its first key as its parent lists it,
/// and the first key of the node after it.
pub(crate) type LeafRange<E> = (Vec<E>, Vec<u8>, Option<Vec<u8>>);

/// Entries in key order, each node read and checked as the walk reaches it. It stops after its
/// first error.
pub struct TreeIter<'reader, 'keys, E, R, S> {
    reader: &'reader mut TreeReader<'keys, E, R, S>,
    stack: Vec<Frame<E, R>>,
    started: bool,
    failed: bool,
    /// Where the walk starts, until the first step has gone down to it.
    lower: Option<Vec<u8>>,
}

impl<'keys, E: TreeEntry, R: TreeRef, S: NodeSource<R>> TreeReader<'keys, E, R, S> {
    /// A reader of the tree `root` names. Nothing is read yet.
    ///
    /// # Errors
    ///
    /// [`FormatError::Limit`] if the root is at a level of 16 or more: the tree would be over
    /// 16 levels deep (FS-11). It is refused before the source is asked for anything.
    pub fn new(root: TreeRoot<R>, keys: &'keys EpochKeyring, source: S) -> Result<Self, ReadError> {
        Self::with_limits(root, keys, source, NodeLimits::FORMAT_0)
    }

    /// A reader with a narrower fan-out, for the tests of deep trees.
    #[cfg(test)]
    pub(crate) fn with_fanout(
        root: TreeRoot<R>,
        keys: &'keys EpochKeyring,
        source: S,
        fanout: usize,
    ) -> Result<Self, ReadError> {
        Self::with_limits(root, keys, source, NodeLimits::with_fanout(fanout))
    }

    /// A reader with both bounds of a node given, for the tests of size splits.
    pub(crate) fn with_limits(
        root: TreeRoot<R>,
        keys: &'keys EpochKeyring,
        source: S,
        limits: NodeLimits,
    ) -> Result<Self, ReadError> {
        if root.level >= MAX_DEPTH {
            return Err(FormatError::Limit.into());
        }
        Ok(Self {
            root,
            keys,
            source,
            limits,
            nodes: None,
            marker: PhantomData,
        })
    }

    /// This reader with a cache of verified nodes (or none): a node it has verified before, under
    /// the same vault, kind, blob, hash and epoch, is answered from the cache after the checks
    /// that depend on the place (see [`NodeCache`]).
    #[must_use]
    pub fn with_nodes(mut self, nodes: Option<&'keys NodeCache>) -> Self {
        // A cache that is off (a limit of 0) is no cache: the reader takes the same path as
        // one with none, so "off" and "absent" are one code path.
        self.nodes = nodes.filter(|nodes| nodes.limit() > 0);
        self
    }

    /// The entry with `key`, or `None`.
    ///
    /// # Errors
    ///
    /// The error of the first node that fails a check, as described on [`TreeReader`], or of
    /// the source.
    ///
    /// # Panics
    ///
    /// On Linux, in a child forked without `exec` after a key was made.
    pub fn get(&mut self, key: &[u8]) -> Result<Option<E>, ReadError> {
        if self.nodes.is_some() {
            return self.get_in_place(key);
        }
        let (mut entries, ..) = self.find_leaf(key)?;
        let found = entries.binary_search_by(|entry| entry.key().as_ref().cmp(key));
        Ok(found.ok().map(|index| entries.swap_remove(index)))
    }

    /// [`get`](Self::get) for a reader with a cache: a node that hits is searched where it lies,
    /// so a lookup decodes the entries a binary search probes and never a whole node; a node
    /// that misses is read, checked, kept and walked as usual.
    fn get_in_place(&mut self, key: &[u8]) -> Result<Option<E>, ReadError> {
        let mut level = self.root.level;
        let mut reference = self.root.reference.clone();
        let (mut first, mut hi): (Option<Vec<u8>>, Option<Vec<u8>>) = (None, None);
        let mut count = self.root.count;
        loop {
            let step = self.step(&reference, level, first.as_deref(), hi.as_deref(), count)?;
            let (child, next) = match step {
                Step::Hit(node) if level == 0 => return node.find_entry::<E>(key),
                Step::Hit(node) => node.find_child::<R>(key, &reference)?,
                Step::Read(node) => match node.body {
                    Body::Leaf(mut entries) => {
                        let found = entries.binary_search_by(|entry| entry.key().as_ref().cmp(key));
                        return Ok(found.ok().map(|index| entries.swap_remove(index)));
                    }
                    Body::Inner(mut children) => {
                        let after =
                            children.partition_point(|child| child.first_key.as_slice() <= key);
                        let index = after.saturating_sub(1);
                        let next = children.get(index + 1).map(|next| next.first_key.clone());
                        (children.swap_remove(index), next)
                    }
                },
            };
            hi = next.or(hi);
            level -= 1;
            first = Some(child.first_key);
            reference = child.reference;
            count = child.count;
        }
    }

    /// The leaf that holds `key` if the tree holds it, with the range of keys the leaf answers:
    /// its first key as its parent lists it (empty for a root that is a leaf; for the first leaf
    /// of a level, the bound of its parent, since a key below it is shown absent by reading it)
    /// and the first key of the node after it, if there is one.
    fn find_leaf(&mut self, key: &[u8]) -> Result<LeafRange<E>, ReadError> {
        let mut level = self.root.level;
        let root = self.root.reference.clone();
        let mut node = self.load(&root, level, None, None, self.root.count)?;
        let mut hi: Option<Vec<u8>> = None;
        let mut lo: Vec<u8> = Vec::new();
        loop {
            match node.body {
                Body::Leaf(entries) => return Ok((entries, lo, hi)),
                Body::Inner(children) => {
                    // A key below the first child's first key goes to the first child too: the
                    // miss is shown by reading it, never assumed from the parent's claim.
                    let after = children.partition_point(|child| child.first_key.as_slice() <= key);
                    let index = after.saturating_sub(1);
                    let child = &children[index];
                    let next_hi = children
                        .get(index + 1)
                        .map(|next| next.first_key.clone())
                        .or(hi);
                    level -= 1;
                    node = self.load(
                        &child.reference,
                        level,
                        Some(&child.first_key),
                        next_hi.as_deref(),
                        child.count,
                    )?;
                    // A key below the first child's first key is absent (nothing in the tree
                    // lies below it, and the child that is read shows it), so the leaf answers
                    // every key down to its parent's bound, not only down to its own first key.
                    if after > 0 {
                        lo.clone_from(&child.first_key);
                    }
                    hi = next_hi;
                }
            }
        }
    }

    /// Looks `key` up as [`get`](Self::get) does and hands what it found to `use_it`, keeping
    /// the leaf it read in `cache`: a run of lookups in key order reads each leaf once, so
    /// looking up `n` changes costs the leaves they lie in and not `n` paths.
    pub(crate) fn lookup<T>(
        &mut self,
        key: &[u8],
        cache: &mut Option<LeafRange<E>>,
        use_it: impl FnOnce(Option<&E>) -> T,
    ) -> Result<T, ReadError> {
        let hit = cache.as_ref().is_some_and(|(_, lo, hi)| {
            lo.as_slice() <= key && hi.as_deref().is_none_or(|hi| key < hi)
        });
        if !hit {
            *cache = Some(self.find_leaf(key)?);
        }
        let (entries, ..) = cache.as_ref().ok_or(FormatError::Merkle)?;
        let found = entries.binary_search_by(|entry| entry.key().as_ref().cmp(key));
        Ok(use_it(found.ok().map(|index| &entries[index])))
    }

    /// The root this reader was given.
    pub(crate) const fn root(&self) -> &TreeRoot<R> {
        &self.root
    }

    /// Every entry in key order.
    pub fn iter(&mut self) -> TreeIter<'_, 'keys, E, R, S> {
        TreeIter {
            reader: self,
            stack: Vec::new(),
            started: false,
            failed: false,
            lower: None,
        }
    }

    /// Entries from the first key at or above `key`, in key order.
    pub fn iter_from(&mut self, key: &[u8]) -> TreeIter<'_, 'keys, E, R, S> {
        let mut walk = self.iter();
        walk.seek(key);
        walk
    }

    /// The number of entries the root commits to. This is the count of the root reference the
    /// reader was given: it is checked against the root node only when a node is read, so a
    /// caller that sizes a buffer from it before reading trusts the root's claim, which is
    /// authentic only through the signed vault root.
    pub const fn len(&self) -> u64 {
        self.root.count
    }

    /// Whether the root claims no entries (unchecked until a node is read, as for
    /// [`len`](Self::len)).
    pub const fn is_empty(&self) -> bool {
        self.root.count == 0
    }

    /// Fetches, checks and decodes one node, which must be at `level`, hold `count` entries,
    /// start at `first` (if given) and hold only keys below `hi` (if given).
    pub(crate) fn load(
        &mut self,
        reference: &R,
        level: u8,
        first: Option<&[u8]>,
        hi: Option<&[u8]>,
        count: u64,
    ) -> Result<Node<E, R>, ReadError> {
        match self.step(reference, level, first, hi, count)? {
            Step::Read(node) => Ok(node),
            Step::Hit(hit) => {
                // The caller wants the whole node: decode the verified bytes (the node was
                // checked against this place when it hit).
                Ok(Node::<E, R>::decode_under(
                    hit.bytes(),
                    level,
                    self.limits,
                    Some(reference),
                )?)
            }
        }
    }

    /// [`load`](Self::load), but a node answered from the cache is handed back as it is kept.
    ///
    /// On every hit the epoch's key is still required of the keyring, the cached node's level and
    /// count are those the parent gives, its first and last keys fit the range the parent gives,
    /// a located reference's pack record, offset and length are those the node was verified
    /// under, and the source confirms what does not depend on the bytes (where the blob lies, the
    /// record against the pack table): the checks of a read, minus the fetch, the hash, the seal
    /// and the decoding, which the cached bytes already passed. A node is kept only after every
    /// check of a read passed.
    fn step(
        &mut self,
        reference: &R,
        level: u8,
        first: Option<&[u8]>,
        hi: Option<&[u8]>,
        count: u64,
    ) -> Result<Step<E, R>, ReadError> {
        let blob = *reference.blob();
        let epoch = blob.epoch.ok_or(FormatError::Schema)?;
        let keys = self.keys;
        let key = keys.get(epoch)?.meta_key(E::KIND)?;
        let cache_key = NodeKey {
            vault: *keys.vault_id(),
            kind: E::KIND.code(),
            blob_id: blob.blob_id,
            blob_hash: *blob.blob_hash.as_bytes(),
            epoch,
        };
        if let Some(nodes) = self.nodes
            && let Some(hit) = nodes.lookup(&cache_key)
        {
            self.check_hit(&hit, reference, level, first, hi, count)?;
            return Ok(Step::Hit(hit));
        }
        let sealed = self.source.sealed(reference)?;
        if !blob.matches(&sealed) {
            return Err(FormatError::Binding.into());
        }
        // The size bound, from the length alone, after the hash and before anything is
        // decrypted: a seal adds `OVERHEAD` bytes to the plaintext.
        if sealed.len() > self.limits.max_bytes.saturating_add(OVERHEAD) {
            return Err(FormatError::Limit.into());
        }
        let plaintext = open_meta_blob(key, &blob.blob_id, &sealed)?;
        #[cfg(test)]
        OPENS.with(|count| count.set(count.get() + 1));
        // The node's own resolved reference is what its short children resolve against: only
        // the full form is ever passed on or compared (FS-58).
        let node =
            Node::<E, R>::decode_under(plaintext.as_slice(), level, self.limits, Some(reference))?;
        let first_ok = first.is_none_or(|first| node.first_key().as_deref() == Some(first));
        let last_ok = match (hi, node.last_key()) {
            (Some(hi), Some(last)) => &*last < hi,
            _ => true,
        };
        if node.count != count || !first_ok || !last_ok {
            return Err(FormatError::Merkle.into());
        }
        if let Some(nodes) = self.nodes {
            nodes.insert(
                cache_key,
                plaintext.as_slice(),
                level,
                node.count,
                reference.locator(),
            );
        }
        Ok(Step::Read(node))
    }

    /// The checks a hit repeats for its place.
    fn check_hit(
        &mut self,
        hit: &CachedNode,
        reference: &R,
        level: u8,
        first: Option<&[u8]>,
        hi: Option<&[u8]>,
        count: u64,
    ) -> Result<(), ReadError> {
        if hit.locator() != reference.locator().as_ref() {
            // Another pack record, offset or length than the node was verified under.
            return Err(FormatError::Binding.into());
        }
        self.source.validate(reference)?;
        // The order of a read: the size, then the level, then the width (the reader's own
        // bounds, which may be narrower than those the node was kept under), then the count.
        if hit.bytes().len() > self.limits.max_bytes {
            return Err(FormatError::Limit.into());
        }
        if hit.level() != level {
            return Err(FormatError::Merkle.into());
        }
        if hit.width() > self.limits.fanout {
            return Err(FormatError::Limit.into());
        }
        if hit.count() != count {
            return Err(FormatError::Merkle.into());
        }
        let first_ok = match first {
            Some(first) => hit.first_key::<E>()?.as_deref() == Some(first),
            None => true,
        };
        let last_ok = match (hi, hit.last_key::<E>()?) {
            (Some(hi), Some(last)) => last.as_slice() < hi,
            _ => true,
        };
        if first_ok && last_ok {
            Ok(())
        } else {
            Err(FormatError::Merkle.into())
        }
    }
}

/// A node as `step` returns it: read and checked now, or answered from the cache.
enum Step<E, R> {
    Read(Node<E, R>),
    Hit(Arc<CachedNode>),
}

impl<E: TreeEntry, R: TreeRef, S: NodeSource<R>> TreeIter<'_, '_, E, R, S> {
    /// Moves the iterator to the first key at or above `key`.
    ///
    /// Nothing is read until the next step. It then reads one node per level down to `key` and
    /// checks each like a walk does; the siblings before it are not read. Memory is the nodes
    /// of one path and, above each, the children of its parent: at most 16 levels of at most
    /// 4,096 entries and 2 MiB each, whatever the size of the tree.
    pub fn seek(&mut self, key: &[u8]) {
        self.stack.clear();
        self.started = false;
        self.failed = false;
        self.lower = Some(key.to_vec());
    }

    /// The entry with `key`, without moving the iterator.
    ///
    /// # Errors
    ///
    /// As [`TreeReader::get`].
    pub fn lookup(&mut self, key: &[u8]) -> Result<Option<E>, ReadError> {
        self.reader.get(key)
    }

    fn frame(node: Node<E, R>, level: u8, hi: Option<Vec<u8>>) -> Frame<E, R> {
        let items = match node.body {
            Body::Leaf(entries) => Items::Leaf(entries.into_iter()),
            Body::Inner(children) => Items::Inner(children, 0),
        };
        Frame { level, hi, items }
    }

    /// Pushes the frames from `node` (at `level`, the root) down to the first entry at or
    /// above the lower bound, or only the root's if there is none.
    fn descend(&mut self, mut node: Node<E, R>, mut level: u8) -> Result<(), ReadError> {
        let Some(lower) = self.lower.take() else {
            self.stack.push(Self::frame(node, level, None));
            return Ok(());
        };
        let mut hi: Option<Vec<u8>> = None;
        loop {
            match node.body {
                Body::Leaf(mut entries) => {
                    let skip =
                        entries.partition_point(|entry| entry.key().as_ref() < lower.as_slice());
                    entries.drain(..skip);
                    self.stack.push(Frame {
                        level,
                        hi,
                        items: Items::Leaf(entries.into_iter()),
                    });
                    return Ok(());
                }
                Body::Inner(children) => {
                    let at = children
                        .partition_point(|child| child.first_key.as_slice() <= lower.as_slice())
                        .saturating_sub(1);
                    let child = children.get(at).ok_or(FormatError::Merkle)?;
                    let (reference, first, count) = (
                        child.reference.clone(),
                        child.first_key.clone(),
                        child.count,
                    );
                    let child_hi = children
                        .get(at + 1)
                        .map(|sibling| sibling.first_key.clone())
                        .or_else(|| hi.clone());
                    self.stack.push(Frame {
                        level,
                        hi,
                        items: Items::Inner(children, at + 1),
                    });
                    level -= 1;
                    node = self.reader.load(
                        &reference,
                        level,
                        Some(&first),
                        child_hi.as_deref(),
                        count,
                    )?;
                    hi = child_hi;
                }
            }
        }
    }

    fn step(&mut self) -> Result<Option<E>, ReadError> {
        if !self.started {
            self.started = true;
            let root = self.reader.root.reference.clone();
            let (level, count) = (self.reader.root.level, self.reader.root.count);
            let node = self.reader.load(&root, level, None, None, count)?;
            self.descend(node, level)?;
        }
        while let Some(frame) = self.stack.last_mut() {
            match &mut frame.items {
                Items::Leaf(entries) => match entries.next() {
                    Some(entry) => return Ok(Some(entry)),
                    None => {
                        self.stack.pop();
                    }
                },
                Items::Inner(children, next) => {
                    let Some(child) = children.get(*next) else {
                        self.stack.pop();
                        continue;
                    };
                    let hi = children
                        .get(*next + 1)
                        .map(|sibling| sibling.first_key.clone())
                        .or_else(|| frame.hi.clone());
                    let (reference, first, count) = (
                        child.reference.clone(),
                        child.first_key.clone(),
                        child.count,
                    );
                    *next += 1;
                    let level = frame.level - 1;
                    let node =
                        self.reader
                            .load(&reference, level, Some(&first), hi.as_deref(), count)?;
                    self.stack.push(Self::frame(node, level, hi));
                }
            }
        }
        Ok(None)
    }
}

impl<E: TreeEntry, R: TreeRef, S: NodeSource<R>> Iterator for TreeIter<'_, '_, E, R, S> {
    type Item = Result<E, ReadError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        match self.step() {
            Ok(entry) => entry.map(Ok),
            Err(error) => {
                self.failed = true;
                Some(Err(error))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use crypthix_types::format_error::FormatError;

    use super::*;
    use crate::table::BlobRef;
    use crate::table::test_support::{blob_ref, epoch};
    use crate::tree::test_support::{
        ChildSpec, Item, Store, build, inner_cbor, item, key_bytes, leaf_cbor, ring, split,
    };

    const MERKLE: ReadError = ReadError::Format(FormatError::Merkle);

    type Fetch<'a> = Box<dyn FnMut(&BlobRef) -> Result<Vec<u8>, ReadError> + 'a>;

    fn reader<'a>(
        store: &'a Store,
        root: TreeRoot<BlobRef>,
        keys: &'a EpochKeyring,
    ) -> Result<TreeReader<'a, Item, BlobRef, Fetch<'a>>, ReadError> {
        TreeReader::new(root, keys, Box::new(store.source()))
    }

    fn all(
        reader: &mut TreeReader<'_, Item, BlobRef, impl NodeSource<BlobRef>>,
    ) -> Result<Vec<u32>, ReadError> {
        reader
            .iter()
            .map(|entry| entry.map(|item| item.key))
            .collect()
    }

    /// Seals a leaf of `keys` and returns its reference and first key.
    fn leaf(store: &Store, keys: &[u32]) -> ChildSpec {
        (
            key_bytes(keys[0]),
            store.seal(&leaf_cbor(keys)),
            keys.len() as u64,
        )
    }

    fn root_of(store: &Store, level: u64, children: &[ChildSpec]) -> TreeRoot<BlobRef> {
        let count = children.iter().map(|c| c.2).sum();
        TreeRoot::new(
            store.seal(&inner_cbor(level, children)),
            u8::try_from(level).expect("small"),
            count,
        )
    }

    /// A run of lookups of keys below the first key of the tree (a removed folder at the front
    /// of the key order) reads the first leaf once: its range reaches down to the bottom of the
    /// tree, since nothing lies below the first child, and not only down to its own first key.
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn lookups_below_the_first_key_read_the_first_leaf_once() {
        let keys = ring();
        let store = Store::default();
        let root = build(&store, 1000..9000);
        let mut tree = reader(&store, root, &keys).expect("opens");
        let mut cache = None;
        let mut opens = 0;
        for probe in 0..200u32 {
            let before = node_opens();
            let found = tree
                .lookup(&key_bytes(probe), &mut cache, |found: Option<&Item>| {
                    found.copied()
                })
                .expect("reads");
            assert_eq!(found, None, "key {probe}");
            opens += node_opens() - before;
        }
        let levels = u64::from(tree.root.level) + 1;
        assert!(
            opens <= levels,
            "{opens} node opens for 200 lookups, one path of {levels} nodes is enough"
        );
        // A key inside the tree after them is found, and a key between two leaves is not
        // taken for one of them.
        let found = tree
            .lookup(&key_bytes(5001), &mut cache, |found: Option<&Item>| {
                found.copied()
            })
            .expect("reads");
        assert_eq!(found, Some(item(5001)));
        let mut tree = reader(&store, build(&store, [10, 20, 30]), &keys).expect("opens");
        let mut cache = None;
        for (probe, present) in [(5, false), (10, true), (15, false), (30, true), (31, false)] {
            let found = tree
                .lookup(&key_bytes(probe), &mut cache, |found: Option<&Item>| {
                    found.copied()
                })
                .expect("reads");
            assert_eq!(found.is_some(), present, "key {probe}");
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_tree_reads_like_the_sorted_map_it_was_built_from() {
        let keys = ring();
        for n in [0u32, 1, 2, 100, 4096, 4097, 9000] {
            let store = Store::default();
            let root = build(&store, (0..n).map(|i| i * 2 + 1));
            let mut tree = reader(&store, root, &keys).expect("opens");
            assert_eq!(tree.len(), u64::from(n));
            assert_eq!(tree.is_empty(), n == 0);
            let expected: Vec<u32> = (0..n).map(|i| i * 2 + 1).collect();
            assert_eq!(all(&mut tree), Ok(expected), "{n} entries");
            for probe in [0, 1, 2, 3, n, 2 * n.max(1) - 1, 2 * n, 2 * n + 1, 2 * n + 2] {
                let found = tree.get(&key_bytes(probe)).expect("reads");
                let present = n > 0 && probe % 2 == 1 && probe < 2 * n;
                assert_eq!(
                    found,
                    present.then(|| item(probe)),
                    "{n} entries, key {probe}"
                );
            }
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_lookup_fetches_one_node_per_level_and_nothing_more() {
        let keys = ring();
        let store = Store::default();
        let root = build(&store, 1..=9000);
        assert!(root.level >= 1);
        let nodes = usize::from(root.level) + 1;
        let mut tree = reader(&store, root, &keys).expect("opens");
        assert_eq!(tree.get(&key_bytes(5000)).expect("reads"), Some(item(5000)));
        assert_eq!(store.fetches.get(), nodes);
        store.fetches.set(0);
        assert_eq!(tree.get(&key_bytes(0)).expect("reads"), None);
        assert!(store.fetches.get() <= nodes);
    }

    #[test]
    fn the_depth_limit_holds_at_sixteen_levels_and_one_more_is_refused_unread() {
        let keys = ring();
        let store = Store::default();
        let mut child = leaf(&store, &[7]);
        for level in 1..=15u64 {
            let root = root_of(&store, level, std::slice::from_ref(&child));
            child = (key_bytes(7), root.reference, 1);
            if level == 15 {
                let mut tree = reader(&store, root, &keys).expect("sixteen levels are allowed");
                assert_eq!(all(&mut tree), Ok(vec![7]));
                assert_eq!(tree.get(&key_bytes(7)), Ok(Some(item(7))));
            }
        }
        // A root that claims level 16 is refused before the source is asked for anything.
        store.fetches.set(0);
        let too_deep = TreeRoot::new(child.1, 16, 1);
        assert_eq!(
            reader(&store, too_deep, &keys).map(|_| ()),
            Err(ReadError::Format(FormatError::Limit))
        );
        assert_eq!(store.fetches.get(), 0);
    }

    #[test]
    fn the_root_count_must_equal_what_the_tree_holds() {
        let keys = ring();
        let store = Store::default();
        let root = build(&store, 1..=5);
        for wrong in [0, 4, 6, u64::MAX] {
            let bad = TreeRoot::new(root.reference, 0, wrong);
            let mut tree = reader(&store, bad, &keys).expect("opens");
            assert_eq!(all(&mut tree), Err(MERKLE), "count {wrong}");
            assert_eq!(tree.get(&key_bytes(1)), Err(MERKLE));
        }
    }

    #[test]
    fn a_wrong_level_first_key_or_leaf_count_is_merkle() {
        let keys = ring();
        let store = Store::default();
        let left = leaf(&store, &[1, 2]);
        let right = leaf(&store, &[10, 11, 12]);
        let good = root_of(&store, 1, &[left.clone(), right.clone()]);
        assert_eq!(
            all(&mut reader(&store, good, &keys).expect("opens")),
            Ok(vec![1, 2, 10, 11, 12])
        );
        // The child count is wrong in either direction.
        for count in [1, 3, 99] {
            let bad = root_of(&store, 1, &[(left.0.clone(), left.1, count), right.clone()]);
            assert_eq!(
                all(&mut reader(&store, bad, &keys).expect("opens")),
                Err(MERKLE),
                "{count}"
            );
        }
        // The first key does not match the child's.
        let bad = root_of(&store, 1, &[(key_bytes(0), left.1, 2), right.clone()]);
        assert_eq!(
            all(&mut reader(&store, bad, &keys).expect("opens")),
            Err(MERKLE)
        );
        let bad = root_of(&store, 1, &[left.clone(), (key_bytes(11), right.1, 3)]);
        assert_eq!(
            all(&mut reader(&store, bad, &keys).expect("opens")),
            Err(MERKLE)
        );
        // The child is at the wrong level: a leaf where a level 1 node is claimed.
        let bad = root_of(&store, 2, &[(left.0.clone(), left.1, 2)]);
        assert_eq!(
            all(&mut reader(&store, bad, &keys).expect("opens")),
            Err(MERKLE)
        );
        let one_up = root_of(&store, 2, &[(left.0.clone(), good_inner(&store, &left), 2)]);
        assert_eq!(
            all(&mut reader(&store, one_up, &keys).expect("opens")),
            Ok(vec![1, 2])
        );
    }

    fn good_inner(store: &Store, child: &ChildSpec) -> BlobRef {
        root_of(store, 1, std::slice::from_ref(child)).reference
    }

    #[test]
    fn a_child_may_not_hold_keys_outside_its_range() {
        let keys = ring();
        let store = Store::default();
        // The left child holds a key that belongs to the right one.
        let left = leaf(&store, &[1, 2, 10]);
        let right = leaf(&store, &[10, 11]);
        let bad = root_of(&store, 1, &[left, right]);
        assert_eq!(
            all(&mut reader(&store, bad, &keys).expect("opens")),
            Err(MERKLE)
        );
        // The same leaf under two parents repeats its keys.
        let shared = leaf(&store, &[1, 2]);
        let again = (key_bytes(5), shared.1, 2);
        let bad = root_of(&store, 1, &[shared, again]);
        assert_eq!(
            all(&mut reader(&store, bad, &keys).expect("opens")),
            Err(MERKLE)
        );
    }

    #[test]
    fn a_loop_ends_at_the_level_check() {
        let keys = ring();
        let store = Store::default();
        let child = leaf(&store, &[1]);
        let inner = root_of(&store, 1, &[child]);
        // A level 1 node that lists itself as its child.
        let looped = root_of(&store, 1, &[(key_bytes(1), inner.reference, 1)]);
        store.fetches.set(0);
        let mut tree = reader(&store, looped, &keys).expect("opens");
        assert_eq!(all(&mut tree), Err(MERKLE));
        assert!(store.fetches.get() <= 2, "{} fetches", store.fetches.get());
    }

    #[test]
    fn keys_that_do_not_increase_and_huge_counts_are_merkle_with_bounded_work() {
        let keys = ring();
        let store = Store::default();
        let unsorted = TreeRoot::new(store.seal(&leaf_cbor(&[2, 1])), 0, 2);
        assert_eq!(
            all(&mut reader(&store, unsorted, &keys).expect("opens")),
            Err(MERKLE)
        );
        let repeated = TreeRoot::new(store.seal(&leaf_cbor(&[1, 1])), 0, 2);
        assert_eq!(
            all(&mut reader(&store, repeated, &keys).expect("opens")),
            Err(MERKLE)
        );
        let child = leaf(&store, &[1]);
        for count in [0, u64::MAX, 4097] {
            let huge = TreeRoot::new(
                store.seal(&inner_cbor(1, &[(child.0.clone(), child.1, count)])),
                1,
                count,
            );
            store.fetches.set(0);
            assert_eq!(
                all(&mut reader(&store, huge, &keys).expect("opens")),
                Err(MERKLE),
                "{count}"
            );
            assert_eq!(
                store.fetches.get(),
                1,
                "refused at the node, before its child is read"
            );
        }
    }

    #[test]
    fn the_hash_is_checked_before_anything_is_decrypted() {
        let keys = ring();
        let store = Store::default();
        let root = build(&store, 1..=3);
        store.tamper(&root.reference, |bytes| bytes[30] ^= 1);
        let mut tree = reader(&store, root.clone(), &keys).expect("opens");
        assert_eq!(
            tree.get(&key_bytes(1)),
            Err(ReadError::Format(FormatError::Binding))
        );
        assert_eq!(all(&mut tree), Err(ReadError::Format(FormatError::Binding)));
        // A node sealed under another kind's key has the right hash and fails to open.
        let other = Store::default();
        let index_key = crate::blob::MetaKey::derive(
            &crate::table::epoch_keys_tests::kek(5),
            crate::blob::MetaContext::new(
                crate::table::epoch_keys_tests::vault(),
                crate::blob::MetaKind::Index,
                epoch(2),
            ),
        )
        .expect("derives");
        let sealed = crate::blob::seal_meta_blob(&index_key, &leaf_cbor(&[1])).expect("seals");
        let reference = other.put(sealed);
        let mut tree = reader(&other, TreeRoot::new(reference, 0, 1), &keys).expect("opens");
        assert_eq!(all(&mut tree), Err(ReadError::Format(FormatError::Decrypt)));
    }

    #[test]
    fn a_sealed_node_over_the_size_bound_is_limit_before_it_is_decrypted() {
        use crypthix_crypto::cx_aead::OVERHEAD;

        let keys = ring();
        let store = Store::default();
        let limits = NodeLimits::sized(4096, 200);
        let read = |reference: BlobRef| {
            let source = store.source();
            let mut tree = TreeReader::<Item, _, _>::with_limits(
                TreeRoot::new(reference, 0, 1),
                &keys,
                source,
                limits,
            )
            .expect("opens");
            tree.get(&key_bytes(1))
        };
        // One byte over: Limit, though the bytes are not even a valid seal.
        let over = store.put_raw(1, vec![7; 200 + OVERHEAD + 1]);
        assert_eq!(read(over), Err(ReadError::Format(FormatError::Limit)));
        // Exactly at the bound the size is fine and the seal is what fails.
        let at = store.put_raw(2, vec![7; 200 + OVERHEAD]);
        assert_eq!(read(at), Err(ReadError::Format(FormatError::Decrypt)));
        // The hash is checked first: a wrong hash on an oversize blob is `Binding`.
        let wrong = BlobRef {
            blob_hash: blob_ref(9).blob_hash,
            ..store.put_raw(3, vec![7; 5000])
        };
        assert_eq!(read(wrong), Err(ReadError::Format(FormatError::Binding)));
    }

    #[test]
    fn a_missing_epoch_or_key_and_a_missing_blob_are_not_stand_ins() {
        let keys = ring();
        let store = Store::default();
        let root = build(&store, 1..=3);
        let no_epoch = BlobRef {
            epoch: None,
            ..root.reference
        };
        let mut tree = reader(&store, TreeRoot::new(no_epoch, 0, 3), &keys).expect("opens");
        assert_eq!(all(&mut tree), Err(ReadError::Format(FormatError::Schema)));
        store.fetches.set(0);
        let later = BlobRef {
            epoch: Some(epoch(9)),
            ..root.reference
        };
        let mut tree = reader(&store, TreeRoot::new(later, 0, 3), &keys).expect("opens");
        assert_eq!(
            all(&mut tree),
            Err(ReadError::Format(FormatError::MissingKey))
        );
        assert_eq!(
            store.fetches.get(),
            0,
            "no fetch for an epoch nobody can open"
        );
        let absent = TreeRoot::new(blob_ref(77), 0, 1);
        let mut tree = reader(&store, absent, &keys).expect("opens");
        assert_eq!(all(&mut tree), Err(ReadError::NotFound));
    }

    #[test]
    fn iteration_stops_after_its_first_error() {
        let keys = ring();
        let store = Store::default();
        let left = leaf(&store, &[1, 2]);
        let bad = (key_bytes(10), blob_ref(5), 1);
        let root = root_of(&store, 1, &[left, bad]);
        let mut tree = reader(&store, root, &keys).expect("opens");
        let mut walk = tree.iter();
        assert_eq!(walk.next(), Some(Ok(item(1))));
        assert_eq!(walk.next(), Some(Ok(item(2))));
        assert_eq!(walk.next(), Some(Err(ReadError::NotFound)));
        assert_eq!(walk.next(), None);
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_narrow_deep_tree_matches_the_model() {
        let keys = ring();
        let model: BTreeMap<u32, Item> = (0..300).map(|i| (i * 7, item(i * 7))).collect();
        let mut blobs = Vec::new();
        let mut writer = crate::tree::TreeWriter::with_fanout(
            |_: u8, bytes: &[u8]| {
                let sealed =
                    crate::blob::seal_meta_blob(&crate::tree::test_support::node_key(), bytes)?;
                let reference =
                    BlobRef::to_sealed(*sealed.blob_id(), sealed.sealed(), Some(epoch(2)));
                blobs.push(sealed);
                Ok(reference)
            },
            split(),
            3,
        );
        for entry in model.values() {
            writer.push(*entry).expect("pushes");
        }
        let root = writer.finish().expect("finishes");
        assert!(root.level >= 5);
        let store = Store::default();
        for blob in blobs {
            store.put(blob);
        }
        let mut tree = TreeReader::with_fanout(root, &keys, store.source(), 3).expect("opens");
        let walked: Vec<Item> = tree.iter().collect::<Result<_, _>>().expect("reads");
        assert_eq!(walked, model.values().copied().collect::<Vec<_>>());
        for probe in 0..2200u32 {
            assert_eq!(
                tree.get(&key_bytes(probe)).expect("reads"),
                model.get(&probe).copied()
            );
        }
    }

    /// Builds a tree of `model` with a narrow fan-out and stores its nodes.
    fn narrow(store: &Store, model: &BTreeMap<u32, Item>, fanout: usize) -> TreeRoot<BlobRef> {
        let mut blobs = Vec::new();
        let mut writer = crate::tree::TreeWriter::with_fanout(
            |_: u8, bytes: &[u8]| {
                let sealed =
                    crate::blob::seal_meta_blob(&crate::tree::test_support::node_key(), bytes)?;
                let reference =
                    BlobRef::to_sealed(*sealed.blob_id(), sealed.sealed(), Some(epoch(2)));
                blobs.push(sealed);
                Ok(reference)
            },
            split(),
            fanout,
        );
        for entry in model.values() {
            writer.push(*entry).expect("pushes");
        }
        let root = writer.finish().expect("finishes");
        for blob in blobs {
            store.put(blob);
        }
        root
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn iteration_from_a_key_is_the_model_from_that_key_and_reads_only_what_it_needs() {
        let keys = ring();
        for (count, fanout) in [(0u32, 3usize), (1, 3), (5, 3), (300, 3), (200, 4)] {
            let model: BTreeMap<u32, Item> =
                (0..count).map(|i| (i * 7 + 3, item(i * 7 + 3))).collect();
            let store = Store::default();
            let root = narrow(&store, &model, fanout);
            let mut tree =
                TreeReader::<Item, _, _>::with_fanout(root, &keys, store.source(), fanout)
                    .expect("opens");
            for start in (0..count * 7 + 12).step_by(1) {
                let got: Vec<u32> = tree
                    .iter_from(&key_bytes(start))
                    .map(|entry| entry.expect("reads").key)
                    .collect();
                let want: Vec<u32> = model.range(start..).map(|(key, _)| *key).collect();
                assert_eq!(got, want, "{count} entries from {start}");
            }
        }
        // A start near the end reads one node per level and the nodes after it, not the tree.
        let model: BTreeMap<u32, Item> = (0..400).map(|i| (i, item(i))).collect();
        let store = Store::default();
        let root = narrow(&store, &model, 4);
        let levels = usize::from(root.level) + 1;
        let mut tree = TreeReader::with_fanout(root, &keys, store.source(), 4).expect("opens");
        store.fetches.set(0);
        let first = tree.iter_from(&key_bytes(398)).next();
        assert_eq!(first, Some(Ok(item(398))));
        assert_eq!(store.fetches.get(), levels);
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_seek_moves_an_iterator_and_a_lookup_does_not_disturb_it() {
        let keys = ring();
        let model: BTreeMap<u32, Item> = (0..100).map(|i| (i * 2, item(i * 2))).collect();
        let store = Store::default();
        let root = narrow(&store, &model, 3);
        let mut tree = TreeReader::with_fanout(root, &keys, store.source(), 3).expect("opens");
        let mut walk = tree.iter();
        assert_eq!(walk.next(), Some(Ok(item(0))));
        assert_eq!(walk.next(), Some(Ok(item(2))));
        assert_eq!(walk.lookup(&key_bytes(100)), Ok(Some(item(100))));
        assert_eq!(walk.lookup(&key_bytes(101)), Ok(None));
        assert_eq!(
            walk.next(),
            Some(Ok(item(4))),
            "a lookup leaves the position"
        );
        walk.seek(&key_bytes(151));
        assert_eq!(walk.next(), Some(Ok(item(152))));
        walk.seek(&key_bytes(0));
        assert_eq!(walk.next(), Some(Ok(item(0))), "a seek can go back");
        walk.seek(&key_bytes(1000));
        assert_eq!(walk.next(), None);
    }

    #[test]
    fn a_miss_below_the_first_key_is_proven_by_reading_the_first_child() {
        let keys = ring();
        let store = Store::default();
        let left = leaf(&store, &[1, 2]);
        let right = leaf(&store, &[10, 11]);
        // The root says its first child starts at 5, but that child holds 1 and 2.
        let lying = root_of(&store, 1, &[(key_bytes(5), left.1, 2), right.clone()]);
        let mut tree = reader(&store, lying, &keys).expect("opens");
        assert_eq!(
            tree.get(&key_bytes(0)),
            Err(MERKLE),
            "a miss is not assumed"
        );
        assert_eq!(tree.get(&key_bytes(1)), Err(MERKLE));
        // An honest root: the same lookup reads the first leaf and finds nothing.
        let honest = root_of(&store, 1, &[left.clone(), right]);
        let mut tree = reader(&store, honest, &keys).expect("opens");
        store.fetches.set(0);
        assert_eq!(tree.get(&key_bytes(0)), Ok(None));
        assert_eq!(store.fetches.get(), 2);
    }

    #[test]
    fn a_seek_checks_the_nodes_it_reads_like_a_walk() {
        let keys = ring();
        let store = Store::default();
        let left = leaf(&store, &[1, 2, 3]);
        let right = leaf(&store, &[10, 11]);
        // The right leaf says 3 entries below it, but holds 2.
        let bad = root_of(&store, 1, &[left.clone(), (right.0.clone(), right.1, 3)]);
        let mut tree = reader(&store, bad, &keys).expect("opens");
        assert_eq!(tree.iter_from(&key_bytes(10)).next(), Some(Err(MERKLE)));
        assert_eq!(tree.iter_from(&key_bytes(2)).next(), Some(Ok(item(2))));
        // A start below every key of a tree whose first child starts higher is read from the first.
        let first_high = root_of(&store, 1, std::slice::from_ref(&right));
        let mut tree = reader(&store, first_high, &keys).expect("opens");
        assert_eq!(tree.iter_from(&key_bytes(0)).next(), Some(Ok(item(10))));
        // The leaf the seek lands in is held to the hash too.
        let good = root_of(&store, 1, &[left.clone(), right.clone()]);
        store.tamper(&right.1, |bytes| bytes[40] ^= 1);
        let mut tree = reader(&store, good, &keys).expect("opens");
        assert_eq!(
            tree.iter_from(&key_bytes(10)).next(),
            Some(Err(ReadError::Format(FormatError::Binding)))
        );
    }

    mod model {
        use std::collections::BTreeSet;

        use proptest::collection::btree_set;
        use proptest::prelude::*;

        use super::*;

        proptest! {
            /// A tree of any narrow fan-out reads like the sorted set it was built from:
            /// iteration gives it in order, a lookup finds exactly its members, the root count
            /// is its size, and a lookup never reads more nodes than the tree has levels.
            #[test]
            #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
            fn a_tree_is_a_sorted_map(
                keys in btree_set(0u32..2000, 0..200),
                fanout in prop_oneof![Just(2usize), Just(3), Just(5), Just(16)],
                probes in proptest::collection::vec(0u32..2100, 0..20),
            ) {
                let ring = ring();
                let mut blobs = Vec::new();
                let mut writer = crate::tree::TreeWriter::with_fanout(
                    |_: u8, bytes: &[u8]| {
                        let key = crate::tree::test_support::node_key();
                        let sealed = crate::blob::seal_meta_blob(&key, bytes)?;
                        let reference =
                            BlobRef::to_sealed(*sealed.blob_id(), sealed.sealed(), Some(epoch(2)));
                        blobs.push(sealed);
                        Ok(reference)
                    },
                    split(), fanout,
                );
                for key in &keys {
                    writer.push(item(*key)).expect("pushes");
                }
                let root = writer.finish().expect("finishes");
                prop_assert_eq!(root.count, keys.len() as u64);
                let levels = u64::from(root.level) + 1;
                let store = Store::default();
                for blob in blobs {
                    store.put(blob);
                }
                let mut tree = TreeReader::<Item, _, _>::with_fanout(
                    root,
                    &ring,
                    store.source(),
                    fanout,
                )
                .expect("opens");
                let walked: Vec<u32> = tree
                    .iter()
                    .map(|entry| entry.expect("reads").key)
                    .collect();
                let expected: Vec<u32> = keys.iter().copied().collect();
                prop_assert_eq!(walked, expected);
                let members: BTreeSet<u32> = keys.clone();
                for probe in probes {
                    store.fetches.set(0);
                    let found = tree.get(&key_bytes(probe)).expect("reads");
                    prop_assert_eq!(found, members.contains(&probe).then(|| item(probe)));
                    prop_assert!(store.fetches.get() as u64 <= levels);
                }
            }
        }
    }
}
