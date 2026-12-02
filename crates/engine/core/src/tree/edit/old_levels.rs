//! Walking the levels of the old tree for an edit: the node that holds a key, and the nodes
//! before and after it at the same level.

use std::collections::{HashMap, VecDeque};
use std::rc::Rc;

use crate::error::ReadError;
use crate::tree::node::{Body, Child, Node};
use crate::tree::{NodeSource, TreeEntry, TreeReader, TreeRef, TreeRoot};

/// Most bytes of decoded nodes kept between two reads of the same node, counted as the bytes of
/// each node's CBOR (a node is at most 2 MiB, FS-95): 512 KiB holds the paths and neighbours of
/// a small edit many times over (a node is 3 to 15 KB), and it bounds the memory of a large one,
/// since a node dropped from the cache is read again, from the cache of verified nodes or the
/// store. A decoded node takes about seven times its CBOR in memory (an entry is a path, a kind
/// and a list of unknown keys, each its own allocation): the 2 MiB this cache had held about
/// 15 MiB in the rename of a folder of 500,000 entries, and 512 KiB took 19 MiB off its peak at
/// no cost in time. A node larger than the bound is read and not kept. This cache holds decoded
/// nodes of one edit; the cache of verified nodes (`NodeCache`) serves reads and the lookups of
/// a commit, and does not replace it.
pub(super) const CACHE_BYTES: usize = 512 << 10;

/// A node's record and the node itself.
type Parent<E, R> = (Rec<R>, Rc<Node<E, R>>);

type Cache<E, R> = HashMap<(u8, Vec<u8>), Rc<Node<E, R>>>;

/// A node of the old tree as its verified parent shows it: what is needed to read and check it.
#[derive(Clone)]
pub(super) struct Rec<R> {
    pub(super) first_key: Vec<u8>,
    pub(super) reference: R,
    pub(super) count: u64,
    /// The first key of the node after it at its level, or `None` for the last node.
    pub(super) hi: Option<Vec<u8>>,
}

/// The old tree, read node by node through the reader's own checks.
pub(super) struct OldLevels<'r, 'k, E, R, S> {
    reader: &'r mut TreeReader<'k, E, R, S>,
    root: TreeRoot<R>,
    cache: Cache<E, R>,
    order: VecDeque<(u8, Vec<u8>)>,
    /// The bytes of the nodes in the cache.
    pub(super) cached_bytes: usize,
    /// The most bytes the cache holds.
    cache_limit: usize,
    root_rec: Option<Rec<R>>,
    /// Nodes read from the source (a node read again after leaving the cache counts again).
    #[cfg(test)]
    pub(super) reads: usize,
}

impl<'r, 'k, E: TreeEntry, R: TreeRef, S: NodeSource<R>> OldLevels<'r, 'k, E, R, S> {
    pub(super) fn new(reader: &'r mut TreeReader<'k, E, R, S>, root: TreeRoot<R>) -> Self {
        Self::with_cache_limit(reader, root, CACHE_BYTES)
    }

    /// [`new`](Self::new) with the cache's bound given, in bytes of node CBOR.
    pub(super) fn with_cache_limit(
        reader: &'r mut TreeReader<'k, E, R, S>,
        root: TreeRoot<R>,
        cache_limit: usize,
    ) -> Self {
        Self {
            reader,
            root,
            cache: HashMap::new(),
            order: VecDeque::new(),
            cached_bytes: 0,
            cache_limit,
            root_rec: None,
            #[cfg(test)]
            reads: 0,
        }
    }

    /// The cache as counted: its entries, the entries in its eviction order, and the bytes its
    /// nodes really hold (for tests: they must agree with `cached_bytes`).
    #[cfg(test)]
    pub(super) fn accounts(&self) -> (usize, usize, usize) {
        let held = self.cache.values().map(|node| node.plain_len).sum();
        (self.cache.len(), self.order.len(), held)
    }

    pub(super) const fn root_level(&self) -> u8 {
        self.root.level
    }

    /// Reads (or takes from the cache) the node `rec` names at `level`.
    pub(super) fn node(&mut self, level: u8, rec: &Rec<R>) -> Result<Rc<Node<E, R>>, ReadError> {
        // One node lives at the root's level, whatever first key it is asked for with.
        let key = (
            level,
            if level == self.root.level {
                Vec::new()
            } else {
                rec.first_key.clone()
            },
        );
        if let Some(node) = self.cache.get(&key) {
            return Ok(Rc::clone(node));
        }
        // The root's own first key is not known before it is read: it is read unchecked against
        // it, and every other node is checked against what its parent says.
        let first = (level != self.root.level || !rec.first_key.is_empty())
            .then_some(rec.first_key.as_slice());
        let node = Rc::new(self.reader.load(
            &rec.reference,
            level,
            first,
            rec.hi.as_deref(),
            rec.count,
        )?);
        #[cfg(test)]
        {
            self.reads += 1;
        }
        if node.plain_len > self.cache_limit {
            return Ok(node);
        }
        while self.cached_bytes + node.plain_len > self.cache_limit
            && let Some(oldest) = self.order.pop_front()
        {
            if let Some(gone) = self.cache.remove(&oldest) {
                self.cached_bytes -= gone.plain_len;
            }
        }
        self.order.push_back(key.clone());
        self.cached_bytes += node.plain_len;
        if let Some(replaced) = self.cache.insert(key, Rc::clone(&node)) {
            self.cached_bytes -= replaced.plain_len;
        }
        Ok(node)
    }

    /// The root as a node record. Its first key is read from the root node.
    fn root_rec(&mut self) -> Result<Rec<R>, ReadError> {
        if let Some(rec) = &self.root_rec {
            return Ok(rec.clone());
        }
        let mut rec = Rec {
            first_key: Vec::new(),
            reference: self.root.reference.clone(),
            count: self.root.count,
            hi: None,
        };
        let node = self.node(self.root.level, &rec)?;
        rec.first_key = node
            .first_key()
            .map_or_else(Vec::new, std::borrow::Cow::into_owned);
        self.root_rec = Some(rec.clone());
        Ok(rec)
    }

    /// The node at `level` that holds `key`: the last whose first key is at most `key`, or the
    /// first node if `key` is below every first key. Reads the nodes of the path.
    pub(super) fn descend(&mut self, level: u8, key: &[u8]) -> Result<Rec<R>, ReadError> {
        let mut rec = self.root_rec()?;
        let mut at = self.root.level;
        while at > level {
            let node = self.node(at, &rec)?;
            let Body::Inner(children) = &node.body else {
                return Err(crypthix_types::format_error::FormatError::Merkle.into());
            };
            let after = children.partition_point(|child| child.first_key.as_slice() <= key);
            let index = after.saturating_sub(1);
            rec = child_rec(children, index, rec.hi.as_deref());
            at -= 1;
        }
        Ok(rec)
    }

    /// The node after `rec` at `level`, or `None` for the last.
    pub(super) fn next(&mut self, level: u8, rec: &Rec<R>) -> Result<Option<Rec<R>>, ReadError> {
        if level >= self.root.level {
            return Ok(None);
        }
        let (parent, node) = self.parent_of(level, rec)?;
        let Body::Inner(children) = &node.body else {
            return Err(crypthix_types::format_error::FormatError::Merkle.into());
        };
        let index = position(children, rec);
        if index + 1 < children.len() {
            return Ok(Some(child_rec(children, index + 1, parent.hi.as_deref())));
        }
        let Some(uncle) = self.next(level + 1, &parent)? else {
            return Ok(None);
        };
        let node = self.node(level + 1, &uncle)?;
        let Body::Inner(children) = &node.body else {
            return Err(crypthix_types::format_error::FormatError::Merkle.into());
        };
        Ok(Some(child_rec(children, 0, uncle.hi.as_deref())))
    }

    /// The node before `rec` at `level`, or `None` for the first.
    pub(super) fn prev(&mut self, level: u8, rec: &Rec<R>) -> Result<Option<Rec<R>>, ReadError> {
        if level >= self.root.level {
            return Ok(None);
        }
        let (parent, node) = self.parent_of(level, rec)?;
        let Body::Inner(children) = &node.body else {
            return Err(crypthix_types::format_error::FormatError::Merkle.into());
        };
        let index = position(children, rec);
        if index > 0 {
            return Ok(Some(child_rec(children, index - 1, Some(&rec.first_key))));
        }
        let Some(uncle) = self.prev(level + 1, &parent)? else {
            return Ok(None);
        };
        let node = self.node(level + 1, &uncle)?;
        let Body::Inner(children) = &node.body else {
            return Err(crypthix_types::format_error::FormatError::Merkle.into());
        };
        Ok(Some(child_rec(
            children,
            children.len() - 1,
            Some(&rec.first_key),
        )))
    }

    /// The node at `level + 1` that lists `rec`, and the node itself (shared, not copied).
    fn parent_of(&mut self, level: u8, rec: &Rec<R>) -> Result<Parent<E, R>, ReadError> {
        let parent = self.descend(level + 1, &rec.first_key)?;
        let node = self.node(level + 1, &parent)?;
        Ok((parent, node))
    }
}

fn position<R>(children: &[Child<R>], rec: &Rec<R>) -> usize {
    children.partition_point(|child| child.first_key.as_slice() < rec.first_key.as_slice())
}

/// The record of child `index`, whose `hi` is the next child's first key or the parent's own.
pub(super) fn child_rec<R: Clone>(
    children: &[Child<R>],
    index: usize,
    parent_hi: Option<&[u8]>,
) -> Rec<R> {
    let child = &children[index];
    Rec {
        first_key: child.first_key.clone(),
        reference: child.reference.clone(),
        count: child.count,
        hi: children
            .get(index + 1)
            .map(|next| next.first_key.clone())
            .or_else(|| parent_hi.map(<[u8]>::to_vec)),
    }
}
