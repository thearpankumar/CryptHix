//! Walking the levels of the old tree for an edit: the node that holds a key, and the nodes
//! before and after it at the same level.

use std::collections::{HashMap, VecDeque};
use std::rc::Rc;

use crate::error::ReadError;
use crate::tree::node::{Body, Child, Node};
use crate::tree::{NodeSource, TreeEntry, TreeReader, TreeRef, TreeRoot};

/// Most nodes kept between two reads of the same node. An edit reads the nodes of its paths and
/// a few neighbours, so this is far above what a small edit needs, and it bounds the memory of a
/// large one: a node dropped from the cache is read again.
const CACHE_NODES: usize = 96;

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
    root_rec: Option<Rec<R>>,
    /// Nodes read from the source (a node read again after leaving the cache counts again).
    pub(super) reads: usize,
}

impl<'r, 'k, E: TreeEntry, R: TreeRef, S: NodeSource<R>> OldLevels<'r, 'k, E, R, S> {
    pub(super) fn new(reader: &'r mut TreeReader<'k, E, R, S>, root: TreeRoot<R>) -> Self {
        Self {
            reader,
            root,
            cache: HashMap::new(),
            order: VecDeque::new(),
            root_rec: None,
            reads: 0,
        }
    }

    pub(super) const fn root_level(&self) -> u8 {
        self.root.level
    }

    /// Reads (or takes from the cache) the node `rec` names at `level`.
    pub(super) fn node(&mut self, level: u8, rec: &Rec<R>) -> Result<Rc<Node<E, R>>, ReadError> {
        let key = (level, rec.first_key.clone());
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
        self.reads += 1;
        if self.cache.len() >= CACHE_NODES
            && let Some(oldest) = self.order.pop_front()
        {
            self.cache.remove(&oldest);
        }
        self.order.push_back(key.clone());
        self.cache.insert(key, Rc::clone(&node));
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
        // The root is cached under the empty key it was read with: find it under its own too.
        let level = self.root.level;
        if let Some(root) = self.cache.get(&(level, Vec::new())).cloned() {
            self.cache.insert((level, rec.first_key.clone()), root);
        }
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
        let (parent, children) = self.parent_of(level, rec)?;
        let index = position(&children, rec);
        if index + 1 < children.len() {
            return Ok(Some(child_rec(&children, index + 1, parent.hi.as_deref())));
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
        let (parent, children) = self.parent_of(level, rec)?;
        let index = position(&children, rec);
        if index > 0 {
            return Ok(Some(child_rec(&children, index - 1, Some(&rec.first_key))));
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

    /// The node at `level + 1` that lists `rec`, and its children.
    fn parent_of(&mut self, level: u8, rec: &Rec<R>) -> Result<(Rec<R>, Vec<Child<R>>), ReadError> {
        let parent = self.descend(level + 1, &rec.first_key)?;
        let node = self.node(level + 1, &parent)?;
        let Body::Inner(children) = &node.body else {
            return Err(crypthix_types::format_error::FormatError::Merkle.into());
        };
        Ok((parent, children.clone()))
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
