//! The node being filled at one level of a tree under construction.

use crate::tree::NodeLimits;
use crate::tree::split_rule::{Gap, fits};

/// The pending items of one node and the bytes they take.
pub(crate) struct OpenNode<T> {
    items: Vec<T>,
    bytes: usize,
    /// Whether the last item added was a natural cut. The node is closed when the next item
    /// arrives and not before, so a node that ends the level is never closed early.
    closed: bool,
    /// Where the level is in its run of items since the last candidate.
    gap: Gap,
}

impl<T> OpenNode<T> {
    pub(crate) const fn new() -> Self {
        Self {
            items: Vec::new(),
            bytes: 0,
            closed: false,
            gap: Gap::new(),
        }
    }

    pub(crate) const fn len(&self) -> usize {
        self.items.len()
    }

    /// Whether the next item of `len` bytes starts this node's successor: the node ended in a
    /// natural cut, or the item would pass a bound (a forced cut).
    pub(crate) const fn cut_before(&self, len: usize, limits: NodeLimits) -> bool {
        !self.items.is_empty() && (self.closed || !fits(limits, self.items.len(), self.bytes, len))
    }

    /// Whether an item of `len` bytes fits this node; an empty node that it does not fit is a
    /// writer's `Limit`.
    pub(crate) const fn fits(&self, len: usize, limits: NodeLimits) -> bool {
        fits(limits, self.items.len(), self.bytes, len)
    }

    /// Adds an item of `len` bytes whose keyed word is `word`.
    pub(crate) fn add(&mut self, item: T, len: usize, word: u64, limits: NodeLimits) {
        self.items.push(item);
        self.bytes += len;
        self.closed = self.gap.is_cut(limits, word);
    }

    /// Takes the items and starts an empty node.
    pub(crate) fn take(&mut self) -> Vec<T> {
        self.bytes = 0;
        self.closed = false;
        std::mem::take(&mut self.items)
    }

    pub(crate) fn items(&self) -> &[T] {
        &self.items
    }
}
