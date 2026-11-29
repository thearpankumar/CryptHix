//! The rule that cuts a level of a tree into nodes (format spec 10.5, FS-95), as pure functions
//! so the writer, the tests and part 7d's edit use one definition.
//!
//! A level is a sorted list of items (entries, or children one level down). It is cut left to
//! right:
//!
//! - A node takes the next item unless it would then pass [`NodeLimits::fanout`] items or
//!   [`NodeLimits::max_bytes`] bytes (counted exactly with the array head): a *forced* cut
//!   before the item. It is certain, and never depends on a key.
//! - An item is a *candidate* when its keyed word is below 2^64 / 2^`target_shift`. A candidate is
//!   the last item of its node, a *natural* cut, when at least [`NodeLimits::min_items`] items
//!   have passed since the previous candidate (the start of the level counts as one).

use crate::tree::NodeLimits;
use crate::tree::node::node_len;

/// Whether an item of `len` bytes still fits a node of `count` items and `bytes` bytes of items.
pub(crate) const fn fits(limits: NodeLimits, count: usize, bytes: usize, len: usize) -> bool {
    count < limits.fanout && node_len(count + 1, bytes + len) <= limits.max_bytes
}

/// Whether `word` makes its item a candidate for a natural cut.
pub(crate) const fn is_candidate(limits: NodeLimits, word: u64) -> bool {
    limits.target_shift == 0 || word >> (64 - limits.target_shift) == 0
}

/// The part of the rule that remembers something: how many items have passed since the last
/// candidate. It belongs to the level and not to a node, and a cut does not reset it, so a
/// natural cut is a function of the items around it and never of where the nodes happened to
/// start.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Gap {
    since: usize,
}

impl Gap {
    /// The start of a level, which counts as a candidate.
    pub(crate) const fn new() -> Self {
        Self { since: 0 }
    }

    /// The next item has the keyed `word`. Whether it is a natural cut: a candidate with at least
    /// [`NodeLimits::min_items`] items since the last one, itself counted.
    pub(crate) const fn is_cut(&mut self, limits: NodeLimits, word: u64) -> bool {
        self.since = self.since.saturating_add(1);
        if !is_candidate(limits, word) {
            return false;
        }
        let cut = self.since >= limits.min_items;
        self.since = 0;
        cut
    }
}
