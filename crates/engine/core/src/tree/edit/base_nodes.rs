//! Asking the base tree whether it holds a node, for the final check of a commit.

use crate::error::ReadError;
use crate::tree::edit::old_levels::OldLevels;
use crate::tree::new_walk::BaseSays;
use crate::tree::node::Child;
use crate::tree::{NodeSource, TreeEntry, TreeReader, TreeRef};

/// The verified base tree, read along the paths a question needs (every node on the way is read
/// through the reader's own checks against its parent).
pub(crate) struct BaseNodes<'r, 'k, E, R, S>(OldLevels<'r, 'k, E, R, S>);

impl<'r, 'k, E: TreeEntry, R: TreeRef + PartialEq, S: NodeSource<R>> BaseNodes<'r, 'k, E, R, S> {
    pub(crate) fn new(reader: &'r mut TreeReader<'k, E, R, S>) -> Self {
        let root = reader.root().clone();
        Self(OldLevels::new(reader, root))
    }

    /// Whether the base tree holds `child` at `level` exactly (reference, first key and count),
    /// and if so the first key of the node after it.
    pub(crate) fn says(&mut self, level: u8, child: &Child<R>) -> Result<BaseSays, ReadError> {
        if level > self.0.root_level() {
            return Ok(None);
        }
        let rec = self.0.descend(level, &child.first_key)?;
        Ok((rec.first_key == child.first_key
            && rec.reference == child.reference
            && rec.count == child.count)
            .then_some(rec.hi))
    }
}
