//! Changes to apply to an index.

use std::collections::BTreeMap;
use std::fmt;

use crate::index::{IndexEntry, IndexPath};

/// Entries to add, replace or remove, by path. A later change to a path replaces an earlier one.
/// Removing a directory removes only its own entry, never what lies below it: the caller lists
/// each path. Its `Debug` shows the number of changes only.
#[derive(Clone, Default)]
pub struct IndexChanges {
    pub(crate) changes: BTreeMap<Vec<u8>, Option<IndexEntry>>,
}

impl IndexChanges {
    /// No changes.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `entry`, or replaces the entry of its path.
    pub fn put(&mut self, entry: IndexEntry) {
        self.changes
            .insert(entry.path().as_bytes().to_vec(), Some(entry));
    }

    /// Removes the entry of `path`; a path that is not in the index is ignored.
    pub fn remove(&mut self, path: &IndexPath) {
        self.changes.insert(path.as_bytes().to_vec(), None);
    }

    /// The number of paths changed.
    #[must_use]
    pub fn len(&self) -> usize {
        self.changes.len()
    }

    /// Whether nothing changes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }
}

impl fmt::Debug for IndexChanges {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IndexChanges")
            .field("len", &self.changes.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index::test_support::{dir, file, path};

    #[test]
    fn the_last_change_to_a_path_wins_and_debug_hides_the_paths() {
        let mut changes = IndexChanges::new();
        assert!(changes.is_empty());
        changes.put(file("SECRET/a", 1));
        changes.put(file("SECRET/a", 2));
        changes.put(dir("SECRET"));
        changes.remove(&path("SECRET/b"));
        assert_eq!(changes.len(), 3);
        assert_eq!(
            changes.changes[&b"SECRET/a".to_vec()],
            Some(file("SECRET/a", 2))
        );
        assert_eq!(changes.changes[&b"SECRET/b".to_vec()], None);
        changes.put(file("SECRET/b", 3));
        assert_eq!(
            changes.changes[&b"SECRET/b".to_vec()],
            Some(file("SECRET/b", 3))
        );
        let text = format!("{changes:?}{changes:#?}");
        assert!(!text.contains("SECRET") && text.contains('3'), "{text}");
    }
}
