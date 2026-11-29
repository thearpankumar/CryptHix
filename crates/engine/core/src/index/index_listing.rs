//! Listing and walking the index in order, lazily.

use crate::error::ReadError;
use crate::index::{IndexEntry, IndexPath};
use crate::table::BlobRef;
use crate::tree::{NodeSource, TreeIter};

/// One direct child of a directory.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ListedChild {
    /// An entry of the index, a path exactly one component below the directory.
    Entry(IndexEntry),
    /// A directory with entries below it and no entry of its own. Format 0 does not say that a
    /// parent must exist, and the builders of this crate do not check it, so a reader does not
    /// refuse such an index, and it does not hide what lies below it either.
    Implied(IndexPath),
}

impl ListedChild {
    /// The path of the child.
    #[must_use]
    pub const fn path(&self) -> &IndexPath {
        match self {
            ListedChild::Entry(entry) => entry.path(),
            ListedChild::Implied(path) => path,
        }
    }
}

/// The direct children of a directory, in the order the tree holds them. See
/// [`TreeReader::children`](crate::tree::TreeReader::children).
pub struct Children<'reader, 'keys, S> {
    pub(crate) iter: TreeIter<'reader, 'keys, IndexEntry, BlobRef, S>,
    pub(crate) prefix: Vec<u8>,
    /// The path of the last entry returned, if no later one extends it: a child that equals it
    /// has an entry, which saves a lookup.
    pub(crate) last: Option<Vec<u8>>,
    pub(crate) done: bool,
}

impl<S: NodeSource<BlobRef>> Iterator for Children<'_, '_, S> {
    type Item = Result<ListedChild, ReadError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let item = self.step();
        if !matches!(item, Some(Ok(_))) {
            self.done = true;
        }
        item
    }
}

impl<S: NodeSource<BlobRef>> Children<'_, '_, S> {
    fn step(&mut self) -> Option<Result<ListedChild, ReadError>> {
        loop {
            let entry = match self.iter.next()? {
                Ok(entry) => entry,
                Err(error) => return Some(Err(error)),
            };
            // The first entry past the prefix is the end of the run below the directory.
            let rest = entry
                .path()
                .as_bytes()
                .strip_prefix(self.prefix.as_slice())?;
            let Some(at) = rest.iter().position(|byte| *byte == b'/') else {
                // Names that extend the last one (`a/b`, then `a/b-x`) leave it standing.
                let path = entry.path().as_bytes();
                if !self
                    .last
                    .as_ref()
                    .is_some_and(|last| path.starts_with(last))
                {
                    self.last = Some(path.to_vec());
                }
                return Some(Ok(ListedChild::Entry(entry)));
            };
            // An entry below a child. The child's own entry sorts before everything below it,
            // so it came by just now if it exists; otherwise ask the tree.
            let child = entry.path().as_bytes()[..self.prefix.len() + at].to_vec();
            let own = if self.last.as_deref() == Some(child.as_slice()) {
                Some(())
            } else {
                match self.iter.lookup(&child) {
                    Ok(own) => own.map(|_| ()),
                    Err(error) => return Some(Err(error)),
                }
            };
            // Everything below `child/` is below the key `child0` ('0' follows '/'): jump past
            // it, but not past names like `child-x`, which sort before `child/`.
            let mut after = child.clone();
            after.push(b'0');
            self.iter.seek(&after);
            if own.is_none() {
                return Some(
                    IndexPath::try_new(&child)
                        .map(ListedChild::Implied)
                        .map_err(Into::into),
                );
            }
        }
    }
}

/// Everything below a directory, in path order. See
/// [`TreeReader::walk`](crate::tree::TreeReader::walk).
pub struct Walk<'reader, 'keys, S> {
    pub(crate) iter: TreeIter<'reader, 'keys, IndexEntry, BlobRef, S>,
    pub(crate) prefix: Vec<u8>,
    pub(crate) done: bool,
}

impl<S: NodeSource<BlobRef>> Iterator for Walk<'_, '_, S> {
    type Item = Result<IndexEntry, ReadError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let item = match self.iter.next()? {
            Ok(entry) if entry.path().as_bytes().starts_with(&self.prefix) => Ok(entry),
            // The first entry past the prefix ends the walk.
            Ok(_) => {
                self.done = true;
                return None;
            }
            Err(error) => {
                self.done = true;
                Err(error)
            }
        };
        Some(item)
    }
}
