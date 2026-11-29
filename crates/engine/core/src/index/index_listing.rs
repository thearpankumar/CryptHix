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
    /// parent must exist, so a reader does not refuse such an index, and it does not hide what
    /// lies below it either. A writer of this crate always writes the entry.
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
                return Some(Ok(ListedChild::Entry(entry)));
            };
            // An entry below a child. Whether the child has an entry of its own was decided
            // when it came by (it sorts before everything below it), so ask the tree.
            let child = entry.path().as_bytes()[..self.prefix.len() + at].to_vec();
            let own = match self.iter.lookup(&child) {
                Ok(own) => own,
                Err(error) => return Some(Err(error)),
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
            Ok(_) => return self.finish(),
            Err(error) => Err(error),
        };
        if item.is_err() {
            self.done = true;
        }
        Some(item)
    }
}

impl<S> Walk<'_, '_, S> {
    /// Ends the walk at the first entry past the prefix.
    fn finish(&mut self) -> Option<Result<IndexEntry, ReadError>> {
        self.done = true;
        None
    }
}
