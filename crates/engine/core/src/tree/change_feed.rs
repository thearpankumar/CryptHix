//! The changes an edit, a rebuild and the final check are given: a restartable stream in key
//! order, never a list the size of the folder a commit changes (F-053).
//!
//! A feed answers two questions. `stream` gives the changes in ascending key order each time it
//! is called, the same entries every time, so an edit that gives up and a rebuild that follows
//! read the same changes; each item is a read of the verified base, so it can fail. `change_at`
//! gives the change under one key (a lookup, for the checks that look at a key and not at the
//! stream). `exact` says that the stream holds only changes that change something, which the
//! edit then does not filter again.

use std::collections::BTreeMap;

use crate::error::ReadError;

/// An ascending stream of changes: `Some(entry)` adds or replaces the entry under the key,
/// `None` removes it.
pub(crate) type Stream<'a, E> =
    Box<dyn Iterator<Item = Result<(Vec<u8>, Option<E>), ReadError>> + 'a>;

/// What a tree is changed by (see the module documentation).
pub(crate) trait ChangeFeed<E> {
    /// The changes in ascending key order; every call starts again from the first.
    fn stream(&self) -> Stream<'_, E>;

    /// The change under `key`: `Some(Some(entry))` puts it, `Some(None)` removes it, `None`
    /// leaves the key as it is in the base.
    ///
    /// # Errors
    ///
    /// The read error of the base tree.
    #[expect(
        clippy::option_option,
        reason = "put, remove or untouched: three answers"
    )]
    fn change_at(&self, key: &[u8]) -> Result<Option<Option<E>>, ReadError>;

    /// Whether some change puts an entry whose key starts with `prefix` (a directory's path and
    /// a slash): what a writer rule asks to know, without reading the stream.
    ///
    /// # Errors
    ///
    /// The read error of the base tree.
    fn put_below(&self, prefix: &[u8]) -> Result<bool, ReadError>;

    /// Whether every change of the stream differs from the base, so an edit need not look each
    /// one up in the tree to drop what changes nothing.
    fn exact(&self) -> bool;
}

/// A feed over a map of changes, held in memory: the changes of the key table, the location
/// tree and the pack table, and every list a test builds.
pub(crate) struct MapFeed<'a, E>(pub(crate) &'a BTreeMap<Vec<u8>, Option<E>>);

impl<E: Clone> ChangeFeed<E> for MapFeed<'_, E> {
    fn stream(&self) -> Stream<'_, E> {
        Box::new(
            self.0
                .iter()
                .map(|(key, change)| Ok((key.clone(), change.clone()))),
        )
    }

    fn change_at(&self, key: &[u8]) -> Result<Option<Option<E>>, ReadError> {
        Ok(self.0.get(key).cloned())
    }

    fn put_below(&self, prefix: &[u8]) -> Result<bool, ReadError> {
        Ok(self
            .0
            .range::<[u8], _>((
                std::ops::Bound::Included(prefix),
                std::ops::Bound::Unbounded,
            ))
            .take_while(|(key, _)| key.starts_with(prefix))
            .any(|(_, change)| change.is_some()))
    }

    fn exact(&self) -> bool {
        false
    }
}

/// A stream as the edits take it: the items without their `Result`, ending at the first error or
/// at an entry listed under another key than its own, which is kept in `failure` for the caller
/// to return once the edit is done (a stream that ends early only makes the edit write less).
pub(crate) struct Checked<'a, E> {
    inner: Stream<'a, E>,
    failure: &'a std::cell::Cell<Option<crate::tree::RebuildError>>,
    done: bool,
}

impl<'a, E> Checked<'a, E> {
    pub(crate) fn new(
        inner: Stream<'a, E>,
        failure: &'a std::cell::Cell<Option<crate::tree::RebuildError>>,
    ) -> Self {
        Self {
            inner,
            failure,
            done: false,
        }
    }
}

impl<E: crate::tree::TreeEntry> Iterator for Checked<'_, E> {
    type Item = (Vec<u8>, Option<E>);

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        match self.inner.next()? {
            Ok((key, change)) => {
                if change
                    .as_ref()
                    .is_some_and(|entry| entry.key().as_ref() != key.as_slice())
                {
                    self.done = true;
                    self.failure.set(Some(crate::tree::RebuildError::Write(
                        crate::error::WriteError::Format(
                            crypthix_types::format_error::FormatError::Schema,
                        ),
                    )));
                    return None;
                }
                Some((key, change))
            }
            Err(error) => {
                self.done = true;
                self.failure
                    .set(Some(crate::tree::RebuildError::Read(error)));
                None
            }
        }
    }
}
