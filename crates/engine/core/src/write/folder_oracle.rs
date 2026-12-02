//! What the final check trusts about the changes of folders: nothing of the overlay (FS-88).
//!
//! The edit and the check both read the changes through [`Overlay`](super::overlay), so a fault
//! in it that loses a removal or a move would be the same on both sides and no root would show
//! it. This module keeps the commit's own changes as given, in order, and works the final entry
//! of any key out from them and the verified base with a plain function that shares no code
//! with the overlay: it walks the steps backwards, rewriting the key through every rename, and
//! stops at the step that decides. The check applies it to every key it compares (the stream of
//! changes and each entry of a new leaf, through [`OracleChangeset`]) and, for the places the
//! folder changes touch, to every key of the base there and the key it ends at (`verify`), so a
//! lost removal or a lost move is found even when no change and no entry names the key.

use crate::error::ReadError;
use crate::index::{EntryKind, IndexEntry, IndexPath};
use crate::read::{IndexChangeset, VaultReader};
use crate::tree::change_feed::{ChangeFeed, Stream};
use crypthix_types::format_error::FormatError;

/// One change as the commit was given it, with its paths as bytes.
pub(crate) enum Step {
    /// A file, link or folder put at its path, after the folders above it were made.
    Put(IndexEntry),
    /// A folder made at the path, and the folders above it, if there is no entry yet.
    Dir(Vec<u8>),
    /// The entry at the path removed.
    Remove(Vec<u8>),
    /// The entry at the path and everything below it removed.
    RemoveTree(Vec<u8>),
    /// The entry at the first path and everything below it moved to the second, after the
    /// folders above the second were made.
    Rename(Vec<u8>, Vec<u8>),
}

/// The commit's changes, in order.
#[derive(Default)]
pub(crate) struct Oracle {
    steps: Vec<Step>,
    folder: bool,
}

/// Whether `key` is `prefix` or lies below it (`prefix/…`).
fn at_or_below(prefix: &[u8], key: &[u8]) -> bool {
    key == prefix
        || (key.len() > prefix.len() && key.starts_with(prefix) && key[prefix.len()] == b'/')
}

/// The same entry at another path.
fn at_path(entry: &IndexEntry, path: &[u8]) -> Result<IndexEntry, ReadError> {
    if entry.path().as_bytes() == path {
        return Ok(entry.clone());
    }
    let path = IndexPath::try_new(path).map_err(|_| ReadError::from(FormatError::Path))?;
    Ok(match entry.kind() {
        EntryKind::File(file) => IndexEntry::file(path, *file),
        EntryKind::Symlink(target) => IndexEntry::symlink(path, target.clone()),
        EntryKind::Directory => IndexEntry::directory(path),
    })
}

impl Oracle {
    /// Records one change, as it was given.
    pub(crate) fn record(&mut self, step: Step) {
        self.folder |= matches!(step, Step::RemoveTree(_) | Step::Rename(..));
        self.steps.push(step);
    }

    /// Whether any change moves or removes a folder: the only changes the overlay handles as
    /// ranges, and so the only ones this evaluation is for.
    pub(crate) fn is_folder_change(&self) -> bool {
        self.folder
    }

    /// The entry at `key` after every change, from the verified `base`: the steps walked
    /// backwards, the key rewritten through each rename it came out of.
    ///
    /// # Errors
    ///
    /// The read error of the base, or `Path` for a moved entry whose new path is not valid.
    pub(crate) fn expected(
        &self,
        base: Option<&VaultReader<'_>>,
        key: &[u8],
    ) -> Result<Option<IndexEntry>, ReadError> {
        let mut at = key.to_vec();
        // Some later change made a folder here if nothing else is.
        let mut folder = false;
        let made = |folder: bool| -> Result<Option<IndexEntry>, ReadError> {
            if folder {
                at_path(&IndexEntry::directory(IndexPath::try_new(key)?), key).map(Some)
            } else {
                Ok(None)
            }
        };
        for step in self.steps.iter().rev() {
            match step {
                Step::Put(entry) => {
                    let path = entry.path().as_bytes();
                    if path == at.as_slice() {
                        return at_path(entry, key).map(Some);
                    }
                    folder |= at_or_below(&at, path);
                }
                Step::Dir(path) => folder |= at_or_below(&at, path),
                Step::Remove(path) => {
                    if *path == at {
                        return made(folder);
                    }
                }
                Step::RemoveTree(path) => {
                    if at_or_below(path, &at) {
                        return made(folder);
                    }
                }
                Step::Rename(from, to) => {
                    // The folders above the new path are made before the move.
                    folder |= at_or_below(&at, to) && *to != at;
                    if at_or_below(to, &at) {
                        let mut source = from.clone();
                        source.extend_from_slice(&at[to.len()..]);
                        at = source;
                    } else if at_or_below(from, &at) {
                        return made(folder);
                    }
                }
            }
        }
        let found = match base {
            Some(base) => base.entry(&at)?,
            None => None,
        };
        match found {
            Some(entry) => at_path(&entry, key).map(Some),
            None => made(folder),
        }
    }

    /// Where the base entry at `key` ends up: its key after every rename, or `None` if a
    /// removal takes it. A put over the key replaces the entry, not the key.
    fn forward(&self, key: &[u8]) -> Option<Vec<u8>> {
        let mut at = key.to_vec();
        for step in &self.steps {
            match step {
                Step::Remove(path) if *path == at => return None,
                Step::RemoveTree(path) if at_or_below(path, &at) => return None,
                Step::Rename(from, to) if at_or_below(from, &at) => {
                    let mut moved = to.clone();
                    moved.extend_from_slice(&at[from.len()..]);
                    at = moved;
                }
                _ => {}
            }
        }
        Some(at)
    }

    /// The paths a removal or move starts from: where entries of the base may be taken away.
    fn regions(&self) -> Vec<&[u8]> {
        let mut regions: Vec<&[u8]> = self
            .steps
            .iter()
            .filter_map(|step| match step {
                Step::Remove(path) | Step::RemoveTree(path) | Step::Rename(path, _) => {
                    Some(path.as_slice())
                }
                _ => None,
            })
            .collect();
        regions.sort_unstable();
        regions.dedup();
        regions
    }

    /// Checks the new index against this evaluation for every key of the base in the places the
    /// folder changes start from, and for the key each ends at: the entry the new tree holds
    /// there must be the one [`expected`](Self::expected) gives (`Binding` otherwise), so a
    /// removal or a move that the new tree lost is found with no help from the overlay.
    ///
    /// # Errors
    ///
    /// `Binding` for the first key that differs, else the read error of either tree.
    pub(crate) fn verify(
        &self,
        base: Option<&VaultReader<'_>>,
        new: &VaultReader<'_>,
    ) -> Result<(), ReadError> {
        if !self.folder {
            return Ok(());
        }
        let Some(base) = base else {
            return Ok(());
        };
        let compare = |key: &[u8]| -> Result<(), ReadError> {
            if new.entry(key)? == self.expected(Some(base), key)? {
                Ok(())
            } else {
                Err(FormatError::Binding.into())
            }
        };
        // Every entry the commit put, at the path it put it: the places a removal or move
        // starts from do not cover them.
        for step in &self.steps {
            match step {
                Step::Put(entry) => compare(entry.path().as_bytes())?,
                Step::Dir(path) => compare(path)?,
                _ => {}
            }
        }
        let mut done: Option<Vec<u8>> = None;
        for region in self.regions() {
            // Regions inside one already walked add nothing.
            if done.as_deref().is_some_and(|top| at_or_below(top, region)) {
                continue;
            }
            done = Some(region.to_vec());
            let mut start = region.to_vec();
            loop {
                let batch = base.entries_from(&start, 64)?;
                let Some(last) = batch.last() else {
                    break;
                };
                let next = {
                    let mut next = last.path().as_bytes().to_vec();
                    next.push(0);
                    next
                };
                for entry in &batch {
                    let key = entry.path().as_bytes();
                    if !at_or_below(region, key) {
                        // Past the region: the keys are in order.
                        return Ok(());
                    }
                    compare(key)?;
                    if let Some(end) = self.forward(key)
                        && end != key
                    {
                        compare(&end)?;
                    }
                }
                start = next;
            }
        }
        Ok(())
    }
}

/// The overlay's feed of changes, checked against the oracle on every key it names or is asked
/// about.
pub(crate) struct OracleChangeset<'a> {
    pub(crate) inner: &'a dyn IndexChangeset,
    pub(crate) oracle: &'a Oracle,
}

impl IndexChangeset for OracleChangeset<'_> {
    fn feed<'x, 'r>(
        &'x self,
        base: Option<&'x VaultReader<'r>>,
    ) -> Box<dyn ChangeFeed<IndexEntry> + 'x>
    where
        'r: 'x,
    {
        let inner = self.inner.feed(base);
        if !self.oracle.is_folder_change() {
            return inner;
        }
        Box::new(CheckedFeed {
            inner,
            oracle: self.oracle,
            base,
        })
    }
}

struct CheckedFeed<'a, 'r> {
    inner: Box<dyn ChangeFeed<IndexEntry> + 'a>,
    oracle: &'a Oracle,
    base: Option<&'a VaultReader<'r>>,
}

impl ChangeFeed<IndexEntry> for CheckedFeed<'_, '_> {
    fn stream(&self) -> Stream<'_, IndexEntry> {
        Box::new(self.inner.stream().map(|item| {
            let (key, change) = item?;
            if self.oracle.expected(self.base, &key)? == change {
                Ok((key, change))
            } else {
                Err(FormatError::Binding.into())
            }
        }))
    }

    fn change_at(&self, key: &[u8]) -> Result<Option<Option<IndexEntry>>, ReadError> {
        let answer = self.inner.change_at(key)?;
        let shown = match &answer {
            Some(change) => change.clone(),
            None => match self.base {
                Some(base) => base.entry(key)?,
                None => None,
            },
        };
        if shown == self.oracle.expected(self.base, key)? {
            Ok(answer)
        } else {
            Err(FormatError::Binding.into())
        }
    }

    fn put_below(&self, prefix: &[u8]) -> Result<bool, ReadError> {
        self.inner.put_below(prefix)
    }

    fn exact(&self) -> bool {
        self.inner.exact()
    }
}
