//! What the final check trusts about the changes of folders: nothing of the overlay (FS-88).
//!
//! The edit and the check both read the changes through [`Overlay`](super::overlay), so a fault
//! in it that loses a removal or a move would be the same on both sides and no root would show
//! it. This module keeps the commit's own changes as given, in order, and works the final entry
//! of any key out from them and the verified base with a plain function that shares no code
//! with the overlay: it walks the steps backwards, rewriting the key through every rename, and
//! stops at the step that decides (an index of the steps by path and the list of those that remove
//! or move make a key look at the few steps that can decide it, not at every change of the
//! commit). The check applies it to every key it compares (the stream of changes and each entry
//! of a new leaf, through [`OracleChangeset`]) and (`verify`) to every path the commit put or
//! made, the folders above them and above each move's target, and, for each place a removal or
//! a move starts from, the path, every key of the base below it and the key each ends at, so a
//! lost removal, a lost move, a lost put or a lost folder is found even when no change and no
//! entry names the key.

use std::collections::{BTreeMap, BTreeSet};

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

/// The commit's changes, in order, with the indexes that let a key find the few steps that can
/// decide it (so the cost of a key follows the folder changes and the entries below it, never
/// every change of the commit).
#[derive(Default)]
pub(crate) struct Oracle {
    pub(super) steps: Vec<Step>,
    /// The steps that remove or move, by position: what a key can be rewritten or dropped by.
    movers: Vec<usize>,
    /// The positions of the steps at each path: puts and folders made there, removals of it.
    at: BTreeMap<Vec<u8>, Vec<usize>>,
}

/// Whether `key` is `prefix` or lies below it (`prefix/…`).
fn at_or_below(prefix: &[u8], key: &[u8]) -> bool {
    key == prefix
        || (key.len() > prefix.len() && key.starts_with(prefix) && key[prefix.len()] == b'/')
}

/// The first key after everything below `prefix` (`prefix/…`): `/` is followed by `0`.
fn after_below(prefix: &[u8]) -> Vec<u8> {
    let mut end = prefix.to_vec();
    end.push(b'0');
    end
}

/// The first key below `prefix`.
fn below_first(prefix: &[u8]) -> Vec<u8> {
    let mut start = prefix.to_vec();
    start.push(b'/');
    start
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
        let position = self.steps.len();
        match &step {
            Step::Put(entry) => self
                .at
                .entry(entry.path().as_bytes().to_vec())
                .or_default()
                .push(position),
            Step::Dir(path) => self.at.entry(path.clone()).or_default().push(position),
            Step::Remove(path) => {
                self.at.entry(path.clone()).or_default().push(position);
                self.movers.push(position);
            }
            Step::RemoveTree(_) | Step::Rename(..) => self.movers.push(position),
        }
        self.steps.push(step);
    }

    /// The latest put or removal at exactly `at` before step `bound`: what decides the key.
    fn decider(&self, at: &[u8], bound: usize) -> Option<usize> {
        let positions = self.at.get(at)?;
        positions[..positions.partition_point(|&position| position < bound)]
            .iter()
            .rev()
            .copied()
            .find(|&position| matches!(self.steps[position], Step::Put(_) | Step::Remove(_)))
    }

    /// Whether a later change makes a folder at `at`: a folder made there, or an entry put
    /// below it, by a step from position `from` up to `bound`.
    fn made_between(&self, at: &[u8], from: usize, bound: usize) -> bool {
        let inside = |positions: &Vec<usize>, below: bool| {
            positions.iter().any(|&position| {
                position >= from
                    && position < bound
                    && match self.steps[position] {
                        Step::Put(_) => below,
                        Step::Dir(_) => true,
                        _ => false,
                    }
            })
        };
        if self
            .at
            .get(at)
            .is_some_and(|positions| inside(positions, false))
        {
            return true;
        }
        self.at
            .range(below_first(at)..after_below(at))
            .any(|(_, positions)| inside(positions, true))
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
        let mut bound = self.steps.len();
        // `movers[..pending]` are the removals and moves not looked at yet, latest last.
        let mut pending = self.movers.len();
        loop {
            let decider = self.decider(&at, bound);
            let floor = decider.map_or(0, |position| position + 1);
            // The removals and moves after the decider, latest first.
            let mut moved = false;
            while pending > 0 {
                let position = self.movers[pending - 1];
                if position < floor {
                    break;
                }
                pending -= 1;
                match &self.steps[position] {
                    Step::RemoveTree(path) if at_or_below(path, &at) => {
                        folder |= self.made_between(&at, position + 1, bound);
                        return made(folder);
                    }
                    Step::Rename(from, to) => {
                        // The folders above the new path are made before the move.
                        folder |= at_or_below(&at, to) && *to != at;
                        if at_or_below(to, &at) {
                            folder |= self.made_between(&at, position + 1, bound);
                            let mut source = from.clone();
                            source.extend_from_slice(&at[to.len()..]);
                            at = source;
                            bound = position;
                            moved = true;
                            break;
                        } else if at_or_below(from, &at) {
                            folder |= self.made_between(&at, position + 1, bound);
                            return made(folder);
                        }
                    }
                    _ => {}
                }
            }
            if moved {
                continue;
            }
            // Folders made, and entries put below, between the decider and the later change.
            folder |= self.made_between(&at, decider.map_or(0, |position| position + 1), bound);
            match decider.map(|position| &self.steps[position]) {
                Some(Step::Put(entry)) => return at_path(entry, key).map(Some),
                Some(_) => return made(folder),
                None => break,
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
        for &position in &self.movers {
            match &self.steps[position] {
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
            .movers
            .iter()
            .filter_map(|&position| match &self.steps[position] {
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

    /// Checks the new index against this evaluation: every path the commit put or made, every
    /// folder above it or above a move's target, and, for each place a removal or move starts
    /// from, the path itself, every key of the base below it and the key each ends at. The
    /// entry the new tree holds there must be the one [`expected`](Self::expected) gives
    /// (`Binding` otherwise), so a removal, a move, a put or a folder that the new tree lost is
    /// found with no help from the overlay.
    ///
    /// # Errors
    ///
    /// `Binding` for the first key that differs, else the read error of either tree.
    pub(crate) fn verify(
        &self,
        base: Option<&VaultReader<'_>>,
        new: &VaultReader<'_>,
    ) -> Result<(), ReadError> {
        let compare = |key: &[u8]| -> Result<(), ReadError> {
            if new.entry(key)? == self.expected(base, key)? {
                Ok(())
            } else {
                Err(FormatError::Binding.into())
            }
        };
        // Every entry the commit put or made, at the path it put it, and the folders above it
        // and above each move's target (which have no step of their own).
        let mut seen: BTreeSet<&[u8]> = BTreeSet::new();
        for step in &self.steps {
            let path = match step {
                Step::Put(entry) => entry.path().as_bytes(),
                Step::Dir(path) | Step::Rename(_, path) => path.as_slice(),
                Step::Remove(_) | Step::RemoveTree(_) => continue,
            };
            if !matches!(step, Step::Rename(..)) && seen.insert(path) {
                compare(path)?;
            }
            for (at, byte) in path.iter().enumerate() {
                if *byte == b'/' && seen.insert(&path[..at]) {
                    compare(&path[..at])?;
                }
            }
        }
        let Some(base) = base else {
            return Ok(());
        };
        let mut done: Vec<&[u8]> = Vec::new();
        for region in self.regions() {
            // Regions inside one already walked add nothing.
            if done.iter().any(|top| at_or_below(top, region)) {
                continue;
            }
            done.push(region);
            // The path itself, then everything below it (`region/` up to `region0`): names
            // that sort between them, such as `region-x`, belong to neither.
            let mut keys: Vec<Vec<u8>> = vec![region.to_vec()];
            let end = after_below(region);
            let mut start = below_first(region);
            'walk: loop {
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
                    if entry.path().as_bytes() >= end.as_slice() {
                        break 'walk;
                    }
                    keys.push(entry.path().as_bytes().to_vec());
                }
                // The keys of this batch are checked before the next is read, so memory is one
                // batch and not the folder.
                for key in keys.drain(..) {
                    self.compare_region_key(&key, &compare)?;
                }
                start = next;
            }
            for key in keys.drain(..) {
                self.compare_region_key(&key, &compare)?;
            }
        }
        Ok(())
    }

    /// One key of the base in a place a change starts from: it, and where it ends up.
    fn compare_region_key(
        &self,
        key: &[u8],
        compare: &dyn Fn(&[u8]) -> Result<(), ReadError>,
    ) -> Result<(), ReadError> {
        compare(key)?;
        if let Some(end) = self.forward(key)
            && end != key
        {
            compare(&end)?;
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
