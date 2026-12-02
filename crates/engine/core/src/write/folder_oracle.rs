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

use std::cell::RefCell;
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

/// Batches of one tree's entries, so lookups in key order cost one read for each 64 keys instead
/// of a descent from the root for each key: the check looks up every key of a folder of any size,
/// in the order the keys come. A batch is what `entries_from` returned for its start, and answers
/// every key from its start to its last entry (and past it when it was not full, which means
/// the tree has nothing more). A few batches are kept, since two or three sequences of keys
/// (the stream, the leaves, the walk of the base) are read side by side.
#[derive(Default)]
pub(crate) struct Cursor {
    batches: RefCell<Vec<Batch>>,
}

struct Batch {
    start: Vec<u8>,
    entries: Vec<IndexEntry>,
    /// Fewer entries than asked for: nothing follows the last one.
    to_the_end: bool,
}

/// How many entries a batch holds, and how many batches a cursor keeps.
const BATCH: usize = 64;
const BATCHES: usize = 4;

/// What `verify` does with one key of the new tree and a cursor over it.
type Compare<'a> = dyn Fn(&Cursor, &[u8]) -> Result<(), ReadError> + 'a;

/// What a batch says about a key.
enum Answer {
    /// The batch holds the entry.
    Found(IndexEntry),
    /// The batch covers the key and the tree has no entry there.
    Absent,
    /// The batch does not reach the key.
    Unknown,
}

impl Batch {
    fn answer(&self, key: &[u8]) -> Answer {
        if key < self.start.as_slice() {
            return Answer::Unknown;
        }
        let covered = self
            .entries
            .last()
            .is_some_and(|last| key <= last.path().as_bytes())
            || self.to_the_end;
        if !covered {
            return Answer::Unknown;
        }
        match self
            .entries
            .binary_search_by(|entry| entry.path().as_bytes().cmp(key))
        {
            Ok(at) => Answer::Found(self.entries[at].clone()),
            Err(_) => Answer::Absent,
        }
    }
}

impl Cursor {
    /// The entry of `tree` at `key`, from a batch it already holds or a new one read from `key`.
    pub(crate) fn entry(
        &self,
        tree: &VaultReader<'_>,
        key: &[u8],
    ) -> Result<Option<IndexEntry>, ReadError> {
        let mut batches = self.batches.borrow_mut();
        for batch in batches.iter() {
            match batch.answer(key) {
                Answer::Found(entry) => return Ok(Some(entry)),
                Answer::Absent => return Ok(None),
                Answer::Unknown => {}
            }
        }
        let entries = tree.entries_from(key, BATCH)?;
        let batch = Batch {
            start: key.to_vec(),
            to_the_end: entries.len() < BATCH,
            entries,
        };
        let found = match batch.answer(key) {
            Answer::Found(entry) => Some(entry),
            Answer::Absent | Answer::Unknown => None,
        };
        if batches.len() == BATCHES {
            batches.remove(0);
        }
        batches.push(batch);
        Ok(found)
    }
}

/// The commit's changes, in order, with the indexes that let a key find the few steps that can
/// decide it (so the cost of a key follows the folder changes and the entries below it, never
/// every change of the commit).
#[derive(Default)]
pub(crate) struct Oracle {
    pub(super) steps: Vec<Step>,
    /// The steps that remove a folder or move, by position: what can rewrite or drop any key
    /// below a path (a removal of one path decides only its own key, found through `at`).
    folders: Vec<usize>,
    /// The positions of the steps at each path: puts and folders made there, removals of it.
    at: BTreeMap<Vec<u8>, Vec<usize>>,
    /// The base as the check reads it, in batches (see [`Cursor`]).
    base: Cursor,
}

// How many steps and positions the evaluations of this thread looked at, for the tests that show
// the cost of a key follows the changes that can decide it.
#[cfg(test)]
thread_local! {
    pub(super) static VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Counts one step or position looked at.
fn visit() {
    #[cfg(test)]
    VISITS.with(|visits| visits.set(visits.get() + 1));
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
            Step::Dir(path) | Step::Remove(path) => {
                self.at.entry(path.clone()).or_default().push(position);
            }
            Step::RemoveTree(_) | Step::Rename(..) => self.folders.push(position),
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
                visit();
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
        // `folders[..pending]` are the removals of folders and moves not looked at yet, latest
        // last.
        let mut pending = self.folders.len();
        loop {
            let decider = self.decider(&at, bound);
            let floor = decider.map_or(0, |position| position + 1);
            // The removals of folders and moves after the decider, latest first.
            let mut moved = false;
            while pending > 0 {
                let position = self.folders[pending - 1];
                visit();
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
            // An entry put at the key decides it whatever was made after it.
            if let Some(Step::Put(entry)) = decider.map(|position| &self.steps[position]) {
                return at_path(entry, key).map(Some);
            }
            // Folders made, and entries put below, between the decider and the later change.
            folder |= self.made_between(&at, decider.map_or(0, |position| position + 1), bound);
            if decider.is_some() {
                return made(folder);
            }
            break;
        }
        let found = match base {
            Some(base) => self.base.entry(base, &at)?,
            None => None,
        };
        match found {
            Some(entry) => at_path(&entry, key).map(Some),
            None => made(folder),
        }
    }
    /// Where the base entry at `key` ends up: its key after every rename, or `None` if a
    /// removal takes it. A put over the key replaces the entry, not the key. The steps are taken
    /// in order, but only those that can matter: the removals of folders and moves, and the
    /// removals of exactly the key it is at.
    pub(super) fn forward(&self, key: &[u8]) -> Option<Vec<u8>> {
        let mut at = key.to_vec();
        // Steps before `done` have been taken.
        let mut done = 0usize;
        let mut next = 0usize;
        loop {
            while next < self.folders.len() && self.folders[next] < done {
                next += 1;
            }
            let folder = self.folders.get(next).copied();
            let removal = self.at.get(&at).and_then(|positions| {
                positions[positions.partition_point(|&position| position < done)..]
                    .iter()
                    .copied()
                    .find(|&position| matches!(self.steps[position], Step::Remove(_)))
            });
            visit();
            match (removal, folder) {
                (Some(removal), later) if later.is_none_or(|folder| removal < folder) => {
                    return None;
                }
                (_, Some(folder)) => {
                    match &self.steps[folder] {
                        Step::RemoveTree(path) if at_or_below(path, &at) => return None,
                        Step::Rename(from, to) if at_or_below(from, &at) => {
                            let mut moved = to.clone();
                            moved.extend_from_slice(&at[from.len()..]);
                            at = moved;
                        }
                        _ => {}
                    }
                    done = folder + 1;
                }
                (_, None) => return Some(at),
            }
        }
    }

    /// The paths a removal or move starts from: where entries of the base may be taken away, and
    /// whether the entries below the path are part of it (a removal of a folder or a move, not a
    /// removal of one path, which cannot reach what lies below it and is refused when there is
    /// something there).
    fn regions(&self) -> Vec<(&[u8], bool)> {
        let mut regions: Vec<(&[u8], bool)> = self
            .steps
            .iter()
            .filter_map(|step| match step {
                Step::Remove(path) => Some((path.as_slice(), false)),
                Step::RemoveTree(path) | Step::Rename(path, _) => Some((path.as_slice(), true)),
                _ => None,
            })
            .collect();
        regions.sort_unstable();
        // One entry for each path; below counts if any change of the path takes it in.
        regions.dedup_by(|later, kept| {
            let same = later.0 == kept.0;
            if same {
                kept.1 |= later.1;
            }
            same
        });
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
        // One cursor over the new tree for the keys of the base and one for where they end up:
        // each sequence of keys is in order.
        let cursors = (Cursor::default(), Cursor::default());
        let here = &cursors.0;
        let compare = |cursor: &Cursor, key: &[u8]| -> Result<(), ReadError> {
            if cursor.entry(new, key)? == self.expected(base, key)? {
                Ok(())
            } else {
                Err(FormatError::Binding.into())
            }
        };
        // Every entry the commit put or made, at the path it put it, and the folders above it
        // and above each move's target (which have no step of their own), in key order: the
        // commit's puts come in any order, and a lookup out of order is a read for each key.
        let mut keys: BTreeSet<&[u8]> = BTreeSet::new();
        for step in &self.steps {
            let (path, itself) = match step {
                Step::Put(entry) => (entry.path().as_bytes(), true),
                Step::Dir(path) => (path.as_slice(), true),
                Step::Rename(_, to) => (to.as_slice(), false),
                Step::Remove(_) | Step::RemoveTree(_) => continue,
            };
            if itself {
                keys.insert(path);
            }
            for (at, byte) in path.iter().enumerate() {
                if *byte == b'/' {
                    keys.insert(&path[..at]);
                }
            }
        }
        for key in keys {
            compare(here, key)?;
        }
        let Some(base) = base else {
            return Ok(());
        };
        let mut done: Vec<&[u8]> = Vec::new();
        for (region, below) in self.regions() {
            // Regions inside one already walked add nothing.
            if done.iter().any(|top| at_or_below(top, region)) {
                continue;
            }
            if below {
                done.push(region);
            }
            // The path itself, then (for a folder) everything below it (`region/` up to
            // `region0`): names that sort between them, such as `region-x`, belong to neither.
            let mut keys: Vec<Vec<u8>> = vec![region.to_vec()];
            if !below {
                for key in keys.drain(..) {
                    self.compare_region_key(&key, &cursors, &compare)?;
                }
                continue;
            }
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
                    self.compare_region_key(&key, &cursors, &compare)?;
                }
                start = next;
            }
            for key in keys.drain(..) {
                self.compare_region_key(&key, &cursors, &compare)?;
            }
        }
        Ok(())
    }

    /// One key of the base in a place a change starts from: it, and where it ends up.
    fn compare_region_key(
        &self,
        key: &[u8],
        cursors: &(Cursor, Cursor),
        compare: &Compare<'_>,
    ) -> Result<(), ReadError> {
        compare(&cursors.0, key)?;
        if let Some(end) = self.forward(key)
            && end != key
        {
            compare(&cursors.1, &end)?;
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
                Some(base) => self.oracle.base.entry(base, key)?,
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
