//! The index as the changes of a commit so far leave it, in memory that does not grow with the
//! entries a removal or a rename of a folder covers.
//!
//! The overlay is the base index seen through a short list of *segments* and a map of *explicit*
//! entries. A segment says that every base entry whose path is `src` or lies below it shows at
//! the path `dest` (and below it), except what its *holes* take out; the first segment is the
//! identity (`dest` and `src` empty: the whole base). A removal of a folder adds a hole to the
//! segments it touches, a removal of one path a hole for that path, and a rename carves the
//! moved region out of the segments it lies in (a hole there) into a new segment at the new
//! path, moves the segments that lie inside it, and moves the explicit entries below it. So a
//! change of a folder costs a few segments and holes whatever the folder holds, and a rename of
//! a renamed folder, there and back, a change inside a moved or removed folder before or after
//! it, and a folder removed and made again all compose by the same few rules. Explicit entries
//! (what a commit puts: at most the changes it was given and the folders it makes) win over
//! segments, and of two segments the later wins, so a moved entry replaces what lay where it
//! lands, as a put does.
//!
//! The entries of the result are never held: they are read from the base through a cursor that
//! takes 64 at a time, merged by key, and the changes between the base and the result are the
//! merge-join of that stream with the base's own, over the *dirty* key ranges only (the explicit
//! paths, the holes and the places segments lie), so a commit that touches one folder reads that
//! folder and no more.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::iter::Peekable;

use crypthix_types::format_error::FormatError;

use crate::error::{ReadError, WriteError};
use crate::index::window::{BATCH, Window};
use crate::index::{EntryKind, IndexEntry, IndexPath};
use crate::read::IndexChangeset;
use crate::read::VaultReader;
use crate::tree::change_feed::{ChangeFeed, Stream};

/// A change of the index: the path and the entry it gets, or `None` for a removal.
pub(crate) type Change = (Vec<u8>, Option<IndexEntry>);

/// The entries of the result in a key range, in key order.
pub(crate) type Entries<'a> = Box<dyn Iterator<Item = Result<IndexEntry, ReadError>> + 'a>;

/// The base index the overlay is seen over: none for a first commit.
type Base<'a, 'r> = Option<&'a VaultReader<'r>>;

/// Whether `key` is `prefix` or lies below it (`prefix/…`); every key is below the empty prefix.
fn region_contains(prefix: &[u8], key: &[u8]) -> bool {
    prefix.is_empty()
        || key == prefix
        || (key.len() > prefix.len() && key.starts_with(prefix) && key[prefix.len()] == b'/')
}

/// The first key above everything below `prefix` (`prefix/…` sorts before `prefix0`).
fn after_region(prefix: &[u8]) -> Vec<u8> {
    let mut end = prefix.to_vec();
    end.push(b'0');
    end
}

/// The first key below `prefix`.
fn below_start(prefix: &[u8]) -> Vec<u8> {
    let mut start = prefix.to_vec();
    start.push(b'/');
    start
}

/// The smallest key above `key`.
fn just_after(key: &[u8]) -> Vec<u8> {
    let mut next = key.to_vec();
    next.push(0);
    next
}

// How many holes the lookups and insertions of this thread looked at, for the test that shows the
// cost of a key follows the depth of its path and the log of the holes, not their number.
#[cfg(test)]
thread_local! {
    pub(super) static HOLE_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Counts `count` holes looked at.
fn hole_visits(count: usize) {
    #[cfg(test)]
    HOLE_VISITS.with(|visits| visits.set(visits.get() + count.max(1)));
    #[cfg(not(test))]
    let _ = count;
}

/// A part of a segment's region the segment does not show.
#[derive(Clone, Debug)]
enum Hole {
    /// One path.
    Key(Vec<u8>),
    /// A path and everything below it.
    Tree(Vec<u8>),
}

impl Hole {
    /// The path the hole starts at.
    fn start(&self) -> &[u8] {
        match self {
            Hole::Key(path) | Hole::Tree(path) => path,
        }
    }

    /// The same hole with its path replaced by `path`.
    fn at(&self, path: Vec<u8>) -> Self {
        match self {
            Hole::Key(_) => Hole::Key(path),
            Hole::Tree(_) => Hole::Tree(path),
        }
    }
}

/// The holes of a segment, in two sorted sets so that whether a path is out costs a probe for
/// each of its folders and a log of the holes, not a scan of them (a removal of all but 20 of
/// 50,000 files one by one held 50,000 holes and asked this for each path).
#[derive(Clone, Debug, Default)]
struct Holes {
    /// Paths that are out, each alone.
    keys: BTreeSet<Vec<u8>>,
    /// Paths that are out with everything below them.
    trees: BTreeSet<Vec<u8>>,
}

impl FromIterator<Hole> for Holes {
    fn from_iter<I: IntoIterator<Item = Hole>>(holes: I) -> Self {
        let mut all = Self::default();
        for hole in holes {
            all.insert(hole);
        }
        all
    }
}

impl Holes {
    #[cfg(test)]
    fn len(&self) -> usize {
        self.keys.len() + self.trees.len()
    }

    fn iter(&self) -> impl Iterator<Item = Hole> + '_ {
        let keys = self.keys.iter().map(|path| Hole::Key(path.clone()));
        keys.chain(self.trees.iter().map(|path| Hole::Tree(path.clone())))
    }

    fn insert(&mut self, hole: Hole) {
        match hole {
            Hole::Key(path) => self.keys.insert(path),
            Hole::Tree(path) => self.trees.insert(path),
        };
    }

    /// The outermost tree hole whose region holds `path` (the path itself included).
    fn tree_over(&self, path: &[u8]) -> Option<&[u8]> {
        if self.trees.is_empty() {
            return None;
        }
        let folders = path
            .iter()
            .enumerate()
            .filter(|(_, byte)| **byte == b'/')
            .map(|(at, _)| &path[..at]);
        for prefix in std::iter::once(&path[..0]).chain(folders).chain([path]) {
            hole_visits(1);
            if let Some(found) = self.trees.get(prefix) {
                return Some(found);
            }
        }
        None
    }

    fn covers(&self, key: &[u8]) -> bool {
        hole_visits(1);
        self.keys.contains(key) || self.tree_over(key).is_some()
    }

    /// Drops the holes that start at `path` or below it.
    fn drop_region(&mut self, path: &[u8]) {
        use std::ops::Bound::{Excluded, Included};
        for set in [&mut self.keys, &mut self.trees] {
            if path.is_empty() {
                set.clear();
                continue;
            }
            let (alone_end, below_lo, below_hi) =
                (just_after(path), below_start(path), after_region(path));
            let doomed: Vec<Vec<u8>> = set
                .range::<[u8], _>((Included(path), Excluded(alone_end.as_slice())))
                .chain(set.range::<[u8], _>((
                    Included(below_lo.as_slice()),
                    Excluded(below_hi.as_slice()),
                )))
                .cloned()
                .collect();
            for key in doomed {
                set.remove(&key);
            }
        }
    }
}

/// The base entries at and below `src` show at `dest` and below it, but for the holes (paths in
/// the `dest` space).
#[derive(Clone, Debug)]
struct Segment {
    dest: Vec<u8>,
    src: Vec<u8>,
    holes: Holes,
}

impl Segment {
    const fn identity() -> Self {
        Self {
            dest: Vec::new(),
            src: Vec::new(),
            holes: Holes {
                keys: BTreeSet::new(),
                trees: BTreeSet::new(),
            },
        }
    }

    fn is_root(&self) -> bool {
        self.dest.is_empty()
    }

    fn excluded(&self, key: &[u8]) -> bool {
        self.holes.covers(key)
    }

    /// Whether `path` lies in a tree hole: nothing at or below it shows.
    fn excluded_tree_of(&self, path: &[u8]) -> bool {
        self.holes.tree_over(path).is_some()
    }

    /// Whether the segment shows an entry at `key` if the base has one at its source.
    fn shows(&self, key: &[u8]) -> bool {
        region_contains(&self.dest, key) && !self.excluded(key)
    }

    /// The base path that shows at `dest_key`, which lies in the segment's region.
    fn src_of(&self, dest_key: &[u8]) -> Vec<u8> {
        if self.is_root() {
            return dest_key.to_vec();
        }
        let mut path = self.src.clone();
        path.extend_from_slice(&dest_key[self.dest.len()..]);
        path
    }

    /// The path at which the base path `src_key` shows.
    fn dest_of(&self, src_key: &[u8]) -> Vec<u8> {
        if self.is_root() {
            return src_key.to_vec();
        }
        let mut path = self.dest.clone();
        path.extend_from_slice(&src_key[self.src.len()..]);
        path
    }

    /// Where a walk that stands at the dest path `key` goes on when `key` lies below a tree
    /// hole: the first path above that hole.
    fn hole_end(&self, key: &[u8]) -> Option<Vec<u8>> {
        // The tree hole that is outermost is the one the walk leaves; one that is the key itself
        // is where it stands.
        let over = self.holes.tree_over(key).filter(|path| *path != key)?;
        Some(after_region(over))
    }

    /// Takes a hole in, dropping what it makes redundant; no change if it is already covered.
    fn add_hole(&mut self, hole: Hole) {
        if self.holes.covers(hole.start()) && !matches!(hole, Hole::Tree(_)) {
            return;
        }
        if matches!(hole, Hole::Tree(_)) && self.holes.tree_over(hole.start()).is_some() {
            return;
        }
        if let Hole::Tree(path) = &hole {
            self.holes.drop_region(path);
        }
        self.holes.insert(hole);
    }

    /// The segment with every path at or below `from` (its region and its holes) at `to`
    /// instead.
    fn moved_to(&self, from: &[u8], to: &[u8]) -> Self {
        let rebase = |path: &[u8]| {
            let mut moved = to.to_vec();
            moved.extend_from_slice(&path[from.len()..]);
            moved
        };
        Self {
            dest: rebase(&self.dest),
            src: self.src.clone(),
            holes: self
                .holes
                .iter()
                .map(|hole| hole.at(rebase(hole.start())))
                .collect(),
        }
    }

    /// What this segment shows at and below its dest path `from`, as a segment of its own at
    /// `to`: its source is the base path that shows at `from`, its holes those below `from`.
    fn carved(&self, from: &[u8], to: &[u8]) -> Self {
        let rebase = |path: &[u8]| {
            let mut moved = to.to_vec();
            moved.extend_from_slice(&path[from.len()..]);
            moved
        };
        Self {
            dest: to.to_vec(),
            src: self.src_of(from),
            holes: self
                .holes
                .iter()
                .filter(|hole| region_contains(from, hole.start()))
                .map(|hole| hole.at(rebase(hole.start())))
                .collect(),
        }
    }

    /// Whether the segment shows an entry in `[lo, hi)`, by looking at the base entries it
    /// would show there through `window` and no further than the first.
    fn shows_any(
        &self,
        base: Base<'_, '_>,
        lo: &[u8],
        hi: &[u8],
        window: &mut Window,
    ) -> Result<bool, ReadError> {
        let Some(base) = base else {
            return Ok(false);
        };
        if !self.is_root()
            && self.dest.as_slice() >= lo
            && self.dest.as_slice() < hi
            && !self.excluded(&self.dest)
            && base.entry(&self.src)?.is_some()
        {
            return Ok(true);
        }
        let (start, end) = if self.is_root() {
            (lo.to_vec(), hi.to_vec())
        } else {
            (
                below_start(&self.dest).max(lo.to_vec()),
                after_region(&self.dest).min(hi.to_vec()),
            )
        };
        if start >= end {
            return Ok(false);
        }
        let (mut from, until) = (self.src_of(&start), self.src_of(&end));
        loop {
            let found =
                window.first_from(&from, &mut |start, max| base.entries_from(start, max))?;
            let Some(entry) = found else {
                return Ok(false);
            };
            let key = entry.path().as_bytes();
            if key >= until.as_slice() {
                return Ok(false);
            }
            let dest = self.dest_of(key);
            if !self.excluded(&dest) {
                return Ok(true);
            }
            from = match self.hole_end(&dest) {
                Some(end) => self.src_of(&end),
                None => just_after(key),
            };
        }
    }

    /// The segment shows nothing: a hole takes out its whole region.
    fn is_empty(&self) -> bool {
        self.holes.tree_over(&self.dest).is_some()
    }
}

/// The entry `entry` moved to the path `path`, as a rename writes it.
pub(crate) fn relocated(entry: &IndexEntry, path: &[u8]) -> Result<IndexEntry, WriteError> {
    if entry.path().as_bytes() == path {
        return Ok(entry.clone());
    }
    let path = IndexPath::try_new(path)?;
    Ok(match entry.kind() {
        EntryKind::File(file) => IndexEntry::file(path, *file),
        EntryKind::Symlink(target) => IndexEntry::symlink(path, target.clone()),
        EntryKind::Directory => IndexEntry::directory(path),
    })
}

/// [`relocated`], as the error of a read: a path that cannot be written was refused when the
/// change was made, and the check that reads the result again finds it as `Path`.
fn shown(entry: &IndexEntry, path: &[u8]) -> Result<IndexEntry, ReadError> {
    relocated(entry, path).map_err(|_| ReadError::from(FormatError::Path))
}

/// Test seam: which kind of change an overlay loses, so a test can show that the final check does
/// not trust it (FS-88).
#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Lose {
    /// Removals of folders.
    Removals,
    /// Moves.
    Moves,
    /// Entries put.
    Puts,
    /// Removals of one path.
    SingleRemovals,
    /// The folders made above a path.
    Parents,
}

/// What the overlay of this thread loses: nothing, or one kind of change, all of them or only
/// the one at a given path (the source of a move).
#[cfg(test)]
#[derive(Clone, Copy, Default)]
pub(crate) struct Broken {
    pub(crate) lose: Option<Lose>,
    pub(crate) only: Option<&'static str>,
}

#[cfg(test)]
impl Broken {
    /// Loses every change of `kind`.
    pub(crate) const fn of(kind: Lose) -> Self {
        Self {
            lose: Some(kind),
            only: None,
        }
    }

    /// Loses only the change of `kind` at `path`.
    pub(crate) const fn at(kind: Lose, path: &'static str) -> Self {
        Self {
            lose: Some(kind),
            only: Some(path),
        }
    }

    /// Whether the change of `kind` at `path` is lost.
    fn loses(kind: Lose, path: &[u8]) -> bool {
        BREAK.with(|broken| {
            let broken = broken.get();
            broken.lose == Some(kind) && broken.only.is_none_or(|only| only.as_bytes() == path)
        })
    }
}

#[cfg(test)]
thread_local! {
    pub(crate) static BREAK: std::cell::Cell<Broken> = const { std::cell::Cell::new(Broken { lose: None, only: None }) };
}

// How many entries of the base the cursors and segment streams of this thread hold, and the most
// they held together: what the memory of a merge follows (counted by tests).
#[cfg(test)]
thread_local! {
    pub(crate) static HELD_ENTRIES: std::cell::Cell<(usize, usize)> =
        const { std::cell::Cell::new((0, 0)) };
}

/// Adds (`up`) or takes off entries held, and raises the peak.
fn held_entries(count: usize, up: bool) {
    #[cfg(test)]
    HELD_ENTRIES.with(|held| {
        let (now, peak) = held.get();
        let now = if up { now + count } else { now - count };
        held.set((now, peak.max(now)));
    });
    #[cfg(not(test))]
    let _ = (count, up);
}

/// The base entries in a range of keys, read 64 at a time.
struct Cursor<'a, 'r> {
    base: Base<'a, 'r>,
    next: Vec<u8>,
    hi: Option<Vec<u8>>,
    buf: VecDeque<IndexEntry>,
    done: bool,
}

impl<'a, 'r> Cursor<'a, 'r> {
    fn new(base: Base<'a, 'r>, lo: Vec<u8>, hi: Option<Vec<u8>>) -> Self {
        let done = base.is_none() || hi.as_ref().is_some_and(|hi| *hi <= lo);
        Self {
            base,
            next: lo,
            hi,
            buf: VecDeque::new(),
            done,
        }
    }

    fn peek(&mut self) -> Result<Option<&IndexEntry>, ReadError> {
        if self.buf.is_empty() && !self.done {
            let Some(base) = self.base else {
                self.done = true;
                return Ok(None);
            };
            let mut batch = base.entries_from(&self.next, BATCH)?;
            self.done = batch.len() < BATCH;
            if let Some(hi) = &self.hi {
                let keep = batch.partition_point(|entry| entry.path().as_bytes() < hi.as_slice());
                if keep < batch.len() {
                    batch.truncate(keep);
                    self.done = true;
                }
            }
            if let Some(last) = batch.last() {
                self.next = just_after(last.path().as_bytes());
            }
            held_entries(batch.len(), true);
            self.buf = batch.into();
        }
        Ok(self.buf.front())
    }

    fn pop(&mut self) {
        if self.buf.pop_front().is_some() {
            held_entries(1, false);
        }
    }

    /// Goes on at the first key at or above `key`.
    fn seek(&mut self, key: &[u8]) {
        // Forward only: the caller seeks past the entry it stands at, and what was read ahead
        // is dropped, so the next batch starts at `key`.
        held_entries(self.buf.len(), false);
        self.buf.clear();
        self.next = key.to_vec();
        self.done = self.base.is_none() || self.hi.as_ref().is_some_and(|hi| *hi <= self.next);
    }
}

impl Drop for SegmentStream<'_, '_> {
    fn drop(&mut self) {
        if self.head.is_some() {
            held_entries(1, false);
        }
    }
}

impl Drop for Cursor<'_, '_> {
    fn drop(&mut self) {
        held_entries(self.buf.len(), false);
    }
}

/// The entries one segment shows in a key range, in key order.
struct SegmentStream<'a, 'r> {
    segment: &'a Segment,
    base: Base<'a, 'r>,
    /// The segment's own path, while it has not been looked at.
    point: Option<Vec<u8>>,
    cursor: Option<Cursor<'a, 'r>>,
    head: Option<(Vec<u8>, IndexEntry)>,
    /// A key at or below every key the stream will show, known before anything is read.
    lower: Vec<u8>,
    failed: bool,
}

impl<'a, 'r> SegmentStream<'a, 'r> {
    /// The segment's entries in `[lo, hi)`, or `None` if its region does not meet it.
    fn new(segment: &'a Segment, base: Base<'a, 'r>, lo: &[u8], hi: Option<&[u8]>) -> Option<Self> {
        let below = |key: &[u8]| hi.is_none_or(|hi| key < hi);
        if segment.is_root() {
            return Some(Self {
                segment,
                base,
                point: None,
                cursor: Some(Cursor::new(base, lo.to_vec(), hi.map(<[u8]>::to_vec))),
                head: None,
                lower: lo.to_vec(),
                failed: false,
            });
        }
        let point =
            (segment.dest.as_slice() >= lo && below(&segment.dest)).then(|| segment.dest.clone());
        let start = below_start(&segment.dest).max(lo.to_vec());
        let end = after_region(&segment.dest);
        let end = match hi {
            Some(hi) if hi < end.as_slice() => hi.to_vec(),
            _ => end,
        };
        let cursor = (start < end)
            .then(|| Cursor::new(base, segment.src_of(&start), Some(segment.src_of(&end))));
        let lower = match (&point, cursor.is_some()) {
            (Some(point), true) => point.clone().min(start),
            (Some(point), false) => point.clone(),
            (None, _) => start,
        };
        (point.is_some() || cursor.is_some()).then_some(Self {
            segment,
            base,
            point,
            cursor,
            head: None,
            lower,
            failed: false,
        })
    }

    fn head(&mut self) -> Result<Option<&(Vec<u8>, IndexEntry)>, ReadError> {
        if self.head.is_none()
            && !self.failed
            && let Err(error) = self.fill()
        {
            self.failed = true;
            return Err(error);
        }
        Ok(self.head.as_ref())
    }

    fn fill(&mut self) -> Result<(), ReadError> {
        let segment = self.segment;
        if let Some(dest) = self.point.take()
            && !segment.excluded(&dest)
            && let Some(base) = self.base
            && let Some(entry) = base.entry(&segment.src_of(&dest))?
        {
            self.head = Some((dest.clone(), shown(&entry, &dest)?));
            held_entries(1, true);
            return Ok(());
        }
        let Some(cursor) = self.cursor.as_mut() else {
            return Ok(());
        };
        loop {
            let Some(entry) = cursor.peek()?.cloned() else {
                return Ok(());
            };
            let dest = segment.dest_of(entry.path().as_bytes());
            if segment.excluded(&dest) {
                match segment.hole_end(&dest) {
                    Some(end) => cursor.seek(&segment.src_of(&end)),
                    None => cursor.pop(),
                }
                continue;
            }
            cursor.pop();
            self.head = Some((dest.clone(), shown(&entry, &dest)?));
            held_entries(1, true);
            return Ok(());
        }
    }
}

/// One source of the merge: the explicit entries or a segment (with its priority).
enum Source<'a, 'r> {
    Explicit(Peekable<std::collections::btree_map::Range<'a, Vec<u8>, IndexEntry>>),
    Segment(usize, Box<SegmentStream<'a, 'r>>),
}

impl Source<'_, '_> {
    /// The key of the next entry and the source's priority.
    fn key(&mut self) -> Result<Option<(Vec<u8>, usize)>, ReadError> {
        Ok(match self {
            Source::Explicit(iter) => iter.peek().map(|(key, _)| ((*key).clone(), usize::MAX)),
            Source::Segment(priority, stream) => {
                stream.head()?.map(|(key, _)| (key.clone(), *priority))
            }
        })
    }

    fn take(&mut self) -> Option<IndexEntry> {
        match self {
            Source::Explicit(iter) => iter.next().map(|(_, entry)| entry.clone()),
            Source::Segment(_, stream) => stream.head.take().map(|(_, entry)| {
                held_entries(1, false);
                entry
            }),
        }
    }
}

/// The entries of the result in a key range, merged from the explicit entries and the segments;
/// of two sources with the same key the one with the higher priority wins.
///
/// Only the sources whose range has begun hold anything: a segment is taken up when the merge
/// reaches the lowest key it can show (`lower`), and put down when it has shown its last entry,
/// so what the merge holds follows the segments that overlap at one key (their nesting) and not
/// all the segments of the overlay. Without this, a commit that moved many folders into one and
/// then walked it would hold a batch of the base for each of them at once.
struct Merged<'a, 'r> {
    /// The sources that have begun, with their head filled.
    active: Vec<Source<'a, 'r>>,
    /// The sources not begun, the one with the lowest `lower` last.
    waiting: Vec<(Vec<u8>, Source<'a, 'r>)>,
    failed: bool,
}

impl<'a, 'r> Merged<'a, 'r> {
    fn new(explicit: Source<'a, 'r>, segments: Vec<(Vec<u8>, Source<'a, 'r>)>) -> Self {
        let mut waiting = segments;
        waiting.sort_by(|left, right| right.0.cmp(&left.0));
        Self {
            active: vec![explicit],
            waiting,
            failed: false,
        }
    }

    /// Takes up every waiting source whose lowest key is at or below the least key of the
    /// active ones, reading its first entry, and drops the sources that have nothing left;
    /// returns the keys of the active sources.
    #[expect(
        clippy::type_complexity,
        reason = "a key and a priority for each source"
    )]
    fn keys(&mut self) -> Result<Vec<Option<(Vec<u8>, usize)>>, ReadError> {
        let mut keys: Vec<Option<(Vec<u8>, usize)>> = Vec::new();
        loop {
            keys.clear();
            for source in &mut self.active {
                keys.push(source.key()?);
            }
            // A source with nothing left is dropped (its head is none and stays none).
            let mut at = 0;
            self.active.retain(|_| {
                let keep = keys[at].is_some();
                at += 1;
                keep
            });
            keys.retain(Option::is_some);
            let least = keys.iter().flatten().map(|(key, _)| key).min();
            let begin = match (self.waiting.last(), least) {
                (Some(_), None) => true,
                (Some((lower, _)), Some(least)) => lower <= least,
                (None, _) => false,
            };
            if !begin {
                return Ok(keys);
            }
            if let Some((_, source)) = self.waiting.pop() {
                self.active.push(source);
            }
        }
    }
}

impl Iterator for Merged<'_, '_> {
    type Item = Result<IndexEntry, ReadError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        let keys = match self.keys() {
            Ok(keys) => keys,
            Err(error) => {
                self.failed = true;
                return Some(Err(error));
            }
        };
        let least = keys.iter().flatten().map(|(key, _)| key).min()?.clone();
        let mut winner: Option<(usize, usize)> = None;
        for (at, key) in keys.iter().enumerate() {
            if let Some((key, priority)) = key
                && *key == least
                && winner.is_none_or(|(_, best)| *priority > best)
            {
                winner = Some((at, *priority));
            }
        }
        let (win, _) = winner?;
        let mut taken = None;
        for (at, key) in keys.iter().enumerate() {
            if key.as_ref().is_some_and(|(key, _)| *key == least) {
                let entry = self.active[at].take();
                if at == win {
                    taken = entry;
                }
            }
        }
        taken.map(Ok)
    }
}

/// The result in one dirty range, joined with the base's own entries of it.
struct Join<'a, 'r> {
    result: Peekable<Merged<'a, 'r>>,
    base: Cursor<'a, 'r>,
}

impl Join<'_, '_> {
    /// The next change in the range: an entry the result has and the base lacks or has
    /// otherwise, or a path of the base the result lacks.
    fn step(&mut self) -> Result<Option<Change>, ReadError> {
        loop {
            let now = match self.result.peek() {
                Some(Ok(entry)) => Some(entry.path().as_bytes().to_vec()),
                Some(Err(_)) => {
                    return match self.result.next() {
                        Some(Err(error)) => Err(error),
                        _ => Ok(None),
                    };
                }
                None => None,
            };
            let was = self
                .base
                .peek()?
                .map(|entry| entry.path().as_bytes().to_vec());
            match (now, was) {
                (None, None) => return Ok(None),
                (Some(key), None) => {
                    let entry = self.result.next().transpose()?;
                    return Ok(entry.map(|entry| (key, Some(entry))));
                }
                (None, Some(key)) => {
                    self.base.pop();
                    return Ok(Some((key, None)));
                }
                (Some(new), Some(old)) => match new.cmp(&old) {
                    std::cmp::Ordering::Less => {
                        let entry = self.result.next().transpose()?;
                        return Ok(entry.map(|entry| (new, Some(entry))));
                    }
                    std::cmp::Ordering::Greater => {
                        self.base.pop();
                        return Ok(Some((old, None)));
                    }
                    std::cmp::Ordering::Equal => {
                        let entry = self.result.next().transpose()?;
                        let same = self
                            .base
                            .peek()?
                            .is_some_and(|base| Some(base) == entry.as_ref());
                        self.base.pop();
                        if !same {
                            return Ok(entry.map(|entry| (new, Some(entry))));
                        }
                    }
                },
            }
        }
    }
}

/// The changes between the base and the result, in the dirty ranges, in key order.
struct Changes<'a, 'r> {
    overlay: &'a Overlay,
    base: Base<'a, 'r>,
    intervals: std::vec::IntoIter<(Vec<u8>, Vec<u8>)>,
    join: Option<Join<'a, 'r>>,
    /// What the base held at the paths a change names, kept by a feed that is read again, so the
    /// base is asked for each once.
    memo: Option<&'a BaseEntries>,
    /// The batch `was` reads the base through.
    window: Window,
    /// The batch the result's entry (`now`) reads the base through: a batch of its own, so what
    /// applying the changes read never answers a stream (FS-88), and the source of a moved entry
    /// and its destination, which can lie far apart, do not take each other's batch.
    now_window: Window,
    failed: bool,
}

/// What a feed has found in the base under the paths of its point changes.
type BaseEntries = std::cell::RefCell<std::collections::HashMap<Vec<u8>, Option<IndexEntry>>>;

impl Changes<'_, '_> {
    /// The change at one path, if the result differs from the base there.
    fn point(&mut self, key: &[u8]) -> Result<Option<Change>, ReadError> {
        let now = self
            .overlay
            .get_in(self.base, key, Some(&mut self.now_window))?;
        let known = self.memo.and_then(|memo| memo.borrow().get(key).cloned());
        let was = match (known, self.base) {
            (Some(was), _) => was,
            (None, Some(base)) => {
                let was = self
                    .window
                    .first_from(key, &mut |start, max| base.entries_from(start, max))?
                    .filter(|entry| entry.path().as_bytes() == key)
                    .cloned();
                if let Some(memo) = self.memo {
                    memo.borrow_mut().insert(key.to_vec(), was.clone());
                }
                was
            }
            (None, None) => None,
        };
        Ok((now != was).then(|| (key.to_vec(), now)))
    }
}

impl Iterator for Changes<'_, '_> {
    type Item = Result<Change, ReadError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        loop {
            if let Some(join) = &mut self.join {
                match join.step() {
                    Ok(Some(change)) => return Some(Ok(change)),
                    Ok(None) => self.join = None,
                    Err(error) => {
                        self.failed = true;
                        return Some(Err(error));
                    }
                }
                continue;
            }
            let (lo, hi) = self.intervals.next()?;
            if hi == just_after(&lo) {
                match self.point(&lo) {
                    Ok(Some(change)) => return Some(Ok(change)),
                    Ok(None) => {}
                    Err(error) => {
                        self.failed = true;
                        return Some(Err(error));
                    }
                }
            } else {
                self.join = Some(Join {
                    result: self.overlay.merged(self.base, &lo, Some(&hi)).peekable(),
                    base: Cursor::new(self.base, lo, Some(hi)),
                });
            }
        }
    }
}

/// The index as the changes so far leave it.
pub(crate) struct Overlay {
    /// The entries the commit put (and moved), by path.
    explicit: BTreeMap<Vec<u8>, IndexEntry>,
    segments: Vec<Segment>,
    /// `WriterLimits::max_changes`, which bounds the changes the commit is given and the folders
    /// it makes for their paths, together. What a removal or rename of a directory covers is
    /// not counted and not held: it is a segment or a hole.
    limit: usize,
    /// How many changes the commit was given.
    given: usize,
    /// The folders made so far for the paths of the changes (`ensure_parents`).
    made: usize,
    /// The batch of the base the last lookup read: changes of many paths in key order cost a
    /// batch for each 64 entries and not a path of nodes for each.
    window: std::cell::RefCell<Window>,
}

impl Overlay {
    pub(crate) fn new(limit: usize, given: usize) -> Self {
        Self {
            explicit: BTreeMap::new(),
            segments: vec![Segment::identity()],
            limit,
            given,
            made: 0,
            window: std::cell::RefCell::new(Window::default()),
        }
    }

    /// `TooManyChanges` once the changes given and the folders made for them pass the limit.
    pub(crate) fn check_size(&self) -> Result<(), WriteError> {
        if self.given.saturating_add(self.made) > self.limit {
            return Err(WriteError::TooManyChanges);
        }
        Ok(())
    }

    #[cfg(test)]
    /// What the overlay holds, as counts: explicit entries, segments and holes (a test reads it
    /// to show that a change of a folder holds a few of them, whatever the folder holds).
    pub(crate) fn held(&self) -> (usize, usize, usize) {
        (
            self.explicit.len(),
            self.segments.len(),
            self.segments
                .iter()
                .map(|segment| segment.holes.len())
                .sum(),
        )
    }

    /// The number of explicit entries.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.explicit.len()
    }

    /// The explicit entries, in path order.
    pub(crate) fn explicit(&self) -> impl Iterator<Item = &IndexEntry> {
        self.explicit.values()
    }

    /// The entry at `path` as the changes leave them.
    pub(crate) fn get(
        &self,
        base: Base<'_, '_>,
        path: &[u8],
    ) -> Result<Option<IndexEntry>, ReadError> {
        self.get_in(base, path, Some(&mut self.window.borrow_mut()))
    }

    /// [`get`](Self::get) that reads the base through `window` if one is given: a run of
    /// lookups in path order costs a batch of the base for each 64 entries it passes.
    pub(crate) fn get_in(
        &self,
        base: Base<'_, '_>,
        path: &[u8],
        mut window: Option<&mut Window>,
    ) -> Result<Option<IndexEntry>, ReadError> {
        if let Some(entry) = self.explicit.get(path) {
            return Ok(Some(entry.clone()));
        }
        let Some(base) = base else {
            return Ok(None);
        };
        for segment in self.segments.iter().rev() {
            if !segment.shows(path) {
                continue;
            }
            let source = segment.src_of(path);
            let found = match window.as_deref_mut() {
                Some(window) => window
                    .first_from(&source, &mut |start, max| base.entries_from(start, max))?
                    .filter(|entry| entry.path().as_bytes() == source.as_slice())
                    .cloned(),
                None => base.entry(&source)?,
            };
            if let Some(entry) = found {
                return shown(&entry, path).map(Some);
            }
        }
        Ok(None)
    }

    /// Drops the batch of the base that applying the changes left, so nothing read before answers
    /// a later read (the final check, FS-88).
    pub(crate) fn clear_window(&self) {
        self.window.borrow_mut().clear();
    }

    pub(crate) fn put(&mut self, entry: IndexEntry) {
        #[cfg(test)]
        if Broken::loses(Lose::Puts, entry.path().as_bytes()) {
            return;
        }
        self.explicit
            .insert(entry.path().as_bytes().to_vec(), entry);
    }

    /// Removes the entry at `path` (one path: what lies below it is the caller's).
    pub(crate) fn remove(&mut self, base: Base<'_, '_>, path: &[u8]) -> Result<(), ReadError> {
        #[cfg(test)]
        if Broken::loses(Lose::SingleRemovals, path) {
            return Ok(());
        }
        self.explicit.remove(path);
        let Some(base) = base else {
            return Ok(());
        };
        let window = &mut *self.window.borrow_mut();
        for segment in &mut self.segments {
            // A hole only where the base has an entry to take out, so a removal of a path the
            // base never had holds nothing.
            if segment.shows(path) {
                let source = segment.src_of(path);
                let there = window
                    .first_from(&source, &mut |start, max| base.entries_from(start, max))?
                    .is_some_and(|entry| entry.path().as_bytes() == source.as_slice());
                if there {
                    segment.add_hole(Hole::Key(path.to_vec()));
                }
            }
        }
        Ok(())
    }

    /// Removes the entry at `path` and every entry below it.
    pub(crate) fn remove_tree(&mut self, path: &[u8]) {
        #[cfg(test)]
        if Broken::loses(Lose::Removals, path) {
            return;
        }
        self.explicit.remove(path);
        let doomed: Vec<Vec<u8>> = self
            .explicit
            .range(below_start(path)..after_region(path))
            .map(|(key, _)| key.clone())
            .collect();
        for key in doomed {
            self.explicit.remove(&key);
        }
        for segment in &mut self.segments {
            if !segment.is_root() && region_contains(path, &segment.dest) {
                // The whole segment lies in the removed folder.
                segment.holes.insert(Hole::Tree(segment.dest.clone()));
            } else if region_contains(&segment.dest, path) {
                segment.add_hole(Hole::Tree(path.to_vec()));
            }
        }
        self.segments
            .retain(|segment| segment.is_root() || !segment.is_empty());
    }

    /// Moves the entry at `from` and everything below it to `to`, which has no entry and does
    /// not lie below `from` (the caller checked), after its folders were made.
    ///
    /// # Errors
    ///
    /// `Path` if a moved explicit entry's new path is not a valid path.
    pub(crate) fn rename(&mut self, from: &[u8], to: &[u8]) -> Result<(), WriteError> {
        #[cfg(test)]
        if Broken::loses(Lose::Moves, from) {
            return Ok(());
        }
        // The explicit entries at and below `from`.
        let mut keys: Vec<Vec<u8>> = Vec::new();
        if self.explicit.contains_key(from) {
            keys.push(from.to_vec());
        }
        keys.extend(
            self.explicit
                .range(below_start(from)..after_region(from))
                .map(|(key, _)| key.clone()),
        );
        let mut moved = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(entry) = self.explicit.remove(&key) {
                let mut path = to.to_vec();
                path.extend_from_slice(&key[from.len()..]);
                moved.push((path.clone(), relocated(&entry, &path)?));
            }
        }
        // The part of a segment that lies at and below `from` becomes a segment at `to`; a
        // segment that lies below `from` moves whole.
        let mut kept = Vec::with_capacity(self.segments.len());
        let mut elsewhere = Vec::new();
        for mut segment in std::mem::take(&mut self.segments) {
            if region_contains(&segment.dest, from) {
                if !segment.excluded_tree_of(from) {
                    elsewhere.push(segment.carved(from, to));
                    segment.add_hole(Hole::Tree(from.to_vec()));
                }
                kept.push(segment);
            } else if region_contains(from, &segment.dest) {
                elsewhere.push(segment.moved_to(from, to));
            } else {
                kept.push(segment);
            }
        }
        kept.retain(|segment| segment.is_root() || !segment.is_empty());
        elsewhere.retain(|segment| !segment.is_empty());
        kept.extend(elsewhere);
        self.segments = kept;
        for (path, entry) in moved {
            self.explicit.insert(path, entry);
        }
        Ok(())
    }

    /// Makes each missing ancestor of `path` a directory; an ancestor that is a file or a link
    /// is `Path`. Each folder made is counted against the limit before it is kept.
    pub(crate) fn ensure_parents(
        &mut self,
        base: Base<'_, '_>,
        path: &[u8],
    ) -> Result<(), WriteError> {
        for (at, byte) in path.iter().enumerate() {
            if *byte != b'/' {
                continue;
            }
            let ancestor = &path[..at];
            match self.get(base, ancestor)? {
                None => {
                    self.made = self.made.saturating_add(1);
                    self.check_size()?;
                    #[cfg(test)]
                    if Broken::loses(Lose::Parents, ancestor) {
                        continue;
                    }
                    self.put(IndexEntry::directory(IndexPath::try_new(ancestor)?));
                }
                Some(entry) if matches!(entry.kind(), EntryKind::Directory) => {}
                Some(_) => return Err(FormatError::Path.into()),
            }
        }
        Ok(())
    }

    /// Whether any entry lies below `dir` as the changes leave them. The walk stops at the
    /// first entry that is still there, so a directory of any size costs the entries the
    /// commit removed in front of it.
    pub(crate) fn has_below(&self, base: Base<'_, '_>, dir: &[u8]) -> Result<bool, WriteError> {
        let (lo, hi) = if dir.is_empty() {
            (Vec::new(), vec![0xff; crate::index::MAX_PATH_LEN + 1])
        } else {
            (below_start(dir), after_region(dir))
        };
        if self.explicit.range(lo.clone()..hi.clone()).next().is_some() {
            return Ok(true);
        }
        let mut window = self.window.borrow_mut();
        for segment in &self.segments {
            if segment.shows_any(base, &lo, &hi, &mut window)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The entries below `dir` as the changes leave them, in path order; every entry for the
    /// empty path.
    pub(crate) fn below<'a>(&'a self, base: Base<'a, '_>, dir: &[u8]) -> Entries<'a> {
        if dir.is_empty() {
            return Box::new(self.merged(base, &[], None));
        }
        Box::new(self.merged(base, &below_start(dir), Some(&after_region(dir))))
    }

    /// The merge of the explicit entries and the segments in `[lo, hi)`.
    fn merged<'a, 'r>(
        &'a self,
        base: Base<'a, 'r>,
        lo: &[u8],
        hi: Option<&[u8]>,
    ) -> Merged<'a, 'r> {
        let mut segments = Vec::new();
        let range = (
            std::ops::Bound::Included(lo.to_vec()),
            hi.map_or(std::ops::Bound::Unbounded, |hi| {
                std::ops::Bound::Excluded(hi.to_vec())
            }),
        );
        let explicit = Source::Explicit(self.explicit.range(range).peekable());
        for (at, segment) in self.segments.iter().enumerate() {
            if let Some(stream) = SegmentStream::new(segment, base, lo, hi) {
                segments.push((stream.lower.clone(), Source::Segment(at, Box::new(stream))));
            }
        }
        Merged::new(explicit, segments)
    }

    /// The key ranges where the result can differ from the base, sorted and joined: the explicit
    /// paths, the holes, and the places segments other than the identity lie.
    fn dirty(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut intervals: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let point = |key: &[u8], into: &mut Vec<(Vec<u8>, Vec<u8>)>| {
            into.push((key.to_vec(), just_after(key)));
        };
        let tree = |key: &[u8], into: &mut Vec<(Vec<u8>, Vec<u8>)>| {
            into.push((key.to_vec(), just_after(key)));
            into.push((below_start(key), after_region(key)));
        };
        for key in self.explicit.keys() {
            point(key, &mut intervals);
        }
        for segment in &self.segments {
            if !segment.is_root() {
                tree(&segment.dest, &mut intervals);
            }
            for hole in segment.holes.iter() {
                match hole {
                    Hole::Key(path) => point(&path, &mut intervals),
                    Hole::Tree(path) => tree(&path, &mut intervals),
                }
            }
        }
        intervals.sort();
        let mut joined: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(intervals.len());
        for (lo, hi) in intervals {
            match joined.last_mut() {
                Some((_, last)) if lo <= *last => {
                    if hi > *last {
                        *last = hi;
                    }
                }
                _ => joined.push((lo, hi)),
            }
        }
        joined
    }

    /// The changes from the base to the result, in key order: `Some(entry)` where the result
    /// has another entry than the base or one the base lacks, `None` where the base has one and
    /// the result has none. Every call starts again from the first.
    #[cfg(test)]
    pub(crate) fn changes<'a>(&'a self, base: Base<'a, '_>) -> Stream<'a, IndexEntry> {
        self.changes_with(base, None, self.dirty())
    }

    fn changes_with<'a>(
        &'a self,
        base: Base<'a, '_>,
        memo: Option<&'a BaseEntries>,
        dirty: Vec<(Vec<u8>, Vec<u8>)>,
    ) -> Stream<'a, IndexEntry> {
        Box::new(Changes {
            overlay: self,
            base,
            intervals: dirty.into_iter(),
            join: None,
            memo,
            window: Window::default(),
            now_window: Window::default(),
            failed: false,
        })
    }
}

/// The overlay as a feed of changes for the edits and the final check, over a base.
pub(crate) struct OverlayFeed<'a, 'r> {
    overlay: &'a Overlay,
    base: Base<'a, 'r>,
    dirty: Vec<(Vec<u8>, Vec<u8>)>,
    /// The batch of the base the last lookup of a key by `change_at` read.
    window: std::cell::RefCell<Window>,
    /// The same for `put_below`, which looks at other places.
    probe: std::cell::RefCell<Window>,
    /// What the base held at the paths of the point changes, found once.
    found: BaseEntries,
}

impl<'a, 'r> OverlayFeed<'a, 'r> {
    pub(crate) fn new(overlay: &'a Overlay, base: Base<'a, 'r>) -> Self {
        Self {
            overlay,
            base,
            dirty: overlay.dirty(),
            window: std::cell::RefCell::new(Window::default()),
            probe: std::cell::RefCell::new(Window::default()),
            found: BaseEntries::default(),
        }
    }

    fn is_dirty(&self, key: &[u8]) -> bool {
        let at = self.dirty.partition_point(|(lo, _)| lo.as_slice() <= key);
        at > 0 && key < self.dirty[at - 1].1.as_slice()
    }
}

impl ChangeFeed<IndexEntry> for OverlayFeed<'_, '_> {
    fn stream(&self) -> Stream<'_, IndexEntry> {
        self.overlay
            .changes_with(self.base, Some(&self.found), self.dirty.clone())
    }

    fn change_at(&self, key: &[u8]) -> Result<Option<Option<IndexEntry>>, ReadError> {
        if self.is_dirty(key) {
            let mut window = self.window.borrow_mut();
            return self
                .overlay
                .get_in(self.base, key, Some(&mut window))
                .map(Some);
        }
        Ok(None)
    }

    fn put_below(&self, prefix: &[u8]) -> Result<bool, ReadError> {
        // The entries changes put: explicit ones and those a segment other than the identity
        // shows. The prefix is a directory's path and a slash.
        let mut end = prefix.to_vec();
        if let Some(last) = end.last_mut() {
            *last += 1;
        }
        if self
            .overlay
            .explicit
            .range(prefix.to_vec()..end.clone())
            .next()
            .is_some()
        {
            return Ok(true);
        }
        let mut window = self.probe.borrow_mut();
        for segment in self
            .overlay
            .segments
            .iter()
            .filter(|segment| !segment.is_root())
        {
            if segment.shows_any(self.base, prefix, &end, &mut window)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn exact(&self) -> bool {
        true
    }
}

impl IndexChangeset for Overlay {
    fn feed<'a, 'r>(
        &'a self,
        base: Option<&'a VaultReader<'r>>,
    ) -> Box<dyn ChangeFeed<IndexEntry> + 'a>
    where
        'r: 'a,
    {
        Box::new(OverlayFeed::new(self, base))
    }
}
