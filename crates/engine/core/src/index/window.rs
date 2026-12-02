//! A run of lookups in key order over an index read in batches, so that a lookup costs the
//! entries it passes and not a descent through the tree.

use crate::error::ReadError;
use crate::index::IndexEntry;

/// What reads a batch of the index: the entries from a key, at most that many.
pub(crate) type Fetch<'a> = dyn FnMut(&[u8], usize) -> Result<Vec<IndexEntry>, ReadError> + 'a;

/// The most entries one batch holds.
pub(crate) const BATCH: usize = 64;

/// The batch last read.
#[derive(Default)]
pub(crate) struct Window {
    start: Vec<u8>,
    entries: Vec<IndexEntry>,
    full: bool,
    loaded: bool,
}

impl Window {
    /// Forgets the batch.
    pub(crate) fn clear(&mut self) {
        *self = Self::default();
    }

    /// The first entry at or above `key`, from the batch if it holds it, else from a batch
    /// `fetch` reads from `key`.
    pub(crate) fn first_from(
        &mut self,
        key: &[u8],
        fetch: &mut Fetch<'_>,
    ) -> Result<Option<&IndexEntry>, ReadError> {
        if !self.covers(key) {
            let entries = fetch(key, BATCH)?;
            self.full = entries.len() >= BATCH;
            self.start = key.to_vec();
            self.entries = entries;
            self.loaded = true;
        }
        let at = self
            .entries
            .partition_point(|entry| entry.path().as_bytes() < key);
        Ok(self.entries.get(at))
    }

    /// Whether the batch answers `key`: it starts at or before it, and either it ends the index
    /// (a batch that is not full) or it holds an entry at or after it.
    fn covers(&self, key: &[u8]) -> bool {
        if !self.loaded || key < self.start.as_slice() {
            return false;
        }
        !self.full
            || self
                .entries
                .last()
                .is_some_and(|last| key <= last.path().as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index::{IndexPath, SymlinkTarget};

    fn entry(n: usize) -> IndexEntry {
        IndexEntry::symlink(
            IndexPath::try_new(format!("d/s{n:04}").as_bytes()).expect("a path"),
            SymlinkTarget::try_new(b"t").expect("a target"),
        )
    }

    /// An index of `count` entries `d/s0000` and up, and how many batches were read from it.
    struct Source {
        count: usize,
        fetches: usize,
    }

    impl Source {
        fn fetch(&mut self, from: &[u8], max: usize) -> Vec<IndexEntry> {
            self.fetches += 1;
            (0..self.count)
                .map(entry)
                .filter(|e| e.path().as_bytes() >= from)
                .take(max)
                .collect()
        }
    }

    fn key(n: usize) -> Vec<u8> {
        format!("d/s{n:04}").into_bytes()
    }

    fn first(window: &mut Window, source: &mut Source, at: &[u8]) -> Option<Vec<u8>> {
        window
            .first_from(at, &mut |from, max| Ok(source.fetch(from, max)))
            .expect("reads")
            .map(|found| found.path().as_bytes().to_vec())
    }

    #[test]
    fn a_run_of_lookups_in_order_reads_one_batch_for_each_64_entries() {
        let mut source = Source {
            count: 200,
            fetches: 0,
        };
        let mut window = Window::default();
        for n in 0..200 {
            assert_eq!(first(&mut window, &mut source, &key(n)), Some(key(n)));
        }
        assert_eq!(
            source.fetches,
            200_usize.div_ceil(BATCH),
            "one batch for 64"
        );
    }

    #[test]
    fn a_key_between_entries_gives_the_next_one_and_past_the_end_none() {
        let mut source = Source {
            count: 10,
            fetches: 0,
        };
        let mut window = Window::default();
        let between = [key(3), vec![b'x']].concat();
        // "d/s0003x" sorts after d/s0003 and before d/s0004.
        assert_eq!(first(&mut window, &mut source, &between), Some(key(4)));
        assert_eq!(first(&mut window, &mut source, b"e"), None);
        assert_eq!(first(&mut window, &mut source, b"e/a"), None);
        assert_eq!(
            source.fetches, 1,
            "the end of the index is known from one short batch"
        );
    }

    #[test]
    fn a_key_before_the_batch_or_past_a_full_one_is_read_again() {
        let mut source = Source {
            count: 300,
            fetches: 0,
        };
        let mut window = Window::default();
        assert_eq!(first(&mut window, &mut source, &key(100)), Some(key(100)));
        assert_eq!(source.fetches, 1);
        // Before the batch: read again.
        assert_eq!(first(&mut window, &mut source, &key(5)), Some(key(5)));
        assert_eq!(source.fetches, 2);
        // Past the last entry of a full batch: read again, not "nothing".
        assert_eq!(first(&mut window, &mut source, &key(250)), Some(key(250)));
        assert_eq!(source.fetches, 3);
        assert_eq!(first(&mut window, &mut source, &key(299)), Some(key(299)));
        assert_eq!(first(&mut window, &mut source, b"d/s9999"), None);
    }

    #[test]
    fn an_error_is_passed_on_and_the_window_is_not_left_wrong() {
        let mut window = Window::default();
        let mut fails = |_: &[u8], _: usize| Err(ReadError::NotFound);
        assert!(window.first_from(b"d/s0001", &mut fails).is_err());
        let mut source = Source {
            count: 5,
            fetches: 0,
        };
        assert_eq!(first(&mut window, &mut source, &key(1)), Some(key(1)));
    }

    /// A cleared window answers nothing it held: the next lookup reads a batch again.
    #[test]
    fn a_cleared_window_reads_again() {
        let mut source = Source {
            count: 10,
            fetches: 0,
        };
        let mut window = Window::default();
        assert_eq!(first(&mut window, &mut source, &key(3)), Some(key(3)));
        assert_eq!(first(&mut window, &mut source, &key(4)), Some(key(4)));
        assert_eq!(source.fetches, 1, "the batch answered the second");
        window.clear();
        assert_eq!(first(&mut window, &mut source, &key(4)), Some(key(4)));
        assert_eq!(source.fetches, 2, "a cleared window reads again");
    }
}
