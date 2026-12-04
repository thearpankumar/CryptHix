//! Cutting a reader.

use std::fmt;
use std::io::{self, ErrorKind, Read};

use crypthix_crypto::secure_mem::SecretBuf;

use crate::blob::ObjectClass;
use crate::chunk::cut;
use crate::chunk::{ChunkParams, ChunkRef, GearTable, StreamError, WipedWindow};

// How many windows this thread mapped, for the test that a commit maps one for all its objects.
#[cfg(test)]
thread_local! {
    static WINDOWS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The windows mapped on this thread so far.
#[cfg(all(test, feature = "vectors"))]
pub(crate) fn windows_mapped() -> usize {
    WINDOWS.with(std::cell::Cell::get)
}

/// The most a reader is lent in one call, 64 KiB: what a reader may write is what `touched` must
/// cover, so a small file wipes 64 KiB and not the whole 2 MiB window. A big file takes more
/// reads to fill a window; the loop is the same and so are the chunks.
const LEND: usize = 64 * 1024;

/// Cuts the bytes of a reader, for an object of a class, into the same chunks
/// [`Chunks`](crate::chunk::Chunks) gives for them in memory (FS-52), through a window of
/// protected memory twice the maximum chunk size.
///
/// The window is refilled whenever no more than one maximum chunk is left in it, so a cut
/// always sees either a full maximum chunk and at least one byte past it, or the end of the
/// input. That is also how each chunk knows whether it is the last. Short reads are fine and
/// [`ErrorKind::Interrupted`] is retried. After any error the chunker is fused: every later
/// call returns [`StreamError::Failed`].
///
/// ```
/// use crypthix_core::blob::ObjectClass;
/// use crypthix_core::chunk::{GearTable, StreamChunker};
/// use crypthix_crypto::key::KdfKey;
/// use crypthix_types::id::VaultId;
///
/// let gear = GearTable::derive(&KdfKey::random()?, &VaultId::try_from_bytes([1; 16])?)?;
/// let data = vec![0u8; (1 << 20) + 5];
/// let mut chunker = StreamChunker::new(&gear, ObjectClass::Ordinary, data.as_slice())?;
/// let first = chunker.next_chunk()?.expect("one full chunk");
/// assert_eq!((first.bytes().len(), first.is_last()), (1 << 20, false));
/// let second = chunker.next_chunk()?.expect("and the rest");
/// assert_eq!((second.bytes().len(), second.index(), second.is_last()), (5, 1, true));
/// assert!(chunker.next_chunk()?.is_none());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct StreamChunker<'g, R> {
    gear: &'g GearTable,
    class: ObjectClass,
    reader: R,
    params: ChunkParams,
    window: SecretBuf,
    /// The most bytes of the window that a reader may have written: the end of every slice it
    /// was lent, whatever it reported. What a reuse must wipe.
    touched: usize,
    /// Start of the bytes not yet cut.
    start: usize,
    /// End of the bytes read.
    end: usize,
    /// The reader has returned 0.
    eof: bool,
    /// Index of the next chunk.
    index: u64,
    /// A call failed; every later call fails too.
    failed: bool,
}

impl<'g, R: Read> StreamChunker<'g, R> {
    /// A chunker over `reader`, for an object of `class`; `gear` is used for the ordinary class
    /// only.
    ///
    /// # Errors
    ///
    /// [`StreamError::Memory`] if protected memory cannot be allocated for the 2 MiB window.
    pub fn new(gear: &'g GearTable, class: ObjectClass, reader: R) -> Result<Self, StreamError> {
        Self::with_params(gear, class, reader, ChunkParams::FORMAT_0)
    }

    /// A chunker at the scaled-down sizes of
    /// [`Chunks::scaled_for_fuzzing`](crate::chunk::Chunks::scaled_for_fuzzing), with a
    /// 2 KiB window, for the `chunker` fuzz target only: not a format 0 cut.
    ///
    /// # Errors
    ///
    /// [`StreamError::Memory`] if protected memory cannot be allocated for the window.
    #[cfg(feature = "vectors")]
    pub fn scaled_for_fuzzing(
        gear: &'g GearTable,
        class: ObjectClass,
        reader: R,
    ) -> Result<Self, StreamError> {
        Self::with_params(gear, class, reader, ChunkParams::SCALED)
    }

    /// A chunker with other sizes and masks, for tests.
    pub(crate) fn with_params(
        gear: &'g GearTable,
        class: ObjectClass,
        reader: R,
        params: ChunkParams,
    ) -> Result<Self, StreamError> {
        Self::with_params_and_window(gear, class, reader, params, None)
    }

    fn with_params_and_window(
        gear: &'g GearTable,
        class: ObjectClass,
        reader: R,
        params: ChunkParams,
        window: Option<WipedWindow>,
    ) -> Result<Self, StreamError> {
        let window = match window.map(WipedWindow::into_buffer) {
            // A window that was wiped and has the size this chunker needs.
            Some(window) if window.as_slice().len() == params.max * 2 => window,
            _ => {
                #[cfg(test)]
                {
                    crate::fault::allocation()?;
                    WINDOWS.with(|count| count.set(count.get() + 1));
                }
                SecretBuf::try_zeroed(params.max * 2)?
            }
        };
        Ok(Self {
            gear,
            class,
            reader,
            params,
            window,
            touched: 0,
            start: 0,
            end: 0,
            eof: false,
            index: 0,
            failed: false,
        })
    }

    /// A chunker that uses `window` (from [`into_window`](Self::into_window) or
    /// [`WipedWindow::new`]; one of another size is replaced by a new one) instead of mapping a
    /// new 2 MiB window, which costs more than a small file's whole chunking.
    ///
    /// # Errors
    ///
    /// [`StreamError::Memory`] if a window has to be allocated and cannot be.
    pub fn with_window(
        gear: &'g GearTable,
        class: ObjectClass,
        reader: R,
        window: Option<WipedWindow>,
    ) -> Result<Self, StreamError> {
        Self::with_params_and_window(gear, class, reader, ChunkParams::FORMAT_0, window)
    }

    /// Ends the chunker and gives its window back, wiped: every byte the reader may have written
    /// is zero again, whatever the reader reported and whether the chunker ended well or failed
    /// (the part that was lent to the reader, which is all a wipe has to touch), so it can serve
    /// the next object and holds nothing of this one.
    #[must_use]
    pub fn into_window(mut self) -> WipedWindow {
        let used = self.touched.min(self.window.as_slice().len());
        if let Some(part) = self.window.as_mut_slice().get_mut(..used) {
            part.fill(0);
        }
        WipedWindow::from_wiped(self.window)
    }

    /// The next chunk, or `None` after the last one. An empty input has no chunks.
    ///
    /// # Errors
    ///
    /// - [`StreamError::Io`] if the reader fails.
    /// - [`StreamError::Failed`] on every call after one that failed: the chunker is fused on
    ///   error, so an input it could not read to the end is never taken as complete.
    pub fn next_chunk(&mut self) -> Result<Option<ChunkRef<'_>>, StreamError> {
        if self.failed {
            return Err(StreamError::Failed);
        }
        if !self.eof
            && self.end.saturating_sub(self.start) <= self.params.max
            && let Err(error) = self.refill()
        {
            self.failed = true;
            return Err(error);
        }
        if self.start == self.end {
            return Ok(None);
        }
        let window = self.window.as_slice();
        // `start < end <= window.len()` always holds; failing instead keeps this panic-free.
        let Some(rest) = window.get(self.start..self.end) else {
            self.failed = true;
            return Err(StreamError::Failed);
        };
        let len = cut::cut_for(self.class, self.gear, rest, &self.params);
        let Some(bytes) = rest.get(..len) else {
            self.failed = true;
            return Err(StreamError::Failed);
        };
        self.start += len;
        let index = self.index;
        self.index = self.index.saturating_add(1);
        let is_last = self.eof && self.start == self.end;
        Ok(Some(ChunkRef::new(bytes, index, is_last, self.class)))
    }

    /// Moves the bytes not yet cut to the front of the window and reads until it is full or the
    /// reader ends.
    fn refill(&mut self) -> Result<(), StreamError> {
        let window = self.window.as_mut_slice();
        if self.start > self.end || self.end > window.len() {
            return Err(StreamError::Failed);
        }
        window.copy_within(self.start..self.end, 0);
        self.end -= self.start;
        self.start = 0;
        loop {
            let free = match window.get_mut(self.end..) {
                Some(free) if !free.is_empty() => free,
                _ => break,
            };
            let lent = free.len().min(LEND);
            // What is lent, not what the reader reports: a `Read` may write its whole buffer
            // and report less, report nothing or fail, and everything it may have written is
            // what a wipe must cover.
            self.touched = self.touched.max(self.end + lent);
            let (free, _) = free.split_at_mut(lent);
            match self.reader.read(free) {
                Ok(0) => {
                    self.eof = true;
                    break;
                }
                // A reader that claims more than it was given breaks the `Read` contract.
                Ok(read) if read > free.len() => {
                    return Err(io::Error::from(ErrorKind::InvalidData).into());
                }
                Ok(read) => self.end += read,
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }
}

/// Prints the position only, never the window.
impl<R> fmt::Debug for StreamChunker<'_, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamChunker")
            .field("class", &self.class)
            .field("index", &self.index)
            .field("eof", &self.eof)
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::ops::Range;

    use crypthix_crypto::secure_mem::MemError;
    use proptest::collection::vec;
    use proptest::prelude::{prop_assert_eq, proptest};

    use super::*;
    use crate::fault::{self, Fault};
    use crate::test_data::gear_table as table;
    use crate::test_data::{any_byte, bytes, chunk_ranges, most_chunks, pseudo_random};

    /// A reader that returns at most the next step's bytes per call, and `Interrupted` where a
    /// step is 0.
    struct Choppy<'a> {
        data: &'a [u8],
        steps: Vec<usize>,
        call: usize,
    }

    impl Read for Choppy<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let step = self.steps[self.call % self.steps.len()];
            self.call += 1;
            if step == 0 {
                return Err(io::Error::from(ErrorKind::Interrupted));
            }
            let len = step.min(buf.len()).min(self.data.len());
            buf[..len].copy_from_slice(&self.data[..len]);
            self.data = &self.data[len..];
            Ok(len)
        }
    }

    /// Every chunk of the `total` bytes of `reader` as its offsets, index, last flag and bytes.
    /// Fails at once on an empty chunk or more than [`most_chunks`], so a chunker that stops
    /// advancing cannot loop on.
    fn streamed<R: Read>(
        gear: &GearTable,
        class: ObjectClass,
        reader: R,
        params: ChunkParams,
        total: usize,
    ) -> Vec<(Range<usize>, u64, bool, Vec<u8>)> {
        let most = most_chunks(class, &params, total);
        let mut chunker = StreamChunker::with_params(gear, class, reader, params).expect("window");
        let mut out = Vec::new();
        let mut offset = 0;
        while let Some(chunk) = chunker.next_chunk().expect("reads") {
            let len = chunk.bytes().len();
            assert!(
                out.len() < most && len > 0,
                "chunk {} of {len} bytes at {offset} of {total}, at most {most} expected: the \
                 chunker is not advancing",
                out.len()
            );
            out.push((
                offset..offset + len,
                chunk.index(),
                chunk.is_last(),
                chunk.bytes().to_vec(),
            ));
            offset += len;
        }
        assert_eq!(offset, total);
        assert!(chunker.next_chunk().expect("reads").is_none(), "not fused");
        out
    }

    fn check_against_memory(
        gear: &GearTable,
        class: ObjectClass,
        data: &[u8],
        params: ChunkParams,
        steps: Vec<usize>,
    ) {
        let reader = Choppy {
            data,
            steps,
            call: 0,
        };
        let streamed = streamed(gear, class, reader, params, data.len());
        let in_memory = chunk_ranges(gear, class, data, params);
        assert_eq!(streamed.len(), in_memory.len());
        for (i, ((range, index, is_last, bytes), expected)) in
            streamed.iter().zip(&in_memory).enumerate()
        {
            assert_eq!(range, expected);
            assert_eq!(*index, i as u64);
            assert_eq!(*is_last, i + 1 == in_memory.len());
            assert_eq!(bytes.as_slice(), &data[expected.clone()]);
        }
    }

    // The tests that Miri runs use the scaled sizes: zeroing and wiping a 2 MiB window takes
    // minutes there.
    #[test]
    fn empty_input_has_no_chunks() {
        let gear = table(1);
        let mut chunker = StreamChunker::with_params(
            &gear,
            ObjectClass::Ordinary,
            io::empty(),
            ChunkParams::SCALED,
        )
        .expect("window");
        assert!(chunker.next_chunk().expect("reads").is_none());
    }

    #[test]
    #[cfg_attr(miri, ignore = "a 2 MiB window takes minutes under Miri")]
    fn a_small_input_is_one_last_chunk() {
        let gear = table(1);
        let mut chunker =
            StreamChunker::new(&gear, ObjectClass::Ordinary, &b"tiny"[..]).expect("window");
        let chunk = chunker.next_chunk().expect("reads").expect("one chunk");
        assert_eq!(
            (chunk.bytes(), chunk.index(), chunk.is_last()),
            (&b"tiny"[..], 0, true)
        );
        assert_eq!(
            format!("{chunk:?}"),
            "ChunkRef { len: 4, index: 0, is_last: true }"
        );
    }

    #[test]
    fn the_window_holds_two_maximum_chunks() {
        /// Records the size of the buffer each read is given, and reports the end.
        struct Sizes(Vec<usize>);
        impl Read for Sizes {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.0.push(buf.len());
                Ok(0)
            }
        }
        let gear = table(1);
        let params = ChunkParams::SCALED;
        let mut chunker =
            StreamChunker::with_params(&gear, ObjectClass::Ordinary, Sizes(Vec::new()), params)
                .expect("window");
        assert!(chunker.next_chunk().expect("reads").is_none());
        assert_eq!(
            chunker.reader.0,
            [2 * params.max],
            "the first read fills the window"
        );
    }

    #[test]
    fn reader_errors_are_returned() {
        /// Fails once; a second read means a hard error was retried like `Interrupted`.
        struct Broken {
            reads: usize,
        }
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                self.reads += 1;
                assert_eq!(self.reads, 1, "a hard read error must not be retried");
                Err(io::Error::other("disk"))
            }
        }
        struct Liar;
        impl Read for Liar {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                Ok(buf.len() + 1)
            }
        }
        let gear = table(1);
        let mut chunker = StreamChunker::with_params(
            &gear,
            ObjectClass::Ordinary,
            Broken { reads: 0 },
            ChunkParams::SCALED,
        )
        .expect("window");
        assert!(matches!(chunker.next_chunk(), Err(StreamError::Io(_))));
        assert!(matches!(chunker.next_chunk(), Err(StreamError::Failed)));
        let mut chunker =
            StreamChunker::with_params(&gear, ObjectClass::Ordinary, Liar, ChunkParams::SCALED)
                .expect("window");
        assert!(
            matches!(chunker.next_chunk(), Err(StreamError::Io(error)) if error.kind() == ErrorKind::InvalidData)
        );
        assert!(matches!(chunker.next_chunk(), Err(StreamError::Failed)));
    }

    #[test]
    fn no_protected_memory_for_the_window_fails_with_memory() {
        let gear = table(1);
        let _guard = fault::inject(Fault::Allocation(0));
        // Fails before the 2 MiB window is allocated, so this is quick under Miri too.
        assert!(matches!(
            StreamChunker::new(&gear, ObjectClass::Ordinary, &b"data"[..]),
            Err(StreamError::Memory(MemError::MapFailed))
        ));
    }

    #[test]
    fn a_hard_error_on_a_later_refill_is_returned_then_the_chunker_stays_failed() {
        /// Fills the first window from `data`, then fails; a third read means the chunker
        /// read on after the error.
        struct FailsLater<'a> {
            data: &'a [u8],
            reads: usize,
        }
        impl Read for FailsLater<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.reads += 1;
                match self.reads {
                    1 => {
                        let len = buf.len().min(self.data.len());
                        buf[..len].copy_from_slice(&self.data[..len]);
                        self.data = &self.data[len..];
                        Ok(len)
                    }
                    2 => Err(io::Error::other("disk")),
                    _ => panic!("read {} after a hard error", self.reads),
                }
            }
        }
        let gear = table(1);
        let params = ChunkParams::SCALED;
        // More than the window, so the first read fills it and a later chunk needs a refill.
        let data = pseudo_random(5, 3 * params.max);
        for class in [ObjectClass::Ordinary, ObjectClass::Secret] {
            let reader = FailsLater {
                data: &data,
                reads: 0,
            };
            let mut chunker =
                StreamChunker::with_params(&gear, class, reader, params).expect("window");
            let mut offset = 0;
            let error = loop {
                match chunker.next_chunk() {
                    Ok(Some(chunk)) => {
                        let bytes = chunk.bytes();
                        assert_eq!(bytes, &data[offset..offset + bytes.len()], "{class:?}");
                        assert!(!chunk.is_last(), "{class:?}: the input did not end");
                        offset += bytes.len();
                        assert!(offset <= 2 * params.max, "{class:?}: cut past the window");
                    }
                    Ok(None) => panic!("{class:?}: a failed read taken for the end"),
                    Err(error) => break error,
                }
            };
            assert!(offset > 0, "{class:?}: chunks before the error");
            assert!(
                matches!(&error, StreamError::Io(io) if io.to_string() == "disk"),
                "{class:?}: {error:?}"
            );
            assert_eq!(chunker.reader.reads, 2, "{class:?}");
            for _ in 0..2 {
                assert!(matches!(chunker.next_chunk(), Err(StreamError::Failed)));
            }
            assert_eq!(
                chunker.reader.reads, 2,
                "{class:?}: no read after the error"
            );
        }
    }

    #[test]
    fn a_failed_read_is_never_taken_for_the_end() {
        /// Gives `data` once, then fails once, then reports the end.
        struct FailsOnce<'a> {
            data: &'a [u8],
            calls: usize,
        }
        impl Read for FailsOnce<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.calls += 1;
                match self.calls {
                    1 => {
                        let len = buf.len().min(self.data.len());
                        buf[..len].copy_from_slice(&self.data[..len]);
                        Ok(len)
                    }
                    2 => Err(io::Error::other("disk")),
                    _ => Ok(0),
                }
            }
        }
        let gear = table(1);
        let data = pseudo_random(4, 100);
        let reader = FailsOnce {
            data: &data,
            calls: 0,
        };
        let mut chunker =
            StreamChunker::with_params(&gear, ObjectClass::Ordinary, reader, ChunkParams::SCALED)
                .expect("window");
        assert!(matches!(chunker.next_chunk(), Err(StreamError::Io(_))));
        for _ in 0..2 {
            assert!(matches!(chunker.next_chunk(), Err(StreamError::Failed)));
        }
        assert!(format!("{chunker:?}").contains("failed: true"));
    }

    #[test]
    #[cfg_attr(miri, ignore = "megabytes of input are slow under Miri")]
    fn full_size_streams_match_memory() {
        let gear = table(2);
        let data = pseudo_random(2, 5 << 20);
        for class in [ObjectClass::Ordinary, ObjectClass::Secret] {
            check_against_memory(&gear, class, &data, ChunkParams::FORMAT_0, vec![usize::MAX]);
            check_against_memory(
                &gear,
                class,
                &data,
                ChunkParams::FORMAT_0,
                vec![4096, 0, 65_537, 1],
            );
            let zeros = vec![0u8; 2 << 20];
            check_against_memory(
                &gear,
                class,
                &zeros,
                ChunkParams::FORMAT_0,
                vec![usize::MAX],
            );
        }
        // A secret object of exactly the maximum is one last chunk; one byte more is two.
        for (len, lengths) in [(1 << 20, vec![1 << 20]), ((1 << 20) + 1, vec![1 << 20, 1])] {
            let data = pseudo_random(3, len);
            let chunks = streamed(
                &gear,
                ObjectClass::Secret,
                data.as_slice(),
                ChunkParams::FORMAT_0,
                len,
            );
            let got: Vec<usize> = chunks.iter().map(|(range, ..)| range.len()).collect();
            assert_eq!(got, lengths);
        }
    }

    proptest! {
        #[test]
        fn streaming_equals_in_memory(
            seed in 1u8..,
            data in bytes(0..6_000, any_byte),
            steps in vec(0usize..700, 1..8),
            secret: bool,
        ) {
            // At least one step reads, so the reader always makes progress.
            let mut steps = steps;
            steps.push(1);
            let gear = table(seed);
            let class = if secret { ObjectClass::Secret } else { ObjectClass::Ordinary };
            check_against_memory(&gear, class, &data, ChunkParams::SCALED, steps);
        }

        #[test]
        fn chunks_reassemble_the_stream(seed in 1u8.., data in bytes(0..6_000, |byte| byte % 3)) {
            let gear = table(seed);
            let chunks = streamed(
                &gear,
                ObjectClass::Ordinary,
                data.as_slice(),
                ChunkParams::SCALED,
                data.len(),
            );
            let rebuilt: Vec<u8> = chunks.iter().flat_map(|(_, _, _, bytes)| bytes.clone()).collect();
            prop_assert_eq!(rebuilt, data);
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "a 2 MiB window takes minutes under Miri")]
    fn a_window_given_back_is_wiped_and_serves_the_next_object_like_a_new_one() {
        let gear = table(1);
        let first = pseudo_random(7, 3_500_000);
        let second = pseudo_random(8, 2_200_000);
        let mut chunker =
            StreamChunker::new(&gear, ObjectClass::Ordinary, first.as_slice()).expect("window");
        while chunker.next_chunk().expect("reads").is_some() {}
        let window = chunker.into_window();
        assert!(
            window.as_slice().iter().all(|byte| *byte == 0),
            "the window holds plaintext of the object it served"
        );
        let all = |chunker: &mut StreamChunker<'_, &[u8]>| {
            let mut sizes = Vec::new();
            while let Some(chunk) = chunker.next_chunk().expect("reads") {
                sizes.push((chunk.bytes().len(), chunk.is_last(), chunk.index()));
            }
            sizes
        };
        let mut reused = StreamChunker::with_window(
            &gear,
            ObjectClass::Ordinary,
            second.as_slice(),
            Some(window),
        )
        .expect("reuses");
        let mut fresh =
            StreamChunker::new(&gear, ObjectClass::Ordinary, second.as_slice()).expect("window");
        assert_eq!(all(&mut reused), all(&mut fresh));
    }

    /// A reader made of a closure, called with the buffer it is lent.
    struct Scripted<F>(F);

    impl<F: FnMut(&mut [u8]) -> io::Result<usize>> Read for Scripted<F> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            (self.0)(buf)
        }
    }

    /// Every byte of the lent buffer is overwritten with `junk`, which the reader then does not
    /// report (or reports wrongly): the buffer is scratch space as far as the reader is concerned.
    fn scribble(buf: &mut [u8], junk: u8) {
        buf.fill(junk);
    }

    fn all_zero(window: &WipedWindow) -> bool {
        window.as_slice().iter().all(|byte| *byte == 0)
    }

    /// Runs `chunker` to its first error or its end and gives the window back.
    fn drain<R: Read>(mut chunker: StreamChunker<'_, R>) -> (Result<(), StreamError>, WipedWindow) {
        let outcome = loop {
            match chunker.next_chunk() {
                Ok(Some(_)) => {}
                Ok(None) => break Ok(()),
                Err(error) => break Err(error),
            }
        };
        (outcome, chunker.into_window())
    }

    #[test]
    #[cfg_attr(miri, ignore = "a 2 MiB window takes minutes under Miri")]
    fn a_reader_that_fills_its_whole_buffer_and_reports_less_leaves_a_zero_window() {
        let gear = table(1);
        let mut calls = 0;
        let reader = Scripted(|buf: &mut [u8]| {
            calls += 1;
            scribble(buf, 0xAA);
            Ok(if calls == 1 { 10 } else { 0 })
        });
        let chunker = StreamChunker::new(&gear, ObjectClass::Ordinary, reader).expect("window");
        let (outcome, window) = drain(chunker);
        assert!(outcome.is_ok());
        assert_eq!(
            window.as_slice().len(),
            2 << 20,
            "a window of the real size"
        );
        assert!(all_zero(&window));
    }

    #[test]
    #[cfg_attr(miri, ignore = "a 2 MiB window takes minutes under Miri")]
    fn a_reader_that_fills_its_whole_buffer_and_returns_zero_leaves_a_zero_window() {
        let gear = table(1);
        let reader = Scripted(|buf: &mut [u8]| {
            scribble(buf, 0xAB);
            Ok(0)
        });
        let chunker = StreamChunker::new(&gear, ObjectClass::Ordinary, reader).expect("window");
        let (outcome, window) = drain(chunker);
        assert!(outcome.is_ok());
        assert!(all_zero(&window));
    }

    #[test]
    #[cfg_attr(miri, ignore = "a 2 MiB window takes minutes under Miri")]
    fn a_reader_that_writes_and_is_interrupted_leaves_a_zero_window() {
        let gear = table(1);
        let mut calls = 0;
        let reader = Scripted(|buf: &mut [u8]| {
            calls += 1;
            scribble(buf, 0xAC);
            match calls {
                1 => Err(io::Error::from(ErrorKind::Interrupted)),
                2 => Ok(3),
                _ => Ok(0),
            }
        });
        let chunker = StreamChunker::new(&gear, ObjectClass::Ordinary, reader).expect("window");
        let (outcome, window) = drain(chunker);
        assert!(outcome.is_ok());
        assert!(all_zero(&window));
    }

    #[test]
    #[cfg_attr(miri, ignore = "a 2 MiB window takes minutes under Miri")]
    fn a_reader_that_writes_and_fails_leaves_a_zero_window() {
        let gear = table(1);
        let reader = Scripted(|buf: &mut [u8]| {
            scribble(buf, 0xAD);
            Err(io::Error::other("disk"))
        });
        let chunker = StreamChunker::new(&gear, ObjectClass::Ordinary, reader).expect("window");
        let (outcome, window) = drain(chunker);
        assert!(matches!(outcome, Err(StreamError::Io(_))));
        assert!(all_zero(&window));
    }

    #[test]
    #[cfg_attr(miri, ignore = "a 2 MiB window takes minutes under Miri")]
    fn a_reader_that_reports_more_than_it_was_lent_is_an_exact_error_and_leaves_a_zero_window() {
        let gear = table(1);
        let reader = Scripted(|buf: &mut [u8]| {
            scribble(buf, 0xAE);
            Ok(buf.len() + 1)
        });
        let mut chunker = StreamChunker::new(&gear, ObjectClass::Ordinary, reader).expect("window");
        match chunker.next_chunk() {
            Err(StreamError::Io(error)) => assert_eq!(error.kind(), ErrorKind::InvalidData),
            other => panic!("expected InvalidData, got {other:?}"),
        }
        assert!(matches!(chunker.next_chunk(), Err(StreamError::Failed)));
        assert!(all_zero(&chunker.into_window()));
    }

    #[test]
    #[cfg_attr(miri, ignore = "a 2 MiB window takes minutes under Miri")]
    fn a_reader_that_writes_and_panics_leaves_a_zero_window() {
        let gear = table(1);
        let reader = Scripted(|buf: &mut [u8]| -> io::Result<usize> {
            scribble(buf, 0xAF);
            panic!("the reader panics after it wrote");
        });
        let mut chunker = StreamChunker::new(&gear, ObjectClass::Ordinary, reader).expect("window");
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            chunker.next_chunk().map(|chunk| chunk.is_some())
        }));
        assert!(outcome.is_err(), "the panic reaches the caller");
        assert!(all_zero(&chunker.into_window()));
    }

    #[test]
    #[cfg_attr(miri, ignore = "a 2 MiB window takes minutes under Miri")]
    fn a_window_reused_after_a_scribbling_reader_shows_the_next_reader_only_zeros() {
        let gear = table(1);
        let mut calls = 0;
        let first = Scripted(|buf: &mut [u8]| {
            calls += 1;
            scribble(buf, 0xC3);
            Ok(if calls == 1 { 100 } else { 0 })
        });
        let (outcome, window) =
            drain(StreamChunker::new(&gear, ObjectClass::Ordinary, first).expect("window"));
        assert!(outcome.is_ok());
        let mut seen = Vec::new();
        let second = Scripted(|buf: &mut [u8]| {
            seen.push(buf.iter().all(|byte| *byte == 0));
            Ok(0)
        });
        let (outcome, _) = drain(
            StreamChunker::with_window(&gear, ObjectClass::Ordinary, second, Some(window))
                .expect("reuses"),
        );
        assert!(outcome.is_ok());
        assert_eq!(
            seen,
            [true],
            "the first buffer the second reader is lent is all zero"
        );
    }

    /// Bounded slices only change how many reads fill a window, never where a cut falls: a
    /// reader that hands over what it is lent gives the chunks of the data in memory, whatever
    /// its steps are (the existing streaming-equals-memory properties cover the sizes).
    #[test]
    fn lending_less_than_the_free_window_changes_no_chunk() {
        let gear = table(3);
        let data = pseudo_random(9, 5_000_000);
        let mut sizes = Vec::new();
        let mut at = 0;
        let mut lent = Vec::new();
        let reader = Scripted(|buf: &mut [u8]| {
            lent.push(buf.len());
            let len = buf.len().min(data.len() - at);
            buf[..len].copy_from_slice(&data[at..at + len]);
            at += len;
            Ok(len)
        });
        let mut chunker = StreamChunker::new(&gear, ObjectClass::Ordinary, reader).expect("window");
        while let Some(chunk) = chunker.next_chunk().expect("reads") {
            sizes.push(chunk.bytes().len());
        }
        let expected: Vec<usize> = crate::chunk::Chunks::new(&gear, ObjectClass::Ordinary, &data)
            .map(|range| range.len())
            .collect();
        assert_eq!(sizes, expected);
        assert!(
            lent.iter().all(|len| *len <= LEND),
            "no read is lent more than {LEND}"
        );
        assert!(lent.contains(&LEND));
    }

    #[test]
    fn a_window_of_another_size_is_replaced_and_an_empty_object_leaves_a_zero_window() {
        let gear = table(1);
        let small = WipedWindow::from_wiped(SecretBuf::try_zeroed(4096).expect("maps"));
        let data = pseudo_random(1, 3_000_000);
        let mut chunker =
            StreamChunker::with_window(&gear, ObjectClass::Secret, data.as_slice(), Some(small))
                .expect("a new window");
        assert_eq!(
            chunker
                .next_chunk()
                .expect("reads")
                .expect("a chunk")
                .bytes()
                .len(),
            1 << 20
        );
        let window = chunker.into_window();
        assert_eq!(window.as_slice().len(), 2 << 20);
        let mut empty =
            StreamChunker::with_window(&gear, ObjectClass::Ordinary, &b""[..], Some(window))
                .expect("reuses");
        assert!(empty.next_chunk().expect("reads").is_none());
        assert!(empty.into_window().as_slice().iter().all(|byte| *byte == 0));
    }
}
