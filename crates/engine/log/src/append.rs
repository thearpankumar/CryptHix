//! Appending entries: one segment, written once, read back and checked before the caller puts
//! the root that commits to it (FS-87, FS-88, FS-85).

use crypthix_crypto::hash::Hash32;
use crypthix_types::backend::{Backend, BackendError, ByteRange, PutMode, PutOutcome, ReadMode};
use crypthix_types::cbor::RawItem;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{LogEntryId, LogHead, LogSeq, RootSeq};
use crypthix_types::store_key::StoreKey;

use crate::entry::{
    Draft, Entry, EntrySigner, Link, LogKeys, Refused, SignerLookup, entry_hash, open_entry,
    seal_entry,
};
use crate::error::{Cause, LogError};
use crate::kind::class_of;
use crate::segment::{MAX_SEGMENT_ENTRIES, frame_segment, parse_segment};
use crate::used::Used;

/// The clock and the root an entry belongs to.
#[derive(Clone, Copy, Debug)]
pub struct Stamp {
    /// Unix seconds, from the writer's clock.
    pub time: u64,
    /// The root this commit writes (the entries belong to it).
    pub root_seq: RootSeq,
}

/// What a writer needs to continue a log: the head and what the quotas have used.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Tail {
    head: Option<LogHead>,
    used: Used,
}

impl Tail {
    /// The tail of a log with no entry.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            head: None,
            used: Used {
                ordinary: 0,
                protected: 0,
            },
        }
    }

    /// The newest entry, none for an empty log.
    #[must_use]
    pub const fn head(&self) -> Option<LogHead> {
        self.head
    }

    /// The bytes of entries the log holds, by class.
    #[must_use]
    pub const fn used(&self) -> Used {
        self.used
    }

    #[cfg(test)]
    pub(crate) const fn for_test(head: Option<LogHead>, used: Used) -> Self {
        Self { head, used }
    }
}

/// What an append wrote.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Appended {
    /// The new head, which the root must commit to.
    pub head: LogHead,
    /// The tail to continue from.
    pub tail: Tail,
    /// The segment that was written.
    pub key: StoreKey,
    /// How many entries it holds.
    pub entries: u64,
}

/// A log over a backend: the keys that open it and the answer to who may sign.
pub struct Log<'a> {
    pub(crate) backend: &'a dyn Backend,
    pub(crate) keys: LogKeys<'a>,
    pub(crate) lookup: &'a dyn SignerLookup,
}

impl<'a> Log<'a> {
    /// A log in `backend`.
    #[must_use]
    pub fn new(backend: &'a dyn Backend, keys: LogKeys<'a>, lookup: &'a dyn SignerLookup) -> Self {
        Self {
            backend,
            keys,
            lookup,
        }
    }

    /// The tail of the log whose head is `head`: reads the head's segment and checks it whole.
    ///
    /// # Errors
    ///
    /// `Rollback` if the store has no segment for the head, the errors of the entries and
    /// `NameMismatch` for a segment that is not the head's.
    pub fn read_tail(&self, head: LogHead) -> Result<Tail, LogError> {
        let key = StoreKey::LogSegment(head.seq, head.hash);
        let file = self.fetch(&key, head.seq)?;
        let entries = self.check_segment(&file, Some(head))?;
        let last = entries
            .last()
            .ok_or_else(|| LogError::new(Some(head.seq), Cause::Format(FormatError::Schema)))?;
        let used = last
            .used_before
            .plus(class_of(last.kind), last.len)
            .ok_or_else(|| LogError::new(Some(last.seq), Cause::Format(FormatError::Limit)))?;
        Ok(Tail {
            head: Some(head),
            used,
        })
    }

    /// Appends `drafts`, in order: sealed, signed, written once, read back uncached and checked
    /// as a reader would. A segment holds at most [`MAX_SEGMENT_ENTRIES`] entries, so more drafts
    /// go into several segments, each written and checked before the next is sealed on top of
    /// it, in the order of the chain; a root that commits to the last one commits to all. A
    /// crash between segments leaves segments no root names, which are harmless (FS-87).
    /// [`Appended::key`] is the last segment and [`Appended::entries`] counts all the entries.
    /// Nothing is written if a draft is refused in the first segment.
    ///
    /// # Errors
    ///
    /// `Schema` for no draft, `Limit` for a quota that is full or a sequence number that would
    /// overflow, a failed write or read-back (`Binding` for bytes that are not the ones written),
    /// and the errors of the checks.
    pub fn append(
        &self,
        signer: &EntrySigner<'_>,
        tail: &Tail,
        stamp: Stamp,
        drafts: &[Draft],
    ) -> Result<Appended, LogError> {
        let mut done: Option<Appended> = None;
        let mut total: u64 = 0;
        for chunk in drafts.chunks(MAX_SEGMENT_ENTRIES) {
            let from = done.as_ref().map_or(tail, |appended| &appended.tail);
            let appended = self.append_segment(signer, from, stamp, chunk)?;
            total = total.saturating_add(appended.entries);
            done = Some(appended);
        }
        let mut appended =
            done.ok_or_else(|| LogError::new(None, Cause::Format(FormatError::Schema)))?;
        appended.entries = total;
        Ok(appended)
    }

    /// One segment of at most [`MAX_SEGMENT_ENTRIES`] drafts.
    fn append_segment(
        &self,
        signer: &EntrySigner<'_>,
        tail: &Tail,
        stamp: Stamp,
        drafts: &[Draft],
    ) -> Result<Appended, LogError> {
        let fail = |seq: Option<LogSeq>, cause: Cause| LogError::new(seq, cause);
        if drafts.is_empty() {
            return Err(fail(None, Cause::Format(FormatError::Schema)));
        }
        if drafts.len() > MAX_SEGMENT_ENTRIES {
            return Err(fail(None, Cause::Format(FormatError::Limit)));
        }
        let mut seq = match tail.head {
            None => LogSeq::FIRST,
            Some(head) => head
                .seq
                .checked_next()
                .ok_or_else(|| fail(None, Cause::Format(FormatError::Limit)))?,
        };
        let mut prev_hash = tail.head.map(|head| head.hash);
        let mut used = tail.used;
        let mut envelopes: Vec<Vec<u8>> = Vec::with_capacity(drafts.len());
        let mut last = None;
        for (index, draft) in drafts.iter().enumerate() {
            let link = Link {
                seq,
                prev_hash,
                time: stamp.time,
                root_seq: stamp.root_seq,
                used_before: used,
            };
            let envelope = seal_entry(&self.keys, signer, &link, draft)
                .map_err(|cause| fail(Some(seq), cause))?;
            let hash =
                entry_hash(&envelope).map_err(|error| fail(Some(seq), Cause::Format(error)))?;
            let len = u64::try_from(envelope.len()).unwrap_or(u64::MAX);
            used = used
                .plus(class_of(draft.kind), len)
                .ok_or_else(|| fail(Some(seq), Cause::Format(FormatError::Limit)))?;
            envelopes.push(envelope);
            last = Some(LogHead { seq, hash });
            prev_hash = Some(hash);
            if index + 1 < drafts.len() {
                seq = seq
                    .checked_next()
                    .ok_or_else(|| fail(Some(seq), Cause::Format(FormatError::Limit)))?;
            }
        }
        let head = last.ok_or_else(|| fail(None, Cause::Format(FormatError::Schema)))?;
        let file = frame_segment(&envelopes)
            .map_err(|error| fail(Some(head.seq), Cause::Format(error)))?;
        let key = StoreKey::LogSegment(head.seq, head.hash);
        // The bytes are checked as a reader would check them once, before they are written: a
        // segment this process would refuse is never stored. The read-back below is then only a
        // comparison, since equal bytes have the same outcome.
        self.check_segment(&file, Some(head))?;
        match self.backend.put(&key, &file, PutMode::IfAbsent) {
            Ok(PutOutcome::Created | PutOutcome::AlreadyExists) => {}
            Ok(_) => return Err(fail(Some(head.seq), Cause::Backend(BackendError::Conflict))),
            Err(error) => return Err(fail(Some(head.seq), Cause::Backend(error))),
        }
        // FS-88: the bytes the store holds are read back, bypassing its caches, and are the ones
        // written (which were checked above).
        let stored = self.fetch(&key, head.seq)?;
        if stored != file {
            return Err(fail(Some(head.seq), Cause::Format(FormatError::Binding)));
        }
        Ok(Appended {
            head,
            tail: Tail {
                head: Some(head),
                used,
            },
            key,
            entries: drafts.len() as u64,
        })
    }

    /// One segment file, uncached.
    pub(crate) fn fetch(&self, key: &StoreKey, seq: LogSeq) -> Result<Vec<u8>, LogError> {
        self.backend
            .get(
                key,
                ByteRange::prefix(key.max_file_len()),
                ReadMode::Uncached,
            )
            .map_err(|error| match error {
                // A head whose segment is gone: the log was cut or never held it (FS-85).
                BackendError::NotFound => {
                    LogError::new(Some(seq), Cause::Format(FormatError::Rollback))
                }
                other => LogError::new(Some(seq), Cause::Backend(other)),
            })
    }

    /// [`check_segment`] with this log's keys and lookup.
    pub(crate) fn check_segment(
        &self,
        file: &[u8],
        expected: Option<LogHead>,
    ) -> Result<Vec<Entry>, LogError> {
        check_segment(&self.keys, self.lookup, file, expected)
    }
}

/// Opens every entry of a segment file and checks that they chain, and, when `expected` is
/// given, that the segment is the one it names (its last entry).
pub(crate) fn check_segment(
    keys: &LogKeys<'_>,
    lookup: &dyn SignerLookup,
    file: &[u8],
    expected: Option<LogHead>,
) -> Result<Vec<Entry>, LogError> {
    let at = expected.map(|head| head.seq);
    let items = parse_segment(file).map_err(|error| LogError::new(at, Cause::Format(error)))?;
    // The per-entry work (signature, open, decode) is independent per entry and runs on several
    // threads; the links and the first failure in order are decided afterwards, in order, so the
    // outcome is the one a one-by-one check gives.
    let opened = open_all(keys, lookup, items);
    let mut entries: Vec<Entry> = Vec::with_capacity(opened.len());
    for result in opened {
        let entry = result.map_err(|(seq, cause)| LogError::new(seq.or(at), cause))?;
        if let Some(before) = entries.last() {
            let linked = before.seq.checked_next() == Some(entry.seq)
                && entry
                    .prev_hash
                    .is_some_and(|prev| same(&prev, &before.hash));
            if !linked {
                return Err(LogError::new(
                    Some(entry.seq),
                    Cause::Format(FormatError::Rollback),
                ));
            }
        }
        entries.push(entry);
    }
    if let Some(expected) = expected {
        let named = entries
            .last()
            .is_some_and(|last| last.seq == expected.seq && same(&last.hash, &expected.hash));
        if !named {
            return Err(LogError::new(
                Some(expected.seq),
                Cause::Format(FormatError::NameMismatch),
            ));
        }
    }
    Ok(entries)
}

/// The most threads that open the entries of a segment, and the fewest entries a thread takes.
const MAX_WORKERS: usize = 8;
const MIN_PER_WORKER: usize = 16;

/// [`open_entry`] of every item, in order, on up to [`MAX_WORKERS`] threads over contiguous
/// parts. One segment at a time is in flight, so memory stays that of one segment.
fn open_all(
    keys: &LogKeys<'_>,
    lookup: &dyn SignerLookup,
    items: Vec<RawItem<'_>>,
) -> Vec<Result<Entry, Refused>> {
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    let workers = cores.min(MAX_WORKERS).min(items.len() / MIN_PER_WORKER);
    if workers < 2 {
        return items
            .into_iter()
            .map(|item| open_entry(keys, lookup, item))
            .collect();
    }
    let part = items.len().div_ceil(workers);
    std::thread::scope(|scope| {
        let handles: Vec<_> = items
            .chunks(part)
            .map(|chunk| {
                scope.spawn(move || {
                    chunk
                        .iter()
                        .map(|item| open_entry(keys, lookup, *item))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|handle| match handle.join() {
                Ok(done) => done,
                // A panic in a worker is a panic of the check, as it was on one thread.
                Err(panic) => std::panic::resume_unwind(panic),
            })
            .collect()
    })
}

/// Opens every entry of one segment file as a reader does, checking each (the signature against
/// a certified signer, the fields, the sealed body, the bytes used) and that they chain among
/// themselves; the name the file is stored under and the entries before the segment are not
/// checked. For tools and fuzz targets.
///
/// # Errors
///
/// The error of the first entry that fails, or of the file.
pub fn open_segment(
    keys: &LogKeys<'_>,
    lookup: &dyn SignerLookup,
    file: &[u8],
) -> Result<Vec<Entry>, LogError> {
    check_segment(keys, lookup, file, None)
}

/// Hashes are compared in constant time (FS-15).
pub(crate) fn same(a: &LogEntryId, b: &LogEntryId) -> bool {
    match (
        Hash32::try_from_bytes(*a.as_bytes()),
        Hash32::try_from_bytes(*b.as_bytes()),
    ) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use std::ops::ControlFlow;

    use crypthix_testkit::{Fault, FaultBackend, MemoryBackend};
    use crypthix_types::backend::{
        BackendError, ByteRange, Capabilities, DeleteOutcome, ListEntry,
    };
    use crypthix_types::backend::{ObjectMeta, PutMode, PutOutcome, ReadMode};
    use crypthix_types::format_error::FormatError;
    use crypthix_types::store_key::StorePrefix;

    use super::*;
    use crate::test_support::{Fixture, put, stamp};
    use crate::{
        Cause, KIND_APPROVAL, KIND_COMMIT, MAX_SEGMENT_ENTRIES, ORDINARY_QUOTA, PROTECTED_QUOTA,
    };

    fn segments(backend: &MemoryBackend) -> Vec<StoreKey> {
        let mut keys = Vec::new();
        backend
            .list(StorePrefix::Log, &mut |entry| {
                if let ListEntry::File { key, .. } = entry {
                    keys.push(key);
                }
                ControlFlow::Continue(())
            })
            .expect("lists");
        keys
    }

    fn append(
        f: &Fixture,
        tail: &Tail,
        root_seq: u64,
        drafts: &[Draft],
    ) -> Result<Appended, LogError> {
        let lookup = f.lookup();
        f.log(&lookup)
            .append(&f.entry_signer(), tail, stamp(root_seq), drafts)
    }

    /// The one-by-one check the threaded one must agree with: the first failure in order.
    fn one_by_one(f: &Fixture, file: &[u8]) -> Result<usize, (Option<u64>, Cause)> {
        let lookup = f.lookup();
        let keys = f.keys();
        let mut before: Option<Entry> = None;
        let mut count = 0;
        for item in parse_segment(file).map_err(|e| (None, Cause::Format(e)))? {
            let entry = open_entry(&keys, &lookup, item)
                .map_err(|(seq, cause)| (seq.map(LogSeq::get), cause))?;
            if let Some(b) = &before {
                let linked = b.seq.checked_next() == Some(entry.seq)
                    && entry.prev_hash.is_some_and(|p| same(&p, &b.hash));
                if !linked {
                    return Err((Some(entry.seq.get()), Cause::Format(FormatError::Rollback)));
                }
            }
            before = Some(entry);
            count += 1;
        }
        Ok(count)
    }

    #[test]
    fn the_threaded_check_names_the_same_first_bad_entry_as_one_by_one() {
        let f = Fixture::new();
        let drafts: Vec<Draft> = (0..200)
            .map(|n| put(u8::try_from(n + 1).expect("n")))
            .collect();
        let done = append(&f, &Tail::empty(), 1, &drafts).expect("appends");
        let file = f.backend.file(&done.key).expect("stored");
        let lookup = f.lookup();
        let threaded = |file: &[u8]| {
            f.log(&lookup)
                .check_segment(file, None)
                .map(|entries| entries.len())
                .map_err(|e| (e.seq.map(LogSeq::get), e.cause))
        };
        assert_eq!(threaded(&file), Ok(200));
        assert_eq!(one_by_one(&f, &file), Ok(200));
        // Damage the body of entries 150 and 60: the first in order is named, whatever thread
        // met which first.
        let items = parse_segment(&file).expect("parses");
        let at = |n: usize| {
            let bytes = items[n].as_bytes();
            bytes.as_ptr() as usize - file.as_ptr() as usize + bytes.len() / 2
        };
        let (a, b) = (at(150), at(60));
        drop(items);
        for damage in [vec![a], vec![b], vec![a, b]] {
            let mut bad = file.clone();
            for place in damage {
                bad[place] ^= 0x01;
            }
            let expected = one_by_one(&f, &bad);
            assert!(expected.is_err());
            assert_eq!(threaded(&bad), expected);
        }
    }

    #[test]
    fn an_append_writes_one_segment_named_by_its_last_entry_and_returns_the_head() {
        let f = Fixture::new();
        let done = append(&f, &Tail::empty(), 1, &[put(1), put(2), put(3)]).expect("appends");
        assert_eq!(done.head.seq.get(), 3);
        assert_eq!(done.entries, 3);
        assert_eq!(
            done.key,
            StoreKey::LogSegment(done.head.seq, done.head.hash)
        );
        assert_eq!(segments(&f.backend), vec![done.key]);
        assert_eq!(done.tail.head(), Some(done.head));
        assert!(done.tail.used().ordinary > 0);
        assert_eq!(done.tail.used().protected, 0);
        let file = f.backend.file(&done.key).expect("stored");
        assert_eq!(&file[..8], b"\x89CHX\r\n\x1a\n");
        assert!(
            !file.windows(16).any(|w| w == [1_u8; 16]),
            "details are sealed"
        );
    }

    #[test]
    fn the_next_append_continues_the_chain_and_read_tail_finds_the_same_tail() {
        let f = Fixture::new();
        let first = append(&f, &Tail::empty(), 1, &[put(1), put(2)]).expect("appends");
        let second = append(&f, &first.tail, 2, &[put(3)]).expect("appends");
        assert_eq!(second.head.seq.get(), 3);
        assert_eq!(segments(&f.backend).len(), 2);
        let lookup = f.lookup();
        let tail = f.log(&lookup).read_tail(second.head).expect("reads");
        assert_eq!(tail, second.tail);
        assert_eq!(
            f.log(&lookup).read_tail(first.head).expect("reads"),
            first.tail
        );
    }

    #[test]
    fn nothing_is_written_for_no_draft_or_a_refused_draft() {
        let f = Fixture::new();
        let err = |result: Result<Appended, LogError>| result.expect_err("refused").format();
        assert_eq!(
            err(append(&f, &Tail::empty(), 1, &[])),
            Some(FormatError::Schema)
        );
        let exact: Vec<Draft> = (0..MAX_SEGMENT_ENTRIES).map(|_| put(1)).collect();
        assert_eq!(segments(&f.backend), Vec::<StoreKey>::new());
        let bad = Draft {
            kind: 1,
            details: vec![0x18, 0x01],
        };
        assert_eq!(
            err(append(&f, &Tail::empty(), 1, &[put(1), bad])),
            Some(FormatError::NonCanonical)
        );
        assert!(
            segments(&f.backend).is_empty(),
            "the first draft was not written alone"
        );
        let done = append(&f, &Tail::empty(), 1, &exact).expect("exactly the limit");
        assert_eq!(done.entries, MAX_SEGMENT_ENTRIES as u64);
    }

    #[test]
    fn more_drafts_than_a_segment_holds_go_into_chained_segments() {
        // A commit may make more objects than one segment holds (4,097 puts): the entries go
        // into two segments that chain, and read_tail of the last head checks the last one.
        let f = Fixture::new();
        let many: Vec<Draft> = (0..=MAX_SEGMENT_ENTRIES).map(|_| put(1)).collect();
        let done = append(&f, &Tail::empty(), 1, &many).expect("two segments");
        assert_eq!(done.entries, MAX_SEGMENT_ENTRIES as u64 + 1);
        assert_eq!(done.head.seq.get(), MAX_SEGMENT_ENTRIES as u64 + 1);
        let keys = segments(&f.backend);
        assert_eq!(keys.len(), 2);
        assert!(keys.contains(&done.key));
        let lookup = f.lookup();
        let tail = f.log(&lookup).read_tail(done.head).expect("reads");
        assert_eq!(tail, done.tail);
    }

    #[test]
    fn a_sequence_number_that_would_overflow_is_a_limit_and_nothing_is_written() {
        let f = Fixture::new();
        let head = LogHead {
            seq: LogSeq::try_new(u64::MAX - 1).expect("a sequence number"),
            hash: LogEntryId::try_from_bytes([7; 32]).expect("hash"),
        };
        let tail = Tail::for_test(Some(head), Used::default());
        let refused = append(&f, &tail, 1, &[put(1), put(2)]).expect_err("overflow");
        assert_eq!(refused.format(), Some(FormatError::Limit));
        assert_eq!(segments(&f.backend).len(), 0);
    }

    #[test]
    fn a_full_ordinary_quota_refuses_ordinary_entries_and_still_takes_approvals() {
        // M-31: a flood of ordinary entries cannot push approvals out.
        let f = Fixture::new();
        let head = append(&f, &Tail::empty(), 1, &[put(1)])
            .expect("appends")
            .head;
        let full = Tail::for_test(
            Some(head),
            Used {
                ordinary: ORDINARY_QUOTA,
                protected: 0,
            },
        );
        let refused = append(&f, &full, 2, &[put(2)]).expect_err("full");
        assert_eq!(refused.format(), Some(FormatError::Limit));
        let approval = Draft {
            kind: KIND_APPROVAL,
            details: vec![0xa0],
        };
        let done = append(&f, &full, 2, std::slice::from_ref(&approval)).expect("an approval fits");
        assert!(done.tail.used().protected > 0);
        assert_eq!(done.tail.used().ordinary, ORDINARY_QUOTA);
        let full_protected = Tail::for_test(
            Some(head),
            Used {
                ordinary: 0,
                protected: PROTECTED_QUOTA,
            },
        );
        assert_eq!(
            append(&f, &full_protected, 2, &[approval])
                .expect_err("full")
                .format(),
            Some(FormatError::Limit)
        );
        assert!(append(&f, &full_protected, 2, &[put(2)]).is_ok());
    }

    /// Appends one entry through a [`FaultBackend`] that injects `fault`, and returns the result,
    /// the backend and whether the fault took effect.
    fn faulted(fault: Fault) -> (Result<Appended, LogError>, FaultBackend<MemoryBackend>) {
        let f = Fixture::new();
        let backend = FaultBackend::new(MemoryBackend::new(), fault);
        let lookup = f.lookup();
        let log = Log::new(&backend, f.keys(), &lookup);
        let result = log.append(&f.entry_signer(), &Tail::empty(), stamp(1), &[put(1)]);
        (result, backend)
    }

    #[test]
    fn a_lost_put_reply_is_a_backend_error_though_the_segment_is_stored() {
        // The put is operation 0. The store holds the segment, but the writer cannot know it, so
        // the append fails and no head is returned for the root to name.
        let (result, backend) = faulted(Fault::LostReplyAt(0));
        assert!(backend.applied(), "the fault was reached");
        let error = result.expect_err("the reply was lost");
        assert!(matches!(
            error.cause,
            Cause::Backend(BackendError::Unavailable)
        ));
        assert_eq!(segments(backend.inner()).len(), 1);
    }

    #[test]
    fn a_put_that_fails_leaves_no_segment() {
        let (result, backend) = faulted(Fault::ErrorAt(0, BackendError::Unavailable));
        assert!(backend.applied());
        assert!(result.is_err());
        assert_eq!(segments(backend.inner()).len(), 0);
    }

    #[test]
    fn a_read_back_that_flips_a_bit_is_binding_and_gives_no_head() {
        // The uncached read-back (operation 1) is not what was written (FS-88, M-45).
        let (result, backend) = faulted(Fault::CorruptUncachedReadAt(1));
        assert!(backend.applied(), "the fault was reached");
        let error = result.expect_err("the read-back differs");
        assert_eq!(error.format(), Some(FormatError::Binding));
    }

    /// A store that answers every read with the file, one byte changed.
    struct Lying<'a>(&'a MemoryBackend);

    impl Backend for Lying<'_> {
        fn capabilities(&self) -> Capabilities {
            self.0.capabilities()
        }
        fn get(
            &self,
            key: &StoreKey,
            range: ByteRange,
            read: ReadMode,
        ) -> Result<Vec<u8>, BackendError> {
            let mut bytes = self.0.get(key, range, read)?;
            if let Some(last) = bytes.last_mut() {
                *last ^= 1;
            }
            Ok(bytes)
        }
        fn stat(&self, key: &StoreKey) -> Result<Option<ObjectMeta>, BackendError> {
            self.0.stat(key)
        }
        fn put(
            &self,
            key: &StoreKey,
            bytes: &[u8],
            mode: PutMode,
        ) -> Result<PutOutcome, BackendError> {
            self.0.put(key, bytes, mode)
        }
        fn list(
            &self,
            prefix: StorePrefix,
            visit: &mut dyn FnMut(ListEntry) -> ControlFlow<()>,
        ) -> Result<(), BackendError> {
            self.0.list(prefix, visit)
        }
        fn delete(&self, key: &StoreKey) -> Result<DeleteOutcome, BackendError> {
            self.0.delete(key)
        }
    }

    #[test]
    fn a_store_that_reads_back_other_bytes_stops_the_append() {
        // FS-88: the read-back compares what the store holds with what was written.
        let f = Fixture::new();
        let backend = Lying(&f.backend);
        let lookup = f.lookup();
        let log = Log::new(&backend, f.keys(), &lookup);
        let refused = log
            .append(&f.entry_signer(), &Tail::empty(), stamp(1), &[put(1)])
            .expect_err("a lying store");
        assert_eq!(refused.cause, Cause::Format(FormatError::Binding));
    }

    #[test]
    fn an_entry_from_a_signer_no_certificate_holds_is_not_written() {
        let f = Fixture::new();
        let mut lookup = f.lookup();
        lookup.allowed = false;
        let log = f.log(&lookup);
        let refused = log
            .append(&f.entry_signer(), &Tail::empty(), stamp(1), &[put(1)])
            .expect_err("not certified");
        assert_eq!(refused.format(), Some(FormatError::CertChain));
    }

    #[test]
    fn a_crashed_commit_leaves_a_segment_no_root_names_and_the_retry_goes_beside_it() {
        // The segment is written before the root: if the root never lands, the head the retry
        // starts from is the old one, and its segment has the same sequence number and another
        // hash (the nonce and the signature differ), so the two never collide.
        let f = Fixture::new();
        let base = append(&f, &Tail::empty(), 1, &[put(1)]).expect("appends");
        let orphan = append(&f, &base.tail, 2, &[put(2)]).expect("appends");
        let retry = append(&f, &base.tail, 2, &[put(2)]).expect("appends");
        assert_eq!(orphan.head.seq, retry.head.seq);
        assert_ne!(orphan.head.hash, retry.head.hash);
        assert_eq!(segments(&f.backend).len(), 3);
        let commit = Draft {
            kind: KIND_COMMIT,
            details: vec![0xa0],
        };
        assert!(append(&f, &retry.tail, 3, &[commit]).is_ok());
    }

    #[test]
    fn a_segment_file_opens_on_its_own_without_its_name_or_the_entries_before_it() {
        let f = Fixture::new();
        let first = append(&f, &Tail::empty(), 1, &[put(1)]).expect("appends");
        let second = append(&f, &first.tail, 2, &[put(2), put(3)]).expect("appends");
        let file = f.backend.file(&second.key).expect("stored");
        let lookup = f.lookup();
        let entries = open_segment(&f.keys(), &lookup, &file).expect("opens");
        assert_eq!(
            entries.iter().map(|e| e.seq.get()).collect::<Vec<_>>(),
            vec![2, 3]
        );
        assert_eq!(entries[1].hash, second.head.hash);
        let mut bad = file;
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(open_segment(&f.keys(), &lookup, &bad).is_err());
    }
}
