//! Walking the log from the head a root commits to, back to its first entry.

use std::ops::ControlFlow;

use crypthix_types::format_error::FormatError;
use crypthix_types::id::{LogHead, LogSeq};
use crypthix_types::store_key::StoreKey;

use crate::append::{Log, same};
use crate::entry::Entry;
use crate::error::{Cause, LogError};
use crate::kind::class_of;
use crate::used::Used;

/// What a walk of the whole chain found.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ChainReport {
    /// The head the walk started from.
    pub head: LogHead,
    /// Entries checked, which is the head's sequence number.
    pub entries: u64,
    /// Segments read.
    pub segments: u64,
    /// The bytes of entries, by class, up to and including the head.
    pub used: Used,
}

impl Log<'_> {
    /// Checks that the head `seen` (the `last_log` of the device state) is an entry of the chain
    /// that ends at `head`, with the same hash: walks back from `head` one segment at a time,
    /// checking each in full, and stops at the segment that holds `seen`, so a device whose head
    /// is one root behind reads one or two segments and no more than the entries since it last
    /// saw the log. A head that moved on along another history is a fork the equal-sequence
    /// check alone does not see (FS-85).
    ///
    /// # Errors
    ///
    /// `Rollback` for a `seen` beyond `head` or a chain with no entry at its sequence number,
    /// `Fork` for another hash there, and the errors of the segments walked.
    pub fn check_seen(&self, head: LogHead, seen: LogHead) -> Result<(), LogError> {
        let rollback = |seq| LogError::new(Some(seq), Cause::Format(FormatError::Rollback));
        if seen.seq > head.seq {
            return Err(rollback(head.seq));
        }
        let mut expect = head;
        loop {
            let key = StoreKey::LogSegment(expect.seq, expect.hash);
            let file = self.fetch(&key, expect.seq)?;
            let entries = self.check_segment(&file, Some(expect))?;
            if let Some(found) = entries.iter().find(|entry| entry.seq == seen.seq) {
                return if same(&found.hash, &seen.hash) {
                    Ok(())
                } else {
                    Err(LogError::new(
                        Some(found.seq),
                        Cause::Format(FormatError::Fork),
                    ))
                };
            }
            let first = entries.first().ok_or_else(|| {
                LogError::new(Some(expect.seq), Cause::Format(FormatError::Schema))
            })?;
            // The sequence numbers are contiguous, so a segment that starts at or below `seen`
            // holds it; a chain that begins above it has no such entry.
            let (Some(prev_hash), Some(below)) = (
                first.prev_hash,
                LogSeq::try_new(first.seq.get().saturating_sub(1)).ok(),
            ) else {
                return Err(rollback(first.seq));
            };
            expect = LogHead {
                seq: below,
                hash: prev_hash,
            };
        }
    }

    /// Checks the whole chain from `head` down to entry 1, one segment at a time (memory does not
    /// grow with the log), and calls `visit` with each entry, newest first.
    ///
    /// Every entry is checked in the order of FS-93: its signature against a certified signer
    /// (FS-76), its fields, its sealed body, its link to the entry before it and its count of
    /// bytes used. `seen` is the head this device last saw (`last_log`, FS-81): the chain must
    /// reach that entry with the same hash (`Fork` otherwise) and must not end below it
    /// (`Rollback`).
    ///
    /// # Errors
    ///
    /// The error of the newest entry that fails, with its sequence number: nothing below it can be
    /// trusted. `Rollback` for a missing segment, a gap or a head behind `seen`, `Fork` for another
    /// hash at `seen`'s sequence number.
    pub fn verify_chain(
        &self,
        head: LogHead,
        seen: Option<LogHead>,
        visit: &mut dyn FnMut(&Entry),
    ) -> Result<ChainReport, LogError> {
        self.verify_chain_until(head, seen, &mut |entry| {
            visit(entry);
            ControlFlow::Continue(())
        })
    }

    /// As [`Log::verify_chain`], but the walk ends when `visit` breaks: every entry from the head
    /// down to the one that broke is checked and linked to the signed head, and nothing below it
    /// is read, so a caller that needs only the newest entries pays only for them. The
    /// report's `entries` counts the entries visited, and the check against `seen` is made only
    /// when the walk runs to the end.
    ///
    /// # Errors
    ///
    /// As [`Log::verify_chain`], for the entries the walk reached.
    pub fn verify_chain_until(
        &self,
        head: LogHead,
        seen: Option<LogHead>,
        visit: &mut dyn FnMut(&Entry) -> ControlFlow<()>,
    ) -> Result<ChainReport, LogError> {
        if seen.is_some_and(|seen| seen.seq > head.seq) {
            return Err(LogError::new(
                Some(head.seq),
                Cause::Format(FormatError::Rollback),
            ));
        }
        let (mut expect, mut segments, mut entries_seen) = (head, 0_u64, 0_u64);
        let mut later: Option<(LogSeq, Used)> = None;
        let mut used_at_head = Used::default();
        loop {
            let key = StoreKey::LogSegment(expect.seq, expect.hash);
            let file = self.fetch(&key, expect.seq)?;
            let entries = self.check_segment(&file, Some(expect))?;
            segments += 1;
            for entry in entries.iter().rev() {
                // The bytes used move by the entry's own length, in its own class.
                let after = entry.used_before.plus(class_of(entry.kind), entry.len);
                // The entry above this one carries the count that must be this one's plus its own
                // length; when it is not, that entry (the one that states it) is the bad one.
                match (later, after) {
                    (None, Some(after)) => used_at_head = after,
                    (Some((_, next)), Some(after)) if next == after => {}
                    (Some((above, _)), _) => {
                        return Err(LogError::new(
                            Some(above),
                            Cause::Format(FormatError::Binding),
                        ));
                    }
                    (None, None) => {
                        return Err(LogError::new(
                            Some(entry.seq),
                            Cause::Format(FormatError::Limit),
                        ));
                    }
                }
                later = Some((entry.seq, entry.used_before));
                if seen.is_some_and(|seen| seen.seq == entry.seq && !same(&seen.hash, &entry.hash))
                {
                    return Err(LogError::new(
                        Some(entry.seq),
                        Cause::Format(FormatError::Fork),
                    ));
                }
                entries_seen += 1;
                if visit(entry).is_break() {
                    return Ok(ChainReport {
                        head,
                        entries: entries_seen,
                        segments,
                        used: used_at_head,
                    });
                }
            }
            let Some(first) = entries.first() else {
                return Err(LogError::new(
                    Some(expect.seq),
                    Cause::Format(FormatError::Schema),
                ));
            };
            let Some(prev_hash) = first.prev_hash else {
                // Entry 1: nothing before it, nothing used.
                if first.used_before != Used::default() {
                    return Err(LogError::new(
                        Some(first.seq),
                        Cause::Format(FormatError::Binding),
                    ));
                }
                break;
            };
            let Some(below) = LogSeq::try_new(first.seq.get() - 1).ok() else {
                return Err(LogError::new(
                    Some(first.seq),
                    Cause::Format(FormatError::Schema),
                ));
            };
            expect = LogHead {
                seq: below,
                hash: prev_hash,
            };
        }
        Ok(ChainReport {
            head,
            entries: entries_seen,
            segments,
            used: used_at_head,
        })
    }
}

#[cfg(test)]
mod tests {
    use crypthix_types::backend::{Backend, ListEntry};
    use crypthix_types::format_error::FormatError;
    use crypthix_types::id::{LogEntryId, LogSeq, RootSeq};
    use crypthix_types::store_key::{StoreKey, StorePrefix};

    use super::*;
    use crate::append::{Appended, Tail};
    use crate::test_support::{Fixture, put, stamp};
    use crate::{Cause, Draft, KIND_APPROVAL};

    /// Three single-entry commits.
    fn three(f: &Fixture) -> Vec<Appended> {
        let lookup = f.lookup();
        let log = f.log(&lookup);
        let mut tail = Tail::empty();
        let mut out = Vec::new();
        for n in 1..=3_u8 {
            let done = log
                .append(&f.entry_signer(), &tail, stamp(u64::from(n)), &[put(n)])
                .expect("appends");
            tail = done.tail;
            out.push(done);
        }
        out
    }

    fn walk(
        f: &Fixture,
        head: LogHead,
        seen: Option<LogHead>,
    ) -> Result<(ChainReport, Vec<u64>), LogError> {
        let lookup = f.lookup();
        let mut seqs = Vec::new();
        let report = f
            .log(&lookup)
            .verify_chain(head, seen, &mut |e| seqs.push(e.seq.get()))?;
        Ok((report, seqs))
    }

    fn fail(f: &Fixture, head: LogHead, seen: Option<LogHead>) -> (Option<u64>, Cause) {
        let error = walk(f, head, seen).expect_err("refused");
        (error.seq.map(LogSeq::get), error.cause)
    }

    #[test]
    fn a_whole_chain_verifies_newest_first_and_the_report_counts_it() {
        let f = Fixture::new();
        let done = three(&f);
        let head = done[2].head;
        let (report, seqs) = walk(&f, head, None).expect("verifies");
        assert_eq!(seqs, vec![3, 2, 1]);
        assert_eq!((report.entries, report.segments, report.head), (3, 3, head));
        assert_eq!(report.used, done[2].tail.used());
        // An older head verifies as a chain of its own.
        assert_eq!(walk(&f, done[0].head, None).expect("verifies").0.entries, 1);
    }

    #[test]
    fn a_segment_of_several_entries_is_one_read() {
        let f = Fixture::new();
        let lookup = f.lookup();
        let log = f.log(&lookup);
        let first = log
            .append(
                &f.entry_signer(),
                &Tail::empty(),
                stamp(1),
                &[put(1), put(2)],
            )
            .expect("ok");
        let second = log
            .append(
                &f.entry_signer(),
                &first.tail,
                stamp(2),
                &[put(3), put(4), put(5)],
            )
            .expect("ok");
        let (report, seqs) = walk(&f, second.head, None).expect("verifies");
        assert_eq!(seqs, vec![5, 4, 3, 2, 1]);
        assert_eq!((report.entries, report.segments), (5, 2));
    }

    #[test]
    fn a_head_with_no_segment_is_a_rollback_naming_that_entry() {
        let f = Fixture::new();
        let done = three(&f);
        let nowhere = LogHead {
            seq: done[2].head.seq,
            hash: LogEntryId::try_from_bytes([8; 32]).expect("hash"),
        };
        assert_eq!(
            fail(&f, nowhere, None),
            (Some(3), Cause::Format(FormatError::Rollback))
        );
    }

    #[test]
    fn a_missing_middle_segment_cuts_the_chain_at_the_entry_above_it() {
        let f = Fixture::new();
        let done = three(&f);
        let _ = f.backend.delete(&done[1].key).expect("deletes");
        assert_eq!(
            fail(&f, done[2].head, None),
            (Some(2), Cause::Format(FormatError::Rollback))
        );
    }

    #[test]
    fn the_head_a_device_saw_must_be_on_the_chain_and_not_ahead_of_it() {
        let f = Fixture::new();
        let done = three(&f);
        // The device state is one root behind: the saw-head is an older entry of the chain.
        assert!(walk(&f, done[2].head, Some(done[1].head)).is_ok());
        assert!(walk(&f, done[2].head, Some(done[2].head)).is_ok());
        // A log that ends below what the device saw is a rollback, whatever it contains.
        assert_eq!(
            fail(&f, done[0].head, Some(done[2].head)).1,
            Cause::Format(FormatError::Rollback)
        );
        // Another entry at a sequence number the device saw is a fork.
        let forged = LogHead {
            seq: done[1].head.seq,
            hash: LogEntryId::try_from_bytes([7; 32]).expect("hash"),
        };
        assert_eq!(
            fail(&f, done[2].head, Some(forged)),
            (Some(2), Cause::Format(FormatError::Fork))
        );
    }

    #[test]
    fn two_histories_that_branch_at_one_entry_are_a_fork_to_a_device_that_saw_the_other() {
        // The commit that crashed after its segment and the retry that landed.
        let f = Fixture::new();
        let lookup = f.lookup();
        let log = f.log(&lookup);
        let base = log
            .append(&f.entry_signer(), &Tail::empty(), stamp(1), &[put(1)])
            .expect("ok");
        let a = log
            .append(&f.entry_signer(), &base.tail, stamp(2), &[put(2)])
            .expect("ok");
        let b = log
            .append(&f.entry_signer(), &base.tail, stamp(2), &[put(2)])
            .expect("ok");
        assert!(walk(&f, a.head, None).is_ok() && walk(&f, b.head, None).is_ok());
        assert_eq!(
            fail(&f, b.head, Some(a.head)),
            (Some(2), Cause::Format(FormatError::Fork))
        );
    }

    #[test]
    fn a_walk_that_breaks_reads_nothing_below_the_entry_it_stopped_at() {
        let f = Fixture::new();
        let done = three(&f);
        let lookup = f.lookup();
        let mut seqs = Vec::new();
        let report = f
            .log(&lookup)
            .verify_chain_until(done[2].head, None, &mut |e| {
                seqs.push(e.seq.get());
                if e.seq.get() == 2 {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            })
            .expect("verifies as far as it goes");
        assert_eq!(seqs, vec![3, 2]);
        assert_eq!(report.entries, 2);
        // The first segment is gone, and the walk that stopped above it does not miss it; the
        // whole walk does.
        let _ = f.backend.delete(&done[0].key).expect("deletes");
        let stopped = f
            .log(&lookup)
            .verify_chain_until(done[2].head, None, &mut |e| {
                if e.seq.get() == 2 {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            });
        assert!(stopped.is_ok());
        assert!(walk(&f, done[2].head, None).is_err());
    }

    #[test]
    fn a_changed_byte_anywhere_in_a_segment_is_refused_and_names_an_entry() {
        let f = Fixture::new();
        let done = three(&f);
        let key = done[1].key;
        let file = f.backend.file(&key).expect("stored");
        for at in 0..file.len() {
            let mut bad = file.clone();
            bad[at] ^= 0x01;
            let _ = f
                .backend
                .put(&key, &bad, crypthix_types::backend::PutMode::Replace)
                .expect("replaces");
            let error = walk(&f, done[2].head, None).expect_err(&format!("byte {at} accepted"));
            assert!(error.seq.is_some() || at < 20, "byte {at}: {error}");
        }
        let _ = f
            .backend
            .put(&key, &file, crypthix_types::backend::PutMode::Replace)
            .expect("restores");
        assert!(walk(&f, done[2].head, None).is_ok());
    }

    #[test]
    fn a_segment_under_another_name_is_a_name_mismatch() {
        let f = Fixture::new();
        let done = three(&f);
        // Entry 3's file under the name of entry 2.
        let bytes = f.backend.file(&done[2].key).expect("stored");
        let _ = f
            .backend
            .put(
                &done[1].key,
                &bytes,
                crypthix_types::backend::PutMode::Replace,
            )
            .expect("replaces");
        assert_eq!(
            fail(&f, done[2].head, None),
            (Some(2), Cause::Format(FormatError::NameMismatch))
        );
    }

    #[test]
    fn a_signer_the_certificates_do_not_hold_fails_at_the_newest_entry() {
        let f = Fixture::new();
        let done = three(&f);
        let mut lookup = f.lookup();
        lookup.allowed = false;
        let error = f
            .log(&lookup)
            .verify_chain(done[2].head, None, &mut |_| {})
            .expect_err("refused");
        assert_eq!(
            (error.seq.map(LogSeq::get), error.cause),
            (Some(3), Cause::Format(FormatError::CertChain))
        );
    }

    #[test]
    fn a_log_of_another_vault_or_key_does_not_verify() {
        let f = Fixture::new();
        let done = three(&f);
        let other = Fixture::new();
        let lookup = f.lookup();
        let wrong_key = Log::new(&f.backend, other.keys(), &lookup);
        let error = wrong_key
            .verify_chain(done[2].head, None, &mut |_| {})
            .expect_err("refused");
        assert_eq!(error.cause, Cause::Format(FormatError::Decrypt));
    }

    #[test]
    fn the_bytes_used_are_checked_from_entry_to_entry() {
        let f = Fixture::new();
        let lookup = f.lookup();
        let log = f.log(&lookup);
        let first = log
            .append(&f.entry_signer(), &Tail::empty(), stamp(1), &[put(1)])
            .expect("ok");
        // A writer that lies about what is used (signed by the device, so every other check
        // passes): the next entry's count is not the sum.
        let lie = Tail::for_test(Some(first.head), crate::Used::default());
        let second = log
            .append(&f.entry_signer(), &lie, stamp(2), &[put(2)])
            .expect("ok");
        assert_eq!(
            fail(&f, second.head, None),
            (Some(2), Cause::Format(FormatError::Binding))
        );
    }

    #[test]
    fn the_class_of_an_entry_decides_which_count_moves() {
        let f = Fixture::new();
        let lookup = f.lookup();
        let log = f.log(&lookup);
        let approval = Draft {
            kind: KIND_APPROVAL,
            details: vec![0xa0],
        };
        let first = log
            .append(&f.entry_signer(), &Tail::empty(), stamp(1), &[put(1)])
            .expect("ok");
        let second = log
            .append(&f.entry_signer(), &first.tail, stamp(2), &[approval])
            .expect("ok");
        let (report, _) = walk(&f, second.head, None).expect("verifies");
        assert!(report.used.ordinary > 0 && report.used.protected > 0);
        assert_eq!(report.used, second.tail.used());
    }

    #[test]
    fn a_chain_whose_first_entry_is_not_entry_one_is_refused() {
        // Entry 1 removed and the chain started at 2: the walk finds a previous hash it cannot
        // follow.
        let f = Fixture::new();
        let done = three(&f);
        let _ = f.backend.delete(&done[0].key).expect("deletes");
        assert_eq!(
            fail(&f, done[2].head, None),
            (Some(1), Cause::Format(FormatError::Rollback))
        );
        let mut listed = 0;
        f.backend
            .list(StorePrefix::Log, &mut |e| {
                if matches!(
                    e,
                    ListEntry::File {
                        key: StoreKey::LogSegment(..),
                        ..
                    }
                ) {
                    listed += 1;
                }
                ControlFlow::Continue(())
            })
            .expect("lists");
        assert_eq!(listed, 2);
    }

    #[test]
    fn a_head_that_moved_on_must_descend_from_the_one_the_device_saw() {
        let f = Fixture::new();
        let a = three(&f);
        let lookup = f.lookup();
        let log = f.log(&lookup);
        let signer = f.entry_signer();
        // Another history that branches after entry 1 and gets further than the first.
        let b2 = log
            .append(&signer, &a[0].tail, stamp(2), &[put(9)])
            .expect("appends");
        let b3 = log
            .append(&signer, &b2.tail, stamp(3), &[put(8)])
            .expect("appends");
        let b4 = log
            .append(&signer, &b3.tail, stamp(4), &[put(7)])
            .expect("appends");
        let at = |head: LogHead, seen: LogHead| {
            log.check_seen(head, seen)
                .map_err(|e| (e.seq.map(LogSeq::get), e.cause))
        };
        // The same chain: the seen entry is the head, one back, or the first.
        assert_eq!(at(a[2].head, a[2].head), Ok(()));
        assert_eq!(at(a[2].head, a[1].head), Ok(()));
        assert_eq!(at(a[2].head, a[0].head), Ok(()));
        assert_eq!(at(b4.head, a[0].head), Ok(()));
        assert_eq!(at(b4.head, b2.head), Ok(()));
        // A head above the seen one that descends from another entry at its number is a fork.
        assert_eq!(
            at(b4.head, a[1].head),
            Err((Some(2), Cause::Format(FormatError::Fork)))
        );
        assert_eq!(
            at(b4.head, a[2].head),
            Err((Some(3), Cause::Format(FormatError::Fork)))
        );
        // A head below the seen one is a rollback.
        assert_eq!(
            at(a[0].head, a[2].head),
            Err((Some(1), Cause::Format(FormatError::Rollback)))
        );
    }

    #[test]
    fn a_revoked_device_keeps_what_it_signed_before_its_revocation() {
        // FS-77: a revocation poisons nothing that was true before it. The device is revoked at
        // root 3: its entries of roots 1 and 2 verify, one of root 3 or later is `Revoked`.
        let f = Fixture::new();
        let done = three(&f);
        let mut lookup = f.lookup();
        lookup.revoked_at = Some(RootSeq::try_new(3).expect("seq"));
        let log = f.log(&lookup);
        let verified = log.verify_chain(done[1].head, None, &mut |_| {});
        assert_eq!(verified.expect("history before the revocation").entries, 2);
        let refused = log
            .verify_chain(done[2].head, None, &mut |_| {})
            .expect_err("signed at the revoking root");
        assert_eq!(
            (refused.seq.map(LogSeq::get), refused.cause),
            (Some(3), Cause::Format(FormatError::Revoked))
        );
        // A revoked device appends nothing new, whatever its key.
        let refused = log
            .append(&f.entry_signer(), &done[2].tail, stamp(4), &[put(4)])
            .expect_err("revoked");
        assert_eq!(refused.format(), Some(FormatError::Revoked));
        // The same, revoked from root 1, refuses the whole history.
        lookup.revoked_at = Some(RootSeq::FIRST);
        assert_eq!(
            f.log(&lookup)
                .verify_chain(done[0].head, None, &mut |_| {})
                .expect_err("revoked from the start")
                .format(),
            Some(FormatError::Revoked)
        );
    }
}
