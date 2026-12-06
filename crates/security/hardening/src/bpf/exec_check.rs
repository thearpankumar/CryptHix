//! Reading the exec-time record (M-20): what the kernel's programs wrote when a protected
//! program was started, and when the daemon may believe it.
//!
//! The daemon never calls `bpf()`. It asks the root helper, which reads the map and answers over
//! its authenticated socket (`ExecRecord` of the helper's protocol). The resolver then compares
//! the record with what it read of the process through its pinned descriptors. A record counts
//! only for the process it was made for and only for the file the resolver sees; every other case
//! is told as itself, and none of them stops a request: an identity without a verified record is
//! still `Degraded`, never refused for that reason alone.

use super::layout::{ExecRecord, kernel_dev};

/// Nanoseconds in one clock tick of `/proc/<pid>/stat` (`USER_HZ` is 100).
pub const NS_PER_TICK: u64 = 10_000_000;

/// Where records come from. The helper's client implements it; a test supplies its own.
pub trait ExecRecords {
    /// The newest record of the process `tgid` that started at `start_ticks` (field 22 of
    /// `/proc/<pid>/stat`).
    ///
    /// # Errors
    ///
    /// The reason the helper could not be asked or did not answer.
    fn record(&self, tgid: u32, start_ticks: u64) -> Result<Option<ExecRecord>, String>;
}

/// What the record says about a process, compared with what the resolver read.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum RecordVerdict {
    /// The record names the file the process runs, made at or after the process started: the
    /// kernel saw this exec. `kind` is what the guard knows the program as.
    Verified {
        /// `KIND_DAEMON` or `KIND_ALLOWED`.
        kind: u32,
    },
    /// No record: the program is not one the guard protects, the process started before the guard
    /// was loaded, or the map forgot the entry.
    Missing,
    /// A record made before the process started: left over, so it says nothing about this process
    /// (the rule for stale records).
    Stale,
    /// A record for another file than the one the process runs: the process ran a protected
    /// image and executed another since, or the two views of the file differ (btrfs shows a
    /// device number in `stat` that is not the superblock's).
    Mismatch,
    /// The helper could not be asked or did not answer, which is told apart from a process it
    /// has no record of: still `Degraded`, and the daemon keeps serving.
    Unavailable,
}

/// Judges `record` for the process that started at `start_ticks` and runs the file with
/// `st_dev` and `ino` (as `fstat` of its pinned executable shows them).
#[must_use]
pub fn judge(record: Option<ExecRecord>, start_ticks: u64, st_dev: u64, ino: u64) -> RecordVerdict {
    let Some(record) = record.filter(|r| r.kind != 0) else {
        return RecordVerdict::Missing;
    };
    if record.at_ns / NS_PER_TICK < start_ticks {
        return RecordVerdict::Stale;
    }
    if record.ino != ino || kernel_dev(st_dev) != Some(record.dev) {
        return RecordVerdict::Mismatch;
    }
    RecordVerdict::Verified { kind: record.kind }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bpf::layout::{KIND_ALLOWED, KIND_DAEMON};

    const START: u64 = 5_000;
    const DEV: u64 = (8 << 8) | 1;

    fn record(ino: u64, at_ticks: u64, kind: u8) -> ExecRecord {
        ExecRecord {
            dev: kernel_dev(DEV).expect("fits"),
            kind: u32::from(kind),
            ino,
            cgroup: 1,
            uid: 990,
            at_ns: at_ticks * NS_PER_TICK,
        }
    }

    #[test]
    fn a_record_for_this_file_made_after_the_start_is_verified() {
        let r = record(77, START + 1, KIND_DAEMON);
        assert_eq!(
            judge(Some(r), START, DEV, 77),
            RecordVerdict::Verified { kind: 1 }
        );
        let allowed = record(77, START, KIND_ALLOWED);
        assert_eq!(
            judge(Some(allowed), START, DEV, 77),
            RecordVerdict::Verified { kind: 2 },
            "made in the very tick of the start counts"
        );
    }

    #[test]
    fn no_record_is_missing_and_no_kind_is_no_record() {
        assert_eq!(judge(None, START, DEV, 77), RecordVerdict::Missing);
        let none = record(77, START + 1, 0);
        assert_eq!(judge(Some(none), START, DEV, 77), RecordVerdict::Missing);
    }

    #[test]
    fn a_record_older_than_the_process_is_stale_at_one_tick_below_and_not_at_the_start() {
        let old = record(77, START - 1, KIND_DAEMON);
        assert_eq!(judge(Some(old), START, DEV, 77), RecordVerdict::Stale);
        let ok = record(77, START, KIND_DAEMON);
        assert_eq!(
            judge(Some(ok), START, DEV, 77),
            RecordVerdict::Verified { kind: 1 }
        );
    }

    #[test]
    fn a_record_of_another_file_is_a_mismatch_by_inode_and_by_device() {
        let r = record(77, START + 1, KIND_DAEMON);
        assert_eq!(judge(Some(r), START, DEV, 78), RecordVerdict::Mismatch);
        assert_eq!(
            judge(Some(r), START, (9 << 8) | 1, 77),
            RecordVerdict::Mismatch
        );
        // A device the kernel's number cannot hold never matches.
        assert_eq!(
            judge(Some(r), START, 0x1000_u64 << 32, 77),
            RecordVerdict::Mismatch
        );
    }

    #[test]
    fn stale_is_judged_before_the_file_so_a_leftover_never_reads_as_a_mismatch_or_a_match() {
        let old = record(99, START - 100, KIND_DAEMON);
        assert_eq!(judge(Some(old), START, DEV, 77), RecordVerdict::Stale);
        assert_eq!(judge(Some(old), START, DEV, 99), RecordVerdict::Stale);
    }
}
