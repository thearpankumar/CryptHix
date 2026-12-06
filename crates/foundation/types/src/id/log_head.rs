//! The head of the genome log (format spec 14.1, 15).

use crate::id::{LogEntryId, LogSeq};

/// The newest entry of the genome log: its sequence number and its hash. The vault root commits to
/// it (`log_head`, FS-85) and the device state remembers it (`last_log`, FS-81).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LogHead {
    /// The sequence number of the entry.
    pub seq: LogSeq,
    /// `H(hash/log-chain, entry)`.
    pub hash: LogEntryId,
}
