//! Snapshots (E11): the signed record of one snapshot and the retention policy that decides
//! which snapshots stay.
//!
//! A snapshot names one vault root, so creating it copies nothing (copy-on-write: the root and
//! everything below it are immutable shards). The record is a file of type `0x0C` under
//! `snapshots/<seq, 20 digits>.chx`, signed under `sig/snapshot`; the root's `snapshot_set`
//! lists the live snapshots with the hash of each record (format spec 14.1, v0.53).
//!
//! The rules of a ransomware rollback (U3) are here too, as pure functions: the clean point, what
//! to do with each file that differs from it, and which restored files need a review (M-47).

mod lock;
mod policy;
mod record;
mod rollback;

pub use lock::{
    DEFAULT_DELAY_SECS, Expiry, Reason, RetentionChange, RetentionClock, SKEW_SECS,
    TICK_MONOTONIC_SECS, TICK_SECS, classify_retention, expiry, tick_due,
};
pub use policy::{
    MAX_DAILY_DAYS, MAX_HAND, MAX_HOURLY_HOURS, MAX_PINNED, MAX_WEEKLY_WEEKS, Policy, PolicyError,
    plan_prune, plan_prune_except,
};
pub use record::{
    CertifiedKey, Listed, RECORD_FILE_LIMIT, SnapshotRecord, record_hash, seal_record,
};
pub use rollback::{
    Attribution, DETECTION_MARGIN_SECS, Decision, EPISODE_GAP_SECS, Episode,
    FIRST_ANOMALY_OPERATION, LAST_ANOMALY_OPERATION, Point, Scope, clean_point, is_anomaly_of,
    last_clean, needs_review,
};
