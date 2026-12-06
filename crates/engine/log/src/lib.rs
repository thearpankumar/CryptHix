//! The genome log (format spec 15, E12): an append-only, hash-chained, signed log of what
//! happens to a vault.
//!
//! Entries are signed envelopes (FS-13, nested type `0x21`) whose body is sealed under the log key
//! (FS-27): the `kind` and the details never show on a backend. They sit in immutable segments
//! under `log/`, each named by the sequence number and hash of its last entry, so the chain is
//! followed backwards from the head that a vault root commits to (FS-85) and a segment that a
//! crashed commit left behind is never reached. Nothing here knows roots, devices or keys beyond
//! the key types of `crypthix-crypto`: who may sign is asked through [`SignerLookup`], which the
//! access layer answers from the verified certificates (FS-76).

mod admin_details;
mod append;
mod canary_set;
mod chain;
mod details;
mod entry;
mod error;
mod guard_state;
mod incident_record;
mod kind;
mod restore_record;
mod segment;
mod used;

pub use admin_details::{
    AdminRecord, Answer, DenySummary, MAX_TAINT_DEPTH, MAX_TAINT_PROJECTS, MAX_TREE, OP_GUARD_LOST,
    OP_NOTIFY_DROPS, OP_RESPONSE_FREEZE_TREE, OP_RESPONSE_FREEZE_VAULT, OP_RESPONSE_REVOKE,
    OP_RESPONSE_ROTATE, OP_RESPONSE_THROTTLE, OP_SIGNAL_CANARY_CHANGED, OP_SIGNAL_CANARY_READ,
    OP_SIGNAL_HONEY_KEY, OP_SIGNAL_LOCKFILE, OP_SIGNAL_MANIFEST, OP_SIGNAL_STEERING, Presence,
    ProtectedAction, TaintSet, describe_admin,
};
pub use append::{Appended, Log, Stamp, Tail, open_segment};
pub use canary_set::{CanarySet, MAX_CANARIES};
pub use chain::ChainReport;
pub use crypthix_crypto::sign::CertifiedSigner;
pub use details::{
    MAX_PRUNED_PER_ENTRY, commit_details, describe, put_details, rotate_details,
    snapshot_apply_details, snapshot_cancel_details, snapshot_create_details,
    snapshot_prune_details, snapshot_restore_details, snapshot_retention_details,
    snapshot_tick_details,
};
pub use entry::{Draft, Entry, EntrySigner, LogKeys, MAX_DETAILS_LEN, MAX_ENTRY_LEN, SignerLookup};
pub use error::{Cause, LogError};
pub use guard_state::{GuardState, MAX_EXCEPTIONS};
pub use incident_record::{
    ACTION_REVOKE, ACTION_ROLLBACK, ACTION_ROTATE, ACTION_UNFREEZE, ACTIONS_ALL, IncidentClose,
    IncidentOpen, IncidentRecord, MAX_ACTION_SEQS, Trigger, action_words,
};
pub use kind::{
    Class, KIND_APPROVAL, KIND_COMMIT, KIND_GUARD_ALERT, KIND_INCIDENT, KIND_POLICY_CHANGE,
    KIND_PUT, KIND_RESTORE, KIND_ROTATE, KIND_SNAPSHOT,
};
pub use kind::{class_of, is_grease, name};
pub use restore_record::{MAX_FLAGGED, RestoreRecord, RestoreScope};
pub use segment::MAX_SEGMENT_ENTRIES;
pub use used::{ORDINARY_QUOTA, PROTECTED_QUOTA, Used};

#[cfg(test)]
mod test_support;
