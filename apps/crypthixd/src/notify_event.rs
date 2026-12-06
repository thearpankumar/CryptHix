//! What the key holder tells the notices' producer about (M4): the same in a build with the
//! notifier and in one without.

use crypthix_log::DenySummary;

/// Something that happened for one user's vault, which may be worth a notice.
#[non_exhaustive]
#[derive(Clone, Debug)]
pub enum Event {
    /// A summary of the guard or the playbook, as the decider counted it (operations 10 to 26).
    Summary(DenySummary),
    /// An incident was opened; its entry number in the log.
    IncidentOpened(u64),
    /// An incident was closed; its entry number.
    IncidentClosed(u64),
    /// A ransomware rollback was made: how many files it put back.
    Rollback {
        /// Files put back.
        files: u64,
    },
    /// The KEK was rotated: by a request of the owner or for an incident.
    KekRotation,
    /// The approvals of an incident's program were withdrawn on the owner's act.
    Revoke,
}
