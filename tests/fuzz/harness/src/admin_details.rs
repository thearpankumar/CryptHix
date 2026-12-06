//! The sealed details of the approvals, policy changes and deny summaries of the genome log, on
//! hostile bytes (FS-84, FS-09, FS-20, M-31).

use crypthix_log::{
    AdminRecord, CanarySet, DenySummary, GuardState, IncidentRecord, KIND_APPROVAL,
    KIND_GUARD_ALERT, KIND_INCIDENT, KIND_POLICY_CHANGE, KIND_RESTORE, MAX_ACTION_SEQS,
    MAX_CANARIES, MAX_EXCEPTIONS, MAX_FLAGGED, MAX_TAINT_DEPTH, MAX_TAINT_PROJECTS, MAX_TREE,
    ProtectedAction, RestoreRecord, describe, describe_admin,
};

use crate::oracle::{OracleLimits, accepts};

/// Reads `data` as the details of a kind 15 or 18 entry and as those of a deny summary, and
/// checks what each is.
///
/// # Panics
///
/// If details that read are not a document the minicbor oracle accepts, do not write and read
/// back as themselves, or write longer than they were read (a writer only drops unknown
/// keys); if a summary names more than 16 tree members; if a record and a summary both read
/// from the same bytes; or if a reader panics.
#[expect(clippy::too_many_lines, reason = "one check for each kind of details")]
pub fn admin_details(data: &[u8]) {
    let record = AdminRecord::decode(data);
    let summary = DenySummary::decode(data);
    let set = CanarySet::decode(data);
    let state = GuardState::decode(data);
    let restore = RestoreRecord::decode(data);
    let incident = check_incident_details(data);
    assert!(
        [
            record.is_ok(),
            summary.is_ok(),
            set.is_ok(),
            state.is_ok(),
            restore.is_ok(),
            incident
        ]
        .into_iter()
        .filter(|reads| *reads)
        .count()
            <= 1,
        "one map read as two kinds of details"
    );
    if let Ok(set) = &set {
        assert!(
            accepts(data, &OracleLimits::FS_11),
            "a canary set read from a document the oracle refuses"
        );
        assert!(set.hashes.len() <= MAX_CANARIES, "too many canaries");
        assert!(
            set.hashes.windows(2).all(|pair| pair[0] < pair[1]),
            "hashes out of order"
        );
        let written = set.encode().expect("a set that was read can be written");
        assert_eq!(written, data, "a set is written as it was read");
    }
    if let Ok(state) = &state {
        check_state(state, data);
    }
    if let Ok(restore) = &restore {
        check_restore(restore, data);
    }
    if let Ok(record) = &record {
        assert!(
            accepts(data, &OracleLimits::FS_11),
            "a record read from a document the oracle refuses"
        );
        // A set of tainted projects belongs to the two actions that carry one, and is bounded.
        assert_eq!(
            record.taint.is_some(),
            matches!(
                record.action,
                ProtectedAction::AgentTaint | ProtectedAction::AgentReview
            ),
            "a taint set on the wrong action"
        );
        if let Some(set) = &record.taint {
            assert!(
                set.projects.len() <= MAX_TAINT_PROJECTS,
                "too many projects"
            );
            assert!(
                set.projects
                    .iter()
                    .all(|chain| chain.len() <= MAX_TAINT_DEPTH),
                "a chain too deep"
            );
        }
        let written = record
            .encode()
            .expect("a record that was read can be written");
        assert!(written.len() <= data.len(), "a written record grew");
        assert_eq!(
            AdminRecord::decode(&written).as_ref(),
            Ok(record),
            "a record does not survive a write"
        );
    }
    if let Ok(summary) = &summary {
        assert!(
            accepts(data, &OracleLimits::FS_11),
            "a summary read from a document the oracle refuses"
        );
        assert!(summary.tree.len() <= MAX_TREE, "a tree over the limit");
        let written = summary
            .encode()
            .expect("a summary that was read can be written");
        assert!(written.len() <= data.len(), "a written summary grew");
        assert_eq!(
            DenySummary::decode(&written).as_ref(),
            Ok(summary),
            "a summary does not survive a write"
        );
    }
    check_restore_line(restore.is_ok(), data);
    // A line of a list is made for what decodes and for nothing else.
    for kind in [KIND_APPROVAL, KIND_POLICY_CHANGE, KIND_GUARD_ALERT, 1] {
        let line = describe_admin(kind, data);
        let reads = match kind {
            KIND_APPROVAL | KIND_POLICY_CHANGE => record.is_ok(),
            KIND_GUARD_ALERT => record.is_ok() || summary.is_ok() || set.is_ok() || state.is_ok(),
            _ => false,
        };
        assert_eq!(line.is_some(), reads, "a line for details that do not read");
    }
}

/// What a restore entry's details that read must be (kind 12, FS-84, M-47): a snapshot, a scope
/// the log names (the type holds only those) and presence that is not none, flagged hashes
/// strictly increasing, at most 32 and no more than the count says, and a write that reads back
/// as the same record and never grows.
fn check_restore(restore: &RestoreRecord, data: &[u8]) {
    assert!(
        accepts(data, &OracleLimits::FS_11),
        "a restore read from a document the oracle refuses"
    );
    assert!(restore.snapshot >= 1, "a snapshot of 0");
    assert!(
        restore.flagged_paths.len() <= MAX_FLAGGED,
        "too many hashes"
    );
    assert!(
        u64::try_from(restore.flagged_paths.len()).is_ok_and(|n| n <= restore.flagged),
        "more hashes than the count"
    );
    assert!(
        restore
            .flagged_paths
            .windows(2)
            .all(|pair| pair[0] < pair[1]),
        "hashes out of order"
    );
    let written = restore
        .encode()
        .expect("a restore that was read can be written");
    assert!(written.len() <= data.len(), "a written restore grew");
    assert_eq!(
        RestoreRecord::decode(&written).as_ref(),
        Ok(restore),
        "a restore does not survive a write"
    );
}

/// Reads `data` as an incident entry's details, checks what reads and its line, and says whether
/// it read.
fn check_incident_details(data: &[u8]) -> bool {
    let incident = IncidentRecord::decode(data);
    if let Ok(incident) = &incident {
        check_incident(incident, data);
    }
    let line = describe(KIND_INCIDENT, data);
    assert_eq!(
        line.starts_with("Incident ") && line != "Incident",
        incident.is_ok(),
        "an incident line that does not follow its details"
    );
    incident.is_ok()
}

/// What an incident entry's details that read must be (kind 11, FS-84): numbers from 1, close
/// reports with presence, known action bits and at most 16 strictly increasing entry numbers
/// after the incident, and a write that reads back as the same record and never grows.
fn check_incident(incident: &IncidentRecord, data: &[u8]) {
    assert!(
        accepts(data, &OracleLimits::FS_11),
        "an incident read from a document the oracle refuses"
    );
    match incident {
        IncidentRecord::Open(open) => {
            assert!(open.first_anomaly >= 1, "a first anomaly of 0");
            assert!(open.alerts >= 1, "an incident that no alert opened");
            assert!(
                open.clean != Some(0) && open.pinned != Some(0),
                "snapshot 0"
            );
        }
        IncidentRecord::Close(close) => {
            assert!(close.incident >= 1, "an incident of 0");
            assert!(close.actions <= 15, "an unknown action bit");
            assert!(
                close.action_seqs.len() <= MAX_ACTION_SEQS,
                "too many numbers"
            );
            assert!(
                close.action_seqs.windows(2).all(|pair| pair[0] < pair[1]),
                "numbers out of order"
            );
            assert!(
                close.action_seqs.iter().all(|seq| *seq > close.incident),
                "an action before its incident"
            );
        }
    }
    let written = incident
        .encode()
        .expect("an incident that was read can be written");
    assert!(written.len() <= data.len(), "a written incident grew");
    assert_eq!(
        IncidentRecord::decode(&written).as_ref(),
        Ok(incident),
        "an incident does not survive a write"
    );
}

/// A restore entry always has a line: the rollback in words when its details read, and the bare
/// name when they do not, so that no number is shown for details that were not read.
fn check_restore_line(reads: bool, data: &[u8]) {
    let line = describe(KIND_RESTORE, data);
    assert_eq!(
        line.starts_with("Rollback of"),
        reads,
        "a restore line that does not follow its details"
    );
    assert!(reads || line == "Restore", "{line}");
}

/// What a guard state that reads must be.
fn check_state(state: &GuardState, data: &[u8]) {
    assert!(
        accepts(data, &OracleLimits::FS_11),
        "a guard state read from a document the oracle refuses"
    );
    assert!(
        state.exceptions.len() <= MAX_EXCEPTIONS,
        "too many exceptions"
    );
    assert!(state.learning_started > 0, "a start of zero");
    assert!(
        state.exceptions.windows(2).all(|pair| pair[0] < pair[1]),
        "hashes out of order"
    );
    let written = state
        .encode()
        .expect("a state that was read can be written");
    assert_eq!(written, data, "a state is written as it was read");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_and_garbage_read_as_nothing() {
        admin_details(&[]);
        admin_details(&[0xa0]);
        admin_details(&[0xff; 64]);
    }

    #[test]
    fn a_record_and_a_summary_pass() {
        use crypthix_log::{Answer, Presence, ProtectedAction};
        let record = AdminRecord {
            action: ProtectedAction::AlwaysApproval,
            answer: Some(Answer::Always),
            presence: Presence::Passphrase,
            approver_uid: 1000,
            approver_program: [1; 32],
            subject_program: Some([2; 32]),
            subject_path: Some([3; 32]),
            operation: Some(5),
            policy: Some([4; 32]),
            previous_policy: None,
            taint: None,
            snapshot_seq: None,
            pending_id: None,
            windows: None,
        };
        admin_details(&record.encode().expect("encodes"));
        let summary = DenySummary {
            program: [5; 32],
            path: [6; 32],
            operation: 5,
            count: 3,
            since: 1,
            until: 2,
            tree: vec![[7; 32]; MAX_TREE],
        };
        admin_details(&summary.encode().expect("encodes"));
    }

    #[test]
    fn a_taint_record_passes_and_so_does_one_with_its_set_cut_short() {
        use crypthix_log::{Presence, TaintSet};
        let record = AdminRecord {
            action: ProtectedAction::AgentTaint,
            answer: None,
            presence: Presence::None,
            approver_uid: 1000,
            approver_program: [0; 32],
            subject_program: None,
            subject_path: None,
            operation: None,
            policy: None,
            previous_policy: None,
            taint: Some(TaintSet {
                all: true,
                projects: vec![vec![[8; 32]; MAX_TAINT_DEPTH]; MAX_TAINT_PROJECTS],
            }),
            snapshot_seq: None,
            pending_id: None,
            windows: None,
        };
        let bytes = record.encode().expect("encodes");
        admin_details(&bytes);
        for cut in (0..bytes.len()).step_by(7) {
            admin_details(&bytes[..cut]);
        }
        let mut flipped = bytes;
        for at in (0..flipped.len()).step_by(11) {
            flipped[at] ^= 0x55;
            admin_details(&flipped);
            flipped[at] ^= 0x55;
        }
    }
}
