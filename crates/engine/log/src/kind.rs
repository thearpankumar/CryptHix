//! Entry kinds and the storage class each belongs to (format spec 15, M-31).

/// Put, kind 1.
pub const KIND_PUT: u64 = 1;
/// Snapshot, kind 6: a snapshot created, pruned or restored from (E11, ordinary quota).
pub const KIND_SNAPSHOT: u64 = 6;
/// Incident, kind 11: an incident opened or closed (A15, ordinary quota).
pub const KIND_INCIDENT: u64 = 11;
/// Restore, kind 12: a rollback to a clean snapshot (U3, ordinary quota).
pub const KIND_RESTORE: u64 = 12;
/// Rotate, kind 3.
pub const KIND_ROTATE: u64 = 3;
/// `GuardAlert`, kind 8: the deny summaries of A4 are written as this kind (ordinary quota).
pub const KIND_GUARD_ALERT: u64 = 8;
/// `PolicyChange`, kind 15 (a protected entry: M-31).
pub const KIND_POLICY_CHANGE: u64 = 15;
/// Approval, kind 18 (a protected entry: M-31).
pub const KIND_APPROVAL: u64 = 18;
/// Commit, kind 19.
pub const KIND_COMMIT: u64 = 19;

/// Which storage quota an entry counts against (M-31).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Class {
    /// Everything but approvals and policy changes.
    Ordinary,
    /// Signed approvals and policy changes: a flood of ordinary entries cannot use their room.
    Protected,
}

/// The class of a kind: approvals and policy changes are protected, every other kind, known or
/// not, is ordinary.
#[must_use]
pub const fn class_of(kind: u64) -> Class {
    match kind {
        KIND_APPROVAL | KIND_POLICY_CHANGE => Class::Protected,
        _ => Class::Ordinary,
    }
}

/// Whether `kind` is a GREASE value, `0x?A?A` (FS-22).
#[must_use]
pub const fn is_grease(kind: u64) -> bool {
    kind <= 0xffff && kind >> 8 == kind & 0xff && kind & 0x0f == 0x0a
}

/// The name of a kind of format spec 15, or `unknown` for any other.
#[must_use]
pub const fn name(kind: u64) -> &'static str {
    match kind {
        1 => "Put",
        2 => "Delete",
        3 => "Rotate",
        4 => "Retire",
        5 => "Repair",
        6 => "Snapshot",
        7 => "Rollback",
        8 => "GuardAlert",
        9 => "Freeze",
        10 => "Unfreeze",
        11 => "Incident",
        12 => "Restore",
        13 => "RestoreDrill",
        14 => "Revoke",
        15 => "PolicyChange",
        16 => "MemberChange",
        17 => "DeviceChange",
        18 => "Approval",
        19 => "Commit",
        20 => "EpochCreate",
        21 => "RootRotation",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approvals_and_policy_changes_are_protected_and_nothing_else_is() {
        // M-31: their own quota.
        assert_eq!(class_of(KIND_APPROVAL), Class::Protected);
        assert_eq!(class_of(KIND_POLICY_CHANGE), Class::Protected);
        for kind in [0, 1, 2, 3, 14, 16, 17, 19, 21, 22, 0x0a0a, u64::MAX] {
            assert_eq!(class_of(kind), Class::Ordinary, "{kind}");
        }
    }

    #[test]
    fn grease_kinds_are_the_sixteen_values_of_the_form_0x_a_0x_a() {
        // FS-22.
        let grease: Vec<u64> = (0..16)
            .map(|n| (n << 12) | 0x0a00 | (n << 4) | 0x0a)
            .collect();
        assert_eq!(grease.len(), 16);
        for kind in &grease {
            assert!(is_grease(*kind), "{kind:#x}");
        }
        for kind in [0, 1, 0x0a0b, 0x0b0a, 0x1a1a1, 0x10a0a, 21, u64::MAX] {
            assert!(!is_grease(kind), "{kind:#x}");
        }
    }

    #[test]
    fn the_names_are_those_of_the_registry() {
        let names = [
            (1, "Put"),
            (2, "Delete"),
            (3, "Rotate"),
            (4, "Retire"),
            (5, "Repair"),
            (6, "Snapshot"),
            (7, "Rollback"),
            (8, "GuardAlert"),
            (9, "Freeze"),
            (10, "Unfreeze"),
            (11, "Incident"),
            (12, "Restore"),
            (13, "RestoreDrill"),
            (14, "Revoke"),
            (15, "PolicyChange"),
            (16, "MemberChange"),
            (17, "DeviceChange"),
            (18, "Approval"),
            (19, "Commit"),
            (20, "EpochCreate"),
            (21, "RootRotation"),
        ];
        for (kind, text) in names {
            assert_eq!(name(kind), text);
        }
        for kind in [0, 22, 0x0a0a, u64::MAX] {
            assert_eq!(name(kind), "unknown", "{kind:#x}");
        }
    }
}
