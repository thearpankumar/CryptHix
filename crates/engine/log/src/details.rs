//! The details of the entries a vault writes today, and a line of text for a list.

use std::fmt::Write;

use crypthix_types::cbor::{Decoder, Document, Encoder, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::ObjectId;
use crypthix_types::registry::SnapshotOrigin;

use crate::kind::{KIND_COMMIT, KIND_PUT, KIND_ROTATE, KIND_SNAPSHOT, is_grease, name};

/// The details of a Put: `{-1 object_id, -2 object_version}` (FS-84: an object, never a path).
///
/// # Errors
///
/// `Limit` if the encoding fails (never for these values).
pub fn put_details(object_id: &ObjectId, object_version: u64) -> Result<Vec<u8>, FormatError> {
    let mut encoder = Encoder::new();
    encoder.map(|map| {
        map.entry(-1, |e| {
            e.bytes(object_id.as_bytes());
            Ok(())
        })?;
        map.entry(-2, |e| {
            e.uint(object_version);
            Ok(())
        })
    })?;
    encoder.finish(&Limits::FORMAT_0)
}

/// The details of a Rotate: `{-1 from_epoch, -2 to_epoch}`.
///
/// # Errors
///
/// `Limit` if the encoding fails (never for these values).
pub fn rotate_details(from_epoch: u32, to_epoch: u32) -> Result<Vec<u8>, FormatError> {
    let mut encoder = Encoder::new();
    encoder.map(|map| {
        map.entry(-1, |e| {
            e.uint(u64::from(from_epoch));
            Ok(())
        })?;
        map.entry(-2, |e| {
            e.uint(u64::from(to_epoch));
            Ok(())
        })
    })?;
    encoder.finish(&Limits::FORMAT_0)
}

/// The details of a Commit: `{-1 changes}`, a commit that made no object.
///
/// # Errors
///
/// `Limit` if the encoding fails (never for these values).
pub fn commit_details(changes: u64) -> Result<Vec<u8>, FormatError> {
    let mut encoder = Encoder::new();
    encoder.map(|map| {
        map.entry(-1, |e| {
            e.uint(changes);
            Ok(())
        })
    })?;
    encoder.finish(&Limits::FORMAT_0)
}

/// The details of a Snapshot entry for a create: `{-1 1, -2 snapshot_seq, -3 root_seq,
/// -4 origin}`, the origin's code (0 timer, 1 pin, 2 hand).
///
/// # Errors
///
/// `Limit` if the encoding fails (never for these values).
pub fn snapshot_create_details(
    seq: u64,
    root_seq: u64,
    origin: SnapshotOrigin,
) -> Result<Vec<u8>, FormatError> {
    let mut encoder = Encoder::new();
    encoder.map(|map| {
        map.entry(-1, |e| {
            e.uint(SNAPSHOT_CREATE);
            Ok(())
        })?;
        map.entry(-2, |e| {
            e.uint(seq);
            Ok(())
        })?;
        map.entry(-3, |e| {
            e.uint(root_seq);
            Ok(())
        })?;
        map.entry(-4, |e| {
            e.uint(origin.code());
            Ok(())
        })
    })?;
    encoder.finish(&Limits::FORMAT_0)
}

/// The details of a Snapshot entry for a prune: `{-1 2, -2 [snapshot_seq]}`, at most 200
/// numbers (a longer list is written as several entries).
///
/// # Errors
///
/// `Limit` for more than 200 numbers.
pub fn snapshot_prune_details(seqs: &[u64]) -> Result<Vec<u8>, FormatError> {
    if seqs.len() > MAX_PRUNED_PER_ENTRY {
        return Err(FormatError::Limit);
    }
    let mut encoder = Encoder::new();
    encoder.map(|map| {
        map.entry(-1, |e| {
            e.uint(SNAPSHOT_PRUNE);
            Ok(())
        })?;
        map.entry(-2, |e| {
            e.array(|items| {
                for seq in seqs {
                    items.uint(*seq);
                }
                Ok(())
            })
        })
    })?;
    encoder.finish(&Limits::FORMAT_0)
}

/// The details of a Snapshot entry for a restore: `{-1 3, -2 snapshot_seq, -3 whole,
/// -4 changes}`; no path is named (FS-84).
///
/// # Errors
///
/// `Limit` if the encoding fails (never for these values).
pub fn snapshot_restore_details(
    seq: u64,
    whole: bool,
    changes: u64,
) -> Result<Vec<u8>, FormatError> {
    let mut encoder = Encoder::new();
    encoder.map(|map| {
        map.entry(-1, |e| {
            e.uint(SNAPSHOT_RESTORE);
            Ok(())
        })?;
        map.entry(-2, |e| {
            e.uint(seq);
            Ok(())
        })?;
        map.entry(-3, |e| {
            e.uint(u64::from(whole));
            Ok(())
        })?;
        map.entry(-4, |e| {
            e.uint(changes);
            Ok(())
        })
    })?;
    encoder.finish(&Limits::FORMAT_0)
}

/// The details of a Snapshot entry for the cancel of a pending change: `{-1 4, -2 id}` (E17).
///
/// # Errors
///
/// `Limit` if the encoding fails (never for these values).
pub fn snapshot_cancel_details(id: u64) -> Result<Vec<u8>, FormatError> {
    let mut encoder = Encoder::new();
    encoder.map(|map| {
        map.entry(-1, |e| {
            e.uint(SNAPSHOT_CANCEL);
            Ok(())
        })?;
        map.entry(-2, |e| {
            e.uint(id);
            Ok(())
        })
    })?;
    encoder.finish(&Limits::FORMAT_0)
}

/// The details of a Snapshot entry for a retention change that keeps more (a tightening, no
/// presence): `{-1 5, -2 [hourly_hours, daily_days, weekly_weeks]}` (E17).
///
/// # Errors
///
/// `Limit` if the encoding fails (never for these values).
pub fn snapshot_retention_details(windows: [u64; 3]) -> Result<Vec<u8>, FormatError> {
    let mut encoder = Encoder::new();
    encoder.map(|map| {
        map.entry(-1, |e| {
            e.uint(SNAPSHOT_RETENTION);
            Ok(())
        })?;
        map.entry(-2, |e| {
            e.array(|items| {
                for window in windows {
                    items.uint(window);
                }
                Ok(())
            })
        })
    })?;
    encoder.finish(&Limits::FORMAT_0)
}

/// The details of a Snapshot entry for a pending change that took effect: `{-1 6, -2 id,
/// -3 kind (1 delete, 2 unpin, 3 retention), -4 snapshot_seq (0 for retention)}` (E17).
///
/// # Errors
///
/// `Limit` if the encoding fails (never for these values).
pub fn snapshot_apply_details(id: u64, kind: u64, seq: u64) -> Result<Vec<u8>, FormatError> {
    let mut encoder = Encoder::new();
    encoder.map(|map| {
        map.entry(-1, |e| {
            e.uint(SNAPSHOT_APPLY);
            Ok(())
        })?;
        map.entry(-2, |e| {
            e.uint(id);
            Ok(())
        })?;
        map.entry(-3, |e| {
            e.uint(kind);
            Ok(())
        })?;
        map.entry(-4, |e| {
            e.uint(seq);
            Ok(())
        })
    })?;
    encoder.finish(&Limits::FORMAT_0)
}

/// The details of a Snapshot entry for a tick of the hourly timer: `{-1 7, -2 ticks}` (E17).
///
/// # Errors
///
/// `Limit` if the encoding fails (never for these values).
pub fn snapshot_tick_details(ticks: u64) -> Result<Vec<u8>, FormatError> {
    let mut encoder = Encoder::new();
    encoder.map(|map| {
        map.entry(-1, |e| {
            e.uint(SNAPSHOT_TICK);
            Ok(())
        })?;
        map.entry(-2, |e| {
            e.uint(ticks);
            Ok(())
        })
    })?;
    encoder.finish(&Limits::FORMAT_0)
}

/// The most snapshot numbers one prune entry names.
pub const MAX_PRUNED_PER_ENTRY: usize = 200;
const SNAPSHOT_CREATE: u64 = 1;
const SNAPSHOT_PRUNE: u64 = 2;
const SNAPSHOT_RESTORE: u64 = 3;
const SNAPSHOT_CANCEL: u64 = 4;
const SNAPSHOT_RETENTION: u64 = 5;
const SNAPSHOT_APPLY: u64 = 6;
const SNAPSHOT_TICK: u64 = 7;

/// One line for a list: the name of the kind and what its details say, never a path or content.
#[must_use]
pub fn describe(kind: u64, details: &[u8]) -> String {
    if is_grease(kind) {
        return format!("GREASE kind {kind:#x} (skipped)");
    }
    if let Some(line) = crate::admin_details::describe_admin(kind, details) {
        return line;
    }
    let label = name(kind);
    if label == "unknown" {
        return format!("unknown kind {kind}");
    }
    let said = if kind == crate::KIND_RESTORE {
        said_restore(details)
    } else if kind == crate::KIND_INCIDENT {
        said_incident(details)
    } else {
        Document::parse(details, &Limits::FORMAT_0)
            .ok()
            .and_then(|document| said(kind, document.root()))
    };
    match (kind, said) {
        (_, Some(text)) => text,
        (KIND_PUT | KIND_ROTATE | KIND_COMMIT, None) => format!("{label} (details not understood)"),
        _ => label.to_owned(),
    }
}

fn said_incident(details: &[u8]) -> Option<String> {
    Some(match crate::IncidentRecord::decode(details).ok()? {
        crate::IncidentRecord::Open(open) => {
            let why = match open.trigger {
                crate::Trigger::Freeze => "a freeze",
                crate::Trigger::Alerts => "alerts",
            };
            let clean = open
                .clean
                .map_or_else(String::new, |seq| format!(", clean snapshot {seq}"));
            format!("Incident opened by {why}: {} anomalies{clean}", open.alerts)
        }
        crate::IncidentRecord::Close(close) => {
            let names: Vec<&str> = [
                (crate::ACTION_ROLLBACK, "rollback"),
                (crate::ACTION_ROTATE, "rotate"),
                (crate::ACTION_REVOKE, "revoke"),
                (crate::ACTION_UNFREEZE, "unfreeze"),
            ]
            .iter()
            .filter(|(bit, _)| close.actions & bit != 0)
            .map(|(_, name)| *name)
            .collect();
            let taken = if names.is_empty() {
                "no action".to_owned()
            } else {
                names.join(", ")
            };
            format!("Incident {} closed: {taken}", close.incident)
        }
    })
}

fn said_restore(details: &[u8]) -> Option<String> {
    let record = crate::RestoreRecord::decode(details).ok()?;
    let what = if record.scope == crate::RestoreScope::Vault {
        "the vault"
    } else {
        "the affected files"
    };
    Some(format!(
        "Rollback of {what} to snapshot {}: {} changes, {} collisions kept as they are, {} clean \
         edits kept, {} flagged for review",
        record.snapshot, record.changes, record.collisions, record.kept, record.flagged
    ))
}

fn said(kind: u64, details: Decoder<'_>) -> Option<String> {
    let mut map = details.map().ok()?;
    match kind {
        KIND_PUT => {
            let object = map.required(-1).ok()?.bytes_exact::<16>().ok()?;
            let version = map.required(-2).ok()?.uint().ok()?;
            let hex = object.iter().fold(String::new(), |mut text, byte| {
                let _ = write!(text, "{byte:02x}");
                text
            });
            Some(format!("Put object {hex} version {version}"))
        }
        KIND_ROTATE => {
            let from = map.required(-1).ok()?.uint().ok()?;
            let to = map.required(-2).ok()?.uint().ok()?;
            Some(format!("Rotate epoch {from} to {to}"))
        }
        KIND_COMMIT => {
            let changes = map.required(-1).ok()?.uint().ok()?;
            Some(format!("Commit of {changes} changes"))
        }
        KIND_SNAPSHOT => said_snapshot(&mut map),
        _ => None,
    }
}

fn said_snapshot(map: &mut crypthix_types::cbor::MapReader<'_>) -> Option<String> {
    match map.required(-1).ok()?.uint().ok()? {
        SNAPSHOT_CREATE => {
            let seq = map.required(-2).ok()?.uint().ok()?;
            let root = map.required(-3).ok()?.uint().ok()?;
            let tail = match SnapshotOrigin::from_code(map.required(-4).ok()?.uint().ok()?).ok()? {
                SnapshotOrigin::Pin => ", pinned",
                SnapshotOrigin::Hand => ", by hand",
                _ => "",
            };
            Some(format!("Snapshot {seq} created of root {root}{tail}"))
        }
        SNAPSHOT_PRUNE => {
            let mut seqs = Vec::new();
            for item in map.required(-2).ok()?.array().ok()? {
                seqs.push(item.ok()?.uint().ok()?.to_string());
            }
            Some(format!("Snapshots {} pruned", seqs.join(", ")))
        }
        SNAPSHOT_RESTORE => {
            let seq = map.required(-2).ok()?.uint().ok()?;
            let whole = map.required(-3).ok()?.uint().ok()? == 1;
            let changes = map.required(-4).ok()?.uint().ok()?;
            let what = if whole { "the vault" } else { "a path" };
            Some(format!(
                "Restore of {what} from snapshot {seq} with {changes} changes"
            ))
        }
        SNAPSHOT_CANCEL => {
            let id = map.required(-2).ok()?.uint().ok()?;
            Some(format!("Pending change {id} cancelled"))
        }
        SNAPSHOT_TICK => {
            let ticks = map.required(-2).ok()?.uint().ok()?;
            Some(format!("Timer tick {ticks}"))
        }
        SNAPSHOT_RETENTION => {
            let mut parts = map.required(-2).ok()?.array().ok()?;
            let hours = parts.next()?.ok()?.uint().ok()?;
            let days = parts.next()?.ok()?.uint().ok()?;
            let weeks = parts.next()?.ok()?.uint().ok()?;
            Some(format!(
                "Retention raised to {hours} hours, {days} days, {weeks} weeks"
            ))
        }
        SNAPSHOT_APPLY => {
            let id = map.required(-2).ok()?.uint().ok()?;
            let kind = map.required(-3).ok()?.uint().ok()?;
            let seq = map.required(-4).ok()?.uint().ok()?;
            let what = match kind {
                1 => format!("delete of snapshot {seq}"),
                2 => format!("unpin of snapshot {seq}"),
                3 => "retention change".to_owned(),
                _ => return None,
            };
            Some(format!("Pending change {id} applied: {what}"))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{KIND_APPROVAL, KIND_COMMIT, KIND_PUT, KIND_ROTATE, KIND_SNAPSHOT};

    #[test]
    fn details_are_deterministic_cbor_maps_that_describe_themselves() {
        let id = ObjectId::try_from_bytes([0xab; 16]).expect("id");
        let put = put_details(&id, 3).expect("encodes");
        assert_eq!(put[0], 0xa2, "a map of two entries");
        assert_eq!(
            describe(KIND_PUT, &put),
            format!("Put object {} version 3", "ab".repeat(16))
        );
        let rotate = rotate_details(1, 2).expect("encodes");
        assert_eq!(describe(KIND_ROTATE, &rotate), "Rotate epoch 1 to 2");
        let commit = commit_details(4).expect("encodes");
        assert_eq!(describe(KIND_COMMIT, &commit), "Commit of 4 changes");
        // An entry of a kind this reader does not know, or details that do not fit the kind, is
        // shown as what it is and never fails a list.
        assert_eq!(describe(0x0a0a, &put), "GREASE kind 0xa0a (skipped)");
        assert_eq!(describe(22, &put), "unknown kind 22");
        assert_eq!(describe(KIND_APPROVAL, &[0xa0]), "Approval");
        assert_eq!(describe(KIND_PUT, &commit), "Put (details not understood)");
        assert_eq!(describe(KIND_PUT, &[0xff]), "Put (details not understood)");
    }

    #[test]
    fn a_restore_entry_says_what_was_put_back_and_never_names_a_path() {
        let record = crate::RestoreRecord {
            snapshot: 7,
            scope: crate::RestoreScope::Affected,
            presence: crate::Presence::Polkit,
            changes: 500,
            collisions: 2,
            kept: 40,
            flagged: 3,
            flagged_paths: vec![[1; 32]],
            offender: None,
            pinned: None,
        };
        let text = describe(crate::KIND_RESTORE, &record.encode().expect("encodes"));
        assert_eq!(
            text,
            "Rollback of the affected files to snapshot 7: 500 changes, 2 collisions kept as they are, \
             40 clean edits kept, 3 flagged for review"
        );
        assert_eq!(describe(crate::KIND_RESTORE, &[0xa0]), "Restore");
    }

    #[test]
    fn an_incident_line_says_the_number_the_trigger_and_the_actions_and_no_hash() {
        let open = crate::IncidentRecord::Open(crate::IncidentOpen {
            trigger: crate::Trigger::Freeze,
            offender: [9; 32],
            first_anomaly: 100,
            alerts: 4,
            clean: Some(3),
            pinned: None,
        });
        assert_eq!(
            describe(crate::KIND_INCIDENT, &open.encode().expect("encodes")),
            "Incident opened by a freeze: 4 anomalies, clean snapshot 3"
        );
        let close = crate::IncidentRecord::Close(crate::IncidentClose {
            incident: 40,
            presence: crate::Presence::Passphrase,
            actions: crate::ACTION_ROLLBACK | crate::ACTION_REVOKE,
            action_seqs: vec![41],
        });
        assert_eq!(
            describe(crate::KIND_INCIDENT, &close.encode().expect("encodes")),
            "Incident 40 closed: rollback, revoke"
        );
        assert_eq!(describe(crate::KIND_INCIDENT, &[0xa0]), "Incident");
    }

    #[test]
    fn a_tick_entry_says_the_count() {
        let tick = snapshot_tick_details(12).expect("encodes");
        assert_eq!(describe(KIND_SNAPSHOT, &tick), "Timer tick 12");
    }

    #[test]
    fn the_lock_entries_say_what_was_done() {
        let cancel = snapshot_cancel_details(3).expect("encodes");
        assert_eq!(
            describe(KIND_SNAPSHOT, &cancel),
            "Pending change 3 cancelled"
        );
        let raised = snapshot_retention_details([48, 30, 12]).expect("encodes");
        assert_eq!(
            describe(KIND_SNAPSHOT, &raised),
            "Retention raised to 48 hours, 30 days, 12 weeks"
        );
        let applied = snapshot_apply_details(3, 1, 7).expect("encodes");
        assert_eq!(
            describe(KIND_SNAPSHOT, &applied),
            "Pending change 3 applied: delete of snapshot 7"
        );
        let unpin = snapshot_apply_details(4, 2, 8).expect("encodes");
        assert_eq!(
            describe(KIND_SNAPSHOT, &unpin),
            "Pending change 4 applied: unpin of snapshot 8"
        );
        let retention = snapshot_apply_details(5, 3, 0).expect("encodes");
        assert_eq!(
            describe(KIND_SNAPSHOT, &retention),
            "Pending change 5 applied: retention change"
        );
    }

    #[test]
    fn a_snapshot_entry_says_what_was_done_and_never_names_a_path() {
        // E11 (v0.53): kind 6 for a create, a prune and a restore, with numbers only.
        let create = snapshot_create_details(7, 12, SnapshotOrigin::Pin).expect("encodes");
        assert_eq!(
            describe(KIND_SNAPSHOT, &create),
            "Snapshot 7 created of root 12, pinned"
        );
        let plain = snapshot_create_details(8, 13, SnapshotOrigin::Timer).expect("encodes");
        assert_eq!(
            describe(KIND_SNAPSHOT, &plain),
            "Snapshot 8 created of root 13"
        );
        let hand = snapshot_create_details(9, 14, SnapshotOrigin::Hand).expect("encodes");
        assert_eq!(
            describe(KIND_SNAPSHOT, &hand),
            "Snapshot 9 created of root 14, by hand"
        );
        let prune = snapshot_prune_details(&[1, 2, 3]).expect("encodes");
        assert_eq!(describe(KIND_SNAPSHOT, &prune), "Snapshots 1, 2, 3 pruned");
        let path = snapshot_restore_details(7, false, 4).expect("encodes");
        assert_eq!(
            describe(KIND_SNAPSHOT, &path),
            "Restore of a path from snapshot 7 with 4 changes"
        );
        let all = snapshot_restore_details(7, true, 90).expect("encodes");
        assert_eq!(
            describe(KIND_SNAPSHOT, &all),
            "Restore of the vault from snapshot 7 with 90 changes"
        );
        assert_eq!(describe(KIND_SNAPSHOT, &[0xff]), "Snapshot");
        // Every list a prune can write fits the details bound.
        let many: Vec<u64> = (u64::MAX - 199..=u64::MAX).collect();
        let long = snapshot_prune_details(&many).expect("encodes");
        assert!(long.len() <= crate::MAX_DETAILS_LEN, "{} bytes", long.len());
    }
}
