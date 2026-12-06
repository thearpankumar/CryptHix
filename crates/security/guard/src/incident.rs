//! When an incident opens (A15) and what it may hold: the rules, apart from any vault.
//!
//! An incident opens when the playbook froze something or when the guard logged at least
//! [`ALERT_THRESHOLD`] anomalies of one program or tree that no open incident covers. The number
//! of incidents open at once is bounded by [`MAX_OPEN`], so a flood of programs that each set off
//! an alert cannot fill the snapshot lock's holds or the owner's view (T-75, M-49), and the ones
//! that alerts alone opened by [`MAX_OPEN_ALERTS`], so a flood of alerting programs cannot take
//! the places a real freeze needs.

use crypthix_crypto::hash;
use crypthix_crypto::label::HashLabel;

/// How many anomalies of one offender (summaries of the log with an operation of 10 to 25) open
/// an incident when none of them is a freeze.
pub const ALERT_THRESHOLD: u64 = 5;

/// The most incidents open at once. An opened incident holds up to two snapshots and the lock
/// keeps 64 holds in all, so 8 leave the room of the owner's own holds.
pub const MAX_OPEN: usize = 8;

/// The most incidents open at once that alerts alone opened. The rest of [`MAX_OPEN`] is kept
/// for a freeze, which has almost no false positives (M-30), so a flood of quiet alerts from
/// programs of the user's own cannot keep a real freeze from opening its incident.
pub const MAX_OPEN_ALERTS: usize = 4;

/// The most offenders whose anomalies the owner's index counts before an incident opens (M-49,
/// as the guard's own table of identities): the one that was seen longest ago is dropped.
pub const MAX_TALLIES: usize = 16_384;

/// The most guard entries one read of the log keeps when it starts with no index (a restart): the
/// newest, so that the memory of the read does not follow the log (M-49).
pub const MAX_SCAN_EVENTS: usize = 65_536;

/// How long an incident stays in the owner's list after it opened (seconds, 90 days): the
/// retention limit of incident data (M-49). Its entries stay in the log under the log's quotas.
pub const RETENTION_SECS: u64 = 90 * 24 * 3600;

/// The most entries of the log one incident's timeline lists.
pub const MAX_TIMELINE: usize = 256;

/// What opened an incident.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Why {
    /// A freeze of a tree or of the vault.
    Freeze,
    /// Alerts at or over the threshold.
    Alerts,
}

/// Whether an offender whose incident is not open yet opens one: a freeze does when fewer than
/// [`MAX_OPEN`] incidents are open, alerts when there are [`ALERT_THRESHOLD`] of them, fewer than
/// [`MAX_OPEN`] incidents are open and fewer than [`MAX_OPEN_ALERTS`] of those were opened by
/// alerts alone (`open_alerts`).
#[must_use]
pub fn opens(froze: bool, anomalies: u64, open_now: usize, open_alerts: usize) -> Option<Why> {
    if open_now >= MAX_OPEN {
        None
    } else if froze {
        Some(Why::Freeze)
    } else if anomalies >= ALERT_THRESHOLD && open_alerts < MAX_OPEN_ALERTS {
        Some(Why::Alerts)
    } else {
        None
    }
}

/// Whether an offender has what an incident needs, the limits aside: what the owner is told when
/// one is withheld.
#[must_use]
pub fn is_due(froze: bool, anomalies: u64) -> bool {
    froze || anomalies >= ALERT_THRESHOLD
}

/// The reference a snapshot's hold carries for an incident: a hash of the incident's number, so
/// a hold names its incident and nothing else.
#[must_use]
pub fn hold_reference(incident: u64) -> [u8; 32] {
    let mut input = Vec::with_capacity(17);
    input.extend_from_slice(b"incident\0");
    input.extend_from_slice(&incident.to_be_bytes());
    *hash::hash(HashLabel::File, &input).as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_freeze_opens_at_once_and_alerts_only_at_the_threshold() {
        assert_eq!(opens(true, 1, 0, 0), Some(Why::Freeze));
        assert_eq!(opens(false, ALERT_THRESHOLD - 1, 0, 0), None);
        assert_eq!(opens(false, ALERT_THRESHOLD, 0, 0), Some(Why::Alerts));
        assert_eq!(opens(true, ALERT_THRESHOLD, 0, 0), Some(Why::Freeze));
        assert!(is_due(true, 1) && is_due(false, ALERT_THRESHOLD) && !is_due(false, 4));
    }

    #[test]
    fn nothing_opens_once_the_most_incidents_are_open() {
        assert_eq!(opens(true, 99, MAX_OPEN - 1, 0), Some(Why::Freeze));
        assert_eq!(opens(true, 99, MAX_OPEN, 0), None);
        assert_eq!(opens(false, 99, MAX_OPEN + 1, 0), None);
    }

    #[test]
    fn alerts_alone_leave_places_for_a_freeze() {
        assert_eq!(
            opens(false, 99, 3, MAX_OPEN_ALERTS - 1),
            Some(Why::Alerts),
            "the last place for alerts"
        );
        assert_eq!(opens(false, 99, 4, MAX_OPEN_ALERTS), None, "one more alert");
        assert_eq!(
            opens(true, 99, MAX_OPEN_ALERTS, MAX_OPEN_ALERTS),
            Some(Why::Freeze),
            "a freeze takes a place that alerts could not"
        );
        assert_eq!(
            opens(true, 99, MAX_OPEN - 1, MAX_OPEN_ALERTS),
            Some(Why::Freeze)
        );
        assert_eq!(opens(true, 99, MAX_OPEN, MAX_OPEN_ALERTS), None);
    }

    #[test]
    fn a_hold_reference_is_per_incident_and_never_zero() {
        assert_ne!(hold_reference(1), hold_reference(2));
        assert_eq!(hold_reference(7), hold_reference(7));
        assert_ne!(hold_reference(1), [0; 32]);
    }
}
