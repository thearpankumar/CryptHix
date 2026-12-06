//! The details of an Incident entry (kind 11; A15): an incident opened by the key holder when
//! the guard froze something or alerted often, and the report written when it is closed.
//!
//! An incident has no stored object of its own: it is the entry that opens it (its number is that
//! entry's sequence number) and, later, the entry that closes it. Both name programs and trees by
//! hash and log entries by sequence number, never a path or a process name (FS-84).

use crypthix_types::cbor::{Document, Encoder, Limits};
use crypthix_types::format_error::FormatError;

use crate::admin_details::{Presence, put_uint};

/// The most log entries a close report names as the actions taken.
pub const MAX_ACTION_SEQS: usize = 16;

/// What opened an incident.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Trigger {
    /// The playbook froze a tree or the vault, code 1.
    Freeze,
    /// The guard alerted at least the threshold of times, code 2.
    Alerts,
}

impl Trigger {
    /// The code written in the details.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Freeze => 1,
            Self::Alerts => 2,
        }
    }

    /// The trigger a code names, or none.
    #[must_use]
    pub const fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::Freeze),
            2 => Some(Self::Alerts),
            _ => None,
        }
    }
}

/// The one-click actions of an incident, as bits of the close report's `actions`.
pub const ACTION_ROLLBACK: u8 = 1;
/// The emergency rotation of the KEK.
pub const ACTION_ROTATE: u8 = 2;
/// The withdrawal of the offender's approvals.
pub const ACTION_REVOKE: u8 = 4;
/// The lifting of the freeze.
pub const ACTION_UNFREEZE: u8 = 8;
/// Every bit an `actions` field may hold.
pub const ACTIONS_ALL: u8 = 15;

/// The names of the actions in a report's bits, in the order of the bits: `none` for no bit.
/// One list for the key holder, the command line and the editor's view, so they cannot drift.
#[must_use]
pub fn action_words(actions: u8) -> String {
    let all = [
        (ACTION_ROLLBACK, "rollback"),
        (ACTION_ROTATE, "rotate"),
        (ACTION_REVOKE, "revoke"),
        (ACTION_UNFREEZE, "unfreeze"),
    ];
    let words: Vec<&str> = all
        .iter()
        .filter(|(bit, _)| actions & bit != 0)
        .map(|(_, word)| *word)
        .collect();
    if words.is_empty() {
        "none".to_owned()
    } else {
        words.join(", ")
    }
}

/// An incident that was opened.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct IncidentOpen {
    /// What opened it.
    pub trigger: Trigger,
    /// The program or agent tree the guard named.
    pub offender: [u8; 32],
    /// When the incident's first anomaly began, Unix seconds (from 1).
    pub first_anomaly: u64,
    /// How many anomalies of the guard the incident held when it was opened, from 1.
    pub alerts: u64,
    /// The suggested clean snapshot (U3), when one was known.
    pub clean: Option<u64>,
    /// The snapshot the freeze pinned, when one was.
    pub pinned: Option<u64>,
}

/// An incident that was closed, with the actions taken.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct IncidentClose {
    /// The incident: the sequence number of its open entry.
    pub incident: u64,
    /// How the user showed presence: never none.
    pub presence: Presence,
    /// The one-click actions that were taken, as [`ACTION_ROLLBACK`] and the others.
    pub actions: u8,
    /// The log entries that made those actions, strictly increasing, each after the incident,
    /// at most [`MAX_ACTION_SEQS`].
    pub action_seqs: Vec<u64>,
}

/// The details of a kind 11 entry.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum IncidentRecord {
    /// An incident opened, sub-kind 1.
    Open(IncidentOpen),
    /// An incident closed, sub-kind 2.
    Close(IncidentClose),
}

impl IncidentRecord {
    /// Writes the details: open `{-1 1, -2 trigger, -3 offender, -4 first anomaly, -5 alerts,
    /// [-6 clean snapshot], [-7 pinned snapshot]}`, close `{-1 2, -2 incident, -3 presence,
    /// -4 actions, -5 [log sequence numbers]}`.
    ///
    /// # Errors
    ///
    /// `Schema` for a rule the reader also refuses, `Limit` for more than [`MAX_ACTION_SEQS`]
    /// numbers.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        self.check()?;
        let mut encoder = Encoder::new();
        encoder.map(|map| match self {
            Self::Open(open) => {
                put_uint(map, -1, 1)?;
                put_uint(map, -2, u64::from(open.trigger.code()))?;
                map.entry(-3, |e| {
                    e.bytes(&open.offender);
                    Ok(())
                })?;
                put_uint(map, -4, open.first_anomaly)?;
                put_uint(map, -5, open.alerts)?;
                if let Some(clean) = open.clean {
                    put_uint(map, -6, clean)?;
                }
                if let Some(pinned) = open.pinned {
                    put_uint(map, -7, pinned)?;
                }
                Ok(())
            }
            Self::Close(close) => {
                put_uint(map, -1, 2)?;
                put_uint(map, -2, close.incident)?;
                put_uint(map, -3, u64::from(close.presence.code()))?;
                put_uint(map, -4, u64::from(close.actions))?;
                map.entry(-5, |e| {
                    e.array(|items| {
                        for seq in &close.action_seqs {
                            items.uint(*seq);
                        }
                        Ok(())
                    })
                })
            }
        })?;
        encoder.finish(&Limits::FORMAT_0)
    }

    /// The rules both directions hold (the reader refuses what the writer would).
    fn check(&self) -> Result<(), FormatError> {
        match self {
            Self::Open(open) => {
                if open.first_anomaly == 0
                    || open.alerts == 0
                    || open.clean == Some(0)
                    || open.pinned == Some(0)
                {
                    return Err(FormatError::Schema);
                }
            }
            Self::Close(close) => {
                if close.action_seqs.len() > MAX_ACTION_SEQS {
                    return Err(FormatError::Limit);
                }
                if close.incident == 0
                    || close.presence == Presence::None
                    || close.actions > ACTIONS_ALL
                    || close
                        .action_seqs
                        .first()
                        .is_some_and(|first| *first <= close.incident)
                    || close.action_seqs.windows(2).any(|pair| pair[0] >= pair[1])
                {
                    return Err(FormatError::Schema);
                }
            }
        }
        Ok(())
    }

    /// Reads details written by [`encode`](Self::encode).
    ///
    /// # Errors
    ///
    /// As for [`encode`](Self::encode), and `UnknownCritical` for an unknown negative key.
    pub fn decode(details: &[u8]) -> Result<Self, FormatError> {
        let document = Document::parse(details, &Limits::FORMAT_0)?;
        let mut map = document.root().map()?;
        let record = match map.required(-1)?.uint()? {
            1 => {
                let trigger =
                    Trigger::from_code(map.required(-2)?.uint()?).ok_or(FormatError::Schema)?;
                let offender = map.required(-3)?.bytes_exact::<32>()?;
                let first_anomaly = map.required(-4)?.uint()?;
                let alerts = map.required(-5)?.uint()?;
                let clean = match map.optional(-6)? {
                    Some(item) => Some(item.uint()?),
                    None => None,
                };
                let pinned = match map.optional(-7)? {
                    Some(item) => Some(item.uint()?),
                    None => None,
                };
                Self::Open(IncidentOpen {
                    trigger,
                    offender,
                    first_anomaly,
                    alerts,
                    clean,
                    pinned,
                })
            }
            2 => {
                let incident = map.required(-2)?.uint()?;
                let presence = u8::try_from(map.required(-3)?.uint()?)
                    .ok()
                    .and_then(Presence::from_code)
                    .ok_or(FormatError::Schema)?;
                let actions =
                    u8::try_from(map.required(-4)?.uint()?).map_err(|_| FormatError::Schema)?;
                let mut action_seqs = Vec::new();
                for item in map.required(-5)?.array()? {
                    if action_seqs.len() == MAX_ACTION_SEQS {
                        return Err(FormatError::Limit);
                    }
                    action_seqs.push(item?.uint()?);
                }
                Self::Close(IncidentClose {
                    incident,
                    presence,
                    actions,
                    action_seqs,
                })
            }
            _ => return Err(FormatError::Schema),
        };
        let _ignored = map.finish()?;
        record.check()?;
        Ok(record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open() -> IncidentRecord {
        IncidentRecord::Open(IncidentOpen {
            trigger: Trigger::Freeze,
            offender: [9; 32],
            first_anomaly: 1_700_000_000,
            alerts: 4,
            clean: Some(3),
            pinned: Some(5),
        })
    }

    fn close(n: usize) -> IncidentRecord {
        IncidentRecord::Close(IncidentClose {
            incident: 40,
            presence: Presence::Passphrase,
            actions: ACTION_ROLLBACK | ACTION_UNFREEZE,
            action_seqs: (0..n as u64).map(|i| 41 + i).collect(),
        })
    }

    #[test]
    fn both_shapes_round_trip_with_and_without_the_optional_keys() {
        let mut bare = open();
        if let IncidentRecord::Open(o) = &mut bare {
            o.clean = None;
            o.pinned = None;
            o.trigger = Trigger::Alerts;
        }
        for record in [open(), bare, close(0), close(1), close(MAX_ACTION_SEQS)] {
            let bytes = record.encode().expect("encodes");
            assert_eq!(IncidentRecord::decode(&bytes).expect("decodes"), record);
        }
    }

    #[test]
    fn an_open_record_needs_an_alert_a_first_anomaly_and_snapshots_from_one() {
        let IncidentRecord::Open(base) = open() else {
            unreachable!()
        };
        for broken in [
            IncidentOpen {
                alerts: 0,
                ..base.clone()
            },
            IncidentOpen {
                first_anomaly: 0,
                ..base.clone()
            },
            IncidentOpen {
                clean: Some(0),
                ..base.clone()
            },
            IncidentOpen {
                pinned: Some(0),
                ..base.clone()
            },
        ] {
            assert_eq!(
                IncidentRecord::Open(broken).encode(),
                Err(FormatError::Schema)
            );
        }
        let one = IncidentOpen { alerts: 1, ..base };
        assert!(IncidentRecord::Open(one).encode().is_ok());
    }

    #[test]
    fn the_action_words_follow_the_bits() {
        assert_eq!(action_words(0), "none");
        assert_eq!(
            action_words(ACTION_ROLLBACK | ACTION_UNFREEZE),
            "rollback, unfreeze"
        );
        assert_eq!(
            action_words(ACTIONS_ALL),
            "rollback, rotate, revoke, unfreeze"
        );
    }

    #[test]
    fn the_report_is_bounded_exactly_and_ordered() {
        assert_eq!(close(MAX_ACTION_SEQS + 1).encode(), Err(FormatError::Limit));
        let IncidentRecord::Close(mut c) = close(3) else {
            unreachable!()
        };
        c.action_seqs = vec![42, 41];
        assert_eq!(
            IncidentRecord::Close(c.clone()).encode(),
            Err(FormatError::Schema)
        );
        c.action_seqs = vec![40];
        assert_eq!(
            IncidentRecord::Close(c.clone()).encode(),
            Err(FormatError::Schema)
        );
        c.action_seqs = vec![41];
        c.presence = Presence::None;
        assert_eq!(
            IncidentRecord::Close(c.clone()).encode(),
            Err(FormatError::Schema)
        );
        c.presence = Presence::Polkit;
        c.actions = 16;
        assert_eq!(
            IncidentRecord::Close(c.clone()).encode(),
            Err(FormatError::Schema)
        );
        c.actions = 0;
        c.incident = 0;
        assert_eq!(IncidentRecord::Close(c).encode(), Err(FormatError::Schema));
    }

    #[test]
    fn an_open_with_a_zero_number_is_refused_both_ways() {
        for change in 0..3 {
            let IncidentRecord::Open(mut o) = open() else {
                unreachable!()
            };
            match change {
                0 => o.first_anomaly = 0,
                1 => o.clean = Some(0),
                _ => o.pinned = Some(0),
            }
            assert_eq!(IncidentRecord::Open(o).encode(), Err(FormatError::Schema));
        }
        let bytes = open().encode().expect("encodes");
        let at = bytes.iter().position(|b| *b == 0x21).expect("key -2") + 1;
        for code in [0_u8, 3] {
            let mut bad = bytes.clone();
            bad[at] = code;
            assert_eq!(IncidentRecord::decode(&bad), Err(FormatError::Schema));
        }
        let mut sub = bytes;
        sub[2] = 3;
        assert_eq!(IncidentRecord::decode(&sub), Err(FormatError::Schema));
    }

    #[test]
    fn another_kind_of_details_is_not_an_incident_and_an_unknown_critical_key_is_refused() {
        assert!(IncidentRecord::decode(&crate::commit_details(3).expect("encodes")).is_err());
        assert!(IncidentRecord::decode(&[0xff]).is_err());
        let mut critical = close(1).encode().expect("encodes");
        critical[0] += 1;
        critical.extend_from_slice(&[0x2a, 0x00]);
        assert_eq!(
            IncidentRecord::decode(&critical),
            Err(FormatError::UnknownCritical)
        );
    }

    #[test]
    fn the_longest_report_fits_the_details_bound() {
        let IncidentRecord::Close(mut c) = close(MAX_ACTION_SEQS) else {
            unreachable!()
        };
        c.incident = u64::MAX - 100;
        c.action_seqs = (0..16).map(|i| u64::MAX - 50 + i).collect();
        let bytes = IncidentRecord::Close(c).encode().expect("encodes");
        assert!(bytes.len() <= crate::MAX_DETAILS_LEN);
    }
}
