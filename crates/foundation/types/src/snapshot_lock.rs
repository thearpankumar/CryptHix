//! The snapshot lock state a signed root carries (format spec 14.1, v0.56, E17).
//!
//! Pending changes, holds and the tick counter live in the sealed part of the root (key 6), so a
//! delay is signed state and never a file of its own. This module only reads and writes the
//! bytes and checks their bounds; what the numbers mean is `crypthix-snapshot`'s.

use crate::cbor::{Decoder, Document, Encoder, Limits};
use crate::format_error::FormatError;
use crate::id::SnapshotSeq;

/// The most pending changes a root lists: more is `Limit`, on read and on write.
pub const MAX_PENDING: usize = 64;
/// The most holds a root lists: more is `Limit`, on read and on write.
pub const MAX_HOLDS: usize = 64;

/// What a pending change does when its delay ends.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum PendingKind {
    /// Delete one snapshot.
    DeleteSnapshot,
    /// Remove one pinned snapshot, which frees its place among the 64 pins.
    Unpin,
    /// Replace the retention windows with shorter ones.
    Retention,
}

impl PendingKind {
    /// The code in the record.
    #[must_use]
    pub const fn code(self) -> u64 {
        match self {
            Self::DeleteSnapshot => 1,
            Self::Unpin => 2,
            Self::Retention => 3,
        }
    }

    fn from_code(code: u64) -> Result<Self, FormatError> {
        match code {
            1 => Ok(Self::DeleteSnapshot),
            2 => Ok(Self::Unpin),
            3 => Ok(Self::Retention),
            _ => Err(FormatError::Schema),
        }
    }
}

/// Retention windows as plain numbers: hours, days and weeks kept.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Windows {
    /// Hourly bucket count, in hours.
    pub hourly_hours: u64,
    /// Daily bucket count, in days.
    pub daily_days: u64,
    /// Weekly bucket count, in weeks.
    pub weekly_weeks: u64,
}

/// One change that waits for its delay.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PendingChange {
    /// Its number, from 1, never given again by one root chain.
    pub id: u64,
    /// What it does.
    pub kind: PendingKind,
    /// The snapshot it names (delete and unpin), none for a retention change.
    pub target: Option<SnapshotSeq>,
    /// The new windows (retention change only).
    pub windows: Option<Windows>,
    /// Wall clock Unix seconds when it was requested.
    pub requested_at: u64,
    /// The tick counter when it was requested.
    pub requested_ticks: u64,
    /// The delay in seconds, recorded with the request.
    pub delay_secs: u64,
    /// The presence method that approved it (1 passphrase, 2 polkit).
    pub presence: u8,
}

/// A hold on one snapshot: set by the incident workflow (A15) when it opens an incident and
/// removed when it closes it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SnapshotHold {
    /// The held snapshot.
    pub seq: SnapshotSeq,
    /// What holds it (an incident reference), never all zero.
    pub reference: [u8; 32],
}

/// The lock state of one root.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct SnapshotLock {
    /// Ticks the hourly timer committed.
    pub ticks: u64,
    /// The number the next pending change takes.
    pub next_id: u64,
    /// Pending changes, by id, strictly increasing.
    pub pending: Vec<PendingChange>,
    /// Holds, by snapshot number, strictly increasing.
    pub holds: Vec<SnapshotHold>,
    /// The retention windows in force; none means the default.
    pub retention: Option<Windows>,
}

impl SnapshotLock {
    /// Whether the state says nothing (a root then leaves key 6 out).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Writes the map `{-1 ticks, -2 next_id, -3 pending, -4 holds, [-5 windows]}`.
    ///
    /// # Errors
    ///
    /// The error a reader would give for the same content.
    pub fn write(&self, encoder: &mut Encoder) -> Result<(), FormatError> {
        self.validate()?;
        encoder.map(|map| {
            map.entry(-1, |e| {
                e.uint(self.ticks);
                Ok(())
            })?;
            map.entry(-2, |e| {
                e.uint(self.next_id);
                Ok(())
            })?;
            map.entry(-3, |e| {
                e.array(|e| {
                    for change in &self.pending {
                        write_pending(e, change)?;
                    }
                    Ok(())
                })
            })?;
            map.entry(-4, |e| {
                e.array(|e| {
                    for hold in &self.holds {
                        e.array(|e| {
                            e.uint(hold.seq.get());
                            e.bytes(&hold.reference);
                            Ok(())
                        })?;
                    }
                    Ok(())
                })
            })?;
            if let Some(windows) = &self.retention {
                map.entry(-5, |e| write_windows(e, windows))?;
            }
            Ok(())
        })
    }

    /// Reads the map written by [`SnapshotLock::write`].
    ///
    /// # Errors
    ///
    /// `Limit`, `NonCanonical`, `Schema`, `ZeroValue`, `Merkle`, `UnknownCritical`.
    pub fn read(item: Decoder<'_>) -> Result<Self, FormatError> {
        let mut map = item.map()?;
        let ticks = map.required(-1)?.uint()?;
        let next_id = map.required(-2)?.uint()?;
        let pending_items = map.required(-3)?.array()?;
        if pending_items.len() > MAX_PENDING {
            return Err(FormatError::Limit);
        }
        let mut pending = Vec::with_capacity(pending_items.len());
        for entry in pending_items {
            pending.push(read_pending(entry?)?);
        }
        let hold_items = map.required(-4)?.array()?;
        if hold_items.len() > MAX_HOLDS {
            return Err(FormatError::Limit);
        }
        let mut holds = Vec::with_capacity(hold_items.len());
        for entry in hold_items {
            let mut parts = entry?.array()?;
            let (Some(seq), Some(reference), None) = (parts.next(), parts.next(), parts.next())
            else {
                return Err(FormatError::Schema);
            };
            holds.push(SnapshotHold {
                seq: SnapshotSeq::try_new(seq?.uint()?)?,
                reference: reference?.bytes_exact::<32>()?,
            });
        }
        let retention = map.optional(-5)?.map(read_windows).transpose()?;
        map.finish()?;
        let lock = Self {
            ticks,
            next_id,
            pending,
            holds,
            retention,
        };
        lock.validate()?;
        Ok(lock)
    }

    /// Reads the lock from the bytes of its map alone, within the limits of format 0: the
    /// bounded parser the vectors and the fuzz target run.
    ///
    /// # Errors
    ///
    /// As [`SnapshotLock::read`], and the errors of the document limits.
    pub fn parse(bytes: &[u8]) -> Result<Self, FormatError> {
        let document = Document::parse(bytes, &Limits::FORMAT_0)?;
        Self::read(document.root())
    }

    /// The bytes of the lock's map, written the way [`SnapshotLock::parse`] reads them.
    ///
    /// # Errors
    ///
    /// As [`SnapshotLock::write`].
    pub fn to_bytes(&self) -> Result<Vec<u8>, FormatError> {
        let mut encoder = Encoder::new();
        self.write(&mut encoder)?;
        encoder.finish(&Limits::FORMAT_0)
    }

    /// The rules of the content, shared by reader and writer.
    fn validate(&self) -> Result<(), FormatError> {
        if self.pending.len() > MAX_PENDING || self.holds.len() > MAX_HOLDS {
            return Err(FormatError::Limit);
        }
        let mut last_id = 0;
        for change in &self.pending {
            if change.id == 0 || change.delay_secs == 0 {
                return Err(FormatError::ZeroValue);
            }
            if change.id <= last_id {
                return Err(FormatError::Merkle);
            }
            last_id = change.id;
            if change.id >= self.next_id || !matches!(change.presence, 1 | 2) {
                return Err(FormatError::Schema);
            }
            let shape_ok = match change.kind {
                PendingKind::Retention => change.target.is_none() && change.windows.is_some(),
                _ => change.target.is_some() && change.windows.is_none(),
            };
            if !shape_ok {
                return Err(FormatError::Schema);
            }
            if change.windows.as_ref().is_some_and(Windows::keeps_nothing) {
                return Err(FormatError::ZeroValue);
            }
        }
        let mut last_seq = 0;
        for hold in &self.holds {
            if hold.reference == [0; 32] {
                return Err(FormatError::ZeroValue);
            }
            if hold.seq.get() <= last_seq {
                return Err(FormatError::Merkle);
            }
            last_seq = hold.seq.get();
        }
        if self.retention.as_ref().is_some_and(Windows::keeps_nothing) {
            return Err(FormatError::ZeroValue);
        }
        Ok(())
    }
}

impl Windows {
    const fn keeps_nothing(&self) -> bool {
        self.hourly_hours == 0 && self.daily_days == 0 && self.weekly_weeks == 0
    }
}

fn write_windows(e: &mut Encoder, w: &Windows) -> Result<(), FormatError> {
    e.array(|e| {
        e.uint(w.hourly_hours);
        e.uint(w.daily_days);
        e.uint(w.weekly_weeks);
        Ok(())
    })
}

fn read_windows(item: Decoder<'_>) -> Result<Windows, FormatError> {
    let mut parts = item.array()?;
    let (Some(h), Some(d), Some(w), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(FormatError::Schema);
    };
    Ok(Windows {
        hourly_hours: h?.uint()?,
        daily_days: d?.uint()?,
        weekly_weeks: w?.uint()?,
    })
}

fn write_pending(e: &mut Encoder, c: &PendingChange) -> Result<(), FormatError> {
    e.map(|m| {
        m.entry(-1, |e| {
            e.uint(c.id);
            Ok(())
        })?;
        m.entry(-2, |e| {
            e.uint(c.kind.code());
            Ok(())
        })?;
        if let Some(target) = c.target {
            m.entry(-3, |e| {
                e.uint(target.get());
                Ok(())
            })?;
        }
        if let Some(windows) = &c.windows {
            m.entry(-4, |e| write_windows(e, windows))?;
        }
        m.entry(-5, |e| {
            e.uint(c.requested_at);
            Ok(())
        })?;
        m.entry(-6, |e| {
            e.uint(c.requested_ticks);
            Ok(())
        })?;
        m.entry(-7, |e| {
            e.uint(c.delay_secs);
            Ok(())
        })?;
        m.entry(-8, |e| {
            e.uint(u64::from(c.presence));
            Ok(())
        })
    })
}

fn read_pending(item: Decoder<'_>) -> Result<PendingChange, FormatError> {
    let mut map = item.map()?;
    let id = map.required(-1)?.uint()?;
    let kind = PendingKind::from_code(map.required(-2)?.uint()?)?;
    let target = map
        .optional(-3)?
        .map(|d| d.uint().and_then(SnapshotSeq::try_new))
        .transpose()?;
    let windows = map.optional(-4)?.map(read_windows).transpose()?;
    let requested_at = map.required(-5)?.uint()?;
    let requested_ticks = map.required(-6)?.uint()?;
    let delay_secs = map.required(-7)?.uint()?;
    let presence = u8::try_from(map.required(-8)?.uint()?).map_err(|_| FormatError::Schema)?;
    map.finish()?;
    Ok(PendingChange {
        id,
        kind,
        target,
        windows,
        requested_at,
        requested_ticks,
        delay_secs,
        presence,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::{Document, Limits};

    fn seq(n: u64) -> SnapshotSeq {
        SnapshotSeq::try_new(n).expect("non-zero")
    }

    fn pending(id: u64) -> PendingChange {
        PendingChange {
            id,
            kind: PendingKind::DeleteSnapshot,
            target: Some(seq(id)),
            windows: None,
            requested_at: 1_700_000_000,
            requested_ticks: 5,
            delay_secs: 604_800,
            presence: 1,
        }
    }

    fn sample() -> SnapshotLock {
        SnapshotLock {
            ticks: 9,
            next_id: 4,
            pending: vec![
                pending(1),
                PendingChange {
                    id: 2,
                    kind: PendingKind::Retention,
                    target: None,
                    windows: Some(Windows {
                        hourly_hours: 1,
                        daily_days: 0,
                        weekly_weeks: 2,
                    }),
                    ..pending(2)
                },
                PendingChange {
                    kind: PendingKind::Unpin,
                    ..pending(3)
                },
            ],
            holds: vec![SnapshotHold {
                seq: seq(7),
                reference: [3; 32],
            }],
            retention: Some(Windows {
                hourly_hours: 48,
                daily_days: 30,
                weekly_weeks: 12,
            }),
        }
    }

    fn encode(lock: &SnapshotLock) -> Result<Vec<u8>, FormatError> {
        let mut e = Encoder::new();
        lock.write(&mut e)?;
        e.finish(&Limits::FORMAT_0)
    }

    fn decode(bytes: &[u8]) -> Result<SnapshotLock, FormatError> {
        let document = Document::parse(bytes, &Limits::FORMAT_0)?;
        SnapshotLock::read(document.root())
    }

    #[test]
    fn a_lock_state_round_trips() {
        let bytes = encode(&sample()).expect("encodes");
        assert_eq!(decode(&bytes).expect("decodes"), sample());
        let empty = SnapshotLock::default();
        assert!(empty.is_empty());
        assert_eq!(decode(&encode(&empty).expect("encodes")), Ok(empty));
    }

    #[test]
    fn the_caps_hold_at_their_value_and_one_above() {
        let mut lock = SnapshotLock {
            next_id: 100,
            ..SnapshotLock::default()
        };
        lock.pending = (1..=MAX_PENDING as u64).map(pending).collect();
        lock.holds = (1..=MAX_HOLDS as u64)
            .map(|n| SnapshotHold {
                seq: seq(n),
                reference: [1; 32],
            })
            .collect();
        assert_eq!(
            decode(&encode(&lock).expect("at the cap")),
            Ok(lock.clone())
        );
        let mut over = lock.clone();
        over.pending.push(pending(MAX_PENDING as u64 + 1));
        assert_eq!(encode(&over), Err(FormatError::Limit));
        let mut over = lock;
        over.holds.push(SnapshotHold {
            seq: seq(MAX_HOLDS as u64 + 1),
            reference: [1; 32],
        });
        assert_eq!(encode(&over), Err(FormatError::Limit));
    }

    #[test]
    fn bad_content_is_refused_with_the_first_failing_rule() {
        let bad = |edit: &dyn Fn(&mut SnapshotLock)| {
            let mut lock = sample();
            edit(&mut lock);
            encode(&lock)
        };
        // Ids must increase and stay below next_id; holds must increase and not be zero.
        assert_eq!(bad(&|l| l.pending[1].id = 1), Err(FormatError::Merkle));
        assert_eq!(bad(&|l| l.next_id = 3), Err(FormatError::Schema));
        assert_eq!(bad(&|l| l.pending[0].id = 0), Err(FormatError::ZeroValue));
        assert_eq!(
            bad(&|l| l.holds[0].reference = [0; 32]),
            Err(FormatError::ZeroValue)
        );
        assert_eq!(
            bad(&|l| l.holds.push(SnapshotHold {
                seq: seq(7),
                reference: [1; 32]
            })),
            Err(FormatError::Merkle)
        );
        // A retention change names windows and no target; the others name a target and no windows.
        assert_eq!(
            bad(&|l| l.pending[1].target = Some(seq(1))),
            Err(FormatError::Schema)
        );
        assert_eq!(
            bad(&|l| l.pending[0].windows = l.retention),
            Err(FormatError::Schema)
        );
        assert_eq!(
            bad(&|l| l.pending[0].target = None),
            Err(FormatError::Schema)
        );
        // A delay of zero is no delay; a retention that keeps nothing is no policy.
        assert_eq!(
            bad(&|l| l.pending[0].delay_secs = 0),
            Err(FormatError::ZeroValue)
        );
        assert_eq!(
            bad(&|l| l.retention = Some(Windows {
                hourly_hours: 0,
                daily_days: 0,
                weekly_weeks: 0
            })),
            Err(FormatError::ZeroValue)
        );
        assert_eq!(
            bad(&|l| l.pending[0].presence = 0),
            Err(FormatError::Schema)
        );
    }

    #[test]
    fn foreign_shapes_are_refused() {
        // Not a map, an unknown critical key, a missing key, a non-canonical order.
        let mut e = Encoder::new();
        e.uint(1);
        let bytes = e.finish(&Limits::FORMAT_0).expect("bytes");
        assert_eq!(decode(&bytes), Err(FormatError::Schema));
        let mut e = Encoder::new();
        e.map(|m| {
            m.entry(-1, |e| {
                e.uint(0);
                Ok(())
            })?;
            m.entry(-9, |e| {
                e.uint(0);
                Ok(())
            })
        })
        .expect("map");
        let bytes = e.finish(&Limits::FORMAT_0).expect("bytes");
        assert!(decode(&bytes).is_err());
    }
}
