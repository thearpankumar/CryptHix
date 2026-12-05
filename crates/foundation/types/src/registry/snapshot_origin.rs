//! Who made a snapshot (format spec 14.1, v0.53).

use crate::format_error::FormatError;

/// The origin of a snapshot, signed in its record and repeated in its set entry. Retention
/// treats the three differently: the key holder's timer fills the hourly, daily and weekly
/// buckets, a pin is never pruned, and a snapshot made by hand is kept by count in a bucket of
/// its own, so a flood of hand-made ones never pushes out a timer snapshot (T-49, T-132).
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum SnapshotOrigin {
    /// Taken by the key holder's hourly timer, code 0.
    Timer,
    /// Taken for a freeze or before a whole-vault restore; never pruned, code 1.
    Pin,
    /// Asked for by a user or a program of the user, code 2.
    Hand,
}

impl SnapshotOrigin {
    /// The code written in a record and in a set entry.
    #[must_use]
    pub const fn code(self) -> u64 {
        match self {
            SnapshotOrigin::Timer => 0,
            SnapshotOrigin::Pin => 1,
            SnapshotOrigin::Hand => 2,
        }
    }

    /// The origin of a code.
    ///
    /// # Errors
    ///
    /// `Schema` for a code above 2.
    pub const fn from_code(code: u64) -> Result<Self, FormatError> {
        match code {
            0 => Ok(SnapshotOrigin::Timer),
            1 => Ok(SnapshotOrigin::Pin),
            2 => Ok(SnapshotOrigin::Hand),
            _ => Err(FormatError::Schema),
        }
    }

    /// Whether retention never prunes it.
    #[must_use]
    pub const fn is_pinned(self) -> bool {
        matches!(self, SnapshotOrigin::Pin)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_codes_round_trip_and_a_fourth_is_refused() {
        for origin in [
            SnapshotOrigin::Timer,
            SnapshotOrigin::Pin,
            SnapshotOrigin::Hand,
        ] {
            assert_eq!(SnapshotOrigin::from_code(origin.code()), Ok(origin));
        }
        assert_eq!(SnapshotOrigin::from_code(3), Err(FormatError::Schema));
        assert!(SnapshotOrigin::Pin.is_pinned() && !SnapshotOrigin::Hand.is_pinned());
    }
}
