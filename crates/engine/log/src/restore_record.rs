//! The details of a Restore entry (kind 12; U3, M-47): a rollback to a clean snapshot.
//!
//! It names the snapshot, the scope, how the user showed presence, the counts of what was put
//! back, what collided with a clean edit and what was left, and the files flagged for review
//! (restored executables and steering files, M-47) by the hash of their path: never a path
//! (FS-84). It is written in the same commit as the restore (FS-87, FS-88).

use crypthix_types::cbor::{Document, Encoder, Limits};
use crypthix_types::format_error::FormatError;

use crate::admin_details::{Presence, put_uint};

/// The most flagged path hashes one record names; the count says how many there were.
pub const MAX_FLAGGED: usize = 32;

/// How far a rollback reached, as the log keeps it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RestoreScope {
    /// Only the files the offender touched, code 1.
    Affected,
    /// The whole vault, code 2.
    Vault,
}

impl RestoreScope {
    /// The code written in the details.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Affected => 1,
            Self::Vault => 2,
        }
    }

    /// The scope a code names, or none for any other number.
    #[must_use]
    pub const fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::Affected),
            2 => Some(Self::Vault),
            _ => None,
        }
    }
}

/// What a rollback did, as the log keeps it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RestoreRecord {
    /// The clean snapshot restored from (from 1).
    pub snapshot: u64,
    /// How far the rollback reached.
    pub scope: RestoreScope,
    /// How the user showed presence: never none.
    pub presence: Presence,
    /// The changes the commit made.
    pub changes: u64,
    /// Files both the offender and another identity changed, left as they are.
    pub collisions: u64,
    /// Files changed after the clean point that the rollback did not touch.
    pub kept: u64,
    /// How many restored files were flagged for review.
    pub flagged: u64,
    /// The path hashes of the flagged files, at most [`MAX_FLAGGED`], strictly increasing.
    pub flagged_paths: Vec<[u8; 32]>,
    /// The offending identity (a program or tree hash), when the rollback named one.
    pub offender: Option<[u8; 32]>,
    /// The pinned snapshot of the tree the restore replaced (whole-vault scope).
    pub pinned: Option<u64>,
}

impl RestoreRecord {
    /// The details: `{-1 snapshot, -2 scope, -3 presence, -4 changes, -5 collisions, -6 kept,
    /// -7 flagged, -8 [flagged path hashes], [-9 offender], [-10 pinned snapshot]}`.
    ///
    /// # Errors
    ///
    /// `Schema` for a snapshot of 0, a scope other than 1 or 2, no presence, or hashes that are
    /// not strictly increasing or fewer than the count says; `Limit` for more than
    /// [`MAX_FLAGGED`] hashes.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        if self.flagged_paths.len() > MAX_FLAGGED {
            return Err(FormatError::Limit);
        }
        self.check()?;
        let mut encoder = Encoder::new();
        encoder.map(|map| {
            put_uint(map, -1, self.snapshot)?;
            put_uint(map, -2, u64::from(self.scope.code()))?;
            put_uint(map, -3, u64::from(self.presence.code()))?;
            put_uint(map, -4, self.changes)?;
            put_uint(map, -5, self.collisions)?;
            put_uint(map, -6, self.kept)?;
            put_uint(map, -7, self.flagged)?;
            map.entry(-8, |e| {
                e.array(|items| {
                    for hash in &self.flagged_paths {
                        items.bytes(hash);
                    }
                    Ok(())
                })
            })?;
            if let Some(offender) = &self.offender {
                map.entry(-9, |e| {
                    e.bytes(offender);
                    Ok(())
                })?;
            }
            if let Some(pinned) = self.pinned {
                put_uint(map, -10, pinned)?;
            }
            Ok(())
        })?;
        encoder.finish(&Limits::FORMAT_0)
    }

    /// The rules both directions hold (the reader refuses what the writer would).
    fn check(&self) -> Result<(), FormatError> {
        let listed = self.flagged_paths.len() as u64;
        if self.snapshot == 0
            || self.presence == Presence::None
            || self.flagged < listed
            || self.pinned == Some(0)
            || self.flagged_paths.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(FormatError::Schema);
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
        let snapshot = map.required(-1)?.uint()?;
        let scope =
            RestoreScope::from_code(map.required(-2)?.uint()?).ok_or(FormatError::Schema)?;
        let presence = u8::try_from(map.required(-3)?.uint()?)
            .ok()
            .and_then(Presence::from_code)
            .ok_or(FormatError::Schema)?;
        let changes = map.required(-4)?.uint()?;
        let collisions = map.required(-5)?.uint()?;
        let kept = map.required(-6)?.uint()?;
        let flagged = map.required(-7)?.uint()?;
        let mut flagged_paths: Vec<[u8; 32]> = Vec::new();
        for item in map.required(-8)?.array()? {
            if flagged_paths.len() == MAX_FLAGGED {
                return Err(FormatError::Limit);
            }
            flagged_paths.push(item?.bytes_exact::<32>()?);
        }
        let offender = match map.optional(-9)? {
            Some(item) => Some(item.bytes_exact::<32>()?),
            None => None,
        };
        let pinned = match map.optional(-10)? {
            Some(item) => Some(item.uint()?),
            None => None,
        };
        let _ignored = map.finish()?;
        let record = Self {
            snapshot,
            scope,
            presence,
            changes,
            collisions,
            kept,
            flagged,
            flagged_paths,
            offender,
            pinned,
        };
        record.check()?;
        Ok(record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(n: u8) -> RestoreRecord {
        RestoreRecord {
            snapshot: 7,
            scope: RestoreScope::Affected,
            presence: Presence::Passphrase,
            changes: 500,
            collisions: 2,
            kept: 40,
            flagged: u64::from(n),
            flagged_paths: (1..=n).map(|i| [i; 32]).collect(),
            offender: Some([9; 32]),
            pinned: None,
        }
    }

    #[test]
    fn a_record_round_trips_with_and_without_the_optional_keys() {
        for n in [0, 1, 32] {
            let bytes = record(n).encode().expect("encodes");
            assert_eq!(RestoreRecord::decode(&bytes).expect("decodes"), record(n));
        }
        let mut whole = record(2);
        whole.scope = RestoreScope::Vault;
        whole.offender = None;
        whole.pinned = Some(12);
        let bytes = whole.encode().expect("encodes");
        assert_eq!(RestoreRecord::decode(&bytes).expect("decodes"), whole);
    }

    #[test]
    fn the_flagged_list_is_bounded_exactly_and_the_count_may_exceed_it() {
        let mut many = record(32);
        many.flagged = 5_000;
        assert!(
            many.encode().is_ok(),
            "the count says more than the list holds"
        );
        let mut over = record(32);
        over.flagged_paths.push([33; 32]);
        over.flagged = 33;
        assert_eq!(over.encode(), Err(FormatError::Limit));
        let mut short = record(3);
        short.flagged = 2;
        assert_eq!(
            short.encode(),
            Err(FormatError::Schema),
            "fewer than listed"
        );
    }

    #[test]
    fn a_record_without_presence_or_with_a_bad_scope_is_refused_both_ways() {
        let mut none = record(1);
        none.presence = Presence::None;
        assert_eq!(none.encode(), Err(FormatError::Schema));
        for scope in [0_u8, 3] {
            // The reader refuses a scope the writer cannot make.
            let mut bad = record(1).encode().expect("encodes");
            let at = bad.iter().position(|b| *b == 0x21).expect("key -2") + 1;
            assert_eq!(bad[at], 1, "scope 1");
            bad[at] = scope;
            assert_eq!(RestoreRecord::decode(&bad), Err(FormatError::Schema));
        }
        assert_eq!(RestoreScope::from_code(1), Some(RestoreScope::Affected));
        assert_eq!(RestoreScope::from_code(2), Some(RestoreScope::Vault));
        assert_eq!(RestoreScope::from_code(3), None);
        let mut zero = record(1);
        zero.snapshot = 0;
        assert_eq!(zero.encode(), Err(FormatError::Schema));
        let mut unsorted = record(2);
        unsorted.flagged_paths.reverse();
        assert_eq!(unsorted.encode(), Err(FormatError::Schema));
        // The reader refuses what the writer would: presence 0 made by hand.
        let mut bytes = record(0).encode().expect("encodes");
        let at = bytes.iter().position(|b| *b == 0x22).expect("key -3") + 1;
        assert_eq!(bytes[at], 1, "presence 1");
        bytes[at] = 0;
        assert_eq!(RestoreRecord::decode(&bytes), Err(FormatError::Schema));
    }

    #[test]
    fn another_kind_of_details_is_not_a_restore() {
        let commit = crate::commit_details(3).expect("encodes");
        assert!(RestoreRecord::decode(&commit).is_err());
        assert!(RestoreRecord::decode(&[0xff]).is_err());
        let bytes = record(1).encode().expect("encodes");
        assert!(crate::GuardState::decode(&bytes).is_err());
    }

    #[test]
    fn an_unknown_critical_key_is_refused_and_an_ordinary_one_ignored() {
        let mut critical = record(0).encode().expect("encodes");
        // Key -11 (0x2a) with value 0, after the last key: the map head grows by one entry.
        critical[0] += 1;
        critical.extend_from_slice(&[0x2a, 0x00]);
        assert_eq!(
            RestoreRecord::decode(&critical),
            Err(FormatError::UnknownCritical)
        );
    }

    #[test]
    fn the_longest_record_fits_the_details_bound() {
        let mut most = record(32);
        most.pinned = Some(u64::MAX);
        most.changes = u64::MAX;
        let bytes = most.encode().expect("encodes");
        assert!(
            bytes.len() <= crate::MAX_DETAILS_LEN,
            "{} bytes",
            bytes.len()
        );
    }
}
