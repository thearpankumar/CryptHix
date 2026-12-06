//! The record of the guard's learning mode and exceptions (kind 8, subtype 3; A16, W7).
//!
//! It holds the Unix time of the first unlock, from which learning mode runs for 7 days, and the
//! programs with an exception, by the hash of their content and nothing else (FS-84). The newest
//! record in the log is the state in force. A new exception is written with an approval entry
//! that shows presence, in the same commit; this record alone never loosens anything a reader
//! cannot already see in the log.

use crypthix_types::cbor::{Document, Encoder, Limits};
use crypthix_types::format_error::FormatError;

use crate::admin_details::put_uint;

/// The most programs a record names.
pub const MAX_EXCEPTIONS: usize = 32;

/// The guard's state: when learning began and who has an exception.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct GuardState {
    /// Unix seconds of the first unlock.
    pub learning_started: u64,
    /// The programs with an exception: hashes, sorted and without repeats.
    pub exceptions: Vec<[u8; 32]>,
}

impl GuardState {
    /// The details: `{-1 3, -2 learning_started, -3 [hashes]}`.
    ///
    /// # Errors
    ///
    /// `Limit` for more than [`MAX_EXCEPTIONS`] hashes, `Schema` for hashes that are not
    /// strictly increasing or a start of 0.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        if self.exceptions.len() > MAX_EXCEPTIONS {
            return Err(FormatError::Limit);
        }
        if self.learning_started == 0 || self.exceptions.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(FormatError::Schema);
        }
        let mut encoder = Encoder::new();
        encoder.map(|map| {
            put_uint(map, -1, 3)?;
            put_uint(map, -2, self.learning_started)?;
            map.entry(-3, |e| {
                e.array(|items| {
                    for hash in &self.exceptions {
                        items.bytes(hash);
                    }
                    Ok(())
                })
            })
        })?;
        encoder.finish(&Limits::FORMAT_0)
    }

    /// Reads details written by [`encode`](Self::encode).
    ///
    /// # Errors
    ///
    /// `Schema` for a missing or mistyped key, an unsorted or repeated hash, a start of 0 or a
    /// record that is not of subtype 3, `Limit` for more than [`MAX_EXCEPTIONS`] hashes,
    /// `UnknownCritical` for an unknown negative key.
    pub fn decode(details: &[u8]) -> Result<Self, FormatError> {
        let document = Document::parse(details, &Limits::FORMAT_0)?;
        let mut map = document.root().map()?;
        if map.required(-1)?.uint()? != 3 {
            return Err(FormatError::Schema);
        }
        let learning_started = map.required(-2)?.uint()?;
        if learning_started == 0 {
            return Err(FormatError::Schema);
        }
        let mut exceptions: Vec<[u8; 32]> = Vec::new();
        for item in map.required(-3)?.array()? {
            if exceptions.len() == MAX_EXCEPTIONS {
                return Err(FormatError::Limit);
            }
            let hash = item?.bytes_exact::<32>()?;
            if exceptions.last().is_some_and(|last| *last >= hash) {
                return Err(FormatError::Schema);
            }
            exceptions.push(hash);
        }
        let _ignored = map.finish()?;
        Ok(Self {
            learning_started,
            exceptions,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin_details::DenySummary;
    use crate::canary_set::CanarySet;

    fn state(n: u8) -> GuardState {
        GuardState {
            learning_started: 1_800_000_000,
            exceptions: (1..=n).map(|i| [i; 32]).collect(),
        }
    }

    #[test]
    fn a_state_round_trips_with_no_exception_and_with_all() {
        for n in [0, 1, 7, 32] {
            let bytes = state(n).encode().expect("encodes");
            assert_eq!(GuardState::decode(&bytes).expect("decodes"), state(n));
        }
    }

    #[test]
    fn the_bounds_are_exact_in_both_directions() {
        assert!(state(32).encode().is_ok());
        assert_eq!(state(33).encode(), Err(FormatError::Limit));
        let mut bytes = vec![
            0xa3, 0x20, 0x03, 0x21, 0x1a, 0x6b, 0x49, 0xd2, 0x00, 0x22, 0x98, 33,
        ];
        for i in 1..=33_u8 {
            bytes.extend_from_slice(&[0x58, 32]);
            bytes.extend_from_slice(&[i; 32]);
        }
        assert_eq!(GuardState::decode(&bytes), Err(FormatError::Limit));
    }

    #[test]
    fn hashes_read_out_of_order_or_twice_are_refused() {
        let by_hand = |fills: &[u8]| {
            let mut bytes = vec![
                0xa3,
                0x20,
                0x03,
                0x21,
                0x1a,
                0x6b,
                0x49,
                0xd2,
                0x00,
                0x22,
                0x80 | u8::try_from(fills.len()).expect("small"),
            ];
            for fill in fills {
                bytes.extend_from_slice(&[0x58, 32]);
                bytes.extend_from_slice(&[*fill; 32]);
            }
            bytes
        };
        assert!(GuardState::decode(&by_hand(&[1, 2])).is_ok());
        assert_eq!(
            GuardState::decode(&by_hand(&[2, 1])),
            Err(FormatError::Schema)
        );
        assert_eq!(
            GuardState::decode(&by_hand(&[1, 1])),
            Err(FormatError::Schema)
        );
    }

    #[test]
    fn unsorted_repeated_or_zero_is_refused_both_ways() {
        let mut unsorted = state(2);
        unsorted.exceptions.reverse();
        assert_eq!(unsorted.encode(), Err(FormatError::Schema));
        let mut repeated = state(1);
        repeated.exceptions.push([1; 32]);
        assert_eq!(repeated.encode(), Err(FormatError::Schema));
        let mut zero = state(1);
        zero.learning_started = 0;
        assert_eq!(zero.encode(), Err(FormatError::Schema));
        // The reader refuses a start of zero from bytes made by hand.
        let hand = [0xa3, 0x20, 0x03, 0x21, 0x00, 0x22, 0x80];
        assert_eq!(GuardState::decode(&hand), Err(FormatError::Schema));
    }

    #[test]
    fn the_other_records_of_kind_8_are_not_a_state() {
        let summary = DenySummary {
            program: [1; 32],
            path: [2; 32],
            operation: 10,
            count: 1,
            since: 1,
            until: 1,
            tree: Vec::new(),
        }
        .encode()
        .expect("encodes");
        assert!(GuardState::decode(&summary).is_err());
        let canaries = CanarySet {
            hashes: vec![[1; 32]],
        }
        .encode()
        .expect("encodes");
        assert!(GuardState::decode(&canaries).is_err());
        assert!(CanarySet::decode(&state(1).encode().expect("encodes")).is_err());
        assert!(DenySummary::decode(&state(1).encode().expect("encodes")).is_err());
    }

    #[test]
    fn an_unknown_critical_key_and_a_mistyped_field_are_refused() {
        let mut extra = state(1).encode().expect("encodes");
        extra[0] = 0xa4;
        extra.extend_from_slice(&[0x23, 0x01]);
        assert_eq!(
            GuardState::decode(&extra),
            Err(FormatError::UnknownCritical)
        );
        let text = [0xa3, 0x20, 0x03, 0x21, 0x61, 0x61, 0x22, 0x80];
        assert_eq!(GuardState::decode(&text), Err(FormatError::Schema));
        let short = [0xa3, 0x20, 0x03, 0x21, 0x01, 0x22, 0x81, 0x41, 0x01];
        assert_eq!(GuardState::decode(&short), Err(FormatError::Schema));
    }
}
