//! The record of which paths hold canaries (kind 8, subtype 2; A6, A-14).
//!
//! The record names canaries by the hash of their path and nothing else, so the sealed log never
//! holds a path (FS-84). It is written in the same commit that puts the decoys in the vault, and
//! read at unlock, so the guard keeps watching the same files after a restart.

use crypthix_types::cbor::{Document, Encoder, Limits};
use crypthix_types::format_error::FormatError;

use crate::admin_details::put_uint;

/// The most canaries a record names.
pub const MAX_CANARIES: usize = 32;

/// The set of canaries in force: the hashes of their paths, sorted and without repeats.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct CanarySet {
    /// The path hashes.
    pub hashes: Vec<[u8; 32]>,
}

impl CanarySet {
    /// The details: `{-1 2, -2 [hashes]}`.
    ///
    /// # Errors
    ///
    /// `Limit` for more than [`MAX_CANARIES`] hashes, `Schema` for hashes that are not strictly
    /// increasing.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        if self.hashes.len() > MAX_CANARIES {
            return Err(FormatError::Limit);
        }
        if self.hashes.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(FormatError::Schema);
        }
        let mut encoder = Encoder::new();
        encoder.map(|map| {
            put_uint(map, -1, 2)?;
            map.entry(-2, |e| {
                e.array(|items| {
                    for hash in &self.hashes {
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
    /// `Schema` for a missing or mistyped key, an unsorted or repeated hash or a record that is
    /// not of subtype 2, `Limit` for more than [`MAX_CANARIES`] hashes, `UnknownCritical` for an
    /// unknown negative key.
    pub fn decode(details: &[u8]) -> Result<Self, FormatError> {
        let document = Document::parse(details, &Limits::FORMAT_0)?;
        let mut map = document.root().map()?;
        if map.required(-1)?.uint()? != 2 {
            return Err(FormatError::Schema);
        }
        let mut hashes: Vec<[u8; 32]> = Vec::new();
        for item in map.required(-2)?.array()? {
            if hashes.len() == MAX_CANARIES {
                return Err(FormatError::Limit);
            }
            let hash = item?.bytes_exact::<32>()?;
            if hashes.last().is_some_and(|last| *last >= hash) {
                return Err(FormatError::Schema);
            }
            hashes.push(hash);
        }
        let _ignored = map.finish()?;
        Ok(Self { hashes })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin_details::DenySummary;

    fn set(n: u8) -> CanarySet {
        CanarySet {
            hashes: (1..=n).map(|i| [i; 32]).collect(),
        }
    }

    #[test]
    fn a_set_round_trips_and_an_empty_one_too() {
        for n in [0, 1, 5, 32] {
            let bytes = set(n).encode().expect("encodes");
            assert_eq!(CanarySet::decode(&bytes).expect("decodes"), set(n));
        }
    }

    #[test]
    fn the_bounds_are_exact() {
        assert!(set(32).encode().is_ok());
        assert_eq!(set(33).encode(), Err(FormatError::Limit));
        // The decoder agrees on bytes made by hand with 33 hashes.
        let mut hashes = Vec::new();
        for i in 1..=33_u8 {
            hashes.extend_from_slice(&[0x58, 32]);
            hashes.extend_from_slice(&[i; 32]);
        }
        let mut bytes = vec![0xa2, 0x20, 0x02, 0x21, 0x98, 33];
        bytes.extend_from_slice(&hashes);
        assert_eq!(CanarySet::decode(&bytes), Err(FormatError::Limit));
    }

    #[test]
    fn unsorted_or_repeated_hashes_are_refused_both_ways() {
        let unsorted = CanarySet {
            hashes: vec![[2; 32], [1; 32]],
        };
        assert_eq!(unsorted.encode(), Err(FormatError::Schema));
        let repeated = CanarySet {
            hashes: vec![[1; 32], [1; 32]],
        };
        assert_eq!(repeated.encode(), Err(FormatError::Schema));
        let mut bytes = vec![0xa2, 0x20, 0x02, 0x21, 0x82];
        for h in [2_u8, 1] {
            bytes.extend_from_slice(&[0x58, 32]);
            bytes.extend_from_slice(&[h; 32]);
        }
        assert_eq!(CanarySet::decode(&bytes), Err(FormatError::Schema));
    }

    #[test]
    fn a_deny_summary_is_not_a_set_and_a_set_is_not_a_summary() {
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
        assert!(CanarySet::decode(&summary).is_err());
        assert!(DenySummary::decode(&set(2).encode().expect("encodes")).is_err());
    }

    #[test]
    fn a_hash_of_the_wrong_length_or_an_unknown_critical_key_is_refused() {
        let short = [0xa2, 0x20, 0x02, 0x21, 0x81, 0x41, 0x01];
        assert_eq!(CanarySet::decode(&short), Err(FormatError::Schema));
        let mut extra = set(1).encode().expect("encodes");
        extra[0] = 0xa3;
        extra.extend_from_slice(&[0x22, 0x01]);
        assert_eq!(CanarySet::decode(&extra), Err(FormatError::UnknownCritical));
    }
}
