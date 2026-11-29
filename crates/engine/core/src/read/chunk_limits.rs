//! The lengths a manifest may give for a chunk, checked before anything is allocated or fetched
//! for it (F-013, T-39).

use crypthix_crypto::cx_aead;
use crypthix_types::format_error::FormatError;

use crate::limits::{INNER_HEADER_LEN, MAX_PAYLOAD_LEN, MAX_PLAIN_LEN};
use crate::manifest::ManifestChunk;
use crate::pad::padme;

/// The longest sealed data blob: the seal's overhead and the Padmé length of an inner plaintext
/// with the largest payload (FS-54).
pub const MAX_SEALED_CHUNK_LEN: u64 = cx_aead::OVERHEAD as u64 + padded(MAX_PAYLOAD_LEN);

/// The shortest sealed data blob: the seal's overhead and the inner plaintext of an empty
/// payload, which is its 6 header bytes.
pub const MIN_SEALED_CHUNK_LEN: u64 = cx_aead::OVERHEAD as u64 + padded(0);

const fn padded(payload_len: u64) -> u64 {
    match padme(INNER_HEADER_LEN as u64 + payload_len) {
        Some(len) => len,
        None => panic!("a payload of at most 1 MiB pads to a length that fits"),
    }
}

/// Checks the two lengths a manifest's chunk entry gives against the format's own limits: a
/// `plain_len` over 2^20 is `Decompress` (FS-53, FS-56 step 1) and a `ct_len` over the longest
/// sealed chunk is `Limit`, one under the shortest `Truncated`. Format 0 checks them here, when
/// a read starts, rather than in the manifest parser: every valid manifest stays readable and no
/// vector changes, and a read checks the whole chunk list before it fetches, allocates for or
/// releases any chunk.
///
/// # Errors
///
/// As above.
pub const fn check_chunk_lengths(chunk: &ManifestChunk) -> Result<(), FormatError> {
    if chunk.plain_len > MAX_PLAIN_LEN {
        Err(FormatError::Decompress)
    } else if chunk.ct_len > MAX_SEALED_CHUNK_LEN {
        Err(FormatError::Limit)
    } else if chunk.ct_len < MIN_SEALED_CHUNK_LEN {
        Err(FormatError::Truncated)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crypthix_crypto::hash::Hash32;
    use crypthix_types::id::BlobId;

    use super::*;

    fn chunk(ct_len: u64, plain_len: u64) -> ManifestChunk {
        ManifestChunk {
            blob_id: BlobId::try_from_bytes([1; 32]).expect("non-zero"),
            ct_len,
            plain_len,
            ct_hash: Hash32::try_from_bytes([2; 32]).expect("non-zero"),
        }
    }

    #[test]
    fn the_sealed_bounds_are_worked_out_from_the_inner_plaintext() {
        // 6 + 2^20 = 1,048,582 pads to 1,048,576 + 2^14 = 1,064,960? Padme: E = 20, S = 5,
        // z = 15, so the unit is 32,768: 1,048,582 rounds up to 1,081,344.
        assert_eq!(MAX_SEALED_CHUNK_LEN, 1_081_344 + 72);
        assert_eq!(MIN_SEALED_CHUNK_LEN, 6 + 72);
    }

    #[test]
    fn every_length_is_checked_at_its_value_and_one_beyond() {
        assert_eq!(check_chunk_lengths(&chunk(MIN_SEALED_CHUNK_LEN, 1)), Ok(()));
        assert_eq!(
            check_chunk_lengths(&chunk(MIN_SEALED_CHUNK_LEN - 1, 1)),
            Err(FormatError::Truncated)
        );
        assert_eq!(
            check_chunk_lengths(&chunk(MAX_SEALED_CHUNK_LEN, MAX_PLAIN_LEN)),
            Ok(())
        );
        assert_eq!(
            check_chunk_lengths(&chunk(MAX_SEALED_CHUNK_LEN + 1, 1)),
            Err(FormatError::Limit)
        );
        assert_eq!(
            check_chunk_lengths(&chunk(MAX_SEALED_CHUNK_LEN, MAX_PLAIN_LEN + 1)),
            Err(FormatError::Decompress)
        );
        for huge in [u64::from(u32::MAX), u64::MAX] {
            assert_eq!(
                check_chunk_lengths(&chunk(100, huge)),
                Err(FormatError::Decompress)
            );
            assert_eq!(
                check_chunk_lengths(&chunk(huge, 100)),
                Err(FormatError::Limit)
            );
        }
    }

    #[test]
    fn the_plain_length_is_decided_before_the_sealed_length() {
        assert_eq!(
            check_chunk_lengths(&chunk(u64::MAX, u64::MAX)),
            Err(FormatError::Decompress)
        );
    }
}
