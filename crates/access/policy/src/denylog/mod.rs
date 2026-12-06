//! The deny log (A4, M-31): denials aggregated so a storm writes a bounded number of entries.

use crypthix_crypto::hash;
use crypthix_crypto::label::HashLabel;

mod aggregator;

pub use aggregator::{
    Denial, DenyAggregator, MAX_KEYS_PER_WINDOW, MAX_PROGRAMS_PER_WINDOW, MAX_READY, SUMMARY,
    WINDOW_SECS,
};

/// The hash a log entry holds in place of a path or a policy text (FS-84: an entry names no
/// path): the content hash with the domain `tag` in front, so the hash of a path cannot be
/// mistaken for the hash of a program or of a policy.
#[must_use]
pub fn tagged_hash(tag: &str, bytes: &[u8]) -> [u8; 32] {
    let mut input = Vec::with_capacity(tag.len() + 1 + bytes.len());
    input.extend_from_slice(tag.as_bytes());
    input.push(0);
    input.extend_from_slice(bytes);
    *hash::hash(HashLabel::File, &input).as_bytes()
}

#[cfg(test)]
mod tests {
    use super::tagged_hash;

    #[test]
    fn a_hash_is_fixed_by_its_tag_and_its_bytes() {
        assert_eq!(tagged_hash("path", b"a"), tagged_hash("path", b"a"));
        assert_ne!(tagged_hash("path", b"a"), tagged_hash("policy", b"a"));
        assert_ne!(tagged_hash("path", b"a"), tagged_hash("path", b"b"));
        // The separator keeps the tag and the bytes apart.
        assert_ne!(tagged_hash("pa", b"th"), tagged_hash("path", b""));
    }
}
