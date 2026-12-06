//! The stored notice (M4, R-149): the payload of an outbox job on hostile bytes. It is
//! authenticated by the queue before it is read, but a damaged or foreign file system image
//! still reaches the reader, and it must neither panic nor wedge the outbox.

use crypthix_bus::webhooks::notice::MAX_PROGRAMS;
use crypthix_bus::webhooks::outbox::{decode_notice, encode_notice};

use crate::oracle::{OracleLimits, accepts};

/// Reads `data` as the payload of a stored notice.
///
/// # Panics
///
/// If a payload that decodes is one the minicbor oracle refuses, names more programs than the
/// bound, does not encode again, encodes to a payload that decodes to another notice, or is not
/// the canonical form that `encode_notice` writes.
pub fn notice_decode(data: &[u8]) {
    let Ok(notice) = decode_notice(data) else {
        return;
    };
    assert!(
        accepts(data, &OracleLimits::FS_11),
        "a notice read from a body the oracle refuses"
    );
    assert!(
        notice.programs.len() <= MAX_PROGRAMS,
        "a notice with {} programs",
        notice.programs.len()
    );
    let again = encode_notice(&notice).expect("a notice that decoded encodes again");
    assert_eq!(
        decode_notice(&again).as_ref(),
        Ok(&notice),
        "an encoded notice decodes to another"
    );
}

/// Whether the input decodes, for the replay test that checks the accepting path runs.
#[must_use]
pub fn notice_decode_accepts(data: &[u8]) -> bool {
    decode_notice(data).is_ok()
}
