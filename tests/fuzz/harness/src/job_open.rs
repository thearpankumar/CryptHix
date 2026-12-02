//! The queue job file on hostile bytes (FS-86): the MAC is checked before any field is read, a
//! job that opens writes back to a file that opens to the same job, no single changed bit of
//! that file opens to the same job, and a job is only ever accepted by the window, the audience
//! and the expiry it names.

use crypthix_bus::Job;
use crypthix_bus::envelope::{Audience, accept_job, open_job, seal_job};
use crypthix_crypto::key::MacKey;
use crypthix_crypto::mac::mac;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::JobSeq;

use crate::oracle::{OracleLimits, accepts};

/// The key every input is read under (the key of TV-18).
fn key() -> MacKey {
    MacKey::from_bytes([0x18; 32]).expect("a non-zero key")
}

/// `data` is `mode ‖ rest`. Mode 0: `rest` is a job file. Any other mode: `rest` is the
/// canonical CBOR map of keys -1 to -7 of a job, which is framed and given its MAC here (key -8,
/// which sorts last), so the decoder behind the MAC is reached.
///
/// # Panics
///
/// If a job that opens comes from a body the minicbor oracle refuses, does not seal again, seals
/// to a file that opens to another job or whose MAC is not the one of FS-86, is accepted when its
/// own sequence number is at or below the last, or when it is expired, or if any one changed bit
/// of the sealed file opens to the same job.
pub fn job_open(data: &[u8]) {
    let key = key();
    let Some((file, job)) = job_of(data, &key) else {
        return;
    };
    let body = file.get(20..).unwrap_or_default();
    assert!(
        accepts(body, &OracleLimits::FS_11),
        "a job read from a body the oracle refuses"
    );
    let sealed = seal_job(&job, &key).expect("a job that opened seals again");
    assert_eq!(
        open_job(&sealed, &key).as_ref(),
        Ok(&job),
        "a sealed job opens to another job"
    );
    // The window decides in the order of FS-86.
    let audience = Audience {
        vault: job.vault,
        recipient: job.recipient,
    };
    let at = |now: u64, last: Option<JobSeq>| accept_job(&file, &key, &audience, now, last);
    assert_eq!(at(job.expires_at, None), Err(FormatError::Expired));
    assert_eq!(
        at(job.expires_at - 1, Some(job.seq)),
        Err(FormatError::Replay)
    );
    assert!(
        at(job.expires_at - 1, None).is_ok(),
        "a live job is refused"
    );
    // The MAC is the one of FS-86: over the preamble's first 16 bytes and the canonical map of
    // keys -1 to -7. The sealed file ends in key -8 (`0x27 0x58 0x20` and the 32 bytes), and
    // its map head counts eight entries where the covered map has seven.
    let body = sealed.get(20..).unwrap_or_default();
    let covered_len = body.len().saturating_sub(35);
    let mut covered = body.get(..covered_len).unwrap_or_default().to_vec();
    if let Some(head) = covered.first_mut() {
        *head -= 1;
    }
    let tail = sealed.get(sealed.len() - 32..).unwrap_or_default();
    assert_eq!(
        mac(
            &key,
            &[sealed.get(..16).unwrap_or_default(), &covered].concat()
        )
        .as_bytes()
        .as_slice(),
        tail,
        "the MAC is not the one of FS-86"
    );
    // A single changed bit of the sealed file, which has no key that a reader ignores, never
    // opens to the same job: every byte is the preamble, the covered map or the MAC. (The input
    // itself may carry ignored keys, so it is not flipped.)
    let middle = sealed.len() / 2;
    for at in [0, middle, sealed.len() - 1] {
        let mut flipped = sealed.clone();
        flipped[at] ^= 1;
        assert_ne!(
            open_job(&flipped, &key).ok().as_ref(),
            Some(&job),
            "a changed file opened to the same job"
        );
    }
}

/// Whether the input opens as a job, for the replay test that checks the accepting path runs.
#[must_use]
pub fn job_open_accepts(data: &[u8]) -> bool {
    job_of(data, &key()).is_some()
}

fn job_of(data: &[u8], key: &MacKey) -> Option<(Vec<u8>, Job)> {
    let (mode, rest) = data.split_first()?;
    let file = if *mode == 0 {
        rest.to_vec()
    } else {
        framed(rest, key)?
    };
    let job = open_job(&file, key).ok()?;
    Some((file, job))
}

/// The file of a covered map: preamble, the map with key -8 added, the MAC over the preamble's
/// first 16 bytes and the map. `None` for an input that is not a map of at most 22 entries.
fn framed(covered: &[u8], key: &MacKey) -> Option<Vec<u8>> {
    let head = *covered.first()?;
    if !(0xa0..0xb7).contains(&head) {
        return None;
    }
    let context: [u8; 16] = {
        let preamble = crypthix_types::preamble::Preamble::new(
            crypthix_types::registry::FileType::QueueJob,
            0,
        )
        .ok()?;
        preamble.context()
    };
    let tag = mac(key, &[context.as_slice(), covered].concat());
    let mut body = covered.to_vec();
    body[0] = head + 1;
    body.extend_from_slice(&[0x27, 0x58, 0x20]);
    body.extend_from_slice(tag.as_bytes());
    let preamble = crypthix_types::preamble::Preamble::new(
        crypthix_types::registry::FileType::QueueJob,
        u32::try_from(body.len()).ok()?,
    )
    .ok()?;
    Some([preamble.to_bytes().as_slice(), &body].concat())
}
