//! The clear fields of a share slot on hostile bytes, checked before any KDF runs (FS-40,
//! FS-41).

use crypthix_keys::parse_slot;
use crypthix_keys::tpm::{MAX_SIGNED_POLICIES, parse_tpm_slot};

/// Parses `data` as a passphrase slot file, and as a TPM slot file, and checks what it accepts
/// against a second reading of FS-41 and FS-97.
///
/// # Panics
///
/// If a slot is accepted with Argon2id parameters outside the floors and ceilings, a threshold
/// other than 1 or a share count outside 1 to 16, or a TPM slot whose map breaks a rule of FS-97.
pub fn slot_parse(data: &[u8]) {
    tpm_slot_parse(data);
    let Ok((info, _wrap)) = parse_slot(data) else {
        return;
    };
    let (m, t, p) = (
        u64::from(info.params.m_cost()),
        u64::from(info.params.t_cost()),
        u64::from(info.params.parallelism()),
    );
    assert!((262_144..=4_194_304).contains(&m), "m_cost {m} accepted");
    assert!((3..=32).contains(&t), "t_cost {t} accepted");
    assert!((1..=4).contains(&p), "parallelism {p} accepted");
    assert!(m * t <= 16_777_216, "m × t of {} accepted", m * t);
    assert_eq!(info.threshold, 1, "a threshold above 1 accepted");
    assert!((1..=16).contains(&info.share_count));
    assert!(info.threshold <= info.share_count);
}

/// A kind 3 slot that reads has the fields FS-40 and the `tpm` map's rules allow, and is never
/// also a passphrase slot (the kinds differ).
fn tpm_slot_parse(data: &[u8]) {
    let Ok((info, _wrap)) = parse_tpm_slot(data) else {
        return;
    };
    assert_eq!(info.threshold, 1, "a threshold above 1 accepted");
    assert!((1..=16).contains(&info.share_count));
    let pcrs = info.blob.pcrs.as_slice();
    assert!(
        (1..=8).contains(&pcrs.len()),
        "{} PCRs accepted",
        pcrs.len()
    );
    assert!(
        pcrs.windows(2).all(|pair| pair[0] < pair[1]),
        "PCRs not ascending"
    );
    assert!(pcrs.iter().all(|pcr| *pcr < 24), "a PCR above 23 accepted");
    assert!(info.blob.signed.len() <= MAX_SIGNED_POLICIES);
    assert_ne!(info.blob.signer, [0; 64], "a zero signer accepted");
    assert_ne!(info.blob.policy_ref, [0; 16], "a zero reference accepted");
    assert_eq!(
        &info.blob.policy_ref,
        info.slot_id.as_bytes(),
        "a reference that is not the slot ID accepted"
    );
    assert!(!info.blob.public.is_empty() && info.blob.public.len() <= 256);
    assert!(!info.blob.private.is_empty() && info.blob.private.len() <= 256);
    assert!(
        parse_slot(data).is_err(),
        "a TPM slot read as a passphrase slot"
    );
}
