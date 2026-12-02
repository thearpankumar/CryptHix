//! The clear fields of a share slot on hostile bytes, checked before any KDF runs (FS-40,
//! FS-41).

use crypthix_keys::parse_slot;

/// Parses `data` as a slot file and checks what it accepts against a second reading of FS-41.
///
/// # Panics
///
/// If a slot is accepted with Argon2id parameters outside the floors and ceilings, a threshold
/// other than 1 or a share count outside 1 to 16.
pub fn slot_parse(data: &[u8]) {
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
