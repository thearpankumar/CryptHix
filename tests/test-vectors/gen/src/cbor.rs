//! A hand-written deterministic CBOR writer (RFC 8949 section 4.2.1), only what the vectors need.
//!
//! Written from the RFC and format spec 5.2, not from `crypthix-types`: integers and lengths in
//! their shortest form, definite lengths, map keys sorted bytewise by their encoded bytes.

/// The head of a major type with argument `n`, in the shortest form.
fn head(major: u8, n: u64) -> Vec<u8> {
    let m = major << 5;
    match n {
        0..=23 => vec![m | u8::try_from(n).expect("small")],
        24..=0xff => vec![m | 0x18, u8::try_from(n).expect("one byte")],
        0x100..=0xffff => [
            &[m | 0x19][..],
            &u16::try_from(n).expect("two").to_be_bytes(),
        ]
        .concat(),
        0x1_0000..=0xffff_ffff => [
            &[m | 0x1a][..],
            &u32::try_from(n).expect("four").to_be_bytes(),
        ]
        .concat(),
        _ => [&[m | 0x1b][..], &n.to_be_bytes()].concat(),
    }
}

/// An unsigned integer.
pub(crate) fn uint(n: u64) -> Vec<u8> {
    head(0, n)
}

/// A map key: `k >= 0` unsigned, `k < 0` the negative integer `k`.
pub(crate) fn key(k: i64) -> Vec<u8> {
    if k >= 0 {
        uint(k.unsigned_abs())
    } else {
        head(1, k.unsigned_abs() - 1)
    }
}

/// A byte string.
pub(crate) fn bstr(bytes: &[u8]) -> Vec<u8> {
    [head(2, bytes.len() as u64), bytes.to_vec()].concat()
}

/// `null`.
pub(crate) fn null() -> Vec<u8> {
    vec![0xf6]
}

/// A definite-length array of encoded items.
pub(crate) fn array(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = head(4, items.len() as u64);
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

/// A definite-length map of `(integer key, encoded value)`, sorted by encoded key bytes.
pub(crate) fn map(entries: &[(i64, Vec<u8>)]) -> Vec<u8> {
    let mut encoded: Vec<(Vec<u8>, &Vec<u8>)> = entries.iter().map(|(k, v)| (key(*k), v)).collect();
    encoded.sort();
    let mut out = head(5, encoded.len() as u64);
    for (k, v) in encoded {
        out.extend_from_slice(&k);
        out.extend_from_slice(v);
    }
    out
}

/// A map whose entries are written in the given order, which is not deterministic unless the
/// order is sorted: for vectors that break the rule.
pub(crate) fn map_in_order(entries: &[(i64, Vec<u8>)]) -> Vec<u8> {
    let mut out = head(5, entries.len() as u64);
    for (k, v) in entries {
        out.extend_from_slice(&key(*k));
        out.extend_from_slice(v);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shortest_forms_and_key_order() {
        assert_eq!(uint(23), [0x17]);
        assert_eq!(uint(24), [0x18, 24]);
        assert_eq!(uint(256), [0x19, 1, 0]);
        assert_eq!(uint(65536), [0x1a, 0, 1, 0, 0]);
        assert_eq!(uint(1 << 32), [0x1b, 0, 0, 0, 1, 0, 0, 0, 0]);
        assert_eq!(key(-1), [0x20]);
        assert_eq!(key(-13), [0x2c]);
        assert_eq!(key(-25), [0x38, 24]);
        // Bytewise order puts 1 (0x01) before 24 (0x18 0x18), 4096 (0x19 ..) and -1 (0x20).
        let m = map(&[(-1, uint(0)), (4096, uint(0)), (24, uint(0)), (1, uint(0))]);
        assert_eq!(m, [0xa4, 0x01, 0, 0x18, 0x18, 0, 0x19, 0x10, 0, 0, 0x20, 0]);
    }
}
