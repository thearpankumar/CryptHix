//! The parsers of what the kernel and a file's owner can put in front of the integrity check:
//! the fs-verity digest structure, the `security.ima` value and the IMA policy text (O5).

use crypthix_hardening::verity::{
    Algorithm, ImaXattr, appraised, decode_digest, ima_state, parse_ima_xattr,
};

/// Runs the parser `data[0]` selects on `data[1..]`: 0 the digest structure of
/// `FS_IOC_MEASURE_VERITY`, 1 a `security.ima` value, anything else the IMA state from three
/// texts separated by NUL bytes (the LSM list, the policy, the command line; a body with fewer
/// than two NULs has no readable policy).
///
/// # Panics
///
/// If a digest is accepted that is not exactly an algorithm's length of bytes of the input, if an
/// IMA value is read as a signature that is not one of the three signature types, or if IMA is
/// said to appraise programs without a readable policy or while it is not active.
pub fn verity_text(data: &[u8]) {
    let Some((selector, body)) = data.split_first() else {
        return;
    };
    match selector {
        0 => {
            if let Ok(digest) = decode_digest(body) {
                let wanted = match digest.algorithm {
                    Algorithm::Sha256 => 32,
                    Algorithm::Sha512 => 64,
                    _ => panic!("an algorithm this check does not know was accepted"),
                };
                assert_eq!(digest.bytes.len(), wanted, "a digest of the wrong length");
                assert_eq!(
                    digest.bytes,
                    body[4..4 + wanted],
                    "a digest that is not the input's"
                );
            }
        }
        1 => {
            let kind = parse_ima_xattr(body);
            let first = body.first().copied().unwrap_or(0);
            assert_eq!(
                kind == ImaXattr::Signature,
                matches!(first, 0x03 | 0x05 | 0x06),
                "first byte {first:#x} read as {kind:?}"
            );
        }
        _ => {
            let mut parts = body.splitn(3, |byte| *byte == 0);
            let text = |part: Option<&[u8]>| {
                String::from_utf8_lossy(part.unwrap_or_default()).into_owned()
            };
            let lsm = text(parts.next());
            let policy = parts
                .next()
                .map(|part| String::from_utf8_lossy(part).into_owned());
            let cmdline = text(parts.next());
            let ima = ima_state(&lsm, policy.as_deref(), &cmdline);
            // Without a readable policy the command line never proves that programs are checked.
            assert!(
                policy.is_some() || ima.appraising != Some(true),
                "appraisal claimed with no policy: {cmdline:?}"
            );
            assert!(
                !appraised(Some(ImaXattr::Signature), &ima) || ima.active,
                "appraisal trusted while IMA is not active"
            );
            assert!(
                !appraised(Some(ImaXattr::Digest), &ima),
                "a bare digest was trusted"
            );
        }
    }
}
