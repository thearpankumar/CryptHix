//! HMAC-SHA-256 (RFC 2104, RFC 4231) for the signature of outbound notices (M4).
//!
//! A receiver outside CryptHix has to verify the signature with a tool it already has, so this
//! is the one place the format uses HMAC with SHA-256 rather than the keyed BLAKE3 of
//! [`mac`](crate::mac). The key is a [`MacKey`] and stays in protected memory;
//! the pads built from it live on the stack for the length of one call and are wiped.

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::hash::Hash32;
use crate::key::{MacKey, sealed};
use crate::secure_mem::MemError;

/// `HMAC-SHA-256(key, data)`.
///
/// # Panics
///
/// On Linux, in a child forked without `exec` after `key` was made
/// ([`secure_mem`](crate::secure_mem#fork)).
#[must_use]
pub fn hmac_sha256(key: &MacKey, data: &[u8]) -> Hash32 {
    Hash32::from_output(hmac_raw(sealed::material(key), data))
}

/// `HMAC-SHA-256(key, data)` as a key of its own, written straight into its slot and wiped from
/// the stack (the outbox key of a webhook destination, M-164).
///
/// # Errors
///
/// [`MemError`] if no key slot is free.
pub(crate) fn hmac_into_key(key: &MacKey, data: &[u8]) -> Result<MacKey, MemError> {
    let mut tag = hmac_raw(sealed::material(key), data);
    let made = sealed::new_with(|material| {
        *material = tag;
        Ok::<(), MemError>(())
    });
    tag.zeroize();
    made
}

/// RFC 2104 over SHA-256 with its 64-byte block. A key over 64 bytes is hashed first.
fn hmac_raw(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut block = [0u8; BLOCK];
    if key.len() > BLOCK {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner_pad = block.map(|byte| byte ^ 0x36);
    let mut outer_pad = block.map(|byte| byte ^ 0x5c);
    block.zeroize();
    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(data);
    let mut inner_hash: [u8; 32] = inner.finalize().into();
    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner_hash);
    let tag: [u8; 32] = outer.finalize().into();
    inner_pad.zeroize();
    outer_pad.zeroize();
    inner_hash.zeroize();
    tag
}

/// Whether `tag` is `HMAC-SHA-256(key, data)`, compared in constant time.
#[must_use]
pub fn hmac_sha256_verify(key: &MacKey, data: &[u8], tag: &[u8]) -> bool {
    let expected = hmac_raw(sealed::material(key), data);
    // A tag of another length is no match; the length of a tag is public.
    tag.len() == expected.len() && bool::from(expected.as_slice().ct_eq(tag))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn rfc_4231_cases_of_the_vendored_file() {
        // Sections 4.2 to 4.8 (tests/test-vectors/external/rfc4231): keys of 4, 20, 25 and 131
        // bytes, so the zero padding of a short key and the hashing of a key over 64 bytes are
        // both met, and the truncated tag of case 5. The count is pinned, so an emptied or
        // trimmed file fails here as `check-vendored` fails a changed one.
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../tests/test-vectors/external/rfc4231/hmac_sha256.json");
        let text = std::fs::read_to_string(&path).expect("the vendored file");
        let file: serde_json::Value = serde_json::from_str(&text).expect("JSON");
        assert_eq!(file["numberOfTests"], 7);
        let cases = file["tests"].as_array().expect("tests");
        assert_eq!(cases.len(), 7);
        for case in cases {
            let field = |name: &str| hex(case[name].as_str().expect("a string"));
            let tag_bytes =
                usize::try_from(case["tagBytes"].as_u64().expect("a number")).expect("small");
            let tag = hmac_raw(&field("key"), &field("data"));
            assert_eq!(
                &tag[..tag_bytes],
                field("hmac").as_slice(),
                "case {}",
                case["tcId"]
            );
        }
    }

    #[test]
    fn the_key_type_agrees_with_the_raw_form_and_verify_is_exact() {
        let key = MacKey::random().expect("key");
        let bytes = *crate::key::sealed::material(&key);
        let tag = hmac_sha256(&key, b"notice");
        assert_eq!(
            tag.as_bytes().as_slice(),
            hmac_raw(&bytes, b"notice").as_slice()
        );
        assert!(hmac_sha256_verify(&key, b"notice", tag.as_bytes()));
        assert!(!hmac_sha256_verify(&key, b"notice!", tag.as_bytes()));
        assert!(!hmac_sha256_verify(&key, b"notice", &tag.as_bytes()[..31]));
        assert!(!hmac_sha256_verify(&key, b"notice", &[]));
        let other = MacKey::random().expect("key");
        assert!(!hmac_sha256_verify(&other, b"notice", tag.as_bytes()));
    }
}
