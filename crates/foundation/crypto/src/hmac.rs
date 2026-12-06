//! HMAC-SHA-256 (RFC 2104, RFC 4231) for the signature of outbound notices (M4).
//!
//! A receiver outside CryptHix has to verify the signature with a tool it already has, so this
//! is the one place the format uses HMAC with SHA-256 rather than the keyed BLAKE3 of
//! [`mac`](crate::mac). The key is a [`MacKey`](crate::key::MacKey) and stays in protected memory;
//! the pads built from it live on the stack for the length of one call and are wiped.

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::hash::Hash32;
use crate::key::{MacKey, sealed};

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
    fn rfc_4231_keys_of_every_length() {
        // RFC 4231 sections 4.2 to 4.8: 20-byte, 4-byte, 20-byte, 25-byte and 131-byte keys, so
        // the zero padding of a short key and the hashing of a key over 64 bytes are both met.
        let cases: [(Vec<u8>, Vec<u8>, &str); 6] = [
            (vec![0x0b; 20], b"Hi There".to_vec(),
             "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
            (b"Jefe".to_vec(), b"what do ya want for nothing?".to_vec(),
             "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
            (vec![0xaa; 20], vec![0xdd; 50],
             "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
            (hex("0102030405060708090a0b0c0d0e0f10111213141516171819"), vec![0xcd; 50],
             "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"),
            (vec![0xaa; 131], b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec(),
             "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
            (vec![0xaa; 131],
             b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.".to_vec(),
             "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"),
        ];
        for (key, data, expected) in cases {
            assert_eq!(
                hmac_raw(&key, &data).as_slice(),
                hex(expected).as_slice(),
                "key of {} bytes",
                key.len()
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
