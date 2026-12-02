//! What the key-file sets (TV-06, TV-08, TV-09, TV-14, TV-16) share: files built from a preamble
//! and a CBOR body written by hand, wraps sealed with this crate's own CX-AEAD, and Ed25519 keys.

use crypthix_crypto::test_rng::Stream;
use ed25519_dalek::SigningKey;
use ed25519_dalek::ed25519::signature::Signer;

use crate::cbor;
use crate::cx;
use crate::labels::full;
use crate::pre::pre;

/// A file of type `typ`: the preamble of format 0 and suite 1, then `body`.
pub(crate) fn file(typ: u8, body: &[u8]) -> Vec<u8> {
    let mut out = pre(typ, u32::try_from(body.len()).expect("small body"));
    out.extend_from_slice(body);
    out
}

/// A hedged seal: the nonce from randomness drawn from `stream` (FS-29), then the seal.
pub(crate) fn seal(key: &[u8; 32], aad: &[u8], plaintext: &[u8], stream: &mut Stream) -> Vec<u8> {
    let rand: [u8; 32] = stream.bytes();
    let nonce = cx::hedged_nonce(key, aad, plaintext, &rand);
    cx::seal(key, aad, plaintext, &nonce)
}

/// The public key of an Ed25519 seed.
pub(crate) fn public_key(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// The identity point: an Ed25519 public key of small order, which is never accepted (FS-14).
pub(crate) const WEAK_KEY: [u8; 32] = {
    let mut key = [0u8; 32];
    key[0] = 1;
    key
};

/// `H(hash/key-id, public key)`.
pub(crate) fn key_id(public_key: &[u8; 32]) -> [u8; 32] {
    cx::h(full("hash", "key-id"), public_key)
}

pub(crate) fn u32be(n: u32) -> [u8; 4] {
    n.to_be_bytes()
}

pub(crate) fn u64be(n: u64) -> [u8; 8] {
    n.to_be_bytes()
}

/// A CBOR byte string entry.
pub(crate) fn bstr(key: i64, bytes: &[u8]) -> (i64, Vec<u8>) {
    (key, cbor::bstr(bytes))
}

/// A CBOR unsigned integer entry.
pub(crate) fn uint(key: i64, n: u64) -> (i64, Vec<u8>) {
    (key, cbor::uint(n))
}

/// `u8 len(label) ‖ label ‖ ctx[16] ‖ signer[32] ‖ u64be(len(body)) ‖ body` (FS-13).
pub(crate) fn sig_input(label: &str, ctx: &[u8; 16], signer: &[u8; 32], body: &[u8]) -> Vec<u8> {
    let mut out = cx::prefix(label);
    out.extend_from_slice(ctx);
    out.extend_from_slice(signer);
    out.extend_from_slice(&u64be(body.len() as u64));
    out.extend_from_slice(body);
    out
}

/// The Ed25519 signature of `seed` over the input of FS-13, deterministic (RFC 8032).
pub(crate) fn sign(seed: &[u8; 32], label: &str, ctx: &[u8; 16], body: &[u8]) -> [u8; 64] {
    let signer = key_id(&public_key(seed));
    SigningKey::from_bytes(seed)
        .sign(&sig_input(label, ctx, &signer, body))
        .to_bytes()
}

/// The envelope `[body, signer, sig]` of `body` signed by `seed` under `label` and `ctx`.
pub(crate) fn envelope(seed: &[u8; 32], label: &str, ctx: &[u8; 16], body: &[u8]) -> Vec<u8> {
    envelope_with(
        &key_id(&public_key(seed)),
        &sign(seed, label, ctx, body),
        body,
    )
}

/// The envelope of a given signer ID, signature and body.
pub(crate) fn envelope_with(signer: &[u8; 32], signature: &[u8; 64], body: &[u8]) -> Vec<u8> {
    cbor::array(&[cbor::bstr(body), cbor::bstr(signer), cbor::bstr(signature)])
}

/// `preamble[0..16]` of a file of type `typ`: the context of its signature.
pub(crate) fn file_ctx(typ: u8) -> [u8; 16] {
    pre(typ, 0)[..16].try_into().expect("16 bytes")
}

/// The synthetic preamble of a nested type (FS-13).
pub(crate) fn nested_ctx(typ: u8) -> [u8; 16] {
    file_ctx(typ)
}

/// The order of the Ed25519 group, little-endian, to make a signature's S non-canonical.
pub(crate) const ELL: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

/// `s + ell` as 256-bit little-endian numbers: the same scalar, not in canonical form.
pub(crate) fn add_ell(s: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = u16::from(s[i]) + u16::from(ELL[i]) + carry;
        out[i] = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0, "s + ell fits in 256 bits");
    out
}
