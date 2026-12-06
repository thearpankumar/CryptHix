//! The worked example that the threat model (R-149), the README and `crypthix notify key` give a
//! receiver: the key text, the three headers, what is signed and the replay window. The expected
//! signature was computed with Python's `hmac` and `hashlib`, never with this crate, so a docs
//! example that drifts from the code fails here.

use crypthix_bus::webhooks::sign::{ReplayCache, SignedHeaders, VerifyError, Window, sign, verify};
use crypthix_crypto::key::MacKey;

const KEY_TEXT: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const ID: &str = "0102030405060708090a0b0c0d0e0f10";
const BODY: &[u8] = br#"{"v":1,"kind":"test"}"#;
const SIGNATURE: &str = "v1=ef17f47b7d54136bd3b330d2eb86eb0493398f4e580db6fa820cac4ff1475243";

fn key() -> MacKey {
    let mut bytes = [0_u8; 32];
    for (byte, pair) in bytes.iter_mut().zip(KEY_TEXT.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).expect("ascii"), 16).expect("hex");
    }
    MacKey::from_bytes(bytes).expect("a key")
}

#[test]
fn the_documented_headers_verify_and_the_documented_signature_is_what_the_sender_makes() {
    let headers = SignedHeaders::from_wire(ID, "1700000000", SIGNATURE).expect("headers");
    let window = |now: u64| Window {
        now,
        tolerance_secs: 300,
    };
    assert_eq!(
        verify(&key(), &headers, BODY, window(1_700_000_000)),
        Ok(())
    );
    let id: [u8; 16] = std::array::from_fn(|n| u8::try_from(n + 1).expect("small"));
    assert_eq!(sign(&key(), &id, 1_700_000_000, BODY), headers);
    // The window is 300 seconds either way; the body, the id and the time are all signed.
    assert_eq!(
        verify(&key(), &headers, BODY, window(1_700_000_300)),
        Ok(())
    );
    assert_eq!(
        verify(&key(), &headers, BODY, window(1_700_000_301)),
        Err(VerifyError::Stale)
    );
    assert_eq!(
        verify(
            &key(),
            &headers,
            br#"{"v":1,"kind":"alert"}"#,
            window(1_700_000_000)
        ),
        Err(VerifyError::Signature)
    );
    // A receiver remembers each id, so the same notice twice is a replay.
    let mut seen = ReplayCache::default();
    assert_eq!(
        seen.accept(&headers.id, headers.timestamp, window(1_700_000_000)),
        Ok(())
    );
    assert_eq!(
        seen.accept(&headers.id, headers.timestamp, window(1_700_000_001)),
        Err(VerifyError::Replay)
    );
}
