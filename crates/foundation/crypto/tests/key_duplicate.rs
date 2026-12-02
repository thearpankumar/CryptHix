//! A duplicate of a key is a second key in its own slot with the same bytes (what a bounded key
//! cache hands out, `KeyProvider`).

use crypthix_crypto::key::{KdfKey, MacKey, SealKey};
use crypthix_crypto::key_provider::MISSING_KEY;
use crypthix_types::format_error::FormatError;

#[test]
fn a_duplicate_has_the_same_bytes_and_a_slot_of_its_own() {
    let key = KdfKey::from_bytes([9; 32]).expect("key");
    let copy = key.duplicate().expect("slot");
    assert_eq!(copy.to_bytes(), [9; 32]);
    drop(key);
    assert_eq!(copy.to_bytes(), [9; 32], "the copy outlives the original");
    assert_eq!(
        SealKey::from_bytes([4; 32])
            .expect("key")
            .duplicate()
            .expect("slot")
            .to_bytes(),
        [4; 32]
    );
    assert_eq!(
        MacKey::from_bytes([5; 32])
            .expect("key")
            .duplicate()
            .expect("slot")
            .to_bytes(),
        [5; 32]
    );
}

#[test]
fn a_miss_is_the_missing_key_format_error() {
    assert_eq!(
        MISSING_KEY,
        crypthix_crypto::key::KeyError::Format(FormatError::MissingKey)
    );
}

#[test]
fn keys_compare_in_constant_time_without_showing_bytes() {
    let a = KdfKey::from_bytes([9; 32]).expect("key");
    let same = a.duplicate().expect("slot");
    let other = KdfKey::from_bytes([8; 32]).expect("key");
    let mut last_byte = [9; 32];
    last_byte[31] = 7;
    let near = KdfKey::from_bytes(last_byte).expect("key");
    assert!(a.ct_eq(&same));
    assert!(!a.ct_eq(&other));
    assert!(!a.ct_eq(&near), "a difference in the last byte counts");
}
