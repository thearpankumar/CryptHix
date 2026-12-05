//! FS-25: a wrapped key's type is bound to its AAD label, so a wrap of one kind of key never
//! opens as another kind, even though the bytes and the AEAD would allow it.

use crypthix_crypto::aad::Aad;
use crypthix_crypto::cx_aead::{self, SealError};
use crypthix_crypto::key::{KdfKey, KeyError, MacKey, SealKey, XofKey};
use crypthix_crypto::label::AadLabel;
use crypthix_crypto::sign::SigningKey;
use crypthix_types::format_error::FormatError;

const KDF_LABELS: [AadLabel; 3] = [AadLabel::Epoch, AadLabel::DekWrap, AadLabel::PackKeyWrap];

fn aad(label: AadLabel) -> Aad {
    Aad::new(label).field(&[7u8; 16])
}

#[test]
fn a_kdf_wrap_never_opens_as_a_seal_mac_xof_or_signing_key() {
    let wrapping = SealKey::random().expect("key");
    for label in KDF_LABELS {
        let wrap = cx_aead::seal_key(&wrapping, &aad(label), &KdfKey::random().expect("key"))
            .expect("a kdf key wraps under its labels");
        assert!(cx_aead::open_key::<KdfKey>(&wrapping, &aad(label), &wrap).is_ok());
        assert_eq!(
            cx_aead::open_key::<SealKey>(&wrapping, &aad(label), &wrap).err(),
            Some(KeyError::Format(FormatError::Decrypt)),
            "{label:?} as SealKey"
        );
        assert!(cx_aead::open_key::<MacKey>(&wrapping, &aad(label), &wrap).is_err());
        assert!(cx_aead::open_key::<XofKey>(&wrapping, &aad(label), &wrap).is_err());
        assert!(cx_aead::open_key::<SigningKey>(&wrapping, &aad(label), &wrap).is_err());
    }
}

#[test]
fn a_signing_seed_wraps_only_under_the_signing_labels() {
    let wrapping = SealKey::random().expect("key");
    for label in [AadLabel::VaultSignKey, AadLabel::DeviceKey] {
        let wrap = cx_aead::seal_key(&wrapping, &aad(label), &SigningKey::random().expect("key"))
            .expect("a seed wraps under a signing label");
        assert!(cx_aead::open_key::<SigningKey>(&wrapping, &aad(label), &wrap).is_ok());
        assert!(cx_aead::open_key::<KdfKey>(&wrapping, &aad(label), &wrap).is_err());
        assert!(cx_aead::open_key::<SealKey>(&wrapping, &aad(label), &wrap).is_err());
    }
    for label in KDF_LABELS {
        let seed = SigningKey::random().expect("key");
        assert_eq!(
            cx_aead::seal_key(&wrapping, &aad(label), &seed).err(),
            Some(SealError::WrongLabel),
            "a seed under {label:?}"
        );
    }
}

#[test]
fn a_seal_key_or_mac_key_never_wraps_under_a_label_of_another_kind() {
    let wrapping = SealKey::random().expect("key");
    for label in KDF_LABELS {
        assert_eq!(
            cx_aead::seal_key(&wrapping, &aad(label), &SealKey::random().expect("key")).err(),
            Some(SealError::WrongLabel)
        );
        assert_eq!(
            cx_aead::seal_key(&wrapping, &aad(label), &MacKey::random().expect("key")).err(),
            Some(SealError::WrongLabel)
        );
    }
}

#[test]
fn the_keyring_key_is_a_seal_key_and_only_that() {
    let wrapping = SealKey::random().expect("key");
    let wrap = cx_aead::seal_key(
        &wrapping,
        &aad(AadLabel::Keyring),
        &SealKey::random().expect("key"),
    )
    .expect("a seal key wraps under the keyring label");
    assert!(cx_aead::open_key::<SealKey>(&wrapping, &aad(AadLabel::Keyring), &wrap).is_ok());
    assert!(cx_aead::open_key::<KdfKey>(&wrapping, &aad(AadLabel::Keyring), &wrap).is_err());
    assert_eq!(
        cx_aead::seal_key(
            &wrapping,
            &aad(AadLabel::Keyring),
            &KdfKey::random().expect("key")
        )
        .err(),
        Some(SealError::WrongLabel)
    );
    // An epoch KEK (a KdfKey) never opens as the keyring key, nor the reverse.
    let kek_wrap = cx_aead::seal_key(
        &wrapping,
        &aad(AadLabel::Epoch),
        &KdfKey::random().expect("key"),
    )
    .expect("wraps");
    assert!(cx_aead::open_key::<SealKey>(&wrapping, &aad(AadLabel::Keyring), &kek_wrap).is_err());
}

#[test]
fn the_log_key_is_a_seal_key_and_only_that() {
    // The log key seals the bodies of genome log entries with CX-AEAD (format spec 15, FS-25).
    let wrapping = SealKey::random().expect("key");
    let label = AadLabel::LogKey;
    let wrap = cx_aead::seal_key(&wrapping, &aad(label), &SealKey::random().expect("key"))
        .expect("a seal key wraps under the log key label");
    assert!(cx_aead::open_key::<SealKey>(&wrapping, &aad(label), &wrap).is_ok());
    assert!(cx_aead::open_key::<KdfKey>(&wrapping, &aad(label), &wrap).is_err());
    assert!(cx_aead::open_key::<MacKey>(&wrapping, &aad(label), &wrap).is_err());
    assert_eq!(
        cx_aead::seal_key(&wrapping, &aad(label), &KdfKey::random().expect("key")).err(),
        Some(SealError::WrongLabel)
    );
    assert_eq!(
        cx_aead::seal_key(&wrapping, &aad(label), &MacKey::random().expect("key")).err(),
        Some(SealError::WrongLabel)
    );
    // A wrap of the keyring label (also a seal key) is not a log key.
    let keyring = cx_aead::seal_key(
        &wrapping,
        &aad(AadLabel::Keyring),
        &SealKey::random().expect("key"),
    )
    .expect("wraps");
    assert!(cx_aead::open_key::<SealKey>(&wrapping, &aad(label), &keyring).is_err());
}
