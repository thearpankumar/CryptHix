//! The log key file `keys/log-key.chx` (format spec 15, FS-38): the random key that seals the
//! bodies of genome log entries, wrapped under `K_logkey`.

use crypthix_crypto::aad::Aad;
use crypthix_crypto::cx_aead;
use crypthix_crypto::kdf::{self, KdfContext};
use crypthix_crypto::key::{KdfKey, SealKey};
use crypthix_crypto::label::{AadLabel, SealKeyLabel};
use crypthix_types::cbor::{Encoder, Limits};
use crypthix_types::id::VaultId;
use crypthix_types::registry::FileType;

use crate::KeysError;
use crate::frame::{document, frame, only_known, unframe};

/// `K_logkey = KDF(RK, -, kdf/log-key-wrap, vault_id)` (FS-38).
fn wrapping_key(root_key: &KdfKey, vault_id: &VaultId) -> Result<SealKey, KeysError> {
    let context = KdfContext::new().field(vault_id.as_bytes());
    Ok(kdf::kdf(
        root_key,
        None,
        SealKeyLabel::LogKeyWrap,
        &context,
    )?)
}

fn aad(vault_id: &VaultId) -> Aad {
    Aad::new(AadLabel::LogKey).field(vault_id.as_bytes())
}

/// The file `{-1: wrap[104]}` holding `log_key` under
/// `K_logkey = KDF(RK, -, kdf/log-key-wrap, vault_id)`, with `aad/log-key ‖ fmt ‖ suite ‖
/// vault_id`.
///
/// # Errors
///
/// [`KeysError`] if no protected memory or randomness is had.
pub fn seal_log_key_file(
    root_key: &KdfKey,
    vault_id: &VaultId,
    log_key: &SealKey,
) -> Result<Vec<u8>, KeysError> {
    let key = wrapping_key(root_key, vault_id)?;
    let wrap = cx_aead::seal_key(&key, &aad(vault_id), log_key)?;
    let mut encoder = Encoder::new();
    encoder.map(|map| {
        map.entry(-1, |e| {
            e.bytes(&wrap);
            Ok(())
        })
    })?;
    let body = encoder.finish(&Limits::FORMAT_0)?;
    Ok(frame(FileType::LogKey, &body)?)
}

/// Opens the file: the log key.
///
/// # Errors
///
/// The preamble and CBOR errors, `Schema` for any key but -1, `Decrypt` for a wrap that does not
/// open (another root or vault, a changed byte) and `ZeroValue` for a key of zeros.
pub fn open_log_key_file(
    file: &[u8],
    root_key: &KdfKey,
    vault_id: &VaultId,
) -> Result<SealKey, KeysError> {
    let document = document(unframe(file, FileType::LogKey)?)?;
    let mut map = document.root().map()?;
    let wrap: [u8; 104] = map.required(-1)?.bytes_exact()?;
    only_known(&map.finish()?, &[])?;
    let key = wrapping_key(root_key, vault_id)?;
    Ok(cx_aead::open_key::<SealKey>(&key, &aad(vault_id), &wrap)?)
}

#[cfg(test)]
mod tests {
    use crypthix_crypto::aad::Aad;
    use crypthix_crypto::cx_aead::{self, NonceKind};
    use crypthix_crypto::label::AadLabel;
    use crypthix_types::format_error::FormatError;

    use super::*;

    fn vault() -> VaultId {
        VaultId::try_from_bytes([7; 16]).expect("id")
    }

    #[test]
    fn the_log_key_round_trips_under_the_root_and_the_vault() {
        let root = KdfKey::random().expect("key");
        let log_key = SealKey::random().expect("key");
        let file = seal_log_key_file(&root, &vault(), &log_key).expect("seals");
        let (preamble, _) = crypthix_types::preamble::Preamble::parse(&file).expect("preamble");
        assert_eq!(preamble.file_type(), FileType::LogKey);
        let opened = open_log_key_file(&file, &root, &vault()).expect("opens");
        // The same key: what one seals the other opens.
        let aad = Aad::new(AadLabel::LogDetails).field(&[1; 16]);
        let sealed = cx_aead::seal(&log_key, &aad, b"entry", NonceKind::Hedged).expect("seals");
        assert_eq!(
            cx_aead::open(&opened, &aad, &sealed)
                .expect("opens")
                .as_slice(),
            b"entry"
        );
        let other_root = KdfKey::random().expect("key");
        assert_eq!(
            open_log_key_file(&file, &other_root, &vault()).map(|_| ()),
            Err(KeysError::Format(FormatError::Decrypt))
        );
        let other_vault = VaultId::try_from_bytes([8; 16]).expect("id");
        assert_eq!(
            open_log_key_file(&file, &root, &other_vault).map(|_| ()),
            Err(KeysError::Format(FormatError::Decrypt))
        );
    }

    #[test]
    fn a_changed_byte_an_extra_key_or_another_file_type_is_refused() {
        let root = KdfKey::random().expect("key");
        let log_key = SealKey::random().expect("key");
        let file = seal_log_key_file(&root, &vault(), &log_key).expect("seals");
        for at in 0..file.len() {
            let mut bad = file.clone();
            bad[at] ^= 1;
            assert!(
                open_log_key_file(&bad, &root, &vault()).is_err(),
                "byte {at}"
            );
        }
        let extra = crate::frame::with_extra_entry(&file, FileType::LogKey, 7);
        assert_eq!(
            open_log_key_file(&extra, &root, &vault()).map(|_| ()),
            Err(KeysError::Format(FormatError::Schema))
        );
        let mut other = file.clone();
        other[12] = 0x03; // the file type byte: a keyring
        assert_eq!(
            open_log_key_file(&other, &root, &vault()).map(|_| ()),
            Err(KeysError::Format(FormatError::NameMismatch))
        );
    }
}
