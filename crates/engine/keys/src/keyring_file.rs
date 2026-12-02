//! The keyring file `keys/keyring-<gen>.chx` (section 9.3, FS-32).

use crypthix_crypto::aad::Aad;
use crypthix_crypto::cx_aead;
use crypthix_crypto::kdf::{self, KdfContext};
use crypthix_crypto::key::{KdfKey, SealKey};
use crypthix_crypto::label::{AadLabel, SealKeyLabel};
use crypthix_types::cbor::Encoder;
use crypthix_types::cbor::Limits;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{KeyringGen, VaultId};
use crypthix_types::registry::FileType;

use crate::KeysError;
use crate::frame::{document, frame, only_known, unframe};

/// `K_keyring_g = KDF(RK, -, kdf/keyring-wrap, vault_id ‖ u32be(g))` (FS-38).
fn wrapping_key(
    root_key: &KdfKey,
    vault_id: &VaultId,
    generation: KeyringGen,
) -> Result<SealKey, KeysError> {
    let context = KdfContext::new()
        .field(vault_id.as_bytes())
        .u32be(generation.get());
    Ok(kdf::kdf(
        root_key,
        None,
        SealKeyLabel::KeyringWrap,
        &context,
    )?)
}

fn aad(vault_id: &VaultId, generation: KeyringGen) -> Aad {
    Aad::new(AadLabel::Keyring)
        .field(vault_id.as_bytes())
        .u32be(generation.get())
}

/// The keyring file of generation `generation`: `{-1: gen, -2: wrap[104]}`, the wrap holding
/// `keyring_key` under `K_keyring_g`.
///
/// # Errors
///
/// [`KeysError`] if no protected memory or randomness is had.
pub fn seal_keyring_file(
    root_key: &KdfKey,
    vault_id: &VaultId,
    generation: KeyringGen,
    keyring_key: &SealKey,
) -> Result<Vec<u8>, KeysError> {
    let key = wrapping_key(root_key, vault_id, generation)?;
    let wrap = cx_aead::seal_key(&key, &aad(vault_id, generation), keyring_key)?;
    let mut encoder = Encoder::new();
    encoder.map(|map| {
        map.entry(-1, |e| {
            e.uint(u64::from(generation.get()));
            Ok(())
        })?;
        map.entry(-2, |e| {
            e.bytes(&wrap);
            Ok(())
        })
    })?;
    let body = encoder.finish(&Limits::FORMAT_0)?;
    Ok(frame(FileType::Keyring, &body)?)
}

/// Opens a keyring file under `root_key`: the generation it names and its key.
///
/// # Errors
///
/// In the order of FS-93: the preamble (`Magic`, `Truncated`, `Limit`, `NameMismatch`...), the
/// CBOR (`NonCanonical`, `Schema`, `UnknownCritical`, `Limit`), `ZeroValue` for a generation of
/// 0, then `Decrypt` for any wrap that does not open (a wrong root, another vault or
/// generation, a changed byte) and `ZeroValue` for a key of zeros.
pub fn open_keyring_file(
    file: &[u8],
    root_key: &KdfKey,
    vault_id: &VaultId,
) -> Result<(KeyringGen, SealKey), KeysError> {
    let document = document(unframe(file, FileType::Keyring)?)?;
    let mut map = document.root().map()?;
    let generation = KeyringGen::try_new(
        u32::try_from(map.required(-1)?.uint()?).map_err(|_| FormatError::Schema)?,
    )?;
    let wrap: [u8; 104] = map.required(-2)?.bytes_exact()?;
    only_known(&map.finish()?, &[])?;
    let key = wrapping_key(root_key, vault_id, generation)?;
    let keyring_key = cx_aead::open_key::<SealKey>(&key, &aad(vault_id, generation), &wrap)?;
    Ok((generation, keyring_key))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault() -> VaultId {
        VaultId::try_from_bytes([7; 16]).expect("id")
    }

    fn generation(value: u32) -> KeyringGen {
        KeyringGen::try_new(value).expect("gen")
    }

    #[test]
    fn a_keyring_round_trips_and_is_104_bytes_of_wrap() {
        let root = KdfKey::random().expect("key");
        let keyring = SealKey::random().expect("key");
        let file = seal_keyring_file(&root, &vault(), generation(3), &keyring).expect("seals");
        let (got_generation, got) = open_keyring_file(&file, &root, &vault()).expect("opens");
        assert_eq!(got_generation, generation(3));
        assert_eq!(got.to_bytes(), keyring.to_bytes());
        assert_eq!(
            file.len(),
            20 + 1 + 1 + 1 + 1 + 2 + 104,
            "preamble, map head, key, gen, key, bstr head, wrap"
        );
    }

    #[test]
    fn another_root_vault_generation_or_byte_does_not_open() {
        let root = KdfKey::random().expect("key");
        let keyring = SealKey::random().expect("key");
        let file = seal_keyring_file(&root, &vault(), generation(3), &keyring).expect("seals");
        let decrypt = Err(KeysError::Format(FormatError::Decrypt));
        let other_root = KdfKey::random().expect("key");
        assert_eq!(
            open_keyring_file(&file, &other_root, &vault()).map(|_| ()),
            decrypt
        );
        let other_vault = VaultId::try_from_bytes([8; 16]).expect("id");
        assert_eq!(
            open_keyring_file(&file, &root, &other_vault).map(|_| ()),
            decrypt
        );
        // The same wrap under another generation number in the clear field.
        let mut moved = file.clone();
        let at = 20
            + file[20..]
                .iter()
                .position(|byte| *byte == 3)
                .expect("gen byte");
        moved[at] = 4;
        assert_eq!(
            open_keyring_file(&moved, &root, &vault()).map(|_| ()),
            decrypt
        );
        let mut flipped = file.clone();
        *flipped.last_mut().expect("byte") ^= 1;
        assert_eq!(
            open_keyring_file(&flipped, &root, &vault()).map(|_| ()),
            decrypt
        );
    }

    #[test]
    fn a_damaged_file_is_its_own_format_error() {
        let root = KdfKey::random().expect("key");
        let keyring = SealKey::random().expect("key");
        let file = seal_keyring_file(&root, &vault(), generation(1), &keyring).expect("seals");
        let error = |bytes: &[u8]| {
            open_keyring_file(bytes, &root, &vault())
                .map(|_| ())
                .expect_err("fails")
        };
        assert_eq!(
            error(&file[..10]),
            KeysError::Format(FormatError::Truncated)
        );
        let mut magic = file.clone();
        magic[0] ^= 1;
        assert_eq!(error(&magic), KeysError::Format(FormatError::Magic));
        let mut other_type = file.clone();
        other_type[12] = 0x04;
        assert_eq!(
            error(&other_type),
            KeysError::Format(FormatError::NameMismatch)
        );
        let mut trailing = file.clone();
        trailing.push(0);
        assert_eq!(
            error(&trailing),
            KeysError::Format(FormatError::TrailingBytes)
        );
    }

    #[test]
    fn a_key_the_aad_does_not_cover_is_refused() {
        let root = KdfKey::random().expect("key");
        let keyring = SealKey::random().expect("key");
        let file = seal_keyring_file(&root, &vault(), generation(1), &keyring).expect("seals");
        for key in [1000, 0x0a0a, -0x0a0a] {
            let extra = crate::frame::with_extra_entry(&file, FileType::Keyring, key);
            assert_eq!(
                open_keyring_file(&extra, &root, &vault()).map(|_| ()),
                Err(KeysError::Format(FormatError::Schema)),
                "key {key}"
            );
        }
        let critical = crate::frame::with_extra_entry(&file, FileType::Keyring, -3);
        assert_eq!(
            open_keyring_file(&critical, &root, &vault()).map(|_| ()),
            Err(KeysError::Format(FormatError::UnknownCritical))
        );
    }
}
