//! The vault signing key file `keys/vault-sign.chx` (section 9.5, FS-36).

use crypthix_crypto::aad::Aad;
use crypthix_crypto::cx_aead;
use crypthix_crypto::kdf::{self, KdfContext};
use crypthix_crypto::key::{KdfKey, SealKey};
use crypthix_crypto::label::{AadLabel, SealKeyLabel};
use crypthix_crypto::sign::{SigningKey, VerifyingKey};
use crypthix_types::cbor::{Encoder, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::VaultId;
use crypthix_types::registry::FileType;

use crate::KeysError;
use crate::frame::{document, frame, only_known, unframe};

/// `K_vsign = KDF(RK, -, kdf/vault-sign-wrap, vault_id)` (FS-38).
fn wrapping_key(root_key: &KdfKey, vault_id: &VaultId) -> Result<SealKey, KeysError> {
    let context = KdfContext::new().field(vault_id.as_bytes());
    Ok(kdf::kdf(
        root_key,
        None,
        SealKeyLabel::VaultSignWrap,
        &context,
    )?)
}

fn aad(vault_id: &VaultId, master_pk: &VerifyingKey) -> Aad {
    Aad::new(AadLabel::VaultSignKey)
        .field(vault_id.as_bytes())
        .field(master_pk.as_bytes())
}

/// The file `{-1: master_pk, -2: wrap[104]}` holding the Ed25519 seed of `master` under
/// `K_vsign`.
///
/// # Errors
///
/// [`KeysError`] if no protected memory or randomness is had.
pub fn seal_vault_sign_file(
    root_key: &KdfKey,
    vault_id: &VaultId,
    master: &SigningKey,
) -> Result<Vec<u8>, KeysError> {
    let master_pk = master.verifying_key();
    let key = wrapping_key(root_key, vault_id)?;
    let wrap = cx_aead::seal_key(&key, &aad(vault_id, &master_pk), master)?;
    let mut encoder = Encoder::new();
    encoder.map(|map| {
        map.entry(-1, |e| {
            e.bytes(master_pk.as_bytes());
            Ok(())
        })?;
        map.entry(-2, |e| {
            e.bytes(&wrap);
            Ok(())
        })
    })?;
    let body = encoder.finish(&Limits::FORMAT_0)?;
    Ok(frame(FileType::VaultSigningKey, &body)?)
}

/// Opens the file: the master key, checked to be the one `master_pk` names.
///
/// # Errors
///
/// The preamble and CBOR errors, `WeakKey` for a `master_pk` that is not a good key, `Decrypt`
/// for a wrap that does not open (another root or vault, a changed `master_pk`), and
/// `Binding` if the seed does not give `master_pk`.
pub fn open_vault_sign_file(
    file: &[u8],
    root_key: &KdfKey,
    vault_id: &VaultId,
) -> Result<SigningKey, KeysError> {
    let document = document(unframe(file, FileType::VaultSigningKey)?)?;
    let mut map = document.root().map()?;
    let master_pk = VerifyingKey::from_bytes(&map.required(-1)?.bytes_exact()?)?;
    let wrap: [u8; 104] = map.required(-2)?.bytes_exact()?;
    only_known(&map.finish()?, &[])?;
    let key = wrapping_key(root_key, vault_id)?;
    let master = cx_aead::open_key::<SigningKey>(&key, &aad(vault_id, &master_pk), &wrap)?;
    if master.verifying_key() != master_pk {
        return Err(FormatError::Binding.into());
    }
    Ok(master)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault() -> VaultId {
        VaultId::try_from_bytes([7; 16]).expect("id")
    }

    #[test]
    fn the_master_key_round_trips_under_the_root() {
        let root = KdfKey::random().expect("key");
        let master = SigningKey::random().expect("key");
        let file = seal_vault_sign_file(&root, &vault(), &master).expect("seals");
        let opened = open_vault_sign_file(&file, &root, &vault()).expect("opens");
        assert_eq!(opened.verifying_key(), master.verifying_key());
        let other_root = KdfKey::random().expect("key");
        assert_eq!(
            open_vault_sign_file(&file, &other_root, &vault()).map(|_| ()),
            Err(KeysError::Format(FormatError::Decrypt))
        );
        let other_vault = VaultId::try_from_bytes([8; 16]).expect("id");
        assert_eq!(
            open_vault_sign_file(&file, &root, &other_vault).map(|_| ()),
            Err(KeysError::Format(FormatError::Decrypt))
        );
    }

    #[test]
    fn a_swapped_public_key_does_not_open() {
        let root = KdfKey::random().expect("key");
        let master = SigningKey::random().expect("key");
        let file = seal_vault_sign_file(&root, &vault(), &master).expect("seals");
        let other = SigningKey::random().expect("key").verifying_key();
        let mut swapped = file.clone();
        let at = 20
            + file[20..]
                .windows(32)
                .position(|w| w == master.verifying_key().as_bytes())
                .expect("pk");
        swapped[at..at + 32].copy_from_slice(other.as_bytes());
        assert_eq!(
            open_vault_sign_file(&swapped, &root, &vault()).map(|_| ()),
            Err(KeysError::Format(FormatError::Decrypt))
        );
    }

    #[test]
    fn a_key_the_aad_does_not_cover_is_refused() {
        let root = KdfKey::random().expect("key");
        let master = SigningKey::random().expect("key");
        let file = seal_vault_sign_file(&root, &vault(), &master).expect("seals");
        let extra = crate::frame::with_extra_entry(&file, FileType::VaultSigningKey, 7);
        assert_eq!(
            open_vault_sign_file(&extra, &root, &vault()).map(|_| ()),
            Err(KeysError::Format(FormatError::Schema))
        );
    }
}
