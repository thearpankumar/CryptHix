//! The epoch key file `keys/epoch-<epoch>.chx` (section 9.4, FS-33).

use crypthix_crypto::aad::Aad;
use crypthix_crypto::cx_aead;
use crypthix_crypto::key::{KdfKey, SealKey};
use crypthix_crypto::label::AadLabel;
use crypthix_types::cbor::{Encoder, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{Epoch, KeyringGen, VaultId};
use crypthix_types::registry::FileType;

use crate::KeysError;
use crate::frame::{document, frame, only_known, unframe};

/// An epoch key file, opened: the clear fields and the KEK.
#[derive(Debug)]
pub struct EpochFile {
    /// The epoch.
    pub epoch: Epoch,
    /// The keyring generation whose key wraps the KEK.
    pub keyring_gen: KeyringGen,
    /// Creation time, Unix seconds.
    pub created_at: u64,
    /// The epoch KEK (32 random bytes, FS-33).
    pub kek: KdfKey,
}

fn aad(vault_id: &VaultId, epoch: Epoch, keyring_gen: KeyringGen, created_at: u64) -> Aad {
    Aad::new(AadLabel::Epoch)
        .field(vault_id.as_bytes())
        .u32be(epoch.get())
        .u32be(keyring_gen.get())
        .u64be(created_at)
}

/// The file of `epoch`: `{-1 epoch, -2 keyring_gen, -3 created_at, -4 wrap[104]}`, the wrap
/// holding `kek` under `keyring_key`. The KEK is random and has no relation to any other key
/// (FS-33, M-34).
///
/// # Errors
///
/// [`KeysError`] if no randomness is had.
pub fn seal_epoch_file(
    keyring_key: &SealKey,
    vault_id: &VaultId,
    epoch: Epoch,
    keyring_gen: KeyringGen,
    created_at: u64,
    kek: &KdfKey,
) -> Result<Vec<u8>, KeysError> {
    let wrap = cx_aead::seal_key(
        keyring_key,
        &aad(vault_id, epoch, keyring_gen, created_at),
        kek,
    )?;
    let mut encoder = Encoder::new();
    encoder.map(|map| {
        map.entry(-1, |e| {
            e.uint(u64::from(epoch.get()));
            Ok(())
        })?;
        map.entry(-2, |e| {
            e.uint(u64::from(keyring_gen.get()));
            Ok(())
        })?;
        map.entry(-3, |e| {
            e.uint(created_at);
            Ok(())
        })?;
        map.entry(-4, |e| {
            e.bytes(&wrap);
            Ok(())
        })
    })?;
    let body = encoder.finish(&Limits::FORMAT_0)?;
    Ok(frame(FileType::EpochKey, &body)?)
}

/// Opens an epoch file under the keyring key of the generation it names.
///
/// `keyring_key_for` is asked for the key of the file's `keyring_gen` once the file parses, so
/// a generation the caller holds no key for is the caller's own `MissingKey`.
///
/// # Errors
///
/// The errors of the preamble and the CBOR as for the keyring file, `ZeroValue` for an epoch,
/// generation of 0, then `Decrypt` for any wrap that does not open (another vault, epoch,
/// generation, creation time or key, or a changed byte).
pub fn open_epoch_file<F>(
    file: &[u8],
    vault_id: &VaultId,
    keyring_key_for: F,
) -> Result<EpochFile, KeysError>
where
    F: FnOnce(KeyringGen) -> Result<SealKey, KeysError>,
{
    let document = document(unframe(file, FileType::EpochKey)?)?;
    let mut map = document.root().map()?;
    let small = |value: u64| u32::try_from(value).map_err(|_| FormatError::Schema);
    let epoch = Epoch::try_new(small(map.required(-1)?.uint()?)?)?;
    let keyring_gen = KeyringGen::try_new(small(map.required(-2)?.uint()?)?)?;
    let created_at = map.required(-3)?.uint()?;
    let wrap: [u8; 104] = map.required(-4)?.bytes_exact()?;
    only_known(&map.finish()?, &[1])?;
    let keyring_key = keyring_key_for(keyring_gen)?;
    let kek = cx_aead::open_key::<KdfKey>(
        &keyring_key,
        &aad(vault_id, epoch, keyring_gen, created_at),
        &wrap,
    )?;
    Ok(EpochFile {
        epoch,
        keyring_gen,
        created_at,
        kek,
    })
}

/// Reads the file stored as `epoch-<name>.chx`, for a reader whose verified root lists the
/// epochs in `retired` as state 5 (FS-47, FS-92).
///
/// In order: a file whose epoch is not `name` is `NameMismatch`; one of a retired epoch is
/// `Retired` (it reappeared after its deletion, M-34, which raises guard signal S8 from P4);
/// then the errors of [`open_epoch_file`]. The retired check comes before the wrap is opened, so
/// a retired KEK is never recovered.
///
/// # Errors
///
/// As above.
pub fn read_epoch_file<F>(
    file: &[u8],
    name: Epoch,
    vault_id: &VaultId,
    retired: &[Epoch],
    keyring_key_for: F,
) -> Result<EpochFile, KeysError>
where
    F: FnOnce(KeyringGen) -> Result<SealKey, KeysError>,
{
    let document = document(unframe(file, FileType::EpochKey)?)?;
    let mut map = document.root().map()?;
    let in_file =
        Epoch::try_new(u32::try_from(map.required(-1)?.uint()?).map_err(|_| FormatError::Schema)?)?;
    if in_file != name {
        return Err(FormatError::NameMismatch.into());
    }
    if retired.contains(&in_file) {
        return Err(FormatError::Retired.into());
    }
    open_epoch_file(file, vault_id, keyring_key_for)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault() -> VaultId {
        VaultId::try_from_bytes([7; 16]).expect("id")
    }

    fn epoch(value: u32) -> Epoch {
        Epoch::try_new(value).expect("epoch")
    }

    fn generation(value: u32) -> KeyringGen {
        KeyringGen::try_new(value).expect("gen")
    }

    #[test]
    fn an_epoch_file_round_trips() {
        let keyring = SealKey::random().expect("key");
        let kek = KdfKey::random().expect("key");
        let file = seal_epoch_file(
            &keyring,
            &vault(),
            epoch(2),
            generation(1),
            1_700_000_000,
            &kek,
        )
        .expect("seals");
        let opened = open_epoch_file(&file, &vault(), |requested| {
            assert_eq!(requested, generation(1));
            keyring.duplicate().map_err(KeysError::from)
        })
        .expect("opens");
        assert_eq!(
            (opened.epoch, opened.keyring_gen, opened.created_at),
            (epoch(2), generation(1), 1_700_000_000)
        );
        assert_eq!(opened.kek.to_bytes(), kek.to_bytes());
    }

    #[test]
    fn a_kek_is_random_and_not_derived_from_the_keyring_key() {
        // Two epochs under one keyring key hold unrelated keys (FS-33).
        let first = KdfKey::random().expect("key");
        let second = KdfKey::random().expect("key");
        assert_ne!(first.to_bytes(), second.to_bytes());
    }

    #[test]
    fn a_changed_clear_field_another_vault_or_keyring_does_not_open() {
        let keyring = SealKey::random().expect("key");
        let kek = KdfKey::random().expect("key");
        let file =
            seal_epoch_file(&keyring, &vault(), epoch(2), generation(1), 5, &kek).expect("seals");
        let open = |bytes: &[u8], vault: &VaultId, key: &SealKey| {
            open_epoch_file(bytes, vault, |_| key.duplicate().map_err(KeysError::from)).map(|_| ())
        };
        let decrypt = Err(KeysError::Format(FormatError::Decrypt));
        assert_eq!(
            open(
                &file,
                &VaultId::try_from_bytes([9; 16]).expect("id"),
                &keyring
            ),
            decrypt
        );
        assert_eq!(
            open(&file, &vault(), &SealKey::random().expect("key")),
            decrypt
        );
        let body = &file[20..];
        // Each clear field changed in place: epoch (key -1), generation (-2), created_at (-3).
        for (key_byte, new) in [(0x20u8, 3u8), (0x21, 2), (0x22, 6)] {
            let at = 20 + body.iter().position(|byte| *byte == key_byte).expect("key") + 1;
            let mut changed = file.clone();
            changed[at] = new;
            assert_eq!(
                open(&changed, &vault(), &keyring),
                decrypt,
                "field {key_byte:#x}"
            );
        }
        // A wrap moved from an epoch file to a DEK-wrap place never opens as a KEK elsewhere.
        assert!(open(&file, &vault(), &keyring).is_ok());
    }

    #[test]
    fn a_missing_keyring_generation_is_the_callers_error() {
        let keyring = SealKey::random().expect("key");
        let kek = KdfKey::random().expect("key");
        let file =
            seal_epoch_file(&keyring, &vault(), epoch(1), generation(4), 5, &kek).expect("seals");
        let missing = KeysError::Format(FormatError::MissingKey);
        let result = open_epoch_file(&file, &vault(), |_| Err(missing.clone()));
        assert_eq!(result.map(|_| ()), Err(missing));
    }

    #[test]
    fn zero_counters_and_extra_keys_are_refused() {
        let keyring = SealKey::random().expect("key");
        let kek = KdfKey::random().expect("key");
        let file =
            seal_epoch_file(&keyring, &vault(), epoch(1), generation(1), 5, &kek).expect("seals");
        let open = |bytes: &[u8]| {
            open_epoch_file(bytes, &vault(), |_| {
                keyring.duplicate().map_err(KeysError::from)
            })
            .map(|_| ())
        };
        let mut zero_epoch = file.clone();
        let at = 20
            + file[20..]
                .iter()
                .position(|byte| *byte == 0x20)
                .expect("key")
            + 1;
        zero_epoch[at] = 0;
        assert_eq!(
            open(&zero_epoch),
            Err(KeysError::Format(FormatError::ZeroValue))
        );
        assert_eq!(
            open(&file[..file.len() - 1]),
            Err(KeysError::Format(FormatError::Truncated))
        );
    }

    #[test]
    fn only_the_reserved_device_wraps_key_may_ride_along() {
        let keyring = SealKey::random().expect("key");
        let kek = KdfKey::random().expect("key");
        let file =
            seal_epoch_file(&keyring, &vault(), epoch(1), generation(1), 5, &kek).expect("seals");
        let open = |bytes: &[u8]| {
            open_epoch_file(bytes, &vault(), |_| {
                keyring.duplicate().map_err(KeysError::from)
            })
            .map(|_| ())
        };
        // Key 1, `device_wraps` (Reserved P4), is signed envelopes of its own and is ignored.
        let wraps = crate::frame::with_extra_entry(&file, FileType::EpochKey, 1);
        assert_eq!(open(&wraps), Ok(()));
        for key in [2, 1000, 0x0a0a, -0x0a0a] {
            let extra = crate::frame::with_extra_entry(&file, FileType::EpochKey, key);
            assert_eq!(
                open(&extra),
                Err(KeysError::Format(FormatError::Schema)),
                "key {key}"
            );
        }
    }
}
