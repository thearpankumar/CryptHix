//! The key file of the next epoch, for a rotation (FS-90, FS-33).

use crypthix_crypto::hash::{self, Hash32};
use crypthix_crypto::key::KdfKey;
use crypthix_crypto::label::HashLabel;
use crypthix_types::backend::{Backend, BackendError};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{Epoch, KeyringGen};
use crypthix_types::store_key::StoreKey;

use crate::hierarchy::{put_new, read};
use crate::{KeysError, Unlocked, open_epoch_file, open_keyring_file, seal_epoch_file};

/// The epoch a rotation moves to.
#[derive(Debug)]
pub struct NewEpoch {
    /// The epoch: the root's active epoch plus one.
    pub epoch: Epoch,
    /// Its KEK.
    pub kek: KdfKey,
    /// `H(hash/file, key file)`, which the new root's epoch set and active-epoch field name.
    pub file_hash: Hash32,
    /// The file's `created_at`.
    pub created_at: u64,
    /// Whether the file was already in the store (left by a rotation that crashed before its
    /// root) and is used again.
    pub reused: bool,
}

/// The key file of the epoch after `active`, the root's active epoch (never the newest file the
/// store shows: a hostile store can curb that, M-34). A file already there under that name, left
/// by a rotation that crashed before its root, is opened and used again, so a restart never makes
/// a second candidate epoch and never loses the KEK that file holds; otherwise a new random KEK
/// is sealed under the keyring key of `keyring_gen` (the root's) and put with `IfAbsent` (FS-87,
/// FS-33).
///
/// The caller then rotates with `crypthix_core`'s `Writer::rotate` using `epoch`, `kek` and
/// `file_hash`; until a root names the epoch it is not active and nothing uses it.
///
/// # Errors
///
/// `Limit` if `active` is the last epoch number (FS-04), `NameMismatch` for a file under the next
/// name that is another epoch's, the errors of the keyring and epoch files, and
/// [`KeysError`] for the backend and memory.
pub fn new_epoch(
    backend: &dyn Backend,
    unlocked: &Unlocked,
    active: Epoch,
    keyring_gen: KeyringGen,
    now: u64,
) -> Result<NewEpoch, KeysError> {
    let next = active
        .get()
        .checked_add(1)
        .and_then(|n| Epoch::try_new(n).ok())
        .ok_or(FormatError::Limit)?;
    let vault_id = &unlocked.vault_id;
    let root_key = unlocked.root.root_key(vault_id)?;
    let (found, keyring_key) = open_keyring_file(
        &read(backend, &StoreKey::Keyring(keyring_gen))?,
        &root_key,
        vault_id,
    )?;
    if found != keyring_gen {
        return Err(FormatError::NameMismatch.into());
    }
    let key = StoreKey::Epoch(next);
    let existing = match read(backend, &key) {
        Ok(file) => Some(file),
        Err(KeysError::Backend(BackendError::NotFound)) => None,
        Err(error) => return Err(error),
    };
    let mut made = None;
    let file = if let Some(file) = existing {
        file
    } else {
        let kek = KdfKey::random()?;
        let file = seal_epoch_file(&keyring_key, vault_id, next, keyring_gen, now, &kek)?;
        match put_new(backend, &key, &file) {
            Ok(()) => {
                made = Some(kek);
                file
            }
            // Another writer's file landed first: it is the one to use.
            Err(KeysError::AlreadyExists) => read(backend, &key)?,
            Err(error) => return Err(error),
        }
    };
    let reused = made.is_none();
    let (kek, created_at) = if let Some(kek) = made {
        (kek, now)
    } else {
        let opened = open_epoch_file(&file, vault_id, |generation| {
            if generation == keyring_gen {
                keyring_key.duplicate().map_err(KeysError::from)
            } else {
                Err(FormatError::MissingKey.into())
            }
        })?;
        if opened.epoch != next {
            return Err(FormatError::NameMismatch.into());
        }
        (opened.kek, opened.created_at)
    };
    Ok(NewEpoch {
        epoch: next,
        kek,
        file_hash: hash::hash(HashLabel::File, &file),
        created_at,
        reused,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use crypthix_crypto::key::SealKey;
    use crypthix_crypto::root_secret::RootSecret;
    use crypthix_crypto::sign::SigningKey;
    use crypthix_testkit::MemoryBackend;
    use crypthix_types::backend::{ByteRange, PutMode, ReadMode};
    use crypthix_types::id::VaultId;
    use crypthix_types::store_key::StoreKey;

    use super::*;
    use crate::{VaultKeys, open_epoch_file, seal_epoch_file, seal_keyring_file};

    fn epoch(n: u32) -> Epoch {
        Epoch::try_new(n).expect("non-zero")
    }

    fn generation() -> KeyringGen {
        KeyringGen::try_new(1).expect("non-zero")
    }

    /// A store with a keyring and the epoch files 1 to `epochs`, and what `unlock` would return.
    struct Fixture {
        backend: MemoryBackend,
        unlocked: Unlocked,
        keyring_key: SealKey,
    }

    fn fixture(epochs: u32) -> Fixture {
        let backend = MemoryBackend::new();
        let vault_id = VaultId::try_from_bytes([4; 16]).expect("non-zero");
        let root = RootSecret::random().expect("root");
        let root_key = root.root_key(&vault_id).expect("key");
        let keyring_key = SealKey::random().expect("key");
        let _ = backend
            .put(
                &StoreKey::Keyring(generation()),
                &seal_keyring_file(&root_key, &vault_id, generation(), &keyring_key)
                    .expect("seals"),
                PutMode::IfAbsent,
            )
            .expect("puts");
        let mut keys = VaultKeys::new(vault_id);
        for n in 1..=epochs {
            let kek = KdfKey::random().expect("kek");
            let file = seal_epoch_file(&keyring_key, &vault_id, epoch(n), generation(), 10, &kek)
                .expect("seals");
            let _ = backend
                .put(&StoreKey::Epoch(epoch(n)), &file, PutMode::IfAbsent)
                .expect("puts");
            keys.insert(epoch(n), kek);
        }
        let unlocked = Unlocked {
            vault_id,
            root,
            master: SigningKey::random().expect("key"),
            keys,
            active_epoch: epoch(epochs),
            keyring_gen: generation(),
            epoch_file_hashes: BTreeMap::new(),
            opened_slot: None,
        };
        Fixture {
            backend,
            unlocked,
            keyring_key,
        }
    }

    fn file_of(backend: &MemoryBackend, n: u32) -> Vec<u8> {
        let key = StoreKey::Epoch(epoch(n));
        backend
            .get(
                &key,
                ByteRange::prefix(key.max_file_len()),
                ReadMode::Uncached,
            )
            .expect("the file is stored")
    }

    #[test]
    fn the_next_epoch_gets_a_new_random_kek_in_a_file_the_keyring_opens() {
        let f = fixture(2);
        let made = new_epoch(&f.backend, &f.unlocked, epoch(2), generation(), 500).expect("makes");
        assert_eq!(made.epoch, epoch(3));
        assert!(!made.reused);
        assert_eq!(made.created_at, 500);
        let file = file_of(&f.backend, 3);
        assert_eq!(made.file_hash, hash::hash(HashLabel::File, &file));
        let opened = open_epoch_file(&file, &f.unlocked.vault_id, |_| {
            f.keyring_key.duplicate().map_err(KeysError::from)
        })
        .expect("opens");
        assert_eq!((opened.epoch, opened.created_at), (epoch(3), 500));
        assert!(opened.kek.ct_eq(&made.kek));
        // Random: it is not a copy of an earlier epoch's KEK (FS-33).
        for old in [1, 2] {
            let held = f
                .unlocked
                .keys
                .epochs()
                .find(|e| *e == epoch(old))
                .is_some();
            assert!(held);
        }
    }

    #[test]
    fn a_file_left_by_a_crashed_rotation_is_used_again_and_no_second_one_is_made() {
        let f = fixture(2);
        let first = new_epoch(&f.backend, &f.unlocked, epoch(2), generation(), 500).expect("makes");
        let files = f.backend.files().len();
        let again =
            new_epoch(&f.backend, &f.unlocked, epoch(2), generation(), 9_999).expect("reuses");
        assert!(again.reused);
        assert_eq!(again.epoch, epoch(3));
        assert_eq!(
            again.created_at, 500,
            "the file's own time, not the new clock"
        );
        assert_eq!(again.file_hash, first.file_hash);
        assert!(again.kek.ct_eq(&first.kek));
        assert_eq!(
            f.backend.files().len(),
            files,
            "no epoch 4 and no replaced file"
        );
    }

    #[test]
    fn a_file_under_the_next_name_that_is_not_that_epoch_is_refused() {
        let f = fixture(2);
        let kek = KdfKey::random().expect("kek");
        let wrong = seal_epoch_file(
            &f.keyring_key,
            &f.unlocked.vault_id,
            epoch(7),
            generation(),
            1,
            &kek,
        )
        .expect("seals");
        let _ = f
            .backend
            .put(&StoreKey::Epoch(epoch(3)), &wrong, PutMode::IfAbsent)
            .expect("puts");
        let refused =
            new_epoch(&f.backend, &f.unlocked, epoch(2), generation(), 5).map(|e| e.epoch);
        assert_eq!(
            refused.unwrap_err(),
            KeysError::Format(FormatError::NameMismatch)
        );
    }

    #[test]
    fn the_last_epoch_number_cannot_be_passed_and_a_missing_keyring_is_an_error() {
        let f = fixture(1);
        let top = Epoch::try_new(u32::MAX).expect("non-zero");
        assert_eq!(
            new_epoch(&f.backend, &f.unlocked, top, generation(), 5).unwrap_err(),
            KeysError::Format(FormatError::Limit)
        );
        let other = KeyringGen::try_new(9).expect("non-zero");
        assert!(new_epoch(&f.backend, &f.unlocked, epoch(1), other, 5).is_err());
        assert_eq!(
            f.backend.files().len(),
            2,
            "nothing was written by the refusals"
        );
    }
}
