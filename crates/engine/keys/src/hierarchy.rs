//! Making a vault's keys, unlocking them, and rotating the root (sections 8 and 9, FS-31 to
//! FS-39).
//!
//! [`create_vault`] draws the root secret, the vault signing key, the first keyring and the
//! first epoch KEK, all at random (FS-31, FS-32, FS-33, FS-36), writes the key files through
//! the [`Backend`] and returns the recovery sheet. [`unlock`] recombines the root from the
//! passphrase slot or the recovery text and opens everything under it. [`rotate_root`] is
//! FS-39 steps 1 and 3's new keys: a new root secret, slots and sheet, a new master key and so
//! a new `vault_id`, a new keyring generation and epoch, written to the new vault's store;
//! steps 3 (re-sealing what the old keys sealed) and 4 (config, device set and certificates)
//! belong to the items that own those files.

use std::ops::ControlFlow;

use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::hash::{self, Hash32};
use crypthix_crypto::key::{KdfKey, Passphrase, SealKey};
use crypthix_crypto::label::HashLabel;
use crypthix_crypto::random;
use crypthix_crypto::recovery::{self, RecoveryMeta};
use crypthix_crypto::root_secret::RootSecret;
use crypthix_crypto::secure_mem::SecretBuf;
use crypthix_crypto::sign::SigningKey;
use crypthix_types::backend::{Backend, ByteRange, ListEntry, PutMode, PutOutcome, ReadMode};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{Epoch, KeyringGen, ShareSetId, ShareSetVersion, SlotId, VaultId};
use crypthix_types::store_key::{StoreKey, StorePrefix};

use crate::slot_file::{NewSlot, open_slot, seal_slot};
use crate::{
    KeysError, VaultKeys, open_epoch_file, open_keyring_file, open_vault_sign_file,
    seal_epoch_file, seal_keyring_file, seal_vault_sign_file,
};

/// What a new vault's keys are made with.
#[derive(Debug)]
pub struct CreateParams<'a> {
    /// The passphrase of the slot, normalized (section 9.1).
    pub passphrase: &'a Passphrase,
    /// Argon2id parameters from the device's calibration (FS-41).
    pub kdf: KdfParams,
    /// Unix seconds, the epoch file's `created_at`.
    pub created_at: u64,
    /// The first epoch of this vault.
    pub epoch: Epoch,
    /// The first keyring generation of this vault.
    pub keyring_gen: KeyringGen,
    /// The share set's version.
    pub share_set_version: ShareSetVersion,
}

/// A vault's unlocked keys.
#[derive(Debug)]
pub struct Unlocked {
    /// The vault.
    pub vault_id: VaultId,
    /// The root secret, recombined (for t = 1, the share itself).
    pub root: RootSecret,
    /// The vault master signing key (FS-36).
    pub master: SigningKey,
    /// Every epoch KEK the store holds.
    pub keys: VaultKeys,
    /// The highest epoch.
    pub active_epoch: Epoch,
    /// The highest keyring generation.
    pub keyring_gen: KeyringGen,
}

/// A vault just made.
#[derive(Debug)]
pub struct NewVault {
    /// The unlocked keys.
    pub unlocked: Unlocked,
    /// `vault_nonce`, which the config holds.
    pub vault_nonce: [u8; 16],
    /// `root_commit`, which the config holds (FS-43).
    pub root_commit: Hash32,
    /// The share set of the passphrase slot and the recovery sheet.
    pub share_set_id: ShareSetId,
    /// The passphrase slot.
    pub slot_id: SlotId,
    /// The printed recovery text (FS-45), in protected memory.
    pub recovery_sheet: SecretBuf,
}

/// What opens a vault.
#[derive(Debug)]
pub enum Credential<'a> {
    /// The passphrase of a slot.
    Passphrase(&'a Passphrase),
    /// The recovery text of the printed share.
    Recovery(&'a str),
}

fn put_new(backend: &dyn Backend, key: &StoreKey, bytes: &[u8]) -> Result<(), KeysError> {
    match backend.put(key, bytes, PutMode::IfAbsent)? {
        PutOutcome::Created => Ok(()),
        _ => Err(KeysError::AlreadyExists),
    }
}

fn read(backend: &dyn Backend, key: &StoreKey) -> Result<Vec<u8>, KeysError> {
    let range = ByteRange::prefix(key.max_file_len());
    Ok(backend.get(key, range, ReadMode::Uncached)?)
}

/// `vault_id = H(hash/vault-id, master_pk ‖ vault_nonce)[..16]` (section 4.1, FS-02).
///
/// # Errors
///
/// `ZeroValue` for a zero result (never, in practice).
pub fn vault_id_of(
    master_pk: &crypthix_crypto::sign::VerifyingKey,
    vault_nonce: &[u8; 16],
) -> Result<VaultId, FormatError> {
    let mut input = master_pk.as_bytes().to_vec();
    input.extend_from_slice(vault_nonce);
    VaultId::try_from_bytes(hash::hash(HashLabel::VaultId, &input).prefix::<16>())
}

/// Makes the keys of a new vault and writes their files to `backend` (the new vault's own
/// store): `keys/vault-sign.chx`, one passphrase slot, `keys/keyring-<gen>.chx` and
/// `keys/epoch-<epoch>.chx`, each once under a new name (FS-87).
///
/// # Errors
///
/// [`KeysError`]: no randomness or protected memory, the backend failing, or a file already
/// there (`AlreadyExists`).
pub fn create_vault(
    backend: &dyn Backend,
    params: &CreateParams<'_>,
) -> Result<NewVault, KeysError> {
    let master = SigningKey::random()?;
    let vault_nonce = random::bytes::<16>()?;
    let vault_id = vault_id_of(&master.verifying_key(), &vault_nonce)?;
    let root = RootSecret::random()?;
    let root_key = root.root_key(&vault_id)?;
    let root_commit = root.root_commit(&vault_id)?;
    let keyring_key = SealKey::random()?;
    let kek = KdfKey::random()?;
    let share_set_id = ShareSetId::try_from_bytes(random::bytes::<16>()?)?;
    let one = std::num::NonZeroU8::MIN;

    let (slot_id, slot) = seal_slot(&NewSlot {
        vault_id: &vault_id,
        share_set_id,
        share_set_version: params.share_set_version,
        x: one,
        params: params.kdf,
        passphrase: params.passphrase,
        secret: &root,
    })?;
    put_new(
        backend,
        &StoreKey::VaultSigningKey,
        &seal_vault_sign_file(&root_key, &vault_id, &master)?,
    )?;
    put_new(backend, &StoreKey::Slot(slot_id), &slot)?;
    put_new(
        backend,
        &StoreKey::Keyring(params.keyring_gen),
        &seal_keyring_file(&root_key, &vault_id, params.keyring_gen, &keyring_key)?,
    )?;
    put_new(
        backend,
        &StoreKey::Epoch(params.epoch),
        &seal_epoch_file(
            &keyring_key,
            &vault_id,
            params.epoch,
            params.keyring_gen,
            params.created_at,
            &kek,
        )?,
    )?;
    let meta = RecoveryMeta {
        share_set_id,
        version: params.share_set_version,
        x: std::num::NonZeroU8::new(2).unwrap_or(one),
        t: one,
        n: std::num::NonZeroU8::new(crate::SHARE_COUNT).unwrap_or(one),
    };
    let recovery_sheet = recovery::encode(&root, &meta, &vault_id)?;
    let mut keys = VaultKeys::new(vault_id);
    keys.insert(params.epoch, kek);
    Ok(NewVault {
        unlocked: Unlocked {
            vault_id,
            root,
            master,
            keys,
            active_epoch: params.epoch,
            keyring_gen: params.keyring_gen,
        },
        vault_nonce,
        root_commit,
        share_set_id,
        slot_id,
        recovery_sheet,
    })
}

fn list_keys(backend: &dyn Backend) -> Result<Vec<StoreKey>, KeysError> {
    let mut found = Vec::new();
    backend.list(StorePrefix::Keys, &mut |entry| {
        if let ListEntry::File { key, .. } = entry {
            found.push(key);
        }
        ControlFlow::Continue(())
    })?;
    Ok(found)
}

/// Opens a vault's keys with a passphrase or the recovery text.
///
/// The root secret is checked against `root_commit` of the signed config (`RootCommit`,
/// FS-43) before anything is opened under it. Every slot is tried for a passphrase, and the
/// error of the last one is returned if none opens, so a missing or damaged slot does not stop
/// a good one.
///
/// # Errors
///
/// `Checksum`, `ShareInvalid` or `Decrypt` for a bad credential, `RootCommit` for a secret of
/// another vault or share set, `MissingKey` if the store has no signing key, no keyring for an
/// epoch's generation or no slot, the other errors of the key files, and [`KeysError`] for the
/// backend and memory.
pub fn unlock(
    backend: &dyn Backend,
    vault_id: &VaultId,
    root_commit: &Hash32,
    credential: &Credential<'_>,
) -> Result<Unlocked, KeysError> {
    let files = list_keys(backend)?;
    let root = match credential {
        Credential::Recovery(text) => recovery::decode(text, vault_id)?.1,
        Credential::Passphrase(passphrase) => {
            let mut last = KeysError::Format(FormatError::MissingKey);
            let mut opened = None;
            for key in files.iter().filter(|key| matches!(key, StoreKey::Slot(_))) {
                let file = read(backend, key)?;
                match open_slot(&file, vault_id, passphrase) {
                    Ok((info, share)) => {
                        if StoreKey::Slot(info.slot_id) != *key {
                            last = KeysError::Format(FormatError::NameMismatch);
                            continue;
                        }
                        opened = Some(share.secret);
                        break;
                    }
                    Err(error) => last = error,
                }
            }
            opened.ok_or(last)?
        }
    };
    if root.root_commit(vault_id)? != *root_commit {
        return Err(FormatError::RootCommit.into());
    }
    let root_key = root.root_key(vault_id)?;
    let master = open_vault_sign_file(
        &read(backend, &StoreKey::VaultSigningKey)?,
        &root_key,
        vault_id,
    )?;
    let mut keyrings = std::collections::BTreeMap::new();
    for key in &files {
        if let StoreKey::Keyring(generation) = key {
            let (found, keyring_key) =
                open_keyring_file(&read(backend, key)?, &root_key, vault_id)?;
            if found != *generation {
                return Err(FormatError::NameMismatch.into());
            }
            keyrings.insert(found, keyring_key);
        }
    }
    let mut keys = VaultKeys::new(*vault_id);
    let mut newest: Option<Epoch> = None;
    for key in &files {
        if let StoreKey::Epoch(epoch) = key {
            let file = open_epoch_file(&read(backend, key)?, vault_id, |generation| {
                keyrings
                    .get(&generation)
                    .ok_or(KeysError::Format(FormatError::MissingKey))?
                    .duplicate()
                    .map_err(KeysError::from)
            })?;
            if file.epoch != *epoch {
                return Err(FormatError::NameMismatch.into());
            }
            newest = newest.max(Some(file.epoch));
            keys.insert(file.epoch, file.kek);
        }
    }
    let active_epoch = newest.ok_or(FormatError::MissingKey)?;
    let keyring_gen = keyrings
        .keys()
        .max()
        .copied()
        .ok_or(FormatError::MissingKey)?;
    Ok(Unlocked {
        vault_id: *vault_id,
        root,
        master,
        keys,
        active_epoch,
        keyring_gen,
    })
}

/// Root rotation, the keys of FS-39: a new root secret, passphrase slot and recovery sheet, a
/// new master signing key and so a new `vault_id`, and the next keyring generation and epoch
/// after `old`'s, all random and unrelated to the old ones (FS-33, M-34), written to
/// `new_backend`, the store of the new vault. Nothing is read or written for any object, pack
/// or tree node, so its cost does not grow with the vault.
///
/// What it does not do, and who must: re-seal every tree node, DEK wrap and pack-key wrap under
/// the new keys before the old keyring files are deleted (E7's re-seal, FS-90), and write the
/// new config, device set and certificates (FS-39 step 4).
///
/// # Errors
///
/// As [`create_vault`], and `Limit` if a counter would overflow (FS-04).
pub fn rotate_root(
    new_backend: &dyn Backend,
    old: &Unlocked,
    params: &CreateParams<'_>,
) -> Result<NewVault, KeysError> {
    let epoch = old.active_epoch.checked_next().ok_or(FormatError::Limit)?;
    let keyring_gen = old.keyring_gen.checked_next().ok_or(FormatError::Limit)?;
    let share_set_version = ShareSetVersion::try_new(params.share_set_version.get())?;
    create_vault(
        new_backend,
        &CreateParams {
            passphrase: params.passphrase,
            kdf: params.kdf,
            created_at: params.created_at,
            epoch,
            keyring_gen,
            share_set_version,
        },
    )
}
