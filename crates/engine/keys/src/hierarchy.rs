//! Making a vault's keys, unlocking them, and rotating the root (sections 8 and 9, FS-31 to
//! FS-39).
//!
//! [`create_vault`] draws the root secret, the vault signing key, the first keyring and the
//! first epoch KEK, all at random (FS-31, FS-32, FS-33, FS-36), writes the key files through
//! the [`Backend`] and returns the recovery sheet. [`unlock`] recombines the root from the
//! passphrase slot or the recovery text and opens everything under it. [`rotate_root`] is
//! FS-39 step 1's new root secret, slots and sheet, step 2's new master key and so a new
//! `vault_id`, and step 3's new keyring generation and epoch, written to the new vault's store;
//! re-sealing what the old keys sealed (step 3's trees and wraps) is E7's, and the new config,
//! device set and certificates (step 4) are made with `crypthix-core`'s `trust` module.
//!
//! **Crash order.** A vault exists when a signed root names it, which a later step puts, so
//! the key files of a store whose creation was cut short belong to no vault: [`unlock`] fails
//! on it with `MissingKey` (or a backend error) and never returns a wrong key, and the caller
//! removes the fresh store and starts again. The files are written so that the one a user
//! unlocks with lands last: the signing key, the keyring, the epoch, then the passphrase slot.
//! A store with a slot therefore has every key file.

use std::collections::BTreeMap;
use std::num::NonZeroU8;
use std::ops::ControlFlow;

use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::hash::{self, Hash32};
use crypthix_crypto::key::{KdfKey, Passphrase, SealKey};
use crypthix_crypto::label::HashLabel;
use crypthix_crypto::random;
use crypthix_crypto::recovery::{self, RecoveryMeta};
use crypthix_crypto::root_secret::{OpenedShare, RootSecret};
use crypthix_crypto::secure_mem::SecretBuf;
use crypthix_crypto::sign::{SigningKey, VerifyingKey};
use crypthix_types::backend::{Backend, ByteRange, ListEntry, PutMode, PutOutcome, ReadMode};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{Epoch, KeyringGen, ShareSetId, ShareSetVersion, SlotId, VaultId};
use crypthix_types::store_key::{StoreKey, StorePrefix};

use crate::slot_file::{
    NewSlot, ParamCheck, SHARE_COUNT, SLOT_KIND_PASSPHRASE, SlotInfo, open_slot_with,
    parse_slot_with, peek_slot_kind, seal_slot,
};
use crate::{
    KeysError, VaultKeys, open_keyring_file, open_log_key_file, open_vault_sign_file,
    read_epoch_file, seal_epoch_file, seal_keyring_file, seal_log_key_file, seal_vault_sign_file,
};

/// The most share slot files [`unlock`] tries: the format's most shares of a set (section 9.1).
/// More listed is `Limit`, before any Argon2id runs, so a store that lists many slots cannot make
/// an unlock run the KDF once for each.
pub const MAX_SLOT_FILES: usize = 16;
/// The most keyring files [`unlock`] opens (one per root generation and retirement, FS-48).
pub const MAX_KEYRING_FILES: usize = 256;
/// The most epoch key files [`unlock`] opens: a year of daily rotations and some left over. Each
/// held KEK takes a slot of the key pool, so a store cannot exhaust it by listing more.
pub const MAX_EPOCH_FILES: usize = 1024;

const ONE: NonZeroU8 = NonZeroU8::MIN;
/// `x` of the recovery share: the passphrase slot holds share 1, the sheet share 2 (FS-44).
const RECOVERY_X: NonZeroU8 = match NonZeroU8::new(2) {
    Some(x) => x,
    None => panic!("2 is not zero"),
};
const SHARE_COUNT_NZ: NonZeroU8 = match NonZeroU8::new(SHARE_COUNT) {
    Some(n) => n,
    None => panic!("the share count is not zero"),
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
    /// The highest epoch file the store showed. **Not authoritative**: a backend can hide the
    /// newest file, so a caller checks the epoch and file hash against its verified root with
    /// [`Unlocked::check_root`] and takes the active epoch from the root (FS-90, M-34).
    pub active_epoch: Epoch,
    /// The highest keyring generation the store showed; not authoritative either.
    pub keyring_gen: KeyringGen,
    /// `H(hash/file, file)` of each epoch file, for the root's `epoch_set` and its active epoch
    /// hash (FS-78).
    pub epoch_file_hashes: BTreeMap<Epoch, Hash32>,
    /// The slot a passphrase opened and the parameters it asked for, for the device state to
    /// record (FS-41); `None` for the recovery sheet.
    pub opened_slot: Option<(SlotId, KdfParams)>,
    /// The key that seals the bodies of the genome log (format spec 15): `None` for a store
    /// that shows no `keys/log-key.chx`, which a caller that knows the vault has a log (feature
    /// bit 0) refuses as `MissingKey`, since a backend can hide a file.
    pub log_key: Option<SealKey>,
}

impl Unlocked {
    /// Checks what the store showed against what the verified root says.
    ///
    /// The root's active epoch must be one the store holds, with the file hash the root names
    /// (`Binding`), and the store must not show an older epoch or keyring generation than the
    /// root records (`Rollback`): a hostile backend that hides the newest epoch file or keyring
    /// would otherwise make a writer wrap new keys under a KEK the vault moved off. A newer one
    /// is allowed: a rotation that wrote its files and not yet its root. A writer uses the
    /// root's active epoch, never [`Unlocked::active_epoch`].
    ///
    /// # Errors
    ///
    /// `MissingKey` for an epoch the store does not hold, `Binding` for a different file hash,
    /// `Rollback` for an older newest epoch or keyring generation.
    pub fn check_root(
        &self,
        active_epoch: Epoch,
        active_epoch_file_hash: &Hash32,
        keyring_gen: KeyringGen,
    ) -> Result<(), FormatError> {
        let hash = self
            .epoch_file_hashes
            .get(&active_epoch)
            .ok_or(FormatError::MissingKey)?;
        if hash != active_epoch_file_hash {
            return Err(FormatError::Binding);
        }
        if self.active_epoch < active_epoch || self.keyring_gen < keyring_gen {
            return Err(FormatError::Rollback);
        }
        Ok(())
    }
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

/// What the device and the verified root already know, which [`unlock`] checks the store against.
#[derive(Clone, Copy, Default, Debug)]
pub struct UnlockHints<'a> {
    /// The slots this device opened before and the parameters each asked for (FS-41).
    pub opened_slots: &'a [(SlotId, KdfParams)],
    /// The epochs the verified root's epoch set lists as retired (FS-47). Their key files stay in
    /// the store until E8 deletes them (E7 only marks the epoch), so [`unlock`] skips them: it
    /// does not read one, never opens its wrap and holds no KEK for it (a retired KEK is never
    /// recovered), and the file does not count against [`MAX_EPOCH_FILES`].
    pub retired_epochs: &'a [Epoch],
    /// The oldest epoch the last verified root lists as live, if the device knows one. Every
    /// epoch below it is retired or was dropped from the capped list of retired epochs
    /// (FS-90), so [`unlock`] skips those files as it skips `retired_epochs`, and a vault that
    /// rotates daily never reaches [`MAX_EPOCH_FILES`] while the retired files wait for E8.
    pub oldest_live_epoch: Option<Epoch>,
}

/// What opens a vault.
#[derive(Debug)]
pub enum Credential<'a> {
    /// The passphrase of a slot.
    Passphrase(&'a Passphrase),
    /// The recovery text of the printed share.
    Recovery(&'a str),
}

pub(crate) fn put_new(
    backend: &dyn Backend,
    key: &StoreKey,
    bytes: &[u8],
) -> Result<(), KeysError> {
    match backend.put(key, bytes, PutMode::IfAbsent)? {
        PutOutcome::Created => Ok(()),
        _ => Err(KeysError::AlreadyExists),
    }
}

pub(crate) fn read(backend: &dyn Backend, key: &StoreKey) -> Result<Vec<u8>, KeysError> {
    let range = ByteRange::prefix(key.max_file_len());
    Ok(backend.get(key, range, ReadMode::Uncached)?)
}

/// `vault_id = H(hash/vault-id, master_pk ‖ vault_nonce)[..16]` (section 4.1, FS-02).
///
/// # Errors
///
/// `ZeroValue` for a zero result (never, in practice).
pub fn vault_id_of(
    master_pk: &VerifyingKey,
    vault_nonce: &[u8; 16],
) -> Result<VaultId, FormatError> {
    master_pk.vault_id(vault_nonce)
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

    let log_key = SealKey::random()?;
    let epoch_file = seal_epoch_file(
        &keyring_key,
        &vault_id,
        params.epoch,
        params.keyring_gen,
        params.created_at,
        &kek,
    )?;
    let (slot_id, slot) = seal_slot(&NewSlot {
        vault_id: &vault_id,
        share_set_id,
        share_set_version: params.share_set_version,
        x: ONE,
        params: params.kdf,
        passphrase: params.passphrase,
        secret: &root,
    })?;
    put_new(
        backend,
        &StoreKey::VaultSigningKey,
        &seal_vault_sign_file(&root_key, &vault_id, &master)?,
    )?;
    put_new(
        backend,
        &StoreKey::LogKey,
        &seal_log_key_file(&root_key, &vault_id, &log_key)?,
    )?;
    put_new(
        backend,
        &StoreKey::Keyring(params.keyring_gen),
        &seal_keyring_file(&root_key, &vault_id, params.keyring_gen, &keyring_key)?,
    )?;
    put_new(backend, &StoreKey::Epoch(params.epoch), &epoch_file)?;
    // The slot is the file a user unlocks with, so it lands last (see the module docs).
    put_new(backend, &StoreKey::Slot(slot_id), &slot)?;
    let meta = RecoveryMeta {
        share_set_id,
        version: params.share_set_version,
        x: RECOVERY_X,
        t: ONE,
        n: SHARE_COUNT_NZ,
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
            epoch_file_hashes: BTreeMap::from([(
                params.epoch,
                hash::hash(HashLabel::File, &epoch_file),
            )]),
            opened_slot: None,
            log_key: Some(log_key),
        },
        vault_nonce,
        root_commit,
        share_set_id,
        slot_id,
        recovery_sheet,
    })
}

/// The key files of a store, by kind.
#[derive(Default)]
pub(crate) struct KeyFiles {
    pub(crate) slots: Vec<SlotId>,
    keyrings: Vec<KeyringGen>,
    epochs: Vec<Epoch>,
    log_key: bool,
}

/// Lists `keys/`, stopping with `Limit` as soon as a kind passes its bound, so a hostile listing
/// costs no more than the bound.
pub(crate) fn list_keys(
    backend: &dyn Backend,
    hints: &UnlockHints<'_>,
) -> Result<KeyFiles, KeysError> {
    let mut found = KeyFiles::default();
    let mut too_many = false;
    backend.list(StorePrefix::Keys, &mut |entry| {
        if let ListEntry::File { key, .. } = entry {
            too_many = match key {
                StoreKey::Slot(id) => {
                    found.slots.push(id);
                    found.slots.len() > MAX_SLOT_FILES
                }
                StoreKey::Keyring(generation) => {
                    found.keyrings.push(generation);
                    found.keyrings.len() > MAX_KEYRING_FILES
                }
                StoreKey::Epoch(epoch) => {
                    // A retired epoch's file is neither read nor counted (see `UnlockHints`).
                    let retired = hints.retired_epochs.contains(&epoch)
                        || hints.oldest_live_epoch.is_some_and(|oldest| epoch < oldest);
                    if !retired {
                        found.epochs.push(epoch);
                    }
                    found.epochs.len() > MAX_EPOCH_FILES
                }
                StoreKey::LogKey => {
                    found.log_key = true;
                    false
                }
                _ => false,
            };
        }
        if too_many {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    })?;
    if too_many {
        return Err(FormatError::Limit.into());
    }
    found.slots.sort_unstable_by_key(|id| *id.as_bytes());
    Ok(found)
}

/// Opens a vault's keys with a passphrase or the recovery text.
///
/// The root secret is checked against `root_commit` of the signed config (`RootCommit`,
/// FS-43) before anything is opened under it. Every slot is tried for a passphrase, at most
/// [`MAX_SLOT_FILES`] of them, and the error of the last one is returned if none opens, so a
/// missing or damaged slot does not stop a good one. A slot's parameters and name are checked
/// before its KDF runs, and a slot whose parameters are above those `hints.opened_slots` records for
/// it is refused (`KdfRaised`) without running it, so a backend cannot make an unlock slower
/// than the user has seen it (FS-41), and a key file of an epoch in `hints.retired_epochs`, or
/// below `hints.oldest_live_epoch`, is skipped unread (FS-47, v0.36: E7 marks an epoch retired
/// and leaves its file for E8, so the file is present and no longer to be opened); the device
/// state's record of the slots is the local storage item's, and a slot with no record runs at
/// any parameters within the ceilings.
///
/// The result shows what the store holds, which a hostile store can curb; check it against the
/// verified root with [`Unlocked::check_root`] before writing.
///
/// # Errors
///
/// `Checksum`, `ShareInvalid` or `Decrypt` for a bad credential, `RootCommit` for a secret of
/// another vault or share set, `MissingKey` if the store has no signing key, no keyring for an
/// epoch's generation or no slot, `Limit` for more key files than the bounds above, the other
/// errors of the key files, and [`KeysError`] for the backend and memory.
pub fn unlock(
    backend: &dyn Backend,
    vault_id: &VaultId,
    root_commit: &Hash32,
    credential: &Credential<'_>,
    hints: &UnlockHints<'_>,
) -> Result<Unlocked, KeysError> {
    unlock_with(
        backend,
        vault_id,
        root_commit,
        credential,
        hints,
        KdfParams::new,
    )
}

pub(crate) fn unlock_with(
    backend: &dyn Backend,
    vault_id: &VaultId,
    root_commit: &Hash32,
    credential: &Credential<'_>,
    hints: &UnlockHints<'_>,
    check: ParamCheck,
) -> Result<Unlocked, KeysError> {
    let files = list_keys(backend, hints)?;
    let mut opened_slot = None;
    let root = match credential {
        Credential::Recovery(text) => recovery::decode(text, vault_id)?.1,
        Credential::Passphrase(passphrase) => {
            let mut last = KeysError::Format(FormatError::MissingKey);
            let mut opened = None;
            for slot_id in &files.slots {
                let key = StoreKey::Slot(*slot_id);
                let file = read(backend, &key)?;
                // A slot of another kind (a TPM slot, which a passphrase does not open) is no
                // attempt: it neither opens nor replaces the error of the passphrase slots
                // (M-154).
                if peek_slot_kind(&file).is_some_and(|kind| kind != u64::from(SLOT_KIND_PASSPHRASE))
                {
                    continue;
                }
                let attempt =
                    slot_attempt(&file, &key, vault_id, passphrase, hints.opened_slots, check);
                match attempt {
                    Ok((info, share)) => {
                        opened_slot = Some((info.slot_id, info.params));
                        opened = Some(share.secret);
                        break;
                    }
                    Err(error) => last = error,
                }
            }
            opened.ok_or(last)?
        }
    };
    finish_unlock(
        backend,
        vault_id,
        root_commit,
        &files,
        hints,
        root,
        opened_slot,
    )
}

/// What every credential shares once it has given the root secret: the commitment check and
/// the opening of every key file under the root key.
pub(crate) fn finish_unlock(
    backend: &dyn Backend,
    vault_id: &VaultId,
    root_commit: &Hash32,
    files: &KeyFiles,
    hints: &UnlockHints<'_>,
    root: RootSecret,
    opened_slot: Option<(SlotId, KdfParams)>,
) -> Result<Unlocked, KeysError> {
    root.check_commit(vault_id, root_commit)?;
    let root_key = root.root_key(vault_id)?;
    let master = open_vault_sign_file(
        &read(backend, &StoreKey::VaultSigningKey)?,
        &root_key,
        vault_id,
    )?;
    // A store that shows no log key has no log, or hides the file: the caller that knows the
    // vault has a log refuses that (a missing key is never replaced by another, FS-30).
    let log_key = if files.log_key {
        Some(open_log_key_file(
            &read(backend, &StoreKey::LogKey)?,
            &root_key,
            vault_id,
        )?)
    } else {
        None
    };
    let mut keyrings = BTreeMap::new();
    for generation in &files.keyrings {
        let (found, keyring_key) = open_keyring_file(
            &read(backend, &StoreKey::Keyring(*generation))?,
            &root_key,
            vault_id,
        )?;
        if found != *generation {
            return Err(FormatError::NameMismatch.into());
        }
        keyrings.insert(found, keyring_key);
    }
    let mut keys = VaultKeys::new(*vault_id);
    let mut epoch_file_hashes = BTreeMap::new();
    for epoch in &files.epochs {
        let file = read(backend, &StoreKey::Epoch(*epoch))?;
        let opened = read_epoch_file(
            &file,
            *epoch,
            vault_id,
            hints.retired_epochs,
            |generation| {
                keyrings
                    .get(&generation)
                    .ok_or(KeysError::Format(FormatError::MissingKey))?
                    .duplicate()
                    .map_err(KeysError::from)
            },
        )?;
        epoch_file_hashes.insert(opened.epoch, hash::hash(HashLabel::File, &file));
        keys.insert(opened.epoch, opened.kek);
    }
    let active_epoch = epoch_file_hashes
        .keys()
        .next_back()
        .copied()
        .ok_or(FormatError::MissingKey)?;
    let keyring_gen = keyrings
        .keys()
        .next_back()
        .copied()
        .ok_or(FormatError::MissingKey)?;
    Ok(Unlocked {
        vault_id: *vault_id,
        root,
        master,
        keys,
        active_epoch,
        keyring_gen,
        epoch_file_hashes,
        opened_slot,
        log_key,
    })
}

/// One slot: its name and parameters are checked before the KDF runs.
fn slot_attempt(
    file: &[u8],
    key: &StoreKey,
    vault_id: &VaultId,
    passphrase: &Passphrase,
    opened_before: &[(SlotId, KdfParams)],
    check: ParamCheck,
) -> Result<(SlotInfo, OpenedShare), KeysError> {
    let (info, _) = parse_slot_with(file, check)?;
    if StoreKey::Slot(info.slot_id) != *key {
        return Err(FormatError::NameMismatch.into());
    }
    let raised = opened_before.iter().any(|(id, before)| {
        *id == info.slot_id
            && (info.params.m_cost() > before.m_cost()
                || info.params.t_cost() > before.t_cost()
                || info.params.parallelism() > before.parallelism())
    });
    if raised {
        return Err(KeysError::KdfRaised(info.slot_id));
    }
    open_slot_with(file, vault_id, passphrase, check)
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
    create_vault(
        new_backend,
        &CreateParams {
            passphrase: params.passphrase,
            kdf: params.kdf,
            created_at: params.created_at,
            epoch,
            keyring_gen,
            share_set_version: params.share_set_version,
        },
    )
}

#[cfg(test)]
mod tests;
