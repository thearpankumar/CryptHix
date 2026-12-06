//! The TPM slot in a vault's store: enrolment, unlock, re-sign, removal and status (O3, M-16,
//! M-19, T-51).
//!
//! A vault keeps at most one TPM slot, so enrolments never push the unlock path towards its cap
//! of 16 slot files. Every change goes through [`PutMode::Replace`] or a delete of that one file
//! and leaves the passphrase slot and the recovery text alone: a lost, cleared or locked TPM
//! never costs a way in (T-51).

use std::num::NonZeroU8;

use crypthix_crypto::hash::Hash32;
use crypthix_crypto::recovery::{self, RecoveryMeta};
use crypthix_crypto::root_secret::OpenedShare;
use crypthix_crypto::secure_mem::SecretBuf;
use crypthix_types::backend::{Backend, DeleteOutcome, PutMode, PutOutcome};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{ShareSetId, ShareSetVersion, SlotId, VaultId};
use crypthix_types::store_key::StoreKey;

use crate::hierarchy::{
    KeyFiles, MAX_SLOT_FILES, UnlockHints, Unlocked, finish_unlock, list_keys, read,
};
use crate::slot_file::{SHARE_COUNT, SLOT_KIND_PASSPHRASE, peek_share_set, peek_slot_kind};
use crate::tpm::{
    PcrSelection, Pin, RecoveryProof, SLOT_KIND_TPM, SingleFactorConsent, TpmDevice, TpmError,
    TpmSlotInfo, TpmSlotParams, open_tpm_slot, parse_tpm_slot, reseal_tpm_slot, seal_tpm_slot,
};

/// `x` of the recovery share (FS-44); the TPM slot takes share 1 as the passphrase slot does: at
/// t = 1 every share is the root, so the index only has to be in `1..=n`.
const RECOVERY_X: NonZeroU8 = match NonZeroU8::new(2) {
    Some(x) => x,
    None => panic!("2 is not zero"),
};
const TPM_X: NonZeroU8 = NonZeroU8::MIN;

/// What a new TPM slot needs besides the unlocked vault.
pub struct EnrolParams<'a> {
    /// The PCRs to seal to.
    pub pcrs: &'a PcrSelection,
    /// The PIN, if any.
    pub pin: Option<&'a Pin>,
    /// Proof that the recovery text was shown back (M-16).
    pub proof: &'a RecoveryProof,
    /// The user's consent to a slot with no PIN (FS-97).
    pub consent: Option<SingleFactorConsent>,
}

/// The slot files of the store by kind: passphrase slots first as a share set, TPM slots by ID.
struct Slots {
    set: Option<(ShareSetId, ShareSetVersion, u8)>,
    tpm: Vec<(SlotId, Vec<u8>)>,
    all: usize,
}

fn slots(backend: &dyn Backend) -> Result<Slots, TpmError> {
    let files: KeyFiles = list_keys(backend, &UnlockHints::default())?;
    let mut found = Slots {
        set: None,
        tpm: Vec::new(),
        all: files.slots.len(),
    };
    for id in &files.slots {
        let file = read(backend, &StoreKey::Slot(*id))?;
        match peek_slot_kind(&file) {
            Some(kind) if kind == u64::from(SLOT_KIND_TPM) => found.tpm.push((*id, file)),
            Some(kind) if kind == u64::from(SLOT_KIND_PASSPHRASE) && found.set.is_none() => {
                found.set = peek_share_set(&file);
            }
            _ => {}
        }
    }
    Ok(found)
}

/// The recovery share of a share set: the one `init` printed, `x` 2 of 1 of `n` (FS-44, FS-45).
fn recovery_meta(
    (share_set_id, version, n): (ShareSetId, ShareSetVersion, u8),
) -> Result<RecoveryMeta, FormatError> {
    Ok(RecoveryMeta {
        share_set_id,
        version,
        x: RECOVERY_X,
        t: NonZeroU8::MIN,
        n: NonZeroU8::new(n).ok_or(FormatError::Schema)?,
    })
}

/// The TPM slots the store holds, checked.
///
/// # Errors
///
/// [`TpmError`] for a backend failure or a slot that fails its checks.
pub fn tpm_slots(backend: &dyn Backend) -> Result<Vec<TpmSlotInfo>, TpmError> {
    slots(backend)?
        .tpm
        .iter()
        .map(|(_, file)| Ok(parse_tpm_slot(file)?.0))
        .collect()
}

/// Makes the vault's TPM slot. The recovery proof comes first (M-16), then the slot is written
/// with [`PutMode::IfAbsent`] after it opened once on this boot (T-51).
///
/// # Errors
///
/// [`TpmError::AlreadyEnrolled`], `Limit` at the slot cap, and those of `seal_tpm_slot`.
pub fn enrol_tpm(
    backend: &dyn Backend,
    unlocked: &Unlocked,
    tpm: &mut impl TpmDevice,
    params: &EnrolParams<'_>,
) -> Result<SlotId, TpmError> {
    let found = slots(backend)?;
    if !found.tpm.is_empty() {
        return Err(TpmError::AlreadyEnrolled);
    }
    if found.all >= MAX_SLOT_FILES {
        return Err(FormatError::Limit.into());
    }
    let (set, version, n) = found.set.ok_or(FormatError::MissingKey)?;
    let root_key = unlocked.root.root_key(&unlocked.vault_id)?;
    let (slot_id, file) = seal_tpm_slot(
        tpm,
        &TpmSlotParams {
            vault_id: &unlocked.vault_id,
            share_set_id: set,
            share_set_version: version,
            x: TPM_X,
            share_count: n.max(SHARE_COUNT),
            secret: &unlocked.root,
            root_key: &root_key,
            pcrs: params.pcrs,
            pin: params.pin,
            proof: params.proof,
            consent: params.consent,
        },
    )?;
    crate::hierarchy::put_new(backend, &StoreKey::Slot(slot_id), &file)?;
    Ok(slot_id)
}

/// Removes the TPM slot file; the other ways in stay. Returns how many files were deleted.
///
/// # Errors
///
/// [`TpmError::NotEnrolled`] or a backend failure.
pub fn remove_tpm(backend: &dyn Backend) -> Result<usize, TpmError> {
    let found = slots(backend)?;
    if found.tpm.is_empty() {
        return Err(TpmError::NotEnrolled);
    }
    let mut removed = 0;
    for (id, _) in &found.tpm {
        if backend
            .delete(&StoreKey::Slot(*id))
            .map_err(crate::KeysError::from)?
            == DeleteOutcome::Deleted
        {
            removed += 1;
        }
    }
    Ok(removed)
}

/// Signs the boot states in `next` and replaces the slot file in place with
/// [`PutMode::Replace`], which the backend makes atomic: a crash leaves the old file or the new
/// one, and each opens on this boot (T-29, T-51).
///
/// # Errors
///
/// [`TpmError::NotEnrolled`], and those of `reseal_tpm_slot`.
pub fn reseal_tpm(
    backend: &dyn Backend,
    unlocked: &Unlocked,
    tpm: &mut impl TpmDevice,
    pin: Option<&Pin>,
    next: &[Vec<[u8; 32]>],
) -> Result<(), TpmError> {
    let found = slots(backend)?;
    let (id, file) = found.tpm.first().ok_or(TpmError::NotEnrolled)?;
    let root_key = unlocked.root.root_key(&unlocked.vault_id)?;
    let fresh = reseal_tpm_slot(tpm, file, &unlocked.vault_id, &root_key, pin, next)?;
    let key = StoreKey::Slot(*id);
    let outcome = backend
        .put(&key, &fresh, PutMode::Replace)
        .map_err(crate::KeysError::from)?;
    // A backend that did not write, or that shows other bytes, left the old file: say so.
    if outcome != PutOutcome::Created || read(backend, &key)? != fresh {
        return Err(FormatError::Binding.into());
    }
    Ok(())
}

/// Opens the first TPM slot the store holds that the chip opens, or says why the last one did
/// not.
fn open_first(
    found: &Slots,
    tpm: &mut impl TpmDevice,
    vault_id: &VaultId,
    pin: Option<&Pin>,
) -> Result<OpenedShare, TpmError> {
    let mut last = TpmError::NotEnrolled;
    for (_, file) in &found.tpm {
        match open_tpm_slot(tpm, file, vault_id, pin) {
            Ok((_, share)) => return Ok(share),
            Err(error) => last = error,
        }
    }
    Err(last)
}

/// Opens the vault through its TPM slot; the passphrase and the recovery text stay as they are.
/// The daemon uses [`tpm_credential`] instead, which gives the text and so the vault's own
/// opening path; this is the library's direct one.
///
/// # Errors
///
/// [`TpmError`]: `NotEnrolled` when there is no slot, the TPM's errors otherwise (`PinWrong`,
/// `LockedOut`, `NoSignedPolicy`, `PolicyFailed`), so the caller falls back to the passphrase.
pub fn unlock_tpm(
    backend: &dyn Backend,
    vault_id: &VaultId,
    root_commit: &Hash32,
    tpm: &mut impl TpmDevice,
    pin: Option<&Pin>,
    hints: &UnlockHints<'_>,
) -> Result<Unlocked, TpmError> {
    let found = slots(backend)?;
    let share = open_first(&found, tpm, vault_id, pin)?;
    let files = list_keys(backend, hints)?;
    Ok(finish_unlock(
        backend,
        vault_id,
        root_commit,
        &files,
        hints,
        share.secret,
        None,
    )?)
}

/// Opens the TPM slot and returns the root secret as the recovery text that decodes to it, for a
/// caller that opens the vault with [`Credential::Recovery`](crate::Credential::Recovery) and so
/// takes every check of the unlock path (the root commitment, the key files) as they are. The text
/// is a [`SecretBuf`]; it is the one the owner holds already, so no key crosses as bytes (R-4).
///
/// # Errors
///
/// As [`unlock_tpm`]: `NotEnrolled` with no slot, the TPM's errors otherwise.
pub fn tpm_credential(
    backend: &dyn Backend,
    vault_id: &VaultId,
    tpm: &mut impl TpmDevice,
    pin: Option<&Pin>,
) -> Result<SecretBuf, TpmError> {
    let found = slots(backend)?;
    let set = found.set.ok_or(TpmError::NotEnrolled)?;
    let share = open_first(&found, tpm, vault_id, pin)?;
    Ok(
        recovery::encode(&share.secret, &recovery_meta(set)?, vault_id)
            .map_err(crate::KeysError::from)?,
    )
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use crypthix_crypto::argon2id::KdfParams;
    use crypthix_crypto::key::Passphrase;
    use crypthix_testkit::{MemoryBackend, for_each_crash_point, for_each_crash_point_shaped};
    use crypthix_types::backend::PutMode;
    use crypthix_types::id::{Epoch, KeyringGen, ShareSetVersion};
    use crypthix_types::store_key::StoreKey;

    use super::*;
    use crate::hierarchy::{CreateParams, Credential, NewVault, create_vault, unlock_with};
    use crate::tpm::fake::{FakeTpm, MAX_TRIES};

    /// The sheet `init` printed, rebuilt from the unlocked vault as the CLI shows it at enrolment
    /// (M-16). At t = 1 the sheet is the root, so it discloses nothing to the holder of the
    /// unlocked vault.
    fn recovery_text(backend: &dyn Backend, unlocked: &Unlocked) -> Result<SecretBuf, TpmError> {
        let set = slots(backend)?.set.ok_or(FormatError::MissingKey)?;
        Ok(
            recovery::encode(&unlocked.root, &recovery_meta(set)?, &unlocked.vault_id)
                .map_err(crate::KeysError::from)?,
        )
    }

    fn made(backend: &dyn Backend) -> (NewVault, Passphrase) {
        let pass =
            Passphrase::new_normalized("correct horse battery staple".to_owned()).expect("buffer");
        let vault = create_vault(
            backend,
            &CreateParams {
                passphrase: &pass,
                kdf: KdfParams::new_for_tests(64, 1, 1),
                created_at: 1_700_000_000,
                epoch: Epoch::try_new(1).expect("epoch"),
                keyring_gen: KeyringGen::try_new(1).expect("gen"),
                share_set_version: ShareSetVersion::try_new(1).expect("version"),
            },
        )
        .expect("creates");
        (vault, pass)
    }

    fn by_passphrase(backend: &dyn Backend, vault: &NewVault, pass: &Passphrase) -> Unlocked {
        unlock_with(
            backend,
            &vault.unlocked.vault_id,
            &vault.root_commit,
            &Credential::Passphrase(pass),
            &UnlockHints::default(),
            |m, t, p| Ok(KdfParams::new_for_tests(m, t, p)),
        )
        .expect("passphrase opens")
    }

    fn pcrs() -> PcrSelection {
        PcrSelection::new(&[4, 7]).expect("pcrs")
    }

    fn consent() -> SingleFactorConsent {
        SingleFactorConsent::user_agreed_the_tpm_alone_opens_the_vault()
    }

    /// Prints the text, takes it back and enrols, as the CLI does (M-16).
    fn enrol(
        backend: &dyn Backend,
        unlocked: &Unlocked,
        tpm: &mut FakeTpm,
        pin: Option<&Pin>,
    ) -> Result<SlotId, TpmError> {
        let text = recovery_text(backend, unlocked)?;
        let text = String::from_utf8(text.as_slice().to_vec()).expect("words");
        let proof = RecoveryProof::confirm(&text, &unlocked.vault_id, &unlocked.root)?;
        enrol_tpm(
            backend,
            unlocked,
            tpm,
            &EnrolParams {
                pcrs: &pcrs(),
                pin,
                proof: &proof,
                consent: if pin.is_some() { None } else { Some(consent()) },
            },
        )
    }

    fn commit(unlocked: &Unlocked) -> Hash32 {
        unlocked
            .root
            .root_commit(&unlocked.vault_id)
            .expect("commit")
    }

    #[test]
    fn the_tpm_gives_the_text_that_opens_the_vault_and_a_failure_leaves_the_other_ways() {
        let backend = MemoryBackend::new();
        let (vault, pass) = made(&backend);
        let mut tpm = FakeTpm::new();
        let pin = Pin::new("1234 five".to_owned(), &vault.unlocked.vault_id).expect("pin");
        enrol(&backend, &vault.unlocked, &mut tpm, Some(&pin)).expect("enrols");
        let text = tpm_credential(&backend, &vault.unlocked.vault_id, &mut tpm, Some(&pin))
            .expect("the TPM gives the root");
        let text = String::from_utf8(text.as_slice().to_vec()).expect("words");
        let opened = unlock_with(
            &backend,
            &vault.unlocked.vault_id,
            &vault.root_commit,
            &Credential::Recovery(&text),
            &UnlockHints::default(),
            |m, t, p| Ok(KdfParams::new_for_tests(m, t, p)),
        )
        .expect("the text opens it");
        assert_eq!(commit(&opened), commit(&vault.unlocked));
        let wrong = Pin::new("not the pin".to_owned(), &vault.unlocked.vault_id).expect("pin");
        assert!(matches!(
            tpm_credential(&backend, &vault.unlocked.vault_id, &mut tpm, Some(&wrong)),
            Err(TpmError::PinWrong)
        ));
        assert!(matches!(
            tpm_credential(&backend, &vault.unlocked.vault_id, &mut tpm, None),
            Err(TpmError::PinMismatch)
        ));
        let mut cleared = tpm.cleared();
        assert!(
            tpm_credential(&backend, &vault.unlocked.vault_id, &mut cleared, Some(&pin)).is_err()
        );
        by_passphrase(&backend, &vault, &pass);
        let none = MemoryBackend::new();
        let (other, _) = made(&none);
        assert!(matches!(
            tpm_credential(&none, &other.unlocked.vault_id, &mut tpm, None),
            Err(TpmError::NotEnrolled)
        ));
    }

    #[test]
    fn the_printed_text_is_the_recovery_sheet_of_the_vault() {
        let backend = MemoryBackend::new();
        let (vault, _) = made(&backend);
        let text = recovery_text(&backend, &vault.unlocked).expect("text");
        assert_eq!(text.as_slice(), vault.recovery_sheet.as_slice());
    }

    #[test]
    fn an_enrolled_slot_unlocks_the_vault_and_the_passphrase_still_does() {
        let backend = MemoryBackend::new();
        let (vault, pass) = made(&backend);
        let mut tpm = FakeTpm::new();
        let slot = enrol(&backend, &vault.unlocked, &mut tpm, None).expect("enrols");
        let opened = unlock_tpm(
            &backend,
            &vault.unlocked.vault_id,
            &vault.root_commit,
            &mut tpm,
            None,
            &UnlockHints::default(),
        )
        .expect("the TPM opens it");
        assert_eq!(commit(&opened), vault.root_commit);
        assert!(backend.file(&StoreKey::Slot(slot)).is_some());
        assert_eq!(
            commit(&by_passphrase(&backend, &vault, &pass)),
            vault.root_commit
        );
        let listed = tpm_slots(&backend).expect("status");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].slot_id, slot);
        assert!(!listed[0].blob.pin);
    }

    #[test]
    fn a_second_enrolment_is_refused() {
        let backend = MemoryBackend::new();
        let (vault, _) = made(&backend);
        let mut tpm = FakeTpm::new();
        enrol(&backend, &vault.unlocked, &mut tpm, None).expect("enrols");
        assert_eq!(
            enrol(&backend, &vault.unlocked, &mut tpm, None).err(),
            Some(TpmError::AlreadyEnrolled)
        );
    }

    #[test]
    fn a_cleared_tpm_and_a_locked_out_one_leave_the_other_ways_in_working() {
        let backend = MemoryBackend::new();
        let (vault, pass) = made(&backend);
        let mut tpm = FakeTpm::new();
        enrol(&backend, &vault.unlocked, &mut tpm, None).expect("enrols");
        let mut cleared = tpm.cleared();
        let unlock = |tpm: &mut FakeTpm, pin: Option<&Pin>| {
            unlock_tpm(
                &backend,
                &vault.unlocked.vault_id,
                &vault.root_commit,
                tpm,
                pin,
                &UnlockHints::default(),
            )
        };
        assert!(
            unlock(&mut cleared, None).is_err(),
            "a cleared TPM opens nothing"
        );
        assert_eq!(
            commit(&by_passphrase(&backend, &vault, &pass)),
            vault.root_commit
        );
        let text = String::from_utf8(vault.recovery_sheet.as_slice().to_vec()).expect("utf8");
        assert!(
            unlock_with(
                &backend,
                &vault.unlocked.vault_id,
                &vault.root_commit,
                &Credential::Recovery(&text),
                &UnlockHints::default(),
                |m, t, p| Ok(KdfParams::new_for_tests(m, t, p)),
            )
            .is_ok()
        );
        // A PIN slot: wrong PINs lock the chip out, and the passphrase and the sheet still open.
        let backend = MemoryBackend::new();
        let (vault, pass) = made(&backend);
        let mut tpm = FakeTpm::new();
        let pin = Pin::new("123456".to_owned(), &vault.unlocked.vault_id).expect("pin");
        enrol(&backend, &vault.unlocked, &mut tpm, Some(&pin)).expect("enrols");
        let wrong = Pin::new("654321".to_owned(), &vault.unlocked.vault_id).expect("pin");
        let open = |tpm: &mut FakeTpm, pin: &Pin| {
            unlock_tpm(
                &backend,
                &vault.unlocked.vault_id,
                &vault.root_commit,
                tpm,
                Some(pin),
                &UnlockHints::default(),
            )
            .map(|_| ())
        };
        for _ in 0..MAX_TRIES {
            assert_eq!(open(&mut tpm, &wrong), Err(TpmError::PinWrong));
        }
        assert_eq!(
            open(&mut tpm, &pin),
            Err(TpmError::LockedOut),
            "even the right PIN"
        );
        assert_eq!(
            commit(&by_passphrase(&backend, &vault, &pass)),
            vault.root_commit
        );
    }

    #[test]
    fn no_slot_is_not_enrolled_and_removal_leaves_the_passphrase() {
        let backend = MemoryBackend::new();
        let (vault, pass) = made(&backend);
        let mut tpm = FakeTpm::new();
        assert_eq!(remove_tpm(&backend).err(), Some(TpmError::NotEnrolled));
        assert_eq!(
            unlock_tpm(
                &backend,
                &vault.unlocked.vault_id,
                &vault.root_commit,
                &mut tpm,
                None,
                &UnlockHints::default()
            )
            .err(),
            Some(TpmError::NotEnrolled)
        );
        enrol(&backend, &vault.unlocked, &mut tpm, None).expect("enrols");
        assert_eq!(remove_tpm(&backend), Ok(1));
        assert_eq!(tpm_slots(&backend).expect("status"), Vec::new());
        assert_eq!(
            commit(&by_passphrase(&backend, &vault, &pass)),
            vault.root_commit
        );
        enrol(&backend, &vault.unlocked, &mut tpm, None).expect("enrols again after removal");
    }

    #[test]
    fn a_reseal_signs_the_next_boot_and_the_slot_opens_after_the_update() {
        let backend = MemoryBackend::new();
        let (vault, _) = made(&backend);
        let mut tpm = FakeTpm::new();
        enrol(&backend, &vault.unlocked, &mut tpm, None).expect("enrols");
        let mut after = tpm.cleared_keep_objects();
        after.extend(4);
        let predicted: Vec<[u8; 32]> = [4u8, 7].iter().map(|p| after.pcrs[p]).collect();
        reseal_tpm(&backend, &vault.unlocked, &mut tpm, None, &[predicted]).expect("reseals");
        let open = |tpm: &mut FakeTpm| {
            unlock_tpm(
                &backend,
                &vault.unlocked.vault_id,
                &vault.root_commit,
                tpm,
                None,
                &UnlockHints::default(),
            )
            .map(|_| ())
        };
        assert_eq!(open(&mut tpm), Ok(()), "still opens on this boot");
        assert_eq!(open(&mut after), Ok(()), "and on the next one");
        let mut other = tpm.cleared_keep_objects();
        other.extend(7);
        assert_eq!(
            open(&mut other),
            Err(TpmError::NoSignedPolicy),
            "an unsigned state"
        );
    }

    /// What every crash point must leave: the passphrase and the printed sheet open the vault,
    /// whatever became of the slot (T-51, M-16).
    fn the_other_ways_in_open(
        survivor: &MemoryBackend,
        vault: &NewVault,
        pass: &Passphrase,
    ) -> Result<(), String> {
        let id = &vault.unlocked.vault_id;
        let sheet = String::from_utf8(vault.recovery_sheet.as_slice().to_vec()).expect("words");
        for (name, credential) in [
            ("the passphrase", Credential::Passphrase(pass)),
            ("the recovery text", Credential::Recovery(&sheet)),
        ] {
            let opened = unlock_with(
                survivor,
                id,
                &vault.root_commit,
                &credential,
                &UnlockHints::default(),
                |m, t, p| Ok(KdfParams::new_for_tests(m, t, p)),
            )
            .map_err(|e| format!("{name} does not open the vault after the crash: {e:?}"))?;
            if commit(&opened) != vault.root_commit {
                return Err(format!("{name} opens another root"));
            }
        }
        Ok(())
    }

    fn backend_only(error: TpmError) -> crypthix_types::backend::BackendError {
        match error {
            TpmError::Keys(crate::KeysError::Backend(backend)) => backend,
            other => panic!("only the backend fails: {other:?}"),
        }
    }

    /// Every crash point of a reseal leaves the old file or the new one, each opening on this
    /// boot, and the passphrase and the sheet open the vault (T-51). The workload is exactly 5
    /// store operations, each crashed after, the write and its read back among them.
    #[test]
    fn a_reseal_cut_short_at_any_step_leaves_a_slot_that_opens() {
        let setup = MemoryBackend::new();
        let (vault, pass) = made(&setup);
        let tpm = Mutex::new(FakeTpm::new());
        let slot = enrol(
            &setup,
            &vault.unlocked,
            &mut tpm.lock().expect("lock"),
            None,
        )
        .expect("enrols");
        let before = setup.file(&StoreKey::Slot(slot)).expect("slot");
        let files = setup.files();
        let mut next = tpm.lock().expect("lock").cleared_keep_objects();
        next.extend(4);
        let predicted: Vec<[u8; 32]> = [4u8, 7].iter().map(|p| next.pcrs[p]).collect();
        let steps = for_each_crash_point(
            || MemoryBackend::from_files(files.clone()),
            |backend| {
                reseal_tpm(
                    backend,
                    &vault.unlocked,
                    &mut *tpm.lock().expect("lock"),
                    None,
                    std::slice::from_ref(&predicted),
                )
                .map_err(backend_only)
            },
            |_, survivor| {
                let file = survivor
                    .file(&StoreKey::Slot(slot))
                    .ok_or("the slot vanished")?;
                let opens = unlock_tpm(
                    survivor,
                    &vault.unlocked.vault_id,
                    &vault.root_commit,
                    &mut *tpm.lock().expect("lock"),
                    None,
                    &UnlockHints::default(),
                )
                .is_ok();
                if !opens {
                    return Err(format!("a slot of {} bytes does not open", file.len()));
                }
                the_other_ways_in_open(survivor, &vault, &pass)?;
                let old = file == before;
                let new = {
                    let (info, _) =
                        crate::tpm::parse_tpm_slot(&file).map_err(|e| format!("{e:?}"))?;
                    info.blob.signed.len() == 2
                };
                if old || new {
                    Ok(())
                } else {
                    Err("neither the old nor the new file".to_owned())
                }
            },
        )
        .expect("every crash point holds");
        assert_eq!(
            steps, 5,
            "the reseal's operations: reads, the write, the read back"
        );
    }

    /// Every crash point of an enrolment leaves no slot or a whole one that opens, and never costs
    /// a way in. The slot's name is random, so the runs are told apart by the kind of file.
    #[test]
    fn an_enrolment_cut_short_at_any_step_leaves_no_slot_or_a_whole_one() {
        let setup = MemoryBackend::new();
        let (vault, pass) = made(&setup);
        let files = setup.files();
        let tpm = Mutex::new(FakeTpm::new());
        let steps = for_each_crash_point_shaped(
            || MemoryBackend::from_files(files.clone()),
            |backend| {
                enrol(
                    backend,
                    &vault.unlocked,
                    &mut tpm.lock().expect("lock"),
                    None,
                )
                .map_err(backend_only)
            },
            |_, survivor| {
                the_other_ways_in_open(survivor, &vault, &pass)?;
                let slots = tpm_slots(survivor).map_err(|e| format!("{e:?}"))?;
                match slots.len() {
                    0 => Ok(()),
                    1 => unlock_tpm(
                        survivor,
                        &vault.unlocked.vault_id,
                        &vault.root_commit,
                        &mut *tpm.lock().expect("lock"),
                        None,
                        &UnlockHints::default(),
                    )
                    .map(|_| ())
                    .map_err(|e| format!("a slot that does not open: {e:?}")),
                    n => Err(format!("{n} slots")),
                }
            },
        )
        .expect("every crash point holds");
        assert_eq!(
            steps, 5,
            "the enrolment's operations: reads and the one write"
        );
    }

    /// Every crash point of a removal leaves the slot whole or gone, and the other ways in open.
    #[test]
    fn a_removal_cut_short_at_any_step_leaves_the_slot_whole_or_gone() {
        let setup = MemoryBackend::new();
        let (vault, pass) = made(&setup);
        let tpm = Mutex::new(FakeTpm::new());
        enrol(
            &setup,
            &vault.unlocked,
            &mut tpm.lock().expect("lock"),
            None,
        )
        .expect("enrols");
        let files = setup.files();
        let steps = for_each_crash_point(
            || MemoryBackend::from_files(files.clone()),
            |backend| remove_tpm(backend).map_err(backend_only),
            |_, survivor| {
                the_other_ways_in_open(survivor, &vault, &pass)?;
                let slots = tpm_slots(survivor).map_err(|e| format!("{e:?}"))?;
                match slots.len() {
                    0 => Ok(()),
                    1 => unlock_tpm(
                        survivor,
                        &vault.unlocked.vault_id,
                        &vault.root_commit,
                        &mut *tpm.lock().expect("lock"),
                        None,
                        &UnlockHints::default(),
                    )
                    .map(|_| ())
                    .map_err(|e| format!("a slot that does not open: {e:?}")),
                    n => Err(format!("{n} slots")),
                }
            },
        )
        .expect("every crash point holds");
        assert_eq!(
            steps, 4,
            "the removal's operations: reads and the one delete"
        );
    }

    /// The slot cap at its value and one past: with 14 other slot files an enrolment makes the
    /// 15th and then the 16th is still allowed, and it is the 17th file that is refused with
    /// `Limit` (the unlock path reads at most 16, FS-93).
    #[test]
    fn the_slot_cap_lets_the_sixteenth_file_in_and_refuses_the_seventeenth() {
        let at = |others: u8| {
            let backend = MemoryBackend::new();
            let (vault, _) = made(&backend);
            // `made` wrote the passphrase slot: the others fill the folder up to `others + 1`.
            for n in 0..others {
                let id = SlotId::try_from_bytes([n + 100; 16]).expect("id");
                let _ = backend
                    .put(&StoreKey::Slot(id), b"x", PutMode::IfAbsent)
                    .expect("put");
            }
            enrol(&backend, &vault.unlocked, &mut FakeTpm::new(), None).map(|_| ())
        };
        assert_eq!(at(14), Ok(()), "the 16th file is allowed");
        assert_eq!(
            at(15),
            Err(TpmError::Keys(crate::KeysError::Format(FormatError::Limit))),
            "the 17th is refused"
        );
    }
}
