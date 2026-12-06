//! The vault's TPM slot in the key holder (O3, M-16, M-19, A14): its state, the three protected
//! changes (enrol, remove, re-sign) and the unlock through the chip.
//!
//! The recovery text and the PIN arrive on a pipe the caller filled and closed, never in the
//! request, so they pass no process but this one. A change shows presence and writes a signed
//! entry before the slot file changes ([`approve::protected_change`]); the recovery text is checked
//! against the vault's own root secret before presence is asked (M-16), so a slot is never
//! written for a user who has not shown that the vault opens without the TPM (T-51).

use std::fs::File;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};

use crypthix_api::internal::HolderReply;
use crypthix_api::request::{ErrorCode, Field, pcrs_text};
use crypthix_crypto::secure_mem::SecretBuf;
use crypthix_crypto::wipe::{wipe, wipe_string};
use crypthix_fs::vault_backend::SharedVault;
use crypthix_keys::tpm::{
    DEFAULT_PCRS, EnrolParams, PcrSelection, Pin, RecoveryProof, SingleFactorConsent, TpmDevice,
    TpmError, enrol_tpm, remove_tpm, reseal_tpm, tpm_credential, tpm_slots,
};
use crypthix_keys::{KeysError, Unlocked};
use crypthix_log::ProtectedAction;
use crypthix_types::backend::Backend;
use crypthix_types::id::VaultId;
use crypthix_vault::held::Summary;

use crate::approve::{self, Failure, Offer};
use crate::holder::{
    ApproveCmd, Duty, fail, field, finish_protected, is_pipe, now, passphrase_check, success,
    unusable, with_vault,
};
use crate::holder_admin::{self, VaultLedger};

/// The TPM the daemon was given: behind a mutex, since every owner thread may use it and a chip
/// does one command at a time. `None` where the build or the unit gives none.
pub type Device = Mutex<Box<dyn TpmDevice + Send>>;

/// What the caller is told when the vault has no TPM slot or the daemon has no TPM: no fault of
/// the user, and the passphrase is the way in.
pub const NOT_AVAILABLE: &str = crypthix_api::request::TPM_NOT_AVAILABLE;

/// The most bytes of the pipe with the recovery text and the PIN.
const MAX_SECRETS: usize = 2048;
/// The most bytes of one line of it.
const MAX_LINE: usize = 1024;

/// What a TPM request asks the owner thread to do.
pub(crate) enum TpmCmd {
    /// The slot's state: no presence, nothing secret in the answer.
    Status(Sender<HolderReply>),
    /// A protected change.
    Change(ApproveCmd, Change),
}

/// A protected change of the slot.
pub enum Change {
    /// A new slot; the secrets are the recovery text, then the PIN when there is one.
    Enrol {
        /// The PCRs to seal to; none means the default.
        pcrs: Vec<u8>,
        /// The user agreed that the TPM alone opens the vault.
        consent: bool,
        /// Whether the slot has a PIN.
        has_pin: bool,
        /// The recovery text typed back, then the PIN when there is one.
        secrets: Lines,
    },
    /// The slot goes.
    Remove,
    /// The boot states to sign; the secrets are the PIN when there is one.
    Reseal {
        /// The values of the slot's PCRs in each state to sign.
        states: Vec<Vec<[u8; 32]>>,
        /// Whether the slot has a PIN.
        has_pin: bool,
        /// The PIN, when there is one.
        secrets: Lines,
    },
}

impl Change {
    const fn action(&self) -> ProtectedAction {
        match self {
            Change::Enrol { .. } => ProtectedAction::TpmEnrol,
            Change::Remove => ProtectedAction::TpmRemove,
            Change::Reseal { .. } => ProtectedAction::TpmReseal,
        }
    }
}

/// Lines of secret text, wiped when dropped.
pub struct Lines(Vec<String>);

impl Lines {
    /// No lines.
    #[must_use]
    pub const fn empty() -> Self {
        Self(Vec::new())
    }

    /// These lines, which are wiped when dropped.
    #[must_use]
    pub const fn new(lines: Vec<String>) -> Self {
        Self(lines)
    }

    fn take(&mut self, at: usize) -> String {
        self.0.get_mut(at).map_or_else(String::new, std::mem::take)
    }
}

impl Drop for Lines {
    fn drop(&mut self) {
        for line in &mut self.0 {
            wipe_string(std::mem::take(line));
        }
    }
}

/// Reads exactly `wanted` lines from the read end of a pipe that the caller filled and closed.
/// The descriptor is not blocking, so a writer that still holds the pipe is an error and not a
/// wait; the bytes go through a buffer that is wiped after.
///
/// # Errors
///
/// A usage failure for a descriptor that is no pipe, a pipe still open, too many or too few
/// lines, a line too long, empty or not text.
pub fn read_lines(fd: OwnedFd, wanted: usize) -> Result<Lines, HolderReply> {
    if !is_pipe(&fd) {
        return Err(fail(
            ErrorCode::Usage,
            "the secrets descriptor is not a pipe",
        ));
    }
    rustix::fs::fcntl_setfl(&fd, rustix::fs::OFlags::NONBLOCK)
        .map_err(|e| fail(ErrorCode::Usage, format!("secrets pipe: {e}")))?;
    let mut file = File::from(fd);
    let mut buffer = [0_u8; MAX_SECRETS + 1];
    let mut length = 0;
    let outcome = loop {
        match file.read(&mut buffer[length..]) {
            Ok(0) => break Ok(()),
            Ok(n) => {
                length += n;
                if length > MAX_SECRETS {
                    break Err("the secrets are longer than the limit".to_owned());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                break Err("the secrets pipe was not closed by its writer".to_owned());
            }
            Err(e) => break Err(format!("secrets pipe: {}", e.kind())),
        }
    };
    let lines = outcome.and_then(|()| {
        let mut end = length;
        while end > 0 && matches!(buffer[end - 1], b'\n' | b'\r') {
            end -= 1;
        }
        let text = std::str::from_utf8(&buffer[..end])
            .map_err(|_| "the secrets are not text".to_owned())?;
        let mut out = Lines::empty();
        for line in text.split('\n') {
            let line = line.strip_suffix('\r').unwrap_or(line);
            if line.is_empty() || line.len() > MAX_LINE {
                return Err("a secret line is empty or too long".to_owned());
            }
            out.0.push(line.to_owned());
        }
        if out.0.len() == wanted {
            Ok(out)
        } else {
            Err(format!(
                "the secrets pipe holds {} lines, not {wanted}",
                out.0.len()
            ))
        }
    });
    wipe(&mut buffer);
    lines.map_err(|message| fail(ErrorCode::Usage, message))
}

/// What a TPM error tells the caller. Only a wrong PIN is a failed try (`Failed`, which the
/// unlock limiter counts, M-157, T-208); every other thing the chip, the slot or the store says
/// has a code that `unlock_by` leaves uncounted, so a flaky or cleared chip never slows the
/// passphrase (T-51).
#[must_use]
pub fn tpm_failure(error: &TpmError) -> Failure {
    let (code, text) = match error {
        TpmError::NotEnrolled | TpmError::Unavailable => (ErrorCode::NoTpm, NOT_AVAILABLE),
        TpmError::PinMismatch => (ErrorCode::TpmPin, crypthix_api::request::TPM_NEEDS_PIN),
        TpmError::PinWrong => (
            ErrorCode::Failed,
            "the TPM PIN is wrong; the chip counted the try",
        ),
        TpmError::LockedOut => (
            ErrorCode::Unavailable,
            "the TPM is locked out after too many wrong PINs: wait for it to recover, or use the \
             passphrase or the recovery text",
        ),
        TpmError::NoSignedPolicy | TpmError::PolicyFailed => (
            ErrorCode::Unavailable,
            "the TPM does not accept this boot state: use the passphrase or the recovery text, \
             then remove the slot and enrol again",
        ),
        TpmError::SignerInvalid => (
            ErrorCode::Unavailable,
            "the policy signer of this slot is not a valid key: remove the slot and enrol again",
        ),
        TpmError::Device(_) => (
            ErrorCode::Unavailable,
            "the TPM answered with an error (it may be cleared or failing): use the passphrase \
             or the recovery text",
        ),
        TpmError::PinTooShort => (ErrorCode::Usage, "the PIN is too short"),
        TpmError::RecoveryMismatch => (
            ErrorCode::Usage,
            "the recovery text is not this vault's: check it against the printed sheet",
        ),
        TpmError::SingleFactor => (
            ErrorCode::Usage,
            "a slot with no PIN lets the TPM alone open the vault: give a PIN or agree to that",
        ),
        TpmError::AlreadyEnrolled => (
            ErrorCode::Usage,
            "the vault already has a TPM slot: remove it first",
        ),
        TpmError::Keys(KeysError::Format(_)) => (
            ErrorCode::Unavailable,
            "the TPM slot or a key file did not pass its checks: use the passphrase or the \
             recovery text",
        ),
        TpmError::Keys(KeysError::Memory(_) | KeysError::Random(_)) => (
            ErrorCode::Unavailable,
            "no protected memory or randomness for the TPM's key",
        ),
        TpmError::Keys(KeysError::Backend(_)) => (
            ErrorCode::Unavailable,
            "the store failed while the slot was read or written",
        ),
        // Later kinds of either enum: not a guess either.
        _ => (ErrorCode::Unavailable, "the TPM did not do it"),
    };
    Failure {
        code,
        message: text.to_owned(),
    }
}

/// Secret text that is wiped when it is dropped, whatever path leaves the function.
struct Wiping(String);

impl Drop for Wiping {
    fn drop(&mut self) {
        wipe_string(std::mem::take(&mut self.0));
    }
}

fn pin_of(text: String, vault_id: &VaultId) -> Result<Pin, Failure> {
    Pin::new(text, vault_id).map_err(|error| tpm_failure(&error))
}

/// What a change has worked out before presence is asked.
enum Prepared {
    Enrol {
        pcrs: PcrSelection,
        pin: Option<Pin>,
        proof: RecoveryProof,
        consent: Option<SingleFactorConsent>,
    },
    Remove,
    Reseal {
        pin: Option<Pin>,
        states: Vec<Vec<[u8; 32]>>,
    },
}

fn locked() -> Failure {
    Failure {
        code: ErrorCode::Locked,
        message: "the vault is locked".to_owned(),
    }
}

fn keys<R>(
    vault: &SharedVault,
    f: impl FnOnce(&dyn Backend, &Unlocked) -> R,
) -> Result<R, Failure> {
    with_vault(vault, |v| v.with_key_files(f)).ok_or_else(locked)
}

/// The digest of what a change will change, for the action polkit is asked about (R-77): the
/// slot or the PCRs and the PIN and consent flags of a new one, the slot, its PCRs, the PIN flag
/// and every boot state of a re-sign.
fn change_digest(action: ProtectedAction, parts: &[&[u8]]) -> [u8; 32] {
    let mut bytes = Vec::new();
    for part in parts {
        // Each part is length-prefixed, so two lists of parts never join to the same bytes.
        bytes.extend_from_slice(&u32::try_from(part.len()).unwrap_or(u32::MAX).to_be_bytes());
        bytes.extend_from_slice(part);
    }
    crate::holder::tagged_hash(action.name(), &bytes)
}

/// The checks of a change that need no presence and change nothing, and the digest of the change.
fn prepare(vault: &SharedVault, change: &mut Change) -> Result<(Prepared, [u8; 32]), Failure> {
    let slots =
        keys(vault, |backend, _| tpm_slots(backend))?.map_err(|error| tpm_failure(&error))?;
    let vault_id = keys(vault, |_, unlocked| unlocked.vault_id)?;
    match change {
        Change::Enrol {
            pcrs,
            consent,
            has_pin,
            secrets,
        } => prepare_enrol(vault, &slots, &vault_id, pcrs, *consent, *has_pin, secrets),
        Change::Remove => {
            if slots.is_empty() {
                return Err(tpm_failure(&TpmError::NotEnrolled));
            }
            let ids: Vec<&[u8]> = slots
                .iter()
                .map(|slot| slot.slot_id.as_bytes().as_slice())
                .collect();
            Ok((
                Prepared::Remove,
                change_digest(ProtectedAction::TpmRemove, &ids),
            ))
        }
        Change::Reseal {
            states,
            has_pin,
            secrets,
        } => prepare_reseal(&slots, &vault_id, states, *has_pin, secrets),
    }
}

/// The checks and the digest of an enrolment.
fn prepare_enrol(
    vault: &SharedVault,
    slots: &[crypthix_keys::tpm::TpmSlotInfo],
    vault_id: &VaultId,
    pcrs: &[u8],
    consent: bool,
    has_pin: bool,
    secrets: &mut Lines,
) -> Result<(Prepared, [u8; 32]), Failure> {
    if !slots.is_empty() {
        return Err(tpm_failure(&TpmError::AlreadyEnrolled));
    }
    let selection = if pcrs.is_empty() {
        PcrSelection::new(&DEFAULT_PCRS)
    } else {
        PcrSelection::new(pcrs)
    }
    .map_err(|_| Failure {
        code: ErrorCode::Usage,
        message: "the PCRs must be at most 8 numbers from 0 to 23, in ascending order".to_owned(),
    })?;
    let text = Wiping(secrets.take(0));
    let pin = if has_pin {
        Some(pin_of(secrets.take(1), vault_id)?)
    } else {
        None
    };
    let consent =
        (!has_pin && consent).then(SingleFactorConsent::user_agreed_the_tpm_alone_opens_the_vault);
    if pin.is_none() && consent.is_none() {
        return Err(tpm_failure(&TpmError::SingleFactor));
    }
    let proof = keys(vault, |_, unlocked| {
        RecoveryProof::confirm(&text.0, &unlocked.vault_id, &unlocked.root)
    })?;
    let digest = change_digest(
        ProtectedAction::TpmEnrol,
        &[
            selection.as_slice(),
            &[u8::from(pin.is_some()), u8::from(consent.is_some())],
        ],
    );
    Ok((
        Prepared::Enrol {
            pcrs: selection,
            pin,
            // A text that does not decode and one that decodes to another secret are the
            // same to the user: check it against the printed sheet.
            proof: proof.map_err(|_| tpm_failure(&TpmError::RecoveryMismatch))?,
            consent,
        },
        digest,
    ))
}

/// The checks and the digest of a re-sign.
fn prepare_reseal(
    slots: &[crypthix_keys::tpm::TpmSlotInfo],
    vault_id: &VaultId,
    states: &mut Vec<Vec<[u8; 32]>>,
    has_pin: bool,
    secrets: &mut Lines,
) -> Result<(Prepared, [u8; 32]), Failure> {
    let slot = slots
        .first()
        .ok_or_else(|| tpm_failure(&TpmError::NotEnrolled))?;
    if slot.blob.pin != has_pin {
        return Err(tpm_failure(&TpmError::PinMismatch));
    }
    if states.is_empty() {
        return Err(Failure {
            code: ErrorCode::Usage,
            message: "name at least one boot state to sign".to_owned(),
        });
    }
    let wanted = slot.blob.pcrs.as_slice().len();
    if states.iter().any(|state| state.len() != wanted) {
        return Err(Failure {
            code: ErrorCode::Usage,
            message: format!("each boot state needs the values of the slot's {wanted} PCRs"),
        });
    }
    let pin = if has_pin {
        Some(pin_of(secrets.take(0), vault_id)?)
    } else {
        None
    };
    let flat: Vec<u8> = states
        .iter()
        .flat_map(|state| state.iter().flatten().copied())
        .collect();
    let digest = change_digest(
        ProtectedAction::TpmReseal,
        &[
            slot.slot_id.as_bytes(),
            slot.blob.pcrs.as_slice(),
            &[u8::from(has_pin)],
            &flat,
        ],
    );
    Ok((
        Prepared::Reseal {
            pin,
            states: std::mem::take(states),
        },
        digest,
    ))
}

/// Makes the change after the log has it.
fn apply(vault: &SharedVault, device: Option<&Device>, prepared: &Prepared) -> Result<(), Failure> {
    // A remove never touches the chip, so it does not take the lock on it.
    let mut held = device.map(|device| {
        device
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    });
    let result = keys(vault, |backend, unlocked| match prepared {
        Prepared::Enrol {
            pcrs,
            pin,
            proof,
            consent,
        } => {
            let params = EnrolParams {
                pcrs,
                pin: pin.as_ref(),
                proof,
                consent: *consent,
            };
            match held.as_deref_mut() {
                Some(tpm) => enrol_tpm(backend, unlocked, tpm, &params).map(|_| ()),
                None => Err(TpmError::Unavailable),
            }
        }
        Prepared::Remove => remove_tpm(backend).map(|_| ()),
        Prepared::Reseal { pin, states } => match held.as_deref_mut() {
            Some(tpm) => reseal_tpm(backend, unlocked, tpm, pin.as_ref(), states),
            None => Err(TpmError::Unavailable),
        },
    })?;
    result.map_err(|error| tpm_failure(&error))
}

fn status_fields(device: bool, slots: &[crypthix_keys::tpm::TpmSlotInfo]) -> Vec<(String, Field)> {
    let mut fields = vec![
        field("tpm_device", Field::Bool(device)),
        field("tpm_enrolled", Field::Bool(!slots.is_empty())),
    ];
    if let Some(slot) = slots.first() {
        fields.push(field("tpm_pin", Field::Bool(slot.blob.pin)));
        fields.push(field(
            "tpm_pcrs",
            Field::Str(pcrs_text(slot.blob.pcrs.as_slice())),
        ));
        fields.push(field(
            "tpm_states",
            Field::Int(slot.blob.signed.len() as u64),
        ));
    }
    fields
}

/// Serves one TPM command on the owner thread; false when the vault must be given up.
pub(crate) fn serve_tpm(
    duty: &Duty,
    vault: &SharedVault,
    summary: &Arc<Mutex<Option<Summary>>>,
    cmd: TpmCmd,
) -> bool {
    match cmd {
        TpmCmd::Status(reply) => {
            let device = duty.shared.tpm.is_some();
            let slots = with_vault(vault, |v| v.with_key_files(|b, _| tpm_slots(b)));
            let answer = match slots {
                None => unusable(),
                Some(Ok(slots)) => success(status_fields(device, &slots)),
                Some(Err(error)) => {
                    let failure = tpm_failure(&error);
                    fail(failure.code, failure.message)
                }
            };
            let _ = reply.send(answer);
            true
        }
        TpmCmd::Change(given, change) => serve_change(duty, vault, summary, given, change),
    }
}

/// Runs one protected change of the slot: the decider's check of the asker, the checks that need
/// no presence, presence, the signed entry, and then the slot file. `device` is the daemon's TPM;
/// a remove needs none, the other two refuse without one before presence is asked.
///
/// # Errors
///
/// A [`Failure`] with the text to show.
#[expect(
    clippy::too_many_arguments,
    reason = "the parts of one protected action, each of a different kind"
)]
pub fn run_change(
    decider: &dyn approve::Decider,
    ledger: &mut dyn approve::Ledger,
    gate: &Mutex<crypthix_api::presence::PresenceGate>,
    polkit: &dyn crypthix_api::presence::PolkitCheck,
    who: &approve::Who,
    offer: &Offer<'_>,
    device: Option<&Device>,
    vault: &SharedVault,
    mut change: Change,
) -> Result<(), Failure> {
    let action = change.action();
    if device.is_none() && !matches!(change, Change::Remove) {
        return Err(Failure {
            code: ErrorCode::NoTpm,
            message: NOT_AVAILABLE.to_owned(),
        });
    }
    approve::protected_change(
        decider,
        ledger,
        gate,
        polkit,
        who,
        offer,
        action,
        || prepare(vault, &mut change),
        |prepared| apply(vault, device, &prepared),
    )
}

fn serve_change(
    duty: &Duty,
    vault: &SharedVault,
    summary: &Arc<Mutex<Option<Summary>>>,
    given: ApproveCmd,
    change: Change,
) -> bool {
    let ApproveCmd {
        who,
        polkit,
        credential,
        reply,
    } = given;
    let mut ledger = VaultLedger { vault, now: now() };
    let result = {
        let check = passphrase_check(vault, credential.as_ref());
        let offer = Offer::proof(polkit, &check);
        run_change(
            &duty.shared.admin,
            &mut ledger,
            &duty.shared.presence,
            &holder_admin::DeciderPolkit::new(&duty.shared.admin),
            &who,
            &offer,
            duty.shared.tpm.as_ref(),
            vault,
            change,
        )
    };
    drop(credential);
    let answer = match result {
        Ok(()) => success(Vec::new()),
        Err(failure) => fail(failure.code, failure.message),
    };
    finish_protected(vault, summary, &reply, answer)
}

/// The secret an unlock through the TPM opens the vault with: the recovery text of the root the
/// slot gave, which takes every check of the unlock path as the printed text does.
///
/// # Errors
///
/// A usage failure when there is no TPM or no slot, or when the PIN is missing or not wanted;
/// a failed try for a wrong PIN; a refusal for what the chip or the boot state says.
pub fn unlock_text(
    device: Option<&Device>,
    path: &Path,
    vault_id: &VaultId,
    pin_fd: Option<OwnedFd>,
) -> Result<SecretBuf, HolderReply> {
    let failed = |failure: Failure| fail(failure.code, failure.message);
    let Some(device) = device else {
        return Err(fail(ErrorCode::NoTpm, NOT_AVAILABLE));
    };
    let backend = crypthix_vault::held::key_file_backend(path)
        .map_err(|_| fail(ErrorCode::NoTpm, NOT_AVAILABLE))?;
    let slots = tpm_slots(&backend).map_err(|error| failed(tpm_failure(&error)))?;
    let Some(slot) = slots.first() else {
        return Err(fail(ErrorCode::NoTpm, NOT_AVAILABLE));
    };
    if slot.blob.pin != pin_fd.is_some() {
        return Err(failed(tpm_failure(&TpmError::PinMismatch)));
    }
    let pin = match pin_fd {
        Some(fd) => {
            let mut lines = read_lines(fd, 1)?;
            Some(pin_of(lines.take(0), vault_id).map_err(failed)?)
        }
        None => None,
    };
    let text = {
        let mut tpm = device
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        tpm_credential(&backend, vault_id, &mut *tpm, pin.as_ref())
            .map_err(|error| failed(tpm_failure(&error)))?
    };
    Ok(text)
}
