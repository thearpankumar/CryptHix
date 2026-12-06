//! The error of a TPM operation.

use std::error::Error;
use std::fmt;

use crypthix_types::format_error::FormatError;

use crate::KeysError;

/// Why a TPM operation failed. A failed unseal never takes the vault with it: the other slots
/// and the recovery text still open it (T-51, M-16).
#[non_exhaustive]
#[must_use]
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum TpmError {
    /// A key-file check or a protected-memory failure.
    Keys(KeysError),
    /// The PIN is wrong; the TPM counted the try (M-19).
    PinWrong,
    /// The TPM's dictionary-attack lockout is on: no PIN is tried until it recovers.
    LockedOut,
    /// The TPM refused the policy: another boot state, signer or reference than the one signed.
    PolicyFailed,
    /// No signed policy covers the PCR values this boot has: a re-sign is due (T-29), or
    /// the recovery text unlocks.
    NoSignedPolicy,
    /// A PIN was needed and not given, or given and not needed.
    PinMismatch,
    /// The PIN is shorter than [`Pin::MIN_CHARS`](crate::tpm::Pin::MIN_CHARS).
    PinTooShort,
    /// The recovery text does not give this vault's root secret (M-16).
    RecoveryMismatch,
    /// The policy signer derived for this slot or device is not a valid P-256 scalar (one value
    /// in 2^32): a slot is made again with a new ID, and a device cannot be sealed under that
    /// device ID.
    SignerInvalid,
    /// A slot with no PIN was asked for without the user's consent: at t = 1 the TPM alone would
    /// be the whole root (FS-97).
    SingleFactor,
    /// The vault already has a TPM slot: remove it first. At most one is kept, so the slot cap of
    /// the unlock path is never reached by enrolments (T-51).
    AlreadyEnrolled,
    /// The vault has no TPM slot.
    NotEnrolled,
    /// No TPM could be reached.
    Unavailable,
    /// A TPM response code that none of the above names.
    Device(u32),
}

impl fmt::Display for TpmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            TpmError::Keys(_) => "a key file failed a check",
            TpmError::PinWrong => "the TPM PIN is wrong",
            TpmError::LockedOut => "the TPM is locked out after too many wrong PINs",
            TpmError::PolicyFailed => "the TPM refused the policy",
            TpmError::NoSignedPolicy => "no signed policy covers this boot state",
            TpmError::PinMismatch => "a PIN was given or missing against the slot's policy",
            TpmError::PinTooShort => "the PIN is too short",
            TpmError::RecoveryMismatch => "the recovery text is not this vault's",
            TpmError::SignerInvalid => "the policy signer derived for this ID is not a valid key",
            TpmError::SingleFactor => "a TPM slot with no PIN needs the user's consent",
            TpmError::AlreadyEnrolled => "the vault already has a TPM slot",
            TpmError::NotEnrolled => "the vault has no TPM slot",
            TpmError::Unavailable => "no TPM could be reached",
            TpmError::Device(_) => "the TPM returned an error",
        })
    }
}

impl Error for TpmError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            TpmError::Keys(error) => Some(error),
            _ => None,
        }
    }
}

impl From<KeysError> for TpmError {
    fn from(error: KeysError) -> Self {
        TpmError::Keys(error)
    }
}

impl From<FormatError> for TpmError {
    fn from(error: FormatError) -> Self {
        TpmError::Keys(error.into())
    }
}

impl From<crypthix_crypto::key::KeyError> for TpmError {
    fn from(error: crypthix_crypto::key::KeyError) -> Self {
        TpmError::Keys(error.into())
    }
}

impl From<crypthix_crypto::secure_mem::MemError> for TpmError {
    fn from(error: crypthix_crypto::secure_mem::MemError) -> Self {
        TpmError::Keys(error.into())
    }
}

/// Maps a TPM response code to an error (TCG TPM 2.0 Part 2, `TPM_RC`). Format-one codes keep
/// their error number in bits 0 to 5 and bit 7, with the parameter or session index above;
/// the lockout warning is `0x921`.
pub fn classify_response_code(rc: u32) -> TpmError {
    match rc {
        0x0000_0921 => return TpmError::LockedOut,
        0x0000_0126 | 0x0000_0127 => return TpmError::PolicyFailed,
        _ => {}
    }
    if rc & 0x0000_0080 != 0 {
        match rc & 0x0000_00BF {
            0x8E | 0xA2 => return TpmError::PinWrong, // AUTH_FAIL, BAD_AUTH
            0x9D | 0x84 | 0x90 | 0x9B => return TpmError::PolicyFailed, // POLICY_FAIL, VALUE, TICKET, SIGNATURE
            _ => {}
        }
    }
    TpmError::Device(rc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_codes_map_to_the_errors_a_user_can_act_on() {
        assert_eq!(
            classify_response_code(0x0000_098E),
            TpmError::PinWrong,
            "auth fail, session 1 style"
        );
        assert_eq!(
            classify_response_code(0x0000_018E),
            TpmError::PinWrong,
            "auth fail, session index"
        );
        assert_eq!(
            classify_response_code(0x0000_00A2),
            TpmError::PinWrong,
            "bad auth"
        );
        assert_eq!(classify_response_code(0x0000_0921), TpmError::LockedOut);
        assert_eq!(classify_response_code(0x0000_099D), TpmError::PolicyFailed);
        assert_eq!(classify_response_code(0x0000_0126), TpmError::PolicyFailed);
        assert_eq!(
            classify_response_code(0x0000_0084),
            TpmError::PolicyFailed,
            "value mismatch"
        );
        assert_eq!(classify_response_code(0x0000_0101), TpmError::Device(0x101));
        assert_eq!(classify_response_code(0), TpmError::Device(0));
    }
}
