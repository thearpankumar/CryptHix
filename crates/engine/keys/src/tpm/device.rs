//! The seam between the TPM logic and a chip: what a TPM is asked to do, so that the logic is
//! tested with a model and run on swtpm or a real TPM through [`EsapiTpm`](crate::tpm::EsapiTpm).

use crypthix_crypto::key::SealKey;

use crate::tpm::{PcrSelection, Pin, SignedPolicy, TpmError};

/// What to seal: the wrapping key `K` (made by the host, which needs it to wrap the share) goes
/// to the TPM in the encrypted parameter of a salted session (M-19, T-27).
pub struct SealRequest<'a> {
    /// The key the object holds.
    pub key: &'a SealKey,
    /// The policy digest of the object: [`authorized_policy_digest`](crate::tpm::authorized_policy_digest).
    pub policy_digest: [u8; 32],
    /// The PIN, the object's `authValue`.
    pub pin: Option<&'a Pin>,
}

/// What to unseal and the proof the policy needs.
pub struct UnsealRequest<'a> {
    /// `TPMT_PUBLIC` of the object.
    pub public: &'a [u8],
    /// The object's private part.
    pub private: &'a [u8],
    /// The PCRs of the signed policy.
    pub pcrs: &'a PcrSelection,
    /// The signer's public point.
    pub signer: &'a [u8; 64],
    /// The `policyRef`.
    pub policy_ref: &'a [u8; 16],
    /// The signed policy for the boot state the TPM is in.
    pub signed: &'a SignedPolicy,
    /// The PIN.
    pub pin: Option<&'a Pin>,
}

/// A TPM. Every call that carries the wrapping key or the PIN runs in a session salted to the
/// TPM's storage key, with parameter encryption on the key and decryption on the response, so
/// neither crosses the bus in clear (M-19, T-27).
pub trait TpmDevice {
    /// The SHA-256 values of the selected PCRs, in the order of the selection.
    ///
    /// # Errors
    ///
    /// [`TpmError`] if the TPM fails.
    fn read_pcrs(&mut self, selection: &PcrSelection) -> Result<Vec<[u8; 32]>, TpmError>;

    /// Creates the object holding a fresh key under the policy; returns its public and private
    /// parts. With a PIN, the PIN is the object's `authValue`, sent encrypted.
    ///
    /// # Errors
    ///
    /// [`TpmError`] if the TPM fails.
    fn seal(&mut self, request: &SealRequest<'_>) -> Result<(Vec<u8>, Vec<u8>), TpmError>;

    /// Satisfies the policy and unseals the key.
    ///
    /// # Errors
    ///
    /// [`TpmError::PinWrong`], [`TpmError::LockedOut`], [`TpmError::PolicyFailed`] and the other
    /// codes of the TPM.
    fn unseal(&mut self, request: &UnsealRequest<'_>) -> Result<SealKey, TpmError>;
}

/// A boxed device is a device, so a holder that keeps one behind a trait object and a mutex can
/// pass it to every function here.
impl<T: TpmDevice + ?Sized> TpmDevice for Box<T> {
    fn read_pcrs(&mut self, selection: &PcrSelection) -> Result<Vec<[u8; 32]>, TpmError> {
        (**self).read_pcrs(selection)
    }

    fn seal(&mut self, request: &SealRequest<'_>) -> Result<(Vec<u8>, Vec<u8>), TpmError> {
        (**self).seal(request)
    }

    fn unseal(&mut self, request: &UnsealRequest<'_>) -> Result<SealKey, TpmError> {
        (**self).unseal(request)
    }
}
