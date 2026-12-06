//! TPM 2.0 sealing of the root share and of the device key (O3, M-14, M-16, M-19), behind the
//! `tpm` feature.
//!
//! The TPM never holds a share: it holds a random 32-byte wrapping key `K`, sealed under a
//! signed PCR policy (`PolicyAuthorize`, M-19) and, with a PIN, the object's `authValue`; the
//! share or the device seed is sealed under `K` with CX-AEAD as every other slot is. Every TPM
//! command that carries `K` runs in a session salted to the TPM's storage key with parameter
//! encryption (T-27). The logic that needs no chip (policy digests, the `tpm` map, slot and
//! protector files, the state machines) lives in the modules below and is tested without one.

mod blob;
mod device;
mod device_key;
mod error;
#[cfg(all(feature = "tpm-device", target_os = "linux"))]
mod esapi;
#[cfg(any(test, feature = "test-support"))]
pub mod fake;
pub(crate) mod object;
mod pin;
mod policy;
mod recovery_proof;
mod slot;
mod store;

pub use blob::{MAX_SIGNED_POLICIES, SignedPolicy, TpmBlob};
pub use device::{SealRequest, TpmDevice, UnsealRequest};
pub use device_key::{
    PROTECTOR_TPM, PROTECTOR_TPM_PIN, TpmProtectorInfo, open_device_key_file_tpm,
    parse_tpm_protector, reseal_device_key_file_tpm, seal_device_key_file_tpm,
};
pub use error::{TpmError, classify_response_code};
#[cfg(all(feature = "tpm-device", target_os = "linux"))]
pub use esapi::EsapiTpm;
pub use pin::Pin;
pub use policy::{
    CC_POLICY_AUTH_VALUE, CC_POLICY_AUTHORIZE, CC_POLICY_PCR, DEFAULT_PCRS, PcrSelection,
    authorized_policy_digest, pcr_policy_digest, signer_name, signing_hash,
};
pub use recovery_proof::RecoveryProof;
pub use slot::{
    SLOT_KIND_TPM, SingleFactorConsent, TpmSlotInfo, TpmSlotParams, open_tpm_slot, parse_tpm_slot,
    reseal_tpm_slot, seal_tpm_slot,
};
pub use store::{
    EnrolParams, enrol_tpm, recovery_text, remove_tpm, reseal_tpm, tpm_credential, tpm_slots,
    unlock_tpm,
};
#[cfg(all(feature = "tpm-device", target_os = "linux"))]
pub use tss_esapi::TctiNameConf;
