//! What a slot and a device protector share: one TPM object holding a wrapping key `K` under the
//! signed PCR policy (`PolicyAuthorize`, M-19), made, opened and re-signed.

use crypthix_crypto::key::{KdfKey, SealKey};
use crypthix_crypto::random;
use crypthix_crypto::tpm_bridge::{PolicySigner, PolicySignerError, verify_digest};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::VaultId;

use crate::KeysError;
use crate::tpm::{
    MAX_SIGNED_POLICIES, PcrSelection, Pin, SealRequest, SignedPolicy, TpmBlob, TpmDevice,
    TpmError, UnsealRequest, authorized_policy_digest, pcr_policy_digest, signer_name,
    signing_hash,
};

pub(crate) fn signer_error(error: PolicySignerError) -> TpmError {
    match error {
        PolicySignerError::Memory(memory) => memory.into(),
        _ => FormatError::Schema.into(),
    }
}

/// A fresh 16-byte ID whose derived signer is a valid scalar (all but one in 2^32).
pub(crate) fn fresh_id(root_key: &KdfKey, vault_id: &VaultId) -> Result<[u8; 16], TpmError> {
    for _ in 0..4 {
        let id = random::bytes::<16>().map_err(KeysError::from)?;
        match PolicySigner::derive(root_key, vault_id, &id) {
            Ok(_) => return Ok(id),
            Err(PolicySignerError::OutOfRange) => {}
            Err(other) => return Err(signer_error(other)),
        }
    }
    Err(FormatError::Schema.into())
}

fn sign_boot_state(
    signer: &PolicySigner,
    pcrs: &PcrSelection,
    values: &[[u8; 32]],
    policy_ref: &[u8; 16],
) -> Result<SignedPolicy, TpmError> {
    let pcr_digest = pcr_policy_digest(pcrs, values)?;
    let hash = signing_hash(&pcr_digest, policy_ref);
    let signature = signer.sign_digest(&hash).map_err(signer_error)?;
    let point = signer.public_point().map_err(signer_error)?;
    if !verify_digest(&point, &hash, &signature) {
        return Err(FormatError::Signature.into());
    }
    Ok(SignedPolicy {
        pcr_digest,
        signature,
    })
}

/// Seals a new `K` under the policy of `id` signed for the boot state the TPM is in.
pub(crate) fn enrol_object(
    tpm: &mut impl TpmDevice,
    root_key: &KdfKey,
    vault_id: &VaultId,
    id: &[u8; 16],
    pcrs: &PcrSelection,
    pin: Option<&Pin>,
) -> Result<(SealKey, TpmBlob), TpmError> {
    let signer = PolicySigner::derive(root_key, vault_id, id).map_err(signer_error)?;
    let point = signer.public_point().map_err(signer_error)?;
    let policy_digest = authorized_policy_digest(&signer_name(&point), id, pin.is_some());
    let key = SealKey::random()?;
    let (public, private) = tpm.seal(&SealRequest {
        key: &key,
        policy_digest,
        pin,
    })?;
    let values = tpm.read_pcrs(pcrs)?;
    let policies = vec![sign_boot_state(&signer, pcrs, &values, id)?];
    let blob = TpmBlob {
        public,
        private,
        signer: point,
        policy_ref: *id,
        pcrs: pcrs.clone(),
        pin: pin.is_some(),
        signed: policies,
    };
    Ok((key, blob))
}

/// Unseals `K`: a signed policy for this boot state must be in the map (else
/// [`TpmError::NoSignedPolicy`] with no call that counts as a try), and the PIN must fit.
pub(crate) fn unseal_object(
    tpm: &mut impl TpmDevice,
    blob: &TpmBlob,
    pin: Option<&Pin>,
) -> Result<SealKey, TpmError> {
    if blob.pin != pin.is_some() {
        return Err(TpmError::PinMismatch);
    }
    let values = tpm.read_pcrs(&blob.pcrs)?;
    let digest = pcr_policy_digest(&blob.pcrs, &values)?;
    let signed = blob
        .signed
        .iter()
        .find(|policy| policy.pcr_digest == digest)
        .ok_or(TpmError::NoSignedPolicy)?;
    tpm.unseal(&UnsealRequest {
        public: &blob.public,
        private: &blob.private,
        pcrs: &blob.pcrs,
        signer: &blob.signer,
        policy_ref: &blob.policy_ref,
        signed,
        pin,
    })
}

/// Replaces the signed policies of `blob` by the one for the boot state the TPM is in and those
/// for `next` (the PCR values an update is about to give): the signature of every earlier boot
/// state is dropped (T-29). Only the signer the object was sealed to may sign.
pub(crate) fn resign_object(
    tpm: &mut impl TpmDevice,
    blob: &mut TpmBlob,
    root_key: &KdfKey,
    vault_id: &VaultId,
    next: &[Vec<[u8; 32]>],
) -> Result<(), TpmError> {
    let signer =
        PolicySigner::derive(root_key, vault_id, &blob.policy_ref).map_err(signer_error)?;
    if signer.public_point().map_err(signer_error)? != blob.signer {
        return Err(FormatError::Binding.into());
    }
    let now = tpm.read_pcrs(&blob.pcrs)?;
    let current = pcr_policy_digest(&blob.pcrs, &now)?;
    let mut policies: Vec<SignedPolicy> = blob
        .signed
        .iter()
        .filter(|policy| policy.pcr_digest == current)
        .cloned()
        .collect();
    for values in next {
        let policy = sign_boot_state(&signer, &blob.pcrs, values, &blob.policy_ref)?;
        if !policies
            .iter()
            .any(|known| known.pcr_digest == policy.pcr_digest)
        {
            policies.push(policy);
        }
    }
    policies.truncate(MAX_SIGNED_POLICIES);
    blob.signed = policies;
    Ok(())
}
