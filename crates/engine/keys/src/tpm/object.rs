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
        _ => TpmError::SignerInvalid,
    }
}

/// How many IDs are tried before a slot gives up on finding a valid signer.
const ID_TRIES: usize = 4;

/// A fresh 16-byte ID whose derived signer is a valid scalar (all but one in 2^32).
pub(crate) fn fresh_id(root_key: &KdfKey, vault_id: &VaultId) -> Result<[u8; 16], TpmError> {
    fresh_id_with(
        || Ok(random::bytes::<16>().map_err(KeysError::from)?),
        |id| PolicySigner::derive(root_key, vault_id, id).map(|_| ()),
    )
}

/// [`fresh_id`] with the draw and the check as parameters, so a test can force the one value in
/// 2^32 that the check refuses.
fn fresh_id_with(
    mut draw: impl FnMut() -> Result<[u8; 16], TpmError>,
    mut check: impl FnMut(&[u8; 16]) -> Result<(), PolicySignerError>,
) -> Result<[u8; 16], TpmError> {
    for _ in 0..ID_TRIES {
        let id = draw()?;
        match check(&id) {
            Ok(()) => return Ok(id),
            Err(PolicySignerError::OutOfRange) => {}
            Err(other) => return Err(signer_error(other)),
        }
    }
    Err(TpmError::SignerInvalid)
}

fn sign_boot_state(
    signer: &PolicySigner,
    pcrs: &PcrSelection,
    values: &[[u8; 32]],
    policy_ref: &[u8; 16],
) -> Result<SignedPolicy, TpmError> {
    let point = signer.public_point().map_err(signer_error)?;
    sign_policy(pcrs, values, policy_ref, &point, |hash| {
        signer.sign_digest(hash)
    })
}

/// Signs the policy of `values` with `sign` and checks the signature under `point`, as the TPM's
/// `VerifySignature` will, so a signature the chip would refuse is never written.
fn sign_policy(
    pcrs: &PcrSelection,
    values: &[[u8; 32]],
    policy_ref: &[u8; 16],
    point: &[u8; 64],
    sign: impl FnOnce(&[u8; 32]) -> Result<[u8; 64], PolicySignerError>,
) -> Result<SignedPolicy, TpmError> {
    let pcr_digest = pcr_policy_digest(pcrs, values)?;
    let hash = signing_hash(&pcr_digest, policy_ref);
    let signature = sign(&hash).map_err(signer_error)?;
    if !verify_digest(point, &hash, &signature) {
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
/// for `next` (the PCR values an update is about to give): every earlier boot state is left out of
/// the new map (T-29). This is not a revocation: the object and its policy never change, so an
/// older copy of the file still carries a signature the TPM accepts whenever that boot state
/// comes back (R-135). Only the signer the object was sealed to may sign.
///
/// # Errors
///
/// `Limit` if the states to keep, the current one and those in `next` that are new, are more
/// than [`MAX_SIGNED_POLICIES`]: none is dropped silently.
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
    if policies.len() > MAX_SIGNED_POLICIES {
        return Err(FormatError::Limit.into());
    }
    blob.signed = policies;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tpm::policy::DEFAULT_PCRS;

    #[test]
    fn a_signature_that_does_not_verify_under_the_point_is_never_returned() {
        let root = KdfKey::random().expect("key");
        let vault = VaultId::try_from_bytes([7; 16]).expect("id");
        let id = [9u8; 16];
        let signer = PolicySigner::derive(&root, &vault, &id).expect("signer");
        let point = signer.public_point().expect("point");
        let pcrs = PcrSelection::new(&DEFAULT_PCRS).expect("pcrs");
        let values = [[1u8; 32], [2u8; 32]];
        let good = sign_policy(&pcrs, &values, &id, &point, |hash| signer.sign_digest(hash));
        assert!(good.is_ok());
        let flipped = sign_policy(&pcrs, &values, &id, &point, |hash| {
            let mut signature = signer.sign_digest(hash)?;
            signature[40] ^= 1;
            Ok(signature)
        });
        assert_eq!(flipped, Err(FormatError::Signature.into()));
        let other = PolicySigner::derive(&root, &vault, &[8; 16]).expect("signer");
        let wrong_key = sign_policy(&pcrs, &values, &id, &point, |hash| other.sign_digest(hash));
        assert_eq!(wrong_key, Err(FormatError::Signature.into()));
        let failed = sign_policy(&pcrs, &values, &id, &point, |_| {
            Err(PolicySignerError::OutOfRange)
        });
        assert_eq!(failed, Err(TpmError::SignerInvalid));
    }

    /// The chip is the check, not the caller's choice of a signed policy: asked directly for a
    /// policy that was signed for another boot state, or signed by another signer, it refuses.
    #[test]
    fn the_chip_refuses_a_signed_policy_of_another_boot_state_or_another_signer() {
        use crate::tpm::fake::FakeTpm;
        let root = KdfKey::random().expect("key");
        let vault = VaultId::try_from_bytes([7; 16]).expect("id");
        let id = [9u8; 16];
        let pcrs = PcrSelection::new(&DEFAULT_PCRS).expect("pcrs");
        let mut tpm = FakeTpm::new();
        let (_key, blob) = enrol_object(&mut tpm, &root, &vault, &id, &pcrs, None).expect("enrols");
        let ask = |tpm: &mut FakeTpm, blob: &TpmBlob, signed: &SignedPolicy| {
            tpm.unseal(&UnsealRequest {
                public: &blob.public,
                private: &blob.private,
                pcrs: &blob.pcrs,
                signer: &blob.signer,
                policy_ref: &blob.policy_ref,
                signed,
                pin: None,
            })
        };
        assert!(ask(&mut tpm, &blob, &blob.signed[0]).is_ok(), "this boot");
        // The same signed policy after a boot that changed PCR 7: PolicyPCR does not match.
        tpm.extend(7);
        assert_eq!(
            ask(&mut tpm, &blob, &blob.signed[0]).err(),
            Some(TpmError::PolicyFailed)
        );
        // The policy of this boot signed by another signer: VerifySignature refuses it.
        let values = tpm.read_pcrs(&pcrs).expect("reads");
        let other = PolicySigner::derive(&root, &vault, &[8; 16]).expect("signer");
        let forged = sign_policy(
            &pcrs,
            &values,
            &id,
            &other.public_point().expect("point"),
            |hash| other.sign_digest(hash),
        )
        .expect("signed");
        assert_eq!(
            ask(&mut tpm, &blob, &forged).err(),
            Some(TpmError::PolicyFailed)
        );
    }

    #[test]
    fn an_id_whose_signer_is_not_a_scalar_is_drawn_again_up_to_four_times() {
        let mut draws = 0usize;
        let found = fresh_id_with(
            || {
                draws += 1;
                Ok([u8::try_from(draws).expect("small"); 16])
            },
            |id| {
                if id[0] < 4 {
                    Err(PolicySignerError::OutOfRange)
                } else {
                    Ok(())
                }
            },
        );
        assert_eq!(found, Ok([4; 16]), "the fourth draw is the last one tried");
        assert_eq!(draws, 4);
        let mut draws = 0usize;
        let none = fresh_id_with(
            || {
                draws += 1;
                Ok([1; 16])
            },
            |_| Err(PolicySignerError::OutOfRange),
        );
        assert_eq!(none, Err(TpmError::SignerInvalid));
        assert_eq!(draws, ID_TRIES);
        assert_eq!(
            signer_error(PolicySignerError::OutOfRange),
            TpmError::SignerInvalid
        );
        let memory = fresh_id_with(
            || Ok([1; 16]),
            |_| {
                Err(PolicySignerError::Memory(
                    crypthix_crypto::secure_mem::MemError::PoolExhausted,
                ))
            },
        );
        assert!(
            matches!(memory, Err(TpmError::Keys(_))),
            "memory is not retried"
        );
    }
}
