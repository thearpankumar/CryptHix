//! What TPM sealing needs from the crypto crate (O3, M-19): SHA-256 for policy digests, the
//! P-256 signer of a `PolicyAuthorize` policy, and the bytes of a [`SealKey`] handed to a TPM.

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::kdf::{self, KdfContext};
use crate::key::sealed::{self, material};
use crate::key::{KdfKey, KeyError, SealKey};
use crate::label::SealKeyLabel;
use crate::secure_mem::{self, KeySlot, MemError};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{SlotId, VaultId};

/// SHA-256 of the concatenation of `parts`, the hash of the TPM policy digests (TCG TPM 2.0
/// Part 3, `PolicyUpdate`).
#[must_use]
pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// The P-256 key that signs the PCR policies a TPM slot accepts (`PolicyAuthorize`, M-19).
///
/// A TPM verifies ECDSA, not Ed25519. The scalar lives in protected memory, is derived from the
/// root key, so a vault that is unlocked can sign a new policy and nothing else can, and is wiped
/// on drop.
pub struct PolicySigner(KeySlot);

impl PolicySigner {
    /// Derives the signer of `slot_id` from the root key: `K_tpmsign` (FS-38) is its scalar.
    ///
    /// # Errors
    ///
    /// [`PolicySignerError::OutOfRange`] for the one derived value in 2^32 that is not a valid
    /// scalar, in which case the caller makes the slot again with a new `slot_id`.
    /// [`PolicySignerError::Memory`] if no protected memory is free.
    pub fn derive(
        root_key: &KdfKey,
        vault_id: &VaultId,
        slot_id: &SlotId,
    ) -> Result<Self, PolicySignerError> {
        let context = KdfContext::new()
            .field(vault_id.as_bytes())
            .field(slot_id.as_bytes());
        let seed = kdf::kdf(root_key, None, SealKeyLabel::TpmSigner, &context)
            .map_err(PolicySignerError::Memory)?;
        let mut slot = secure_mem::take_key_slot().map_err(PolicySignerError::Memory)?;
        slot.bytes_mut().copy_from_slice(material(&seed));
        // The scalar must be in 1..n; the same check builds the key on every use.
        p256::ecdsa::SigningKey::from_slice(slot.bytes())
            .map_err(|_| PolicySignerError::OutOfRange)?;
        Ok(Self(slot))
    }

    fn with_key<R>(
        &self,
        f: impl FnOnce(&p256::ecdsa::SigningKey) -> R,
    ) -> Result<R, PolicySignerError> {
        let key = p256::ecdsa::SigningKey::from_slice(self.0.bytes())
            .map_err(|_| PolicySignerError::OutOfRange)?;
        Ok(f(&key))
    }

    /// The public point `x ‖ y`, 64 bytes.
    ///
    /// # Errors
    ///
    /// [`PolicySignerError::OutOfRange`], which cannot happen for a derived signer.
    pub fn public_point(&self) -> Result<[u8; 64], PolicySignerError> {
        self.with_key(|key| {
            let point = key.verifying_key().to_sec1_point(false);
            let mut out = [0u8; 64];
            out.copy_from_slice(&point.as_bytes()[1..65]);
            out
        })
    }

    /// An ECDSA signature `r ‖ s` over a 32-byte digest (RFC 6979, deterministic).
    ///
    /// # Errors
    ///
    /// [`PolicySignerError::OutOfRange`] if the signing fails.
    pub fn sign_digest(&self, digest: &[u8; 32]) -> Result<[u8; 64], PolicySignerError> {
        use p256::ecdsa::signature::hazmat::PrehashSigner;
        self.with_key(|key| {
            let signature: Result<p256::ecdsa::Signature, _> = key.sign_prehash(digest);
            signature.map(|signature| {
                let mut out = [0u8; 64];
                out.copy_from_slice(&signature.to_bytes());
                out
            })
        })?
        .map_err(|_| PolicySignerError::OutOfRange)
    }
}

impl std::fmt::Debug for PolicySigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PolicySigner(..)")
    }
}

/// Why a [`PolicySigner`] could not be made or used.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PolicySignerError {
    /// The derived value is not a valid P-256 scalar.
    OutOfRange,
    /// No protected memory was free.
    Memory(MemError),
}

impl SealKey {
    /// Lends the 32 key bytes to `f`, so a TPM can seal them. The only way out of a key's slot.
    pub fn with_bytes_for_tpm<R>(&self, f: impl FnOnce(&[u8; 32]) -> R) -> R {
        f(material(self))
    }

    /// A key from the 32 bytes a TPM unsealed. The caller wipes `bytes`.
    ///
    /// # Errors
    ///
    /// `Format(Truncated)` if `bytes` is not 32 long, `Format(ZeroValue)` for all zeros,
    /// `Memory` if no protected memory is free.
    pub fn from_unsealed(bytes: &[u8]) -> Result<Self, KeyError> {
        let bytes: &[u8; 32] = bytes.try_into().map_err(|_| FormatError::Truncated)?;
        if bool::from(bytes.ct_eq(&[0u8; 32])) {
            return Err(FormatError::ZeroValue.into());
        }
        sealed::new_with(|slot| {
            slot.copy_from_slice(bytes);
            Ok::<(), KeyError>(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::hazmat::PrehashVerifier;

    fn ids() -> (VaultId, SlotId) {
        (
            VaultId::try_from_bytes([7; 16]).expect("id"),
            SlotId::try_from_bytes([9; 16]).expect("id"),
        )
    }

    #[test]
    fn sha256_matches_the_fips_180_examples() {
        let abc = sha256(&[b"a", b"bc"]);
        assert_eq!(
            abc,
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad
            ]
        );
        assert_ne!(sha256(&[b"ab"]), sha256(&[b"a", b"b", b"c"]));
    }

    #[test]
    fn the_signer_is_derived_stable_and_its_signature_verifies_under_its_point() {
        let (vault, slot) = ids();
        let root = KdfKey::random().expect("key");
        let one = PolicySigner::derive(&root, &vault, &slot).expect("signer");
        let two = PolicySigner::derive(&root, &vault, &slot).expect("signer");
        assert_eq!(
            one.public_point().expect("point"),
            two.public_point().expect("point"),
            "derived, so stable"
        );
        assert_ne!(one.public_point().expect("point"), [0; 64]);
        let other_slot = SlotId::try_from_bytes([8; 16]).expect("id");
        let third = PolicySigner::derive(&root, &vault, &other_slot).expect("signer");
        assert_ne!(
            one.public_point().expect("point"),
            third.public_point().expect("point"),
            "bound to the slot"
        );
        let other_root = KdfKey::random().expect("key");
        let fourth = PolicySigner::derive(&other_root, &vault, &slot).expect("signer");
        assert_ne!(
            one.public_point().expect("point"),
            fourth.public_point().expect("point"),
            "bound to the root"
        );
        let digest = sha256(&[b"policy"]);
        let sig = one.sign_digest(&digest).expect("signs");
        let mut sec1 = vec![4u8];
        sec1.extend_from_slice(&one.public_point().expect("point"));
        let verifying = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).expect("point");
        let signature = p256::ecdsa::Signature::from_slice(&sig).expect("r and s");
        verifying
            .verify_prehash(&digest, &signature)
            .expect("verifies");
        let other = sha256(&[b"other policy"]);
        assert!(verifying.verify_prehash(&other, &signature).is_err());
    }

    #[test]
    fn key_bytes_go_to_a_tpm_and_come_back_as_the_same_key() {
        let key = SealKey::random().expect("key");
        let mut lent = [0u8; 32];
        key.with_bytes_for_tpm(|bytes| lent = *bytes);
        assert_ne!(lent, [0; 32]);
        let back = SealKey::from_unsealed(&lent).expect("key");
        assert!(key.ct_eq(&back));
        assert!(
            SealKey::from_unsealed(&[0; 32]).is_err(),
            "zero key refused"
        );
        assert!(SealKey::from_unsealed(&[1; 31]).is_err(), "short refused");
        assert!(SealKey::from_unsealed(&[1; 33]).is_err(), "long refused");
    }
}
