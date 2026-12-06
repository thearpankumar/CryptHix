//! The TPM policy digests, worked out without a chip (TCG TPM 2.0 Part 3, `PolicyPCR`,
//! `PolicyAuthorize`, `PolicyAuthValue`, and Part 2 for the `Name` of the signer), so that a
//! policy can be signed, checked and compared with what a TPM computes (M-19, T-29).

use crypthix_crypto::tpm_bridge::sha256;
use crypthix_types::format_error::FormatError;

/// `TPM_CC_PolicyPCR`.
pub const CC_POLICY_PCR: u32 = 0x0000_017F;
/// `TPM_CC_PolicyAuthorize`.
pub const CC_POLICY_AUTHORIZE: u32 = 0x0000_016A;
/// `TPM_CC_PolicyAuthValue`.
pub const CC_POLICY_AUTH_VALUE: u32 = 0x0000_016B;
/// The PCRs a slot is sealed to unless the caller says otherwise: 4 (boot loader and kernel
/// loaded by it) and 7 (Secure Boot state). A kernel or firmware update changes them, and a new
/// signature, not a new seal, follows (T-29, M-19).
pub const DEFAULT_PCRS: [u8; 2] = [4, 7];

/// `TPM_ALG_SHA256`, the one hash of the policies.
const SHA256_ALG: u16 = 0x000B;

/// A set of PCR numbers of the SHA-256 bank: 1 to 8 numbers in `0..=23`, strictly ascending, so
/// that one selection has one encoding and one digest.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PcrSelection(Vec<u8>);

impl PcrSelection {
    /// The most PCRs one policy names.
    pub const MAX: usize = 8;

    /// Checks `pcrs`.
    ///
    /// # Errors
    ///
    /// `Schema` for none, more than [`Self::MAX`], a number above 23 or a list that is not
    /// strictly ascending.
    pub fn new(pcrs: &[u8]) -> Result<Self, FormatError> {
        let ascending = pcrs.windows(2).all(|pair| pair[0] < pair[1]);
        if pcrs.is_empty() || pcrs.len() > Self::MAX || !ascending || pcrs.iter().any(|p| *p > 23) {
            return Err(FormatError::Schema);
        }
        Ok(Self(pcrs.to_vec()))
    }

    /// The numbers.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// `TPML_PCR_SELECTION` with one `TPMS_PCR_SELECTION` of the SHA-256 bank and a 3-byte map.
    #[must_use]
    pub fn marshal(&self) -> Vec<u8> {
        let mut map = [0u8; 3];
        for pcr in &self.0 {
            map[usize::from(*pcr / 8)] |= 1 << (pcr % 8);
        }
        let mut out = 1u32.to_be_bytes().to_vec();
        out.extend_from_slice(&SHA256_ALG.to_be_bytes());
        out.push(3);
        out.extend_from_slice(&map);
        out
    }
}

/// The `PolicyPCR` digest of `values`, the SHA-256 PCR values in the order of `selection`:
/// `H(0^32 ‖ CC_PolicyPCR ‖ TPML_PCR_SELECTION ‖ H(values))`.
///
/// # Errors
///
/// `Schema` if the number of values differs from the number of PCRs selected.
pub fn pcr_policy_digest(
    selection: &PcrSelection,
    values: &[[u8; 32]],
) -> Result<[u8; 32], FormatError> {
    if values.len() != selection.as_slice().len() {
        return Err(FormatError::Schema);
    }
    let joined: Vec<u8> = values.concat();
    let digest = sha256(&[&joined]);
    Ok(sha256(&[
        &[0u8; 32],
        &CC_POLICY_PCR.to_be_bytes(),
        &selection.marshal(),
        &digest,
    ]))
}

/// The `Name` of the signer's public key as the TPM loads it: `0x000B ‖ H(TPMT_PUBLIC)` of an
/// ECC P-256 verification key with ECDSA and SHA-256 and the `sign` attribute only.
#[must_use]
pub fn signer_name(point: &[u8; 64]) -> [u8; 34] {
    let mut public = Vec::with_capacity(88);
    public.extend_from_slice(&0x0023u16.to_be_bytes()); // TPM_ALG_ECC
    public.extend_from_slice(&SHA256_ALG.to_be_bytes()); // nameAlg
    public.extend_from_slice(&0x0004_0000u32.to_be_bytes()); // sign
    public.extend_from_slice(&0u16.to_be_bytes()); // authPolicy, empty
    public.extend_from_slice(&0x0010u16.to_be_bytes()); // symmetric: TPM_ALG_NULL
    public.extend_from_slice(&0x0018u16.to_be_bytes()); // scheme: TPM_ALG_ECDSA
    public.extend_from_slice(&SHA256_ALG.to_be_bytes()); // scheme hash
    public.extend_from_slice(&0x0003u16.to_be_bytes()); // TPM_ECC_NIST_P256
    public.extend_from_slice(&0x0010u16.to_be_bytes()); // kdf: TPM_ALG_NULL
    public.extend_from_slice(&32u16.to_be_bytes());
    public.extend_from_slice(&point[..32]);
    public.extend_from_slice(&32u16.to_be_bytes());
    public.extend_from_slice(&point[32..]);
    let mut name = [0u8; 34];
    name[..2].copy_from_slice(&SHA256_ALG.to_be_bytes());
    name[2..].copy_from_slice(&sha256(&[&public]));
    name
}

/// The policy digest of the sealed object: `PolicyAuthorize` for the signer `name` and
/// `policy_ref` (`H(H(0^32 ‖ CC_PolicyAuthorize ‖ name) ‖ policy_ref)`), then, for a PIN,
/// `PolicyAuthValue` after it (`H(d ‖ CC_PolicyAuthValue)`), since `PolicyAuthorize` replaces
/// the digest before it and a PIN checked before it would not be in the digest.
#[must_use]
pub fn authorized_policy_digest(name: &[u8; 34], policy_ref: &[u8; 16], pin: bool) -> [u8; 32] {
    let first = sha256(&[&[0u8; 32], &CC_POLICY_AUTHORIZE.to_be_bytes(), name]);
    let authorized = sha256(&[&first, policy_ref]);
    if pin {
        sha256(&[&authorized, &CC_POLICY_AUTH_VALUE.to_be_bytes()])
    } else {
        authorized
    }
}

/// What the signer signs: `H(approved ‖ policy_ref)`, the `aHash` of `TPM2_PolicyAuthorize`
/// (TPM 2.0 Part 3), so a signature for one slot's reference is no good for another's.
#[must_use]
pub fn signing_hash(approved: &[u8; 32], policy_ref: &[u8; 16]) -> [u8; 32] {
    sha256(&[approved, policy_ref])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn point(seed: u8) -> [u8; 64] {
        [seed; 64]
    }

    #[test]
    fn a_selection_is_one_to_eight_ascending_pcrs_below_24() {
        assert!(PcrSelection::new(&[4, 7]).is_ok());
        assert!(
            PcrSelection::new(&[0, 1, 2, 3, 4, 5, 6, 7]).is_ok(),
            "8 is the limit"
        );
        assert!(
            PcrSelection::new(&[0, 1, 2, 3, 4, 5, 6, 7, 8]).is_err(),
            "9 is over it"
        );
        assert!(
            PcrSelection::new(&[]).is_err(),
            "no PCR is no policy (T-29)"
        );
        assert!(PcrSelection::new(&[23]).is_ok());
        assert!(PcrSelection::new(&[24]).is_err());
        assert!(PcrSelection::new(&[7, 4]).is_err(), "descending");
        assert!(PcrSelection::new(&[4, 4]).is_err(), "duplicate");
    }

    #[test]
    fn the_selection_marshals_as_a_one_bank_bitmap() {
        let selection = PcrSelection::new(&[4, 7, 16]).expect("selection");
        assert_eq!(
            selection.marshal(),
            [0, 0, 0, 1, 0x00, 0x0b, 3, 0b1001_0000, 0, 0b0000_0001]
        );
    }

    #[test]
    fn the_pcr_digest_follows_every_value_the_selection_and_their_order() {
        let selection = PcrSelection::new(&[4, 7]).expect("selection");
        let base = pcr_policy_digest(&selection, &[[1; 32], [2; 32]]).expect("digest");
        assert_ne!(base, [0; 32]);
        assert_eq!(
            base,
            pcr_policy_digest(&selection, &[[1; 32], [2; 32]]).expect("digest")
        );
        assert_ne!(
            base,
            pcr_policy_digest(&selection, &[[1; 32], [3; 32]]).expect("digest")
        );
        assert_ne!(
            base,
            pcr_policy_digest(&selection, &[[2; 32], [1; 32]]).expect("digest")
        );
        let other = PcrSelection::new(&[4, 8]).expect("selection");
        assert_ne!(
            base,
            pcr_policy_digest(&other, &[[1; 32], [2; 32]]).expect("digest")
        );
        assert!(
            pcr_policy_digest(&selection, &[[1; 32]]).is_err(),
            "one value short"
        );
    }

    #[test]
    fn the_object_policy_binds_signer_reference_and_pin() {
        let name = signer_name(&point(1));
        let base = authorized_policy_digest(&name, &[5; 16], false);
        assert_ne!(
            base,
            authorized_policy_digest(&signer_name(&point(2)), &[5; 16], false)
        );
        assert_ne!(base, authorized_policy_digest(&name, &[6; 16], false));
        assert_ne!(
            base,
            authorized_policy_digest(&name, &[5; 16], true),
            "a PIN is in the digest"
        );
        assert_eq!(&name[..2], &[0x00, 0x0b]);
    }

    #[test]
    fn the_signed_hash_binds_the_policy_and_the_reference() {
        let one = signing_hash(&[1; 32], &[5; 16]);
        assert_ne!(one, signing_hash(&[2; 32], &[5; 16]));
        assert_ne!(one, signing_hash(&[1; 32], &[6; 16]));
    }
}
