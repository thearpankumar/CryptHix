//! A model of a TPM for the tests: it enforces the policy the way the chip does (the policy
//! digest of the object, the PCRs against the signed digest, the signature, the PIN with a
//! dictionary-attack counter), so the logic around it is tested without a chip. Public only with
//! the `test-support` feature, for the tests of the daemon, which must never ship it.

use std::collections::BTreeMap;

use crypthix_crypto::key::SealKey;
use crypthix_crypto::tpm_bridge::{sha256, verify_digest};

use crate::tpm::{
    PcrSelection, SealRequest, TpmDevice, TpmError, UnsealRequest, authorized_policy_digest,
    pcr_policy_digest, signer_name, signing_hash,
};

/// Wrong PINs before the lockout.
pub const MAX_TRIES: u32 = 3;

struct Object {
    key: [u8; 32],
    policy_digest: [u8; 32],
    auth: Option<[u8; 32]>,
}

/// The model.
pub struct FakeTpm {
    /// The PCR values, by index.
    pub pcrs: BTreeMap<u8, [u8; 32]>,
    objects: Vec<Object>,
    failures: u32,
    /// Every `(public, private)` the model handed out, to look for the key in clear.
    pub bus: Vec<Vec<u8>>,
}

impl Default for FakeTpm {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeTpm {
    /// A chip with 24 distinct PCR values and no object.
    #[must_use]
    pub fn new() -> Self {
        let pcrs = (0..24u8).map(|i| (i, [i + 1; 32])).collect();
        Self {
            pcrs,
            objects: Vec::new(),
            failures: 0,
            bus: Vec::new(),
        }
    }

    /// A TPM that was cleared: no object survives, the PCRs are as they were.
    #[must_use]
    pub fn cleared(&self) -> Self {
        let mut fresh = Self::new();
        fresh.pcrs = self.pcrs.clone();
        fresh
    }

    /// The same chip in the same state with its objects, for a second boot's view.
    #[must_use]
    pub fn cleared_keep_objects(&self) -> Self {
        Self {
            pcrs: self.pcrs.clone(),
            objects: self
                .objects
                .iter()
                .map(|o| Object {
                    key: o.key,
                    policy_digest: o.policy_digest,
                    auth: o.auth,
                })
                .collect(),
            failures: 0,
            bus: Vec::new(),
        }
    }

    /// Extends a PCR, as a changed boot would.
    ///
    /// # Panics
    ///
    /// For a PCR above 23.
    pub fn extend(&mut self, pcr: u8) {
        let value = self.pcrs.get_mut(&pcr).expect("pcr");
        *value = sha256(&[&value[..], b"extend"]);
    }
}

impl TpmDevice for FakeTpm {
    fn read_pcrs(&mut self, selection: &PcrSelection) -> Result<Vec<[u8; 32]>, TpmError> {
        Ok(selection
            .as_slice()
            .iter()
            .map(|pcr| self.pcrs[pcr])
            .collect())
    }

    fn seal(&mut self, request: &SealRequest<'_>) -> Result<(Vec<u8>, Vec<u8>), TpmError> {
        let mut key = [0u8; 32];
        request.key.with_bytes_for_tpm(|bytes| key = *bytes);
        let auth = request.pin.map(|pin| pin.with_auth(|auth| *auth));
        self.objects.push(Object {
            key,
            policy_digest: request.policy_digest,
            auth,
        });
        let id = u32::try_from(self.objects.len()).expect("few");
        let public = id.to_be_bytes().to_vec();
        let private = sha256(&[b"wrapped", &public]).to_vec();
        self.bus.push(public.clone());
        self.bus.push(private.clone());
        Ok((public, private))
    }

    fn unseal(&mut self, request: &UnsealRequest<'_>) -> Result<SealKey, TpmError> {
        if self.failures >= MAX_TRIES {
            return Err(TpmError::LockedOut);
        }
        let id = u32::from_be_bytes(request.public.try_into().map_err(|_| TpmError::Device(1))?);
        let object = self
            .objects
            .get(usize::try_from(id).expect("small").wrapping_sub(1))
            .ok_or(TpmError::Device(0x18B))?;
        // PolicyPCR: the chip's own values against the digest of the signed policy.
        let values: Vec<[u8; 32]> = request
            .pcrs
            .as_slice()
            .iter()
            .map(|pcr| self.pcrs[pcr])
            .collect();
        let current = pcr_policy_digest(request.pcrs, &values)?;
        if current != request.signed.pcr_digest {
            return Err(TpmError::PolicyFailed);
        }
        // VerifySignature then PolicyAuthorize: the digest the object was sealed to.
        let hash = signing_hash(&request.signed.pcr_digest, request.policy_ref);
        if !verify_digest(request.signer, &hash, &request.signed.signature) {
            return Err(TpmError::PolicyFailed);
        }
        let name = signer_name(request.signer);
        let wanted = authorized_policy_digest(&name, request.policy_ref, object.auth.is_some());
        if wanted != object.policy_digest {
            return Err(TpmError::PolicyFailed);
        }
        // PolicyAuthValue and the dictionary-attack counter.
        if let Some(auth) = object.auth {
            let Some(pin) = request.pin else {
                return Err(TpmError::PinWrong);
            };
            if pin.with_auth(|given| *given != auth) {
                self.failures += 1;
                return Err(TpmError::PinWrong);
            }
        }
        self.failures = 0;
        Ok(SealKey::from_unsealed(&object.key)?)
    }
}
