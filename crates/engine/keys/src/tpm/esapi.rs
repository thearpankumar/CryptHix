//! A real TPM 2.0 (or swtpm) behind [`TpmDevice`], over `tss-esapi` (M-19).
//!
//! Every command that carries the key or the PIN runs in a salted session with parameter
//! encryption: the salt is wrapped to the storage primary the TPM derives from its owner seed, so
//! the key (`Unseal`'s answer) and the PIN (`Create`'s `userAuth`) never cross the bus in clear
//! (T-27). A device on the bus that swaps the salt key is the interposer of R-4, which a TPM
//! cannot stop. No nonce is passed in: the library draws it from the OS.

use std::error::Error as _;

use crypthix_crypto::key::SealKey;
use tss_esapi::attributes::{ObjectAttributesBuilder, SessionAttributesBuilder};
use tss_esapi::constants::SessionType;
use tss_esapi::handles::{KeyHandle, ObjectHandle, SessionHandle};
use tss_esapi::interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm};
use tss_esapi::interface_types::ecc::EccCurve;
use tss_esapi::interface_types::resource_handles::Hierarchy;
use tss_esapi::interface_types::session_handles::{AuthSession, PolicySession};
use tss_esapi::structures::EccParameter;
#[cfg(test)]
use tss_esapi::structures::VerifiedTicket;
use tss_esapi::structures::{
    Auth, Digest, EccPoint, EccScheme, EccSignature, HashScheme, KeyedHashScheme, Name, Nonce,
    PcrSelectionList, PcrSelectionListBuilder, PcrSlot, Private, Public, PublicBuilder,
    PublicEccParametersBuilder, PublicKeyedHashParameters, SensitiveData, Signature,
    SymmetricDefinition, SymmetricDefinitionObject,
};
use tss_esapi::traits::{Marshall, UnMarshall};
#[cfg(test)]
use tss_esapi::tss2_esys::{TPM2B_DIGEST, TPMT_TK_VERIFIED};
use tss_esapi::{Context, Error as EsapiError, TctiNameConf};

use crate::tpm::error::classify_response_code;
use crate::tpm::{
    PcrSelection, SealRequest, TpmDevice, TpmError, UnsealRequest, signer_name, signing_hash,
};

/// A TPM reached through a TCTI the caller names: the daemon's resource manager or device, swtpm
/// in tests. There is no default: nothing here opens `/dev/tpm*` by itself.
pub struct EsapiTpm {
    context: Context,
    /// Tests turn parameter encryption off to show that the wire check can see a key in clear.
    #[cfg(test)]
    pub(crate) wire_protection: bool,
}

/// The name the chip computed for the loaded signer must be the one the policy was sealed to.
fn same_name(chip: &[u8], offline: &[u8]) -> Result<(), TpmError> {
    if chip == offline {
        Ok(())
    } else {
        Err(TpmError::PolicyFailed)
    }
}

fn device(error: EsapiError) -> TpmError {
    match error {
        EsapiError::Tss2Error(code) => {
            // The raw code is the only thing the library keeps in the text of its source.
            let raw = code
                .source()
                .map(ToString::to_string)
                .and_then(|text| {
                    let hex = text.rsplit("0x").next()?.to_owned();
                    u32::from_str_radix(hex.trim(), 16).ok()
                })
                .unwrap_or(u32::MAX);
            classify_response_code(raw)
        }
        EsapiError::WrapperError(_) => TpmError::Device(u32::MAX),
    }
}

/// The PCR policy digest, the authorized digest and the signer's Name a trial session gives.
#[cfg(test)]
pub(crate) type TrialDigests = ([u8; 32], [u8; 32], [u8; 34]);

const AES128: SymmetricDefinition = SymmetricDefinition::AES_128_CFB;

impl EsapiTpm {
    /// Opens the TPM the TCTI names.
    ///
    /// # Errors
    ///
    /// [`TpmError::Unavailable`] if it cannot be reached.
    pub fn open(tcti: TctiNameConf) -> Result<Self, TpmError> {
        let context = Context::new(tcti).map_err(|_| TpmError::Unavailable)?;
        Ok(Self {
            context,
            #[cfg(test)]
            wire_protection: true,
        })
    }

    /// The storage primary of the owner hierarchy: the same key on every call, from the seed.
    fn primary(&mut self) -> Result<KeyHandle, TpmError> {
        let attributes = ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            .with_sensitive_data_origin(true)
            .with_user_with_auth(true)
            .with_restricted(true)
            .with_decrypt(true)
            .build()
            .map_err(device)?;
        let public = PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::Ecc)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(attributes)
            .with_ecc_parameters(
                PublicEccParametersBuilder::new_restricted_decryption_key(
                    SymmetricDefinitionObject::AES_128_CFB,
                    EccCurve::NistP256,
                )
                .build()
                .map_err(device)?,
            )
            .with_ecc_unique_identifier(EccPoint::default())
            .build()
            .map_err(device)?;
        let result = self
            .context
            .execute_with_nullauth_session(|context| {
                context.create_primary(Hierarchy::Owner, public, None, None, None, None)
            })
            .map_err(device)?;
        Ok(result.key_handle)
    }

    /// A session salted to `primary`, with parameter encryption on the side `attributes` names.
    fn session(
        &mut self,
        primary: KeyHandle,
        kind: SessionType,
        decrypt: bool,
        encrypt: bool,
    ) -> Result<AuthSession, TpmError> {
        let session = self
            .context
            .start_auth_session(
                Some(primary),
                None,
                None,
                kind,
                AES128,
                HashingAlgorithm::Sha256,
            )
            .map_err(device)?
            .ok_or(TpmError::Device(u32::MAX))?;
        #[cfg(test)]
        let (decrypt, encrypt) = (
            decrypt && self.wire_protection,
            encrypt && self.wire_protection,
        );
        let (attributes, mask) = SessionAttributesBuilder::new()
            .with_decrypt(decrypt)
            .with_encrypt(encrypt)
            .with_continue_session(true)
            .build();
        self.context
            .tr_sess_set_attributes(session, attributes, mask)
            .map_err(device)?;
        Ok(session)
    }

    fn flush(&mut self, handle: impl Into<ObjectHandle>) {
        // A flush that fails leaves a transient object the TPM drops at its next reset.
        let _ = self.context.flush_context(handle.into());
    }

    fn signer_public(point: &[u8; 64]) -> Result<Public, TpmError> {
        let attributes = ObjectAttributesBuilder::new()
            .with_sign_encrypt(true)
            .build()
            .map_err(device)?;
        let x = EccParameter::try_from(point[..32].to_vec()).map_err(device)?;
        let y = EccParameter::try_from(point[32..].to_vec()).map_err(device)?;
        PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::Ecc)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(attributes)
            .with_ecc_parameters(
                PublicEccParametersBuilder::new_unrestricted_signing_key(
                    EccScheme::EcDsa(HashScheme::new(HashingAlgorithm::Sha256)),
                    EccCurve::NistP256,
                )
                .build()
                .map_err(device)?,
            )
            .with_ecc_unique_identifier(EccPoint::new(x, y))
            .build()
            .map_err(device)
    }

    fn selection_list(selection: &PcrSelection) -> Result<PcrSelectionList, TpmError> {
        let slots: Vec<PcrSlot> = selection
            .as_slice()
            .iter()
            .map(|pcr| PcrSlot::try_from(1u32 << pcr).map_err(device))
            .collect::<Result<_, _>>()?;
        PcrSelectionListBuilder::new()
            .with_selection(HashingAlgorithm::Sha256, &slots)
            .build()
            .map_err(device)
    }

    #[cfg(test)]
    /// The digest the policy session holds after the whole policy, for a trial session: lets a
    /// test compare the offline digests of `crate::tpm::policy` with the chip's.
    ///
    /// # Errors
    ///
    /// [`TpmError`].
    pub(crate) fn trial_policy_digests(
        &mut self,
        pcrs: &PcrSelection,
        signer: &[u8; 64],
        policy_ref: &[u8; 16],
    ) -> Result<TrialDigests, TpmError> {
        let list = Self::selection_list(pcrs)?;
        let session = self
            .context
            .start_auth_session(
                None,
                None,
                None,
                SessionType::Trial,
                AES128,
                HashingAlgorithm::Sha256,
            )
            .map_err(device)?
            .ok_or(TpmError::Device(u32::MAX))?;
        let policy = PolicySession::try_from(session).map_err(device)?;
        self.context
            .policy_pcr(policy, Digest::default(), list)
            .map_err(device)?;
        let pcr_digest = self.context.policy_get_digest(policy).map_err(device)?;
        let public = Self::signer_public(signer)?;
        let handle = self
            .context
            .load_external_public(public, Hierarchy::Owner)
            .map_err(device)?;
        let name = self.context.tr_get_name(handle.into()).map_err(device)?;
        let name: [u8; 34] = name
            .value()
            .try_into()
            .map_err(|_| TpmError::Device(u32::MAX))?;
        self.flush(handle);
        // A trial session's `PolicyAuthorize` takes any ticket whose hierarchy is null.
        let approved: [u8; 32] = pcr_digest
            .value()
            .try_into()
            .map_err(|_| TpmError::Device(u32::MAX))?;
        let ticket = VerifiedTicket::try_from(TPMT_TK_VERIFIED {
            tag: tss_esapi::constants::tss::TPM2_ST_VERIFIED,
            hierarchy: tss_esapi::constants::tss::TPM2_RH_NULL,
            digest: TPM2B_DIGEST::default(),
        })
        .map_err(device)?;
        self.context
            .policy_authorize(
                policy,
                pcr_digest,
                Nonce::try_from(policy_ref.to_vec()).map_err(device)?,
                &Name::try_from(name.to_vec()).map_err(device)?,
                ticket,
            )
            .map_err(device)?;
        let authorized = self.context.policy_get_digest(policy).map_err(device)?;
        let authorized: [u8; 32] = authorized
            .value()
            .try_into()
            .map_err(|_| TpmError::Device(u32::MAX))?;
        self.flush(ObjectHandle::from(SessionHandle::from(session)));
        Ok((approved, authorized, name))
    }
}

impl TpmDevice for EsapiTpm {
    fn read_pcrs(&mut self, selection: &PcrSelection) -> Result<Vec<[u8; 32]>, TpmError> {
        let list = Self::selection_list(selection)?;
        let (_, _, digests) = self
            .context
            .execute_without_session(|context| context.pcr_read(list))
            .map_err(device)?;
        let values: Vec<[u8; 32]> = digests
            .value()
            .iter()
            .filter_map(|digest| <[u8; 32]>::try_from(digest.value()).ok())
            .collect();
        if values.len() != selection.as_slice().len() {
            return Err(TpmError::Device(u32::MAX));
        }
        Ok(values)
    }

    fn seal(&mut self, request: &SealRequest<'_>) -> Result<(Vec<u8>, Vec<u8>), TpmError> {
        let primary = self.primary()?;
        let result = self.seal_under(primary, request);
        self.flush(primary);
        result
    }

    fn unseal(&mut self, request: &UnsealRequest<'_>) -> Result<SealKey, TpmError> {
        let primary = self.primary()?;
        let result = self.unseal_under(primary, request);
        self.flush(primary);
        result
    }
}

impl EsapiTpm {
    fn seal_under(
        &mut self,
        primary: KeyHandle,
        request: &SealRequest<'_>,
    ) -> Result<(Vec<u8>, Vec<u8>), TpmError> {
        // The object has no `userWithAuth`: only its policy opens it, so a PIN is the authValue
        // that `PolicyAuthValue` demands and never a way around the policy. It is not `noDA`, so
        // wrong PINs count against the TPM's lockout (M-19).
        let attributes = ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            .with_admin_with_policy(true)
            .build()
            .map_err(device)?;
        let public = PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::KeyedHash)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(attributes)
            .with_auth_policy(Digest::try_from(request.policy_digest.to_vec()).map_err(device)?)
            .with_keyed_hash_parameters(PublicKeyedHashParameters::new(KeyedHashScheme::Null))
            .with_keyed_hash_unique_identifier(Digest::default())
            .build()
            .map_err(device)?;
        let auth = match request.pin {
            Some(pin) => Some(
                pin.with_auth(|bytes| Auth::try_from(bytes.as_slice()))
                    .map_err(device)?,
            ),
            None => None,
        };
        let data = request
            .key
            .with_bytes_for_tpm(|bytes| SensitiveData::try_from(bytes.as_slice()))
            .map_err(device)?;
        // `decrypt`: the key and the PIN in `inSensitive` travel encrypted.
        let session = self.session(primary, SessionType::Hmac, true, false)?;
        let created = self.context.execute_with_session(Some(session), |context| {
            context.create(primary, public, auth, Some(data), None, None)
        });
        self.flush(ObjectHandle::from(SessionHandle::from(session)));
        let created = created.map_err(device)?;
        let public = created.out_public.marshall().map_err(device)?;
        Ok((public, created.out_private.value().to_vec()))
    }

    fn unseal_under(
        &mut self,
        primary: KeyHandle,
        request: &UnsealRequest<'_>,
    ) -> Result<SealKey, TpmError> {
        let public = Public::unmarshall(request.public).map_err(device)?;
        let private = Private::try_from(request.private.to_vec()).map_err(device)?;
        let object = self
            .context
            .execute_with_nullauth_session(|context| context.load(primary, private, public))
            .map_err(device)?;
        let result = self.unseal_loaded(primary, object, request);
        self.flush(object);
        result
    }

    fn unseal_loaded(
        &mut self,
        primary: KeyHandle,
        object: KeyHandle,
        request: &UnsealRequest<'_>,
    ) -> Result<SealKey, TpmError> {
        let signer = self
            .context
            .load_external_public(Self::signer_public(request.signer)?, Hierarchy::Owner)
            .map_err(device)?;
        let result = self.unseal_with(primary, object, signer, request);
        self.flush(signer);
        result
    }

    fn unseal_with(
        &mut self,
        primary: KeyHandle,
        object: KeyHandle,
        signer: KeyHandle,
        request: &UnsealRequest<'_>,
    ) -> Result<SealKey, TpmError> {
        // The name the chip computes for the signer is the one the policy was sealed to.
        let name = self.context.tr_get_name(signer.into()).map_err(device)?;
        same_name(name.value(), &signer_name(request.signer))?;
        let policy_ref = Nonce::try_from(request.policy_ref.to_vec()).map_err(device)?;
        // `encrypt`: the key in `Unseal`'s answer travels encrypted.
        let session = self.session(primary, SessionType::Policy, false, true)?;
        let result = self.run_policy(session, object, signer, &name, policy_ref, request);
        self.flush(ObjectHandle::from(SessionHandle::from(session)));
        result
    }

    fn run_policy(
        &mut self,
        session: AuthSession,
        object: KeyHandle,
        signer: KeyHandle,
        name: &Name,
        policy_ref: Nonce,
        request: &UnsealRequest<'_>,
    ) -> Result<SealKey, TpmError> {
        let policy = PolicySession::try_from(session).map_err(device)?;
        let list = Self::selection_list(request.pcrs)?;
        // The chip digests its own PCRs here: another boot state gives another digest, which
        // `PolicyAuthorize` then refuses against the signed one.
        self.context
            .execute_without_session(|context| context.policy_pcr(policy, Digest::default(), list))
            .map_err(device)?;
        let approved = request.signed.pcr_digest;
        let hash = signing_hash(&approved, request.policy_ref);
        let signature = Signature::EcDsa(
            EccSignature::create(
                HashingAlgorithm::Sha256,
                EccParameter::try_from(request.signed.signature[..32].to_vec()).map_err(device)?,
                EccParameter::try_from(request.signed.signature[32..].to_vec()).map_err(device)?,
            )
            .map_err(device)?,
        );
        let ticket = self
            .context
            .execute_without_session(|context| {
                context.verify_signature(signer, Digest::try_from(hash.to_vec())?, signature)
            })
            .map_err(device)?;
        self.context
            .execute_without_session(|context| {
                context.policy_authorize(
                    policy,
                    Digest::try_from(approved.to_vec())?,
                    policy_ref,
                    name,
                    ticket,
                )
            })
            .map_err(device)?;
        if let Some(pin) = request.pin {
            self.context
                .execute_without_session(|context| context.policy_auth_value(policy))
                .map_err(device)?;
            let auth = pin
                .with_auth(|bytes| Auth::try_from(bytes.as_slice()))
                .map_err(device)?;
            self.context
                .tr_set_auth(object.into(), auth)
                .map_err(device)?;
        }
        let data = self
            .context
            .execute_with_session(Some(session), |context| context.unseal(object.into()))
            .map_err(device)?;
        SealKey::from_unsealed(data.value()).map_err(|error| TpmError::Keys(error.into()))
    }
}

#[cfg(test)]
mod tests;

/// The daemon keeps the device behind a mutex that its owner threads share, so the device must be
/// `Send`; a change of the ESAPI wrapper that took that away fails here, not in the daemon.
#[cfg(test)]
mod send_check {
    fn assert_send<T: Send>() {}

    #[test]
    fn the_device_can_move_to_another_thread() {
        assert_send::<super::EsapiTpm>();
    }
}
