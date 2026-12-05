//! A root file whose preamble and envelope have been read (FS-79 step 1).

use crypthix_crypto::hash::{self, Hash32};
use crypthix_crypto::label::{HashLabel, SigLabel};
use crypthix_crypto::sign::{Signature, VerifyError};
use crypthix_types::cbor::{Document, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::KeyId;
use crypthix_types::preamble::Preamble;
use crypthix_types::registry::{Features, FileType, FormatVersion, SuiteId};

use crate::error::ReadError;
use crate::root::fields::RootFields;
use crate::root::{
    CAPABILITY_SIGN_ROOT, ConfigFacts, DeviceStatus, LastAccepted, RootInputs, VerifiedCertificate,
    VerifiedConfig, VerifiedRoot,
};

/// A root whose preamble, type and envelope are read and whose config was checked for features
/// (FS-79 step 1), and nothing else: no field of the body is decoded and nothing is trusted. Its
/// only use is [`verify`](Self::verify).
#[derive(Debug)]
pub struct ParsedRoot<'file> {
    file: &'file [u8],
    preamble: Preamble,
    body: &'file [u8],
    signer: KeyId,
    signature: Signature,
    /// The config the preamble was checked against; `verify` takes the same one.
    config: ConfigFacts,
}

impl<'file> ParsedRoot<'file> {
    /// Step 1.
    ///
    /// # Errors
    ///
    /// The errors of [`Preamble::parse`] in the order of FS-07, `NameMismatch` for another file
    /// type, `Downgrade` for a format or suite other than the config's (FS-17), `Feature` for an
    /// unknown `incompat` bit in the config (FS-21), then the envelope's CBOR and shape
    /// (`NonCanonical`, `Schema`, `Limit`, `ZeroValue`).
    pub fn parse(file: &'file [u8], config: &VerifiedConfig) -> Result<Self, FormatError> {
        let (preamble, body) = Preamble::parse(file)?;
        if preamble.file_type() != FileType::VaultRoot {
            return Err(FormatError::NameMismatch);
        }
        let facts = config.facts();
        if preamble.format() != facts.format_version || preamble.suite() != facts.suite_id {
            return Err(FormatError::Downgrade);
        }
        // The root's own bits are in its signed body, which is not decoded before its
        // signature is checked (FS-13); they are checked right after the decode (FS-79 step 3).
        facts.features.check_read(Features::KNOWN)?;
        let document = Document::parse(body, &Limits::FORMAT_0)?;
        let mut items = document.root().array()?;
        let (Some(inner), Some(signer), Some(signature), None) =
            (items.next(), items.next(), items.next(), items.next())
        else {
            return Err(FormatError::Schema);
        };
        let inner = inner?.bytes()?;
        let signer = KeyId::try_from_bytes(signer?.bytes_exact()?)?;
        let signature = Signature::from_bytes(signature?.bytes_exact()?);
        Ok(Self {
            file,
            preamble,
            body: inner,
            signer,
            signature,
            config: *facts,
        })
    }

    /// Steps 2 to 5: the certificate and the signature, the decode and the binding, the config,
    /// device set and epoch, and monotonicity. Nothing of the sealed part is read.
    ///
    /// # Errors
    ///
    /// `Binding` if `inputs` hold another config than the one [`parse`](Self::parse) was given.
    /// Then the first failing check, in the order of FS-79: `CertChain` for a signer without a
    /// certificate (or two for one key), of another vault or without `sign-root`; `Signature`; the errors of the
    /// decode (`NonCanonical`, `Schema`, `ZeroValue`, `UnknownCritical`...); `UnsupportedFormat`,
    /// `UnsupportedSuite`, `Downgrade` and `Feature` for the root's format, suite, minimum format
    /// and bits; `Binding` for a vault, signer, config, device set or epoch that is not the one
    /// named; `Rollback` for a device set below the config's minimum; `CertChain` and `Revoked`
    /// for a signer the device set does not list as active with that certificate; then the
    /// errors of [`LastAccepted`]. A failed allocation for the signature input is
    /// [`ReadError::Memory`], never `Signature`.
    pub fn verify(
        self,
        inputs: &RootInputs<'_>,
        last: &LastAccepted,
    ) -> Result<VerifiedRoot, ReadError> {
        let config = inputs.config.facts();
        // The preamble was checked against one config (FS-17): every later check must use it.
        if *config != self.config {
            return Err(FormatError::Binding.into());
        }
        // Step 2.
        let certificate = inputs
            .certificate(|certificate| same_key_id(&certificate.key().key_id(), &self.signer))?;
        if certificate.vault_id() != &config.vault_id
            || certificate.capabilities() & CAPABILITY_SIGN_ROOT == 0
        {
            return Err(FormatError::CertChain.into());
        }
        certificate
            .key()
            .verify(
                SigLabel::Root,
                &self.preamble.context(),
                self.body,
                &self.signature,
            )
            .map_err(|error| match error {
                VerifyError::Memory(error) => ReadError::Memory(error),
                _ => ReadError::Format(FormatError::Signature),
            })?;
        // Step 3: the body is decoded only now that its signature holds.
        let fields = RootFields::decode(self.body)?;
        check_format(&fields, config)?;
        if fields.vault_id != config.vault_id
            || fields.signer_device_id != *certificate.device_id()
            || fields.signer_cert_hash != *certificate.cert_hash()
        {
            return Err(FormatError::Binding.into());
        }
        // Step 4.
        check_commitments(&fields, inputs, certificate)?;
        // Step 5.
        let root_hash = hash::hash(HashLabel::RootChain, self.file);
        let chain = last.check(&fields, &root_hash)?;
        Ok(VerifiedRoot {
            fields,
            root_hash,
            chain,
            last: *last,
        })
    }
}

/// Key IDs are 32-byte hashes that decide which key checks a signature: compared in constant
/// time (FS-15).
fn same_key_id(left: &KeyId, right: &KeyId) -> bool {
    match (
        Hash32::try_from_bytes(*left.as_bytes()),
        Hash32::try_from_bytes(*right.as_bytes()),
    ) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

/// FS-16, FS-17, FS-18 and FS-21 on the decoded body: the root's format and suite are known and
/// the config's, its minimum format is not below the config's nor above its own format, and its
/// bits are readable and include every bit of the config.
fn check_format(fields: &RootFields, config: &ConfigFacts) -> Result<(), FormatError> {
    let format = FormatVersion::try_from_code(fields.format_version)?;
    let suite = SuiteId::try_from_code(fields.suite_id)?;
    if format != config.format_version || suite != config.suite_id {
        return Err(FormatError::Downgrade);
    }
    if fields.min_format_version < config.min_format_version
        || fields.min_format_version > fields.format_version
    {
        return Err(FormatError::Downgrade);
    }
    fields.features.check_read(Features::KNOWN)?;
    if !fields.features.contains(config.features) {
        return Err(FormatError::Downgrade);
    }
    Ok(())
}

/// FS-79 step 4: `config_hash`, the device set (FS-77), the signer's place in it and the
/// active epoch.
fn check_commitments(
    fields: &RootFields,
    inputs: &RootInputs<'_>,
    certificate: &VerifiedCertificate,
) -> Result<(), FormatError> {
    let config = inputs.config.facts();
    if fields.config_hash != config.config_hash {
        return Err(FormatError::Binding);
    }
    let set = inputs.device_set.facts();
    if set.vault_id != config.vault_id
        || fields.device_set_hash != set.hash
        || fields.device_set_seq != set.seq
    {
        return Err(FormatError::Binding);
    }
    if fields.device_set_seq < config.min_device_set_seq {
        return Err(FormatError::Rollback);
    }
    // At the minimum's own sequence the set must be the one the config pins.
    if fields.device_set_seq == config.min_device_set_seq && set.hash != config.min_device_set_hash
    {
        return Err(FormatError::Binding);
    }
    let entry = set
        .devices
        .iter()
        .find(|entry| entry.device_id == *certificate.device_id())
        .ok_or(FormatError::CertChain)?;
    if entry.status != DeviceStatus::Active {
        return Err(FormatError::Revoked);
    }
    if entry.cert_hash != *certificate.cert_hash() {
        return Err(FormatError::CertChain);
    }
    let epoch = inputs.active_epoch;
    if fields.active_epoch != epoch.epoch() || fields.active_epoch_file_hash != *epoch.file_hash() {
        return Err(FormatError::Binding);
    }
    Ok(())
}
