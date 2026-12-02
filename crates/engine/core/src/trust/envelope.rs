//! The signed envelope `[body, signer, sig]` of FS-13, around the config, a certificate and the
//! device set.

use crypthix_crypto::label::SigLabel;
use crypthix_crypto::sign::{Signature, SigningKey, VerifyError, VerifyingKey};
use crypthix_types::cbor::{Decoder, Document, Encoder, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::KeyId;
use crypthix_types::preamble::Preamble;
use crypthix_types::registry::{FileType, NestedType};

use crate::error::{ReadError, WriteError};

/// An envelope read but not yet checked.
pub(crate) struct Envelope<'file> {
    pub(crate) body: &'file [u8],
    pub(crate) signer: KeyId,
    pub(crate) signature: Signature,
}

impl<'file> Envelope<'file> {
    /// The three items of an envelope in `item`.
    pub(crate) fn read(item: Decoder<'file>) -> Result<Self, FormatError> {
        let mut items = item.array()?;
        let (Some(body), Some(signer), Some(signature), None) =
            (items.next(), items.next(), items.next(), items.next())
        else {
            return Err(FormatError::Schema);
        };
        Ok(Self {
            body: body?.bytes()?,
            signer: KeyId::try_from_bytes(signer?.bytes_exact()?)?,
            signature: Signature::from_bytes(signature?.bytes_exact()?),
        })
    }

    /// Whether the signature of this envelope holds for `key` over `label` and `ctx`; the key
    /// ID is compared in constant time through the hash type (FS-15).
    pub(crate) fn verify(
        &self,
        key: &VerifyingKey,
        label: SigLabel,
        ctx: &[u8; 16],
    ) -> Result<(), ReadError> {
        if !same_key_id(&key.key_id(), &self.signer) {
            return Err(FormatError::CertChain.into());
        }
        key.verify(label, ctx, self.body, &self.signature)
            .map_err(|error| match error {
                VerifyError::Memory(memory) => ReadError::Memory(memory),
                _ => ReadError::Format(FormatError::Signature),
            })
    }
}

fn same_key_id(left: &KeyId, right: &KeyId) -> bool {
    use crypthix_crypto::hash::Hash32;
    match (
        Hash32::try_from_bytes(*left.as_bytes()),
        Hash32::try_from_bytes(*right.as_bytes()),
    ) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

/// Writes `[body, signer, signature]` into `encoder`.
pub(crate) fn put(
    encoder: &mut Encoder,
    signer: &KeyId,
    body: &[u8],
    signature: &Signature,
) -> Result<(), FormatError> {
    encoder.array(|e| {
        e.bytes(body);
        e.bytes(signer.as_bytes());
        e.bytes(signature.as_bytes());
        Ok(())
    })
}

/// Writes `[body, key_id(signer), sig]` into `encoder`, signing `body`.
pub(crate) fn write(
    encoder: &mut Encoder,
    signer: &SigningKey,
    label: SigLabel,
    ctx: &[u8; 16],
    body: &[u8],
) -> Result<(), WriteError> {
    let signature = signer.sign(label, ctx, body)?;
    put(encoder, &signer.verifying_key().key_id(), body, &signature)?;
    Ok(())
}

/// A whole file of `file_type`: the preamble and an envelope signed by `signer`, the context
/// being the file's own preamble (FS-13).
pub(crate) fn file(
    file_type: FileType,
    signer: &SigningKey,
    label: SigLabel,
    body: &[u8],
) -> Result<Vec<u8>, WriteError> {
    let ctx = Preamble::new(file_type, 0)?.context();
    let mut encoder = Encoder::new();
    write(&mut encoder, signer, label, &ctx, body)?;
    let envelope = encoder.finish(&Limits::FORMAT_0)?;
    let body_len = u32::try_from(envelope.len()).map_err(|_| FormatError::Limit)?;
    let mut bytes = Preamble::new(file_type, body_len)?.to_bytes().to_vec();
    bytes.extend_from_slice(&envelope);
    Ok(bytes)
}

/// The preamble of `file` checked for `file_type`, and its envelope's document.
pub(crate) fn open_file(
    file: &[u8],
    file_type: FileType,
) -> Result<(Preamble, Document<'_>), FormatError> {
    let (preamble, body) = Preamble::parse(file)?;
    if preamble.file_type() != file_type {
        return Err(FormatError::NameMismatch);
    }
    Ok((preamble, Document::parse(body, &Limits::FORMAT_0)?))
}

/// The synthetic context of a nested envelope (FS-13).
pub(crate) const fn nested(nested: NestedType) -> [u8; 16] {
    Preamble::synthetic_context(nested)
}
