//! Signing, sealing and opening a manifest (FS-65).

use crypthix_crypto::aad::Aad;
use crypthix_crypto::cx_aead::{self, NonceKind};
use crypthix_crypto::hash::Hash32;
use crypthix_crypto::label::{AadLabel, SigLabel};
use crypthix_crypto::random;
use crypthix_crypto::sign::{Signature, SigningKey, VerifyError, VerifyingKey};
use crypthix_types::cbor::{Document, Encoder, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{BlobId, DeviceId, KeyId};
use crypthix_types::preamble::Preamble;
use crypthix_types::registry::NestedType;

use crate::blob::BlobContext;
use crate::error::{ReadError, WriteError};
use crate::manifest::{Manifest, ManifestKeys};

/// A manifest blob: its blob ID and the sealed envelope.
#[derive(Debug)]
pub struct SealedManifest {
    blob_id: BlobId,
    sealed: Vec<u8>,
}

impl SealedManifest {
    /// The blob ID, random (FS-57 style, no keyed ID for manifests).
    #[must_use]
    pub const fn blob_id(&self) -> &BlobId {
        &self.blob_id
    }

    /// The sealed bytes.
    #[must_use]
    pub fn sealed(&self) -> &[u8] {
        &self.sealed
    }
}

/// The verified signer of a manifest: the device key and ID of a certificate that passed
/// FS-75 and FS-76 for `sign-manifest`. The certificate itself is checked by the key
/// hierarchy (E6); this crate takes its result as an input.
#[derive(Clone, Copy, Debug)]
pub struct ManifestSigner<'a> {
    /// The certificate's `sig_pk`.
    pub key: &'a VerifyingKey,
    /// The certificate's `device_id`.
    pub device_id: DeviceId,
}

/// Signs `manifest` with `signer` and seals the envelope under `K_man` as a meta blob of kind
/// 0x02 with a random blob ID (FS-65).
///
/// The signature is `Sign(sig/manifest, synthetic preamble 0x20, body)`; the sealed plaintext is
/// the envelope `[body, signer, sig]` (FS-13), in protected memory while it is built.
///
/// # Errors
///
/// - [`WriteError::Format`] if the manifest breaks the CBOR limits or has a chunk length the
///   tree cannot commit to.
/// - [`WriteError::Memory`] if protected memory cannot be allocated for the signature input.
/// - [`WriteError::Random`], [`WriteError::Seal`] as for any seal.
///
/// # Panics
///
/// On Linux, in a child forked without `exec` after `keys` or `signer` was made.
pub fn seal_manifest(
    keys: &ManifestKeys,
    signer: &SigningKey,
    manifest: &Manifest,
) -> Result<SealedManifest, WriteError> {
    let body = manifest.encode()?;
    let signature = signer.sign(SigLabel::Manifest, &manifest_context(), &body)?;
    let envelope = encode_envelope(
        &body,
        &signer.verifying_key().key_id(),
        signature.as_bytes(),
    )?;
    let blob_id = BlobId::try_from_bytes(random::bytes::<32>()?)?;
    let sealed = seal_envelope(keys, &blob_id, manifest.object_version, &envelope)?;
    Ok(SealedManifest { blob_id, sealed })
}

fn manifest_context() -> [u8; 16] {
    Preamble::synthetic_context(NestedType::Manifest)
}

/// `u8 len ‖ "crypthix/v0/aad/manifest" ‖ fmt ‖ suite ‖ vault_id ‖ object_id ‖ dek_id ‖
/// u64be object_version ‖ blob_id` (FS-65).
fn manifest_aad(context: &BlobContext, object_version: u64, blob_id: &BlobId) -> Aad {
    Aad::new(AadLabel::Manifest)
        .field(context.vault_id().as_bytes())
        .field(context.object_id().as_bytes())
        .field(context.dek_id().as_bytes())
        .u64be(object_version)
        .field(blob_id.as_bytes())
}

/// The envelope `[body, signer, sig]` (FS-13).
pub(crate) fn encode_envelope(
    body: &[u8],
    signer: &KeyId,
    signature: &[u8; 64],
) -> Result<Vec<u8>, FormatError> {
    let mut encoder = Encoder::new();
    encoder.array(|e| {
        e.bytes(body);
        e.bytes(signer.as_bytes());
        e.bytes(signature);
        Ok(())
    })?;
    encoder.finish(&Limits::FORMAT_0)
}

/// Seals an envelope under `K_man` with the AAD of FS-65 for `object_version`.
pub(crate) fn seal_envelope(
    keys: &ManifestKeys,
    blob_id: &BlobId,
    object_version: u64,
    envelope: &[u8],
) -> Result<Vec<u8>, WriteError> {
    let aad = manifest_aad(keys.context(), object_version, blob_id);
    Ok(cx_aead::seal(
        keys.seal_key(),
        &aad,
        envelope,
        NonceKind::Hedged,
    )?)
}

/// Opens, verifies and checks a manifest blob. The checks run in the order of FS-65 and the
/// first failure is the error (FS-93): the AEAD open, whose AAD holds the vault, object, DEK
/// and `object_version` from the index entry and the blob ID (`Decrypt`, `Truncated`,
/// `ZeroValue`); the envelope's CBOR and shape (`NonCanonical`, `Schema`, `Limit`); the signer
/// field against the certified key (`Binding`); the signature on the raw body (`Signature`);
/// the body's CBOR and schema; the body's vault, object, DEK and version against the AAD's
/// (`Binding`); `author_device_id` against the certified device (`Binding`); then the chain
/// fields, chunk list and Merkle root of FS-66 to FS-68 (`Rollback`, `ChunkList`, `Merkle`).
///
/// The chain from the previous version is checked with [`check_chain`].
///
/// # Errors
///
/// [`ReadError::Format`] as above, or [`ReadError::Memory`] if protected memory cannot be
/// allocated.
///
/// # Panics
///
/// On Linux, in a child forked without `exec` after `keys` was made.
pub fn open_manifest(
    keys: &ManifestKeys,
    signer: &ManifestSigner<'_>,
    object_version: u64,
    blob_id: &BlobId,
    sealed: &[u8],
) -> Result<Manifest, ReadError> {
    let aad = manifest_aad(keys.context(), object_version, blob_id);
    let envelope = cx_aead::open(keys.seal_key(), &aad, sealed)?;
    let document = Document::parse(envelope.as_slice(), &Limits::FORMAT_0)?;
    let mut fields = document.root().array()?;
    let (Some(body), Some(key_id), Some(signature), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Err(FormatError::Schema.into());
    };
    let body = body?.bytes()?;
    let key_id = KeyId::try_from_bytes(key_id?.bytes_exact()?)?;
    let signature = Signature::from_bytes(signature?.bytes_exact()?);
    if key_id != signer.key.key_id() {
        return Err(FormatError::Binding.into());
    }
    signer
        .key
        .verify(SigLabel::Manifest, &manifest_context(), body, &signature)
        .map_err(|error| match error {
            VerifyError::Format(error) => ReadError::Format(error),
            VerifyError::Memory(error) => ReadError::Memory(error),
            _ => ReadError::Format(FormatError::Signature),
        })?;
    let parsed = Manifest::parse(body)?;
    let manifest = &parsed.manifest;
    let context = keys.context();
    if manifest.vault_id != *context.vault_id()
        || manifest.object_id != *context.object_id()
        || manifest.dek_id != *context.dek_id()
        || manifest.object_version != object_version
        || manifest.author_device_id != signer.device_id
    {
        return Err(FormatError::Binding.into());
    }
    manifest.verify_lists(parsed.chunk_count, &parsed.merkle_root)?;
    Ok(parsed.manifest)
}

/// FS-68: `manifest` follows the version whose manifest blob has `previous_blob_hash`, or is the
/// first version.
///
/// # Errors
///
/// [`FormatError::Rollback`] for a gap, a repeat or a broken chain.
pub fn check_chain(
    previous: Option<(u64, &Hash32)>,
    manifest: &Manifest,
) -> Result<(), FormatError> {
    let linked = match previous {
        None => manifest.object_version == 1 && manifest.prev_manifest_hash.is_none(),
        Some((version, blob_hash)) => {
            version.checked_add(1) == Some(manifest.object_version)
                && manifest.prev_manifest_hash.as_ref() == Some(blob_hash)
        }
    };
    if linked {
        Ok(())
    } else {
        Err(FormatError::Rollback)
    }
}

#[cfg(test)]
mod tests {
    use crypthix_crypto::hash::Hash32;
    use crypthix_crypto::key::KdfKey;
    use crypthix_crypto::label::SigLabel;
    use crypthix_types::format_error::FormatError;
    use crypthix_types::id::{DekId, ObjectId, VaultId};
    use crypthix_types::preamble::Preamble;
    use crypthix_types::registry::NestedType;

    use super::*;
    use crate::blob::BlobContext;
    use crate::manifest::object_manifest::tests::manifest;

    fn context() -> BlobContext {
        BlobContext::new(
            VaultId::try_from_bytes([1; 16]).expect("non-zero"),
            ObjectId::try_from_bytes([2; 16]).expect("non-zero"),
            DekId::try_from_bytes([3; 16]).expect("non-zero"),
        )
    }

    fn keys() -> ManifestKeys {
        ManifestKeys::derive(
            &KdfKey::from_bytes([6; 32]).expect("non-zero"),
            &[7; 32],
            context(),
        )
        .expect("derives")
    }

    fn device_key() -> SigningKey {
        SigningKey::from_seed(&[8; 32]).expect("seed")
    }

    fn read(error: FormatError) -> Result<Manifest, ReadError> {
        Err(ReadError::Format(error))
    }

    fn open(
        sealed: &SealedManifest,
        verifier: &VerifyingKey,
        device: u8,
        version: u64,
    ) -> Result<Manifest, ReadError> {
        let signer = ManifestSigner {
            key: verifier,
            device_id: DeviceId::try_from_bytes([device; 16]).expect("non-zero"),
        };
        open_manifest(&keys(), &signer, version, sealed.blob_id(), sealed.sealed())
    }

    #[test]
    fn a_sealed_manifest_opens_to_itself() {
        let manifest = manifest(3);
        let sealed = seal_manifest(&keys(), &device_key(), &manifest).expect("seals");
        let opened = open(&sealed, &device_key().verifying_key(), 5, 1);
        assert_eq!(opened.expect("opens"), manifest);
    }

    #[test]
    fn the_aad_binds_blob_id_version_object_dek_and_keys() {
        let manifest = manifest(2);
        let sealed = seal_manifest(&keys(), &device_key(), &manifest).expect("seals");
        let verifier = device_key().verifying_key();
        // Another version in the index entry.
        assert_eq!(open(&sealed, &verifier, 5, 2), read(FormatError::Decrypt));
        // Another blob ID.
        let signer = ManifestSigner {
            key: &verifier,
            device_id: DeviceId::try_from_bytes([5; 16]).expect("non-zero"),
        };
        let other_id = BlobId::try_from_bytes([9; 32]).expect("non-zero");
        assert_eq!(
            open_manifest(&keys(), &signer, 1, &other_id, sealed.sealed()),
            read(FormatError::Decrypt)
        );
        // Another object, DEK, vault or key.
        for (vault, object, dek, key) in [(9, 2, 3, 6), (1, 9, 3, 6), (1, 2, 9, 6), (1, 2, 3, 9)] {
            let context = BlobContext::new(
                VaultId::try_from_bytes([vault; 16]).expect("non-zero"),
                ObjectId::try_from_bytes([object; 16]).expect("non-zero"),
                DekId::try_from_bytes([dek; 16]).expect("non-zero"),
            );
            let keys = ManifestKeys::derive(
                &KdfKey::from_bytes([key; 32]).expect("non-zero"),
                &[7; 32],
                context,
            )
            .expect("derives");
            assert_eq!(
                open_manifest(&keys, &signer, 1, sealed.blob_id(), sealed.sealed()),
                read(FormatError::Decrypt)
            );
        }
        // Truncated.
        assert_eq!(
            open_manifest(
                &keys(),
                &signer,
                1,
                sealed.blob_id(),
                &sealed.sealed()[..10]
            ),
            read(FormatError::Truncated)
        );
    }

    #[test]
    fn the_signer_must_be_the_certified_device() {
        let sealed = seal_manifest(&keys(), &device_key(), &manifest(1)).expect("seals");
        // Another key than the envelope's signer.
        let other = SigningKey::from_seed(&[9; 32])
            .expect("seed")
            .verifying_key();
        assert_eq!(open(&sealed, &other, 5, 1), read(FormatError::Binding));
        // The author is another device than the certificate's.
        assert_eq!(
            open(&sealed, &device_key().verifying_key(), 6, 1),
            read(FormatError::Binding)
        );
    }

    /// A sealed envelope with the given pieces, as a writer that broke a rule would make it.
    type Edit = fn(&mut Manifest);

    fn crafted(
        manifest: &Manifest,
        aad_version: u64,
        edit: impl Fn(&mut Vec<u8>, &mut [u8; 64]),
    ) -> SealedManifest {
        let signer = device_key();
        let mut body = manifest.encode().expect("encodes");
        let mut signature = signer
            .sign(
                SigLabel::Manifest,
                &Preamble::synthetic_context(NestedType::Manifest),
                &body,
            )
            .expect("signs")
            .as_bytes()
            .to_owned();
        edit(&mut body, &mut signature);
        let envelope =
            encode_envelope(&body, &signer.verifying_key().key_id(), &signature).expect("encodes");
        let blob_id = BlobId::try_from_bytes([4; 32]).expect("non-zero");
        let sealed = seal_envelope(&keys(), &blob_id, aad_version, &envelope).expect("seals");
        SealedManifest { blob_id, sealed }
    }

    #[test]
    fn a_bad_signature_is_a_signature_error_before_the_body_is_read() {
        let manifest = manifest(2);
        let verifier = device_key().verifying_key();
        let flipped = crafted(&manifest, 1, |_, sig| sig[0] ^= 1);
        assert_eq!(
            open(&flipped, &verifier, 5, 1),
            read(FormatError::Signature)
        );
        // A body changed after signing, even into garbage that is not CBOR.
        let changed = crafted(&manifest, 1, |body, _| body[0] ^= 1);
        assert_eq!(
            open(&changed, &verifier, 5, 1),
            read(FormatError::Signature)
        );
    }

    #[test]
    fn a_signature_for_another_structure_does_not_verify() {
        let manifest = manifest(1);
        let signer = device_key();
        let body = manifest.encode().expect("encodes");
        // A root's signature (another label) and a log entry's context (another nested type).
        for (label, ctx) in [
            (
                SigLabel::Root,
                Preamble::synthetic_context(NestedType::Manifest),
            ),
            (
                SigLabel::Manifest,
                Preamble::synthetic_context(NestedType::LogEntry),
            ),
        ] {
            let signature = signer.sign(label, &ctx, &body).expect("signs");
            let envelope = encode_envelope(
                &body,
                &signer.verifying_key().key_id(),
                signature.as_bytes(),
            )
            .expect("encodes");
            let blob_id = BlobId::try_from_bytes([4; 32]).expect("non-zero");
            let sealed = seal_envelope(&keys(), &blob_id, 1, &envelope).expect("seals");
            let sealed = SealedManifest { blob_id, sealed };
            assert_eq!(
                open(&sealed, &signer.verifying_key(), 5, 1),
                read(FormatError::Signature)
            );
        }
    }

    #[test]
    fn the_body_must_name_the_context_and_the_index_version() {
        let verifier = device_key().verifying_key();
        let edits: [(&str, Edit); 3] = [
            ("vault", |m| {
                m.vault_id = VaultId::try_from_bytes([9; 16]).expect("non-zero");
            }),
            ("object", |m| {
                m.object_id = ObjectId::try_from_bytes([9; 16]).expect("non-zero");
            }),
            ("dek", |m| {
                m.dek_id = DekId::try_from_bytes([9; 16]).expect("non-zero");
            }),
        ];
        for (name, edit) in edits {
            let mut manifest = manifest(1);
            edit(&mut manifest);
            let sealed = crafted(&manifest, 1, |_, _| ());
            assert_eq!(
                open(&sealed, &verifier, 5, 1),
                read(FormatError::Binding),
                "{name}"
            );
        }
        // Sealed under version 1's AAD, but the body claims version 2.
        let mut later = manifest(1);
        later.object_version = 2;
        later.prev_manifest_hash = Some(Hash32::try_from_bytes([9; 32]).expect("non-zero"));
        let sealed = crafted(&later, 1, |_, _| ());
        assert_eq!(open(&sealed, &verifier, 5, 1), read(FormatError::Binding));
    }

    #[test]
    fn list_errors_come_after_the_bindings() {
        let verifier = device_key().verifying_key();
        let base = manifest(3);
        let root = Hash32::try_from_bytes([1; 32]).expect("non-zero");
        let body = base.encode_with(2, &root).expect("encodes");
        let sealed = crafted_body(&body);
        assert_eq!(open(&sealed, &verifier, 5, 1), read(FormatError::ChunkList));
        let body = base.encode_with(3, &root).expect("encodes");
        let sealed = crafted_body(&body);
        assert_eq!(open(&sealed, &verifier, 5, 1), read(FormatError::Merkle));
        // A wrong author is a binding error even when the lists are wrong too.
        assert_eq!(open(&sealed, &verifier, 6, 1), read(FormatError::Binding));
    }

    fn crafted_body(body: &[u8]) -> SealedManifest {
        let signer = device_key();
        let signature = signer
            .sign(
                SigLabel::Manifest,
                &Preamble::synthetic_context(NestedType::Manifest),
                body,
            )
            .expect("signs");
        let envelope =
            encode_envelope(body, &signer.verifying_key().key_id(), signature.as_bytes())
                .expect("encodes");
        let blob_id = BlobId::try_from_bytes([4; 32]).expect("non-zero");
        let sealed = seal_envelope(&keys(), &blob_id, 1, &envelope).expect("seals");
        SealedManifest { blob_id, sealed }
    }

    #[test]
    fn a_malformed_envelope_is_a_schema_or_cbor_error() {
        let blob_id = BlobId::try_from_bytes([4; 32]).expect("non-zero");
        let verifier = device_key().verifying_key();
        for (envelope, expected) in [
            (vec![0x80], FormatError::Schema),
            (vec![0x83, 0x40, 0x40, 0x40], FormatError::Schema),
            (vec![0x1c], FormatError::NonCanonical),
        ] {
            let sealed = seal_envelope(&keys(), &blob_id, 1, &envelope).expect("seals");
            let sealed = SealedManifest { blob_id, sealed };
            assert_eq!(open(&sealed, &verifier, 5, 1), read(expected));
        }
    }

    #[test]
    fn the_plaintext_mac_is_keyed_per_object() {
        let one = keys().plaintext_mac().update(b"hello").finalize();
        let again = keys()
            .plaintext_mac()
            .update(b"hel")
            .update(b"lo")
            .finalize();
        assert_eq!(one, again);
        let other = ManifestKeys::derive(
            &KdfKey::from_bytes([6; 32]).expect("non-zero"),
            &[7; 32],
            BlobContext::new(
                VaultId::try_from_bytes([1; 16]).expect("non-zero"),
                ObjectId::try_from_bytes([9; 16]).expect("non-zero"),
                DekId::try_from_bytes([3; 16]).expect("non-zero"),
            ),
        )
        .expect("derives");
        assert_ne!(one, other.plaintext_mac().update(b"hello").finalize());
    }

    #[test]
    fn the_chain_must_go_up_by_one_and_link_the_previous_blob_hash() {
        let first = manifest(1);
        assert_eq!(check_chain(None, &first), Ok(()));
        let hash = Hash32::try_from_bytes([9; 32]).expect("non-zero");
        let mut second = manifest(1);
        second.object_version = 2;
        second.prev_manifest_hash = Some(hash);
        assert_eq!(check_chain(Some((1, &hash)), &second), Ok(()));
        let other = Hash32::try_from_bytes([8; 32]).expect("non-zero");
        let rollback = Err(FormatError::Rollback);
        assert_eq!(check_chain(Some((1, &other)), &second), rollback);
        assert_eq!(check_chain(Some((2, &hash)), &second), rollback);
        assert_eq!(check_chain(Some((0, &hash)), &second), rollback);
        assert_eq!(check_chain(Some((u64::MAX, &hash)), &second), rollback);
        assert_eq!(check_chain(None, &second), rollback);
        assert_eq!(check_chain(Some((1, &hash)), &first), rollback);
    }
}
