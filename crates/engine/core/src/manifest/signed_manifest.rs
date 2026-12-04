//! Signing, sealing and opening a manifest (FS-65).

use std::fmt;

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
#[must_use]
#[derive(Clone, PartialEq, Eq)]
pub struct SealedManifest {
    blob_id: BlobId,
    sealed: Vec<u8>,
}

/// Prints the blob ID and the length, not the up to 16 MiB of ciphertext.
impl fmt::Debug for SealedManifest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedManifest")
            .field("blob_id", &self.blob_id)
            .field("len", &self.sealed.len())
            .finish_non_exhaustive()
    }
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
/// FS-75 and FS-76 for `sign-manifest`.
///
/// Outside the tests of this crate and the `vectors` feature a signer is made only by
/// [`VerifiedCertificate::manifest_signer`](crate::root::VerifiedCertificate::manifest_signer),
/// from a certificate that [`VerifiedCertificate::open`](crate::root::VerifiedCertificate::open)
/// checked, and by the writer for its own device key.
#[derive(Clone, Copy, Debug)]
pub struct ManifestSigner<'key> {
    key: &'key VerifyingKey,
    device_id: DeviceId,
}

impl<'key> ManifestSigner<'key> {
    /// The signer that a device certificate stands for, for tests, vector runners and fuzz
    /// targets, which have no certificate file.
    #[cfg(any(test, feature = "vectors"))]
    #[must_use]
    pub const fn from_verified(key: &'key VerifyingKey, device_id: DeviceId) -> Self {
        Self::new(key, device_id)
    }

    /// The signer of a certificate that [`VerifiedCertificate::open`] checked
    /// (through [`VerifiedCertificate::manifest_signer`]), or of the writer's own device key.
    pub(crate) const fn new(key: &'key VerifyingKey, device_id: DeviceId) -> Self {
        Self { key, device_id }
    }

    /// The certificate's `sig_pk`.
    #[must_use]
    pub const fn key(&self) -> &'key VerifyingKey {
        self.key
    }

    /// The certificate's `device_id`, which a manifest's `author_device_id` must equal.
    #[must_use]
    pub const fn device_id(&self) -> &DeviceId {
        &self.device_id
    }
}

/// The longest sealed manifest, in bytes: a manifest is one blob and a blob never spans packs,
/// so it is at most [`MAX_BLOB_LEN`](crate::pack::MAX_BLOB_LEN) (2^24 − 4,100). Of the 16 MiB a CBOR document may hold
/// (FS-11), the seal's 72 bytes and the envelope's 106 leave a body of at most 16,772,938 bytes,
/// about 212,000 chunks of at least 64 KiB, so an object of about 13 GiB at the 64 KiB minimum
/// chunk, 52 GiB at the 256 KiB average and 207 GiB at 1 MiB. The CBOR item limit of 2^22 would
/// allow 838,855 chunks but is never reached, since each takes at least 72 bytes.
pub const MAX_MANIFEST_LEN: usize = (1 << 24) - 4096 - 4;

/// Signs `manifest` with `signer` and seals the envelope under `K_man` as a meta blob of kind
/// 0x02 with a random blob ID (FS-65).
///
/// The signature is `Sign(sig/manifest, synthetic preamble 0x20, body)`; the sealed plaintext is
/// the envelope `[body, signer, sig]` (FS-13). The signature input is built in protected memory;
/// the body and the envelope are metadata in ordinary heap memory, which the CBOR encoder fills
/// and nothing wipes (they hold the chunk list and the keyed plaintext MAC, not file plaintext).
///
/// A writer refuses what [`open_manifest`] rejects (FS-65 to FS-68): a manifest of another
/// vault, object or DEK than `keys` names, whose `author_device_id` is not `device_id`, that
/// breaks FS-67 or FS-68, or that does not fit a pack.
///
/// # Errors
///
/// - [`WriteError::Format`] with `Binding` for a vault, object, DEK or author that is not the
///   signer's; `ZeroValue`, `Schema`, `Rollback` and `ChunkList` as [`Manifest::encode`] says;
///   `Limit` if the manifest breaks the CBOR limits, has a chunk length the tree cannot commit
///   to or seals to more than [`MAX_MANIFEST_LEN`] bytes.
/// - [`WriteError::Memory`] if protected memory cannot be allocated for the signature input.
/// - [`WriteError::Random`], [`WriteError::Seal`] as for any seal.
///
/// # Panics
///
/// On Linux, in a child forked without `exec` after `keys` or `signer` was made.
pub fn seal_manifest(
    keys: &ManifestKeys,
    signer: &SigningKey,
    device_id: DeviceId,
    manifest: &Manifest,
) -> Result<SealedManifest, WriteError> {
    let context = keys.context();
    if manifest.vault_id != *context.vault_id()
        || manifest.object_id != *context.object_id()
        || manifest.dek_id != *context.dek_id()
        || manifest.author_device_id != device_id
    {
        return Err(FormatError::Binding.into());
    }
    let body = manifest.encode()?;
    let signature = signer.sign(SigLabel::Manifest, &manifest_context(), &body)?;
    let envelope = encode_envelope(
        &body,
        &signer.verifying_key().key_id(),
        signature.as_bytes(),
    )?;
    check_sealed_len(envelope.len())?;
    let blob_id = BlobId::try_from_bytes(random::bytes::<32>()?)?;
    let sealed = seal_envelope(keys, &blob_id, manifest.object_version, &envelope)?;
    Ok(SealedManifest { blob_id, sealed })
}

/// `Limit` unless an envelope of `envelope_len` bytes seals to at most [`MAX_MANIFEST_LEN`].
fn check_sealed_len(envelope_len: usize) -> Result<(), FormatError> {
    match envelope_len.checked_add(cx_aead::OVERHEAD) {
        Some(sealed) if sealed <= MAX_MANIFEST_LEN => Ok(()),
        _ => Err(FormatError::Limit),
    }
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
/// The chain from the previous version is not checked here: it needs the previous version, which
/// only the caller has, so the caller runs [`check_chain`] on the result (FS-68). A version
/// gap or a broken chain is `Rollback` there, not here.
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
    // Both IDs are 32-byte hashes, compared in constant time (FS-15).
    let certified = Hash32::try_from_bytes(*signer.key().key_id().as_bytes())
        .map_err(|_| FormatError::Binding)?;
    let named = Hash32::try_from_bytes(*key_id.as_bytes()).map_err(|_| FormatError::Binding)?;
    if named != certified {
        return Err(FormatError::Binding.into());
    }
    signer
        .key()
        .verify(SigLabel::Manifest, &manifest_context(), body, &signature)
        .map_err(|error| match error {
            VerifyError::Format(error) => ReadError::Format(error),
            VerifyError::Memory(error) => ReadError::Memory(error),
            _ => ReadError::Format(FormatError::Signature),
        })?;
    let parsed = Manifest::parse(body)?;
    let manifest = &parsed.manifest;
    let context = keys.context();
    // These IDs are public values the AAD already bound, not tags or MACs: plain equality does
    // not decide authenticity here (FS-15 covers the signer's key ID above).
    if manifest.vault_id != *context.vault_id()
        || manifest.object_id != *context.object_id()
        || manifest.dek_id != *context.dek_id()
        || manifest.object_version != object_version
        || manifest.author_device_id != *signer.device_id()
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
    use crate::manifest::ManifestChunk;
    use crate::manifest::object_manifest::tests::{broken, manifest};

    const AUTHOR: u8 = 5;

    type Edit = fn(&mut Manifest);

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

    fn device(n: u8) -> DeviceId {
        DeviceId::try_from_bytes([n; 16]).expect("non-zero")
    }

    fn read(error: FormatError) -> Result<Manifest, ReadError> {
        Err(ReadError::Format(error))
    }

    fn write(error: FormatError) -> Result<SealedManifest, WriteError> {
        Err(WriteError::Format(error))
    }

    fn seal(manifest: &Manifest) -> Result<SealedManifest, WriteError> {
        seal_manifest(&keys(), &device_key(), device(AUTHOR), manifest)
    }

    fn open(
        sealed: &SealedManifest,
        verifier: &VerifyingKey,
        device_n: u8,
        version: u64,
    ) -> Result<Manifest, ReadError> {
        let signer = ManifestSigner::from_verified(verifier, device(device_n));
        open_manifest(&keys(), &signer, version, sealed.blob_id(), sealed.sealed())
    }

    /// What a reader says to the sealed manifest `body`, which it opens as `version` by the
    /// certified device `AUTHOR`.
    fn opened(body: &[u8], version: u64) -> Result<Manifest, ReadError> {
        let sealed = crafted_with(body, version, right_signature(), |_, _| ());
        open(&sealed, &device_key().verifying_key(), AUTHOR, version)
    }

    /// The one place that signs `body` as `label` over `ctx`, lets `edit` break the body and the
    /// signature, wraps them in an envelope and seals it under the AAD of `aad_version`, as a
    /// writer that broke a rule would.
    fn crafted_with(
        body: &[u8],
        aad_version: u64,
        (label, ctx): (SigLabel, [u8; 16]),
        edit: impl Fn(&mut Vec<u8>, &mut [u8; 64]),
    ) -> SealedManifest {
        let signer = device_key();
        let mut body = body.to_vec();
        let mut signature = signer
            .sign(label, &ctx, &body)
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

    fn right_signature() -> (SigLabel, [u8; 16]) {
        (SigLabel::Manifest, manifest_context())
    }

    fn crafted(
        manifest: &Manifest,
        aad_version: u64,
        edit: impl Fn(&mut Vec<u8>, &mut [u8; 64]),
    ) -> SealedManifest {
        let body = manifest.encode().expect("encodes");
        crafted_with(&body, aad_version, right_signature(), edit)
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_sealed_manifest_opens_to_itself() {
        for chunks in [0u8, 1, 3] {
            let manifest = manifest(chunks);
            let sealed = seal(&manifest).expect("seals");
            let opened = open(&sealed, &device_key().verifying_key(), AUTHOR, 1);
            assert_eq!(opened.expect("opens"), manifest, "{chunks} chunks");
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_large_manifest_round_trips() {
        let chunks: Vec<ManifestChunk> = (0..5000u32)
            .map(|n| {
                let mut blob = [0u8; 32];
                blob[..4].copy_from_slice(&(n + 1).to_be_bytes());
                ManifestChunk {
                    blob_id: BlobId::try_from_bytes(blob).expect("non-zero"),
                    ct_len: 70_000,
                    plain_len: 65_536,
                    ct_hash: Hash32::try_from_bytes([9; 32]).expect("non-zero"),
                }
            })
            .collect();
        let mut manifest = manifest(0);
        manifest.plaintext_len = 5000 * 65_536;
        manifest.chunks = chunks;
        let sealed = seal(&manifest).expect("seals");
        let opened = open(&sealed, &device_key().verifying_key(), AUTHOR, 1);
        assert_eq!(opened.expect("opens"), manifest);
    }

    #[test]
    fn the_aad_binds_blob_id_version_object_dek_and_keys() {
        let manifest = manifest(2);
        let sealed = seal(&manifest).expect("seals");
        let verifier = device_key().verifying_key();
        // Another version in the index entry.
        assert_eq!(
            open(&sealed, &verifier, AUTHOR, 2),
            read(FormatError::Decrypt)
        );
        // Another blob ID.
        let signer = ManifestSigner::from_verified(&verifier, device(AUTHOR));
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
        let sealed = seal(&manifest(1)).expect("seals");
        // Another key than the envelope's signer.
        let other = SigningKey::from_seed(&[9; 32])
            .expect("seed")
            .verifying_key();
        assert_eq!(open(&sealed, &other, AUTHOR, 1), read(FormatError::Binding));
        // The author is another device than the certificate's.
        assert_eq!(
            open(&sealed, &device_key().verifying_key(), 6, 1),
            read(FormatError::Binding)
        );
        let signer = ManifestSigner::from_verified(&other, device(6));
        assert_eq!((signer.key(), signer.device_id()), (&other, &device(6)));
    }

    #[test]
    fn a_bad_signature_is_a_signature_error_before_the_body_is_read() {
        let manifest = manifest(2);
        let verifier = device_key().verifying_key();
        let flipped = crafted(&manifest, 1, |_, sig| sig[0] ^= 1);
        assert_eq!(
            open(&flipped, &verifier, AUTHOR, 1),
            read(FormatError::Signature)
        );
        // A body changed after signing, even into garbage that is not CBOR.
        let changed = crafted(&manifest, 1, |body, _| body[0] ^= 1);
        assert_eq!(
            open(&changed, &verifier, AUTHOR, 1),
            read(FormatError::Signature)
        );
    }

    #[test]
    fn a_signature_for_another_structure_does_not_verify() {
        let body = manifest(1).encode().expect("encodes");
        // A root's signature (another label) and a log entry's context (another nested type).
        for wrong in [
            (SigLabel::Root, manifest_context()),
            (
                SigLabel::Manifest,
                Preamble::synthetic_context(NestedType::LogEntry),
            ),
        ] {
            let sealed = crafted_with(&body, 1, wrong, |_, _| ());
            assert_eq!(
                open(&sealed, &device_key().verifying_key(), AUTHOR, 1),
                read(FormatError::Signature)
            );
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
                open(&sealed, &verifier, AUTHOR, 1),
                read(FormatError::Binding),
                "{name}"
            );
        }
        // Sealed under version 1's AAD, but the body claims version 2.
        let mut later = manifest(1);
        later.object_version = 2;
        later.prev_manifest_hash = Some(Hash32::try_from_bytes([9; 32]).expect("non-zero"));
        let sealed = crafted(&later, 1, |_, _| ());
        assert_eq!(
            open(&sealed, &verifier, AUTHOR, 1),
            read(FormatError::Binding)
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn list_errors_come_after_the_bindings() {
        let verifier = device_key().verifying_key();
        let base = manifest(3);
        let root = Hash32::try_from_bytes([1; 32]).expect("non-zero");
        let body = base.encode_with(2, &root).expect("encodes");
        assert_eq!(opened(&body, 1), read(FormatError::ChunkList));
        let body = base.encode_with(3, &root).expect("encodes");
        assert_eq!(opened(&body, 1), read(FormatError::Merkle));
        // A wrong author is a binding error even when the lists are wrong too.
        let sealed = crafted_with(&body, 1, right_signature(), |_, _| ());
        assert_eq!(open(&sealed, &verifier, 6, 1), read(FormatError::Binding));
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
            assert_eq!(open(&sealed, &verifier, AUTHOR, 1), read(expected));
        }
    }

    /// Each manifest a reader rejects, with the error it gives: a writer refuses it with the
    /// same one.
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_writer_refuses_what_the_reader_rejects() {
        let cases: [(&str, Edit, FormatError); 10] = [
            (
                "version zero",
                |m| m.object_version = 0,
                FormatError::ZeroValue,
            ),
            (
                "version 1 with a previous hash",
                |m| m.prev_manifest_hash = Some(Hash32::try_from_bytes([9; 32]).expect("non-zero")),
                FormatError::Rollback,
            ),
            (
                "version 2 without one",
                |m| m.object_version = 2,
                FormatError::Rollback,
            ),
            (
                "plaintext_len one more",
                |m| m.plaintext_len += 1,
                FormatError::ChunkList,
            ),
            (
                "plaintext_len one less",
                |m| m.plaintext_len -= 1,
                FormatError::ChunkList,
            ),
            (
                "a chunk too long for the tree",
                |m| {
                    m.chunks[0].plain_len = u64::from(u32::MAX) + 1;
                    m.plaintext_len = m.chunks.iter().map(|c| c.plain_len).sum();
                },
                FormatError::Limit,
            ),
            (
                "another vault",
                |m| m.vault_id = VaultId::try_from_bytes([9; 16]).expect("non-zero"),
                FormatError::Binding,
            ),
            (
                "another object",
                |m| m.object_id = ObjectId::try_from_bytes([9; 16]).expect("non-zero"),
                FormatError::Binding,
            ),
            (
                "another DEK",
                |m| m.dek_id = DekId::try_from_bytes([9; 16]).expect("non-zero"),
                FormatError::Binding,
            ),
            (
                "another author",
                |m| m.author_device_id = device(9),
                FormatError::Binding,
            ),
        ];
        for (name, edit, expected) in cases {
            let mut broken_manifest = manifest(3);
            edit(&mut broken_manifest);
            assert_eq!(seal(&broken_manifest), write(expected), "writer: {name}");
            // The same manifest, made into a blob by hand, is what the reader refuses.
            assert_eq!(
                opened(&broken(&broken_manifest), broken_manifest.object_version).map(|_| ()),
                Err(ReadError::Format(expected)),
                "reader: {name}"
            );
        }
        // A manifest that breaks no rule is written and read.
        assert!(seal(&manifest(3)).is_ok());
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn the_length_check_is_exact_and_the_envelope_costs_106_bytes() {
        let overhead = cx_aead::OVERHEAD;
        assert_eq!(check_sealed_len(MAX_MANIFEST_LEN - overhead), Ok(()));
        assert_eq!(
            check_sealed_len(MAX_MANIFEST_LEN - overhead + 1),
            Err(FormatError::Limit)
        );
        assert_eq!(check_sealed_len(usize::MAX), Err(FormatError::Limit));
        assert_eq!(MAX_MANIFEST_LEN as u64, crate::pack::MAX_BLOB_LEN);
        // The body of the largest envelope: 106 bytes of array, byte-string heads, signer and
        // signature around it.
        let key_id = device_key().verifying_key().key_id();
        let body_len = MAX_MANIFEST_LEN - overhead - 106;
        let at_limit = encode_envelope(&vec![0; body_len], &key_id, &[0; 64]).expect("encodes");
        assert_eq!(at_limit.len() + overhead, MAX_MANIFEST_LEN);
        assert_eq!(check_sealed_len(at_limit.len()), Ok(()));
        let over = encode_envelope(&vec![0; body_len + 1], &key_id, &[0; 64]).expect("encodes");
        assert_eq!(check_sealed_len(over.len()), Err(FormatError::Limit));
    }

    #[test]
    fn the_cbor_item_limit_is_never_reached_before_the_size_limit() {
        // A chunk-ref of the smallest values takes 72 bytes, so the 2^22 items that FS-11 allows
        // (838,855 chunk-refs of 5 items) would need more than the 16 MiB of one document.
        let (one, none) = (manifest(1), manifest(0));
        let ref_len = one.encode().expect("encodes").len() - none.encode().expect("encodes").len();
        let mut smallest = manifest(1);
        smallest.chunks[0].ct_len = 72;
        smallest.chunks[0].plain_len = 0;
        smallest.plaintext_len = 0;
        let smallest_len =
            smallest.encode().expect("encodes").len() - none.encode().expect("encodes").len();
        assert!(ref_len >= smallest_len);
        assert_eq!(smallest_len, 72);
        let max_refs_by_items = ((1u64 << 22) - 27) / 5;
        assert_eq!(max_refs_by_items, 838_855);
        assert!(max_refs_by_items * 72 > 16 * 1024 * 1024);
    }

    /// A manifest of `count` chunks whose body is `target` bytes, the chunk-refs being 79 bytes
    /// each except for a few that are shrunk by narrowing their lengths.
    fn manifest_with_body_len(count: usize, target: usize) -> Manifest {
        let chunk = |n: usize| {
            let mut blob = [0u8; 32];
            blob[..8].copy_from_slice(&(n as u64 + 1).to_be_bytes());
            ManifestChunk {
                blob_id: BlobId::try_from_bytes(blob).expect("non-zero"),
                ct_len: 70_000,
                plain_len: 70_000,
                ct_hash: Hash32::try_from_bytes([9; 32]).expect("non-zero"),
            }
        };
        let mut manifest = manifest(0);
        manifest.chunks = (0..count).map(chunk).collect();
        let total = |m: &Manifest| m.chunks.iter().map(|c| c.plain_len).sum::<u64>();
        manifest.plaintext_len = total(&manifest);
        let mut excess = manifest.encode().expect("encodes").len() - target;
        // A chunk-ref narrows by 2 or 3 (ct_len) and by 2, 3 or 4 (plain_len): any of 2 to 7.
        let mut at = 0;
        while excess > 0 {
            let mut step = excess.min(7);
            if excess - step == 1 {
                step -= 1;
            }
            let (ct_len, plain_len) = match step {
                2 => (70_000, 1_000),
                3 => (70_000, 100),
                4 => (70_000, 10),
                5 => (1_000, 100),
                6 => (100, 100),
                7 => (100, 10),
                other => panic!("no shrink of {other}"),
            };
            manifest.chunks[at].ct_len = ct_len;
            manifest.chunks[at].plain_len = plain_len;
            excess -= step;
            at += 1;
        }
        manifest.plaintext_len = total(&manifest);
        manifest
    }

    #[test]
    #[ignore = "slow: seals, signs and opens a manifest of 16 MiB in unoptimised code"]
    fn the_largest_manifest_seals_and_one_byte_more_does_not() {
        let body_len = MAX_MANIFEST_LEN - cx_aead::OVERHEAD - 106;
        // 79-byte chunk-refs: this many fit, and one more does not.
        let count = (body_len - 215) / 79 + 2;
        let at_limit = manifest_with_body_len(count, body_len);
        assert_eq!(at_limit.encode().expect("encodes").len(), body_len);
        let sealed = seal(&at_limit).expect("seals at exactly the limit");
        assert_eq!(sealed.sealed().len(), MAX_MANIFEST_LEN);
        let verifier = device_key().verifying_key();
        let opened = open(&sealed, &verifier, AUTHOR, 1).expect("opens");
        assert_eq!(opened, at_limit);

        let over = manifest_with_body_len(count, body_len + 1);
        assert_eq!(seal(&over), write(FormatError::Limit));
    }

    #[test]
    fn the_plaintext_mac_is_keyed_per_object() {
        let one = keys().plaintext_mac().update(b"hello").finalize();
        let again = keys()
            .plaintext_mac()
            .update(b"he")
            .update(b"llo")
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
