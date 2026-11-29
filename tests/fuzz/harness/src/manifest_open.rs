//! Reading manifests on hostile input (FS-65 to FS-68).
//!
//! The input is decoded as a body; a body that decodes must encode to something that decodes to
//! the same manifest. It is also signed as a body and sealed in an envelope under the object's
//! own keys, which takes it past the AEAD and the signature to the binding and list checks.

use crypthix_core::blob::BlobContext;
use crypthix_core::error::ReadError;
use crypthix_core::manifest::{Manifest, ManifestKeys, ManifestSigner, open_manifest};
use crypthix_crypto::aad::Aad;
use crypthix_crypto::cx_aead::{self, NonceKind};
use crypthix_crypto::key::KdfKey;
use crypthix_crypto::label::{AadLabel, SigLabel};
use crypthix_crypto::sign::SigningKey;
use crypthix_types::cbor::{Encoder, Limits};
use crypthix_types::id::{BlobId, DekId, DeviceId, ObjectId, VaultId};
use crypthix_types::preamble::Preamble;
use crypthix_types::registry::NestedType;

/// Decodes `data` as a manifest body, then opens it as the body of a signed, sealed manifest.
///
/// # Panics
///
/// If a decoded body does not re-encode to a body that decodes to itself, a failure is not a
/// format error, or an opened manifest differs from what decoding the body alone gives.
pub fn manifest_open(data: &[u8]) {
    let decoded = Manifest::decode(data);
    if let Ok(manifest) = &decoded {
        let again = manifest.encode().expect("a decoded manifest encodes");
        assert_eq!(Manifest::decode(&again).as_ref(), Ok(manifest));
    }

    let context = BlobContext::new(
        VaultId::try_from_bytes([1; 16]).expect("non-zero ID"),
        ObjectId::try_from_bytes([2; 16]).expect("non-zero ID"),
        DekId::try_from_bytes([3; 16]).expect("non-zero ID"),
    );
    let keys = ManifestKeys::derive(
        &KdfKey::from_bytes([6; 32]).expect("non-zero key"),
        &[7; 32],
        context,
    )
    .expect("keys");
    let device = SigningKey::from_seed(&[8; 32]).expect("seed");
    let ctx = Preamble::synthetic_context(NestedType::Manifest);
    let signature = device.sign(SigLabel::Manifest, &ctx, data).expect("signs");
    let mut encoder = Encoder::new();
    encoder
        .array(|e| {
            e.bytes(data);
            e.bytes(device.verifying_key().key_id().as_bytes());
            e.bytes(signature.as_bytes());
            Ok(())
        })
        .expect("an envelope");
    let envelope = encoder.finish(&Limits::FORMAT_0).expect("one item");
    let blob_id = BlobId::try_from_bytes([4; 32]).expect("non-zero ID");
    let version = decoded
        .as_ref()
        .map_or(1, |manifest| manifest.object_version);
    let aad = Aad::new(AadLabel::Manifest)
        .field(keys.context().vault_id().as_bytes())
        .field(keys.context().object_id().as_bytes())
        .field(keys.context().dek_id().as_bytes())
        .u64be(version)
        .field(blob_id.as_bytes());
    let sealed = cx_aead::seal(keys.seal_key(), &aad, &envelope, NonceKind::Hedged).expect("seals");
    let verifier = device.verifying_key();
    let author = decoded
        .as_ref()
        .map_or([5; 16], |manifest| *manifest.author_device_id.as_bytes());
    let signer = ManifestSigner {
        key: &verifier,
        device_id: DeviceId::try_from_bytes(author).expect("non-zero ID"),
    };
    match open_manifest(&keys, &signer, version, &blob_id, &sealed) {
        Ok(opened) => assert_eq!(
            Ok(&opened),
            decoded.as_ref(),
            "opening disagrees with decoding"
        ),
        Err(ReadError::Format(_)) => {}
        Err(other) => panic!("a manifest gave {other:?}, which is not a format error"),
    }
}
