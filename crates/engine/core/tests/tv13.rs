//! Runs TV-13: manifests and the Merkle tree (FS-65 to FS-68).
//!
//! Bodies are given as `body`, the deterministic CBOR of the manifest map. A sealed manifest is
//! the signed envelope `[body, signer, sig]` sealed under `K_man` (FS-65). The `ManifestLimit`
//! group builds its chunk list from `chunkCount`: chunk `i` has the blob ID and the `ct_hash` at
//! bytes `64i` to `64i + 32` and `64i + 32` to `64i + 64` of the keyed XOF under `idKey`, and the
//! lengths `ctLen` and `plainLen`.

#[allow(dead_code, reason = "each runner uses part of the shared helpers")]
mod common;

use crypthix_core::blob::{BlobContext, ObjectClass};
use crypthix_core::error::{ReadError, WriteError};
use crypthix_core::manifest::{
    ChunkLeaf, FsAttrs, Manifest, ManifestChunk, ManifestKeys, ManifestSigner, check_chain,
    merkle_root, open_manifest, seal_manifest,
};
use crypthix_crypto::aad::Aad;
use crypthix_crypto::cx_aead;
use crypthix_crypto::hash::{self, Hash32};
use crypthix_crypto::key::{KdfKey, XofKey};
use crypthix_crypto::label::{AadLabel, HashLabel, SigLabel};
use crypthix_crypto::mac;
use crypthix_crypto::sign::{SigningKey, VerifyingKey};
use crypthix_types::cbor::{Encoder, Limits};
use crypthix_types::id::{BlobId, DekId, DeviceId, ObjectId, VaultId};
use crypthix_types::preamble::Preamble;
use crypthix_types::registry::NestedType;
use serde_json::Value;

use common::{VectorSet, comment, expect, usize_of};

const FILE: &str = "crypthix/v0/tv-13-manifest.json";

/// The groups of TV-13 and their sizes.
const GROUPS: [(&str, usize); 6] = [
    ("MerkleRoot", 14),
    ("ManifestBody", 79),
    ("ChainCheck", 10),
    ("ManifestSeal", 3),
    ("ManifestOpen", 42),
    ("ManifestLimit", 2),
];

fn hash32(bytes: &[u8]) -> Hash32 {
    Hash32::try_from_bytes(bytes.try_into().expect("32 bytes")).expect("non-zero")
}

fn blob_id(bytes: &[u8]) -> BlobId {
    BlobId::try_from_bytes(bytes.try_into().expect("32 bytes")).expect("non-zero")
}

fn read_name(error: ReadError) -> &'static str {
    match error {
        ReadError::Format(error) => error.name(),
        other => panic!("not a format error: {other:?}"),
    }
}

fn write_name(error: WriteError) -> &'static str {
    match error {
        WriteError::Format(error) => error.name(),
        other => panic!("not a format error: {other:?}"),
    }
}

fn keys(test: &Value) -> ManifestKeys {
    let context = BlobContext::new(
        VaultId::try_from_bytes(common::input_array(test, "vaultId")).expect("non-zero"),
        ObjectId::try_from_bytes(common::input_array(test, "objectId")).expect("non-zero"),
        DekId::try_from_bytes(common::input_array(test, "dekId")).expect("non-zero"),
    );
    ManifestKeys::derive(
        &KdfKey::from_bytes(common::input_array(test, "dek")).expect("non-zero key"),
        &common::input_array(test, "dekSalt"),
        context,
    )
    .expect("keys")
}

/// A version number given as decimal text, since JSON integers stop at 2^63 − 1.
fn decimal(test: &Value, key: &str, output: bool) -> u64 {
    let value = if output {
        &test[key]
    } else {
        &test["inputs"][key]
    };
    value
        .as_str()
        .unwrap_or_else(|| panic!("text {key}"))
        .parse()
        .expect("a decimal number")
}

fn leaves(blob_ids: &[u8], ct_hashes: &[u8], plain_lens: &[u64]) -> Vec<ChunkLeaf> {
    plain_lens
        .iter()
        .enumerate()
        .map(|(i, plain_len)| ChunkLeaf {
            blob_id: blob_id(&blob_ids[i * 32..(i + 1) * 32]),
            ct_hash: hash32(&ct_hashes[i * 32..(i + 1) * 32]),
            plain_len: u32::try_from(*plain_len).expect("fits the tree"),
        })
        .collect()
}

fn check_merkle(test: &Value) {
    let blob_ids = common::input(test, "blobIds");
    let ct_hashes = common::input(test, "ctHashes");
    let lens = common::input_ints(test, "plainLens");
    let list = leaves(&blob_ids, &ct_hashes, &lens);
    let root = merkle_root(&list);
    assert_eq!(
        root.as_bytes(),
        common::output(test, "root").as_slice(),
        "{}",
        comment(test)
    );
    // The root commits to the order, the content and the count (FS-66).
    if list.len() >= 2 {
        let mut swapped = list.clone();
        swapped.swap(0, 1);
        assert_ne!(merkle_root(&swapped), root, "{}: order", comment(test));
        assert_ne!(
            merkle_root(&list[1..]),
            root,
            "{}: first dropped",
            comment(test)
        );
    }
    if !list.is_empty() {
        assert_ne!(
            merkle_root(&list[..list.len() - 1]),
            root,
            "{}: last dropped",
            comment(test)
        );
        let mut more = list.clone();
        more.push(*list.last().expect("non-empty"));
        assert_ne!(merkle_root(&more), root, "{}: last repeated", comment(test));
        let mut changed = list.clone();
        changed[0].plain_len ^= 1;
        assert_ne!(merkle_root(&changed), root, "{}: a length", comment(test));
    }
}

fn check_body(test: &Value) {
    let body = common::input(test, "body");
    match Manifest::decode(&body) {
        Ok(manifest) => {
            assert_eq!(expect(test), "Ok", "{}: decoded", comment(test));
            assert_eq!(
                manifest.object_version,
                decimal(test, "objectVersion", true)
            );
            assert_eq!(
                manifest.chunks.len() as u64,
                common::output_int(test, "chunkCount")
            );
            // The attributes the case names, and none for a case that names none.
            let wanted = test.get("fsMode").is_some().then(|| {
                FsAttrs::new(
                    u16::try_from(common::output_int(test, "fsMode")).expect("a mode"),
                    common::output_int(test, "fsMtimeNs"),
                )
                .expect("valid attributes")
            });
            assert_eq!(manifest.fs_attrs, wanted, "{}: fs_attrs", comment(test));
            let again = manifest.encode().expect("a decoded manifest encodes");
            // A body a writer would produce re-encodes to itself; one with keys a Phase 1 reader
            // does not know is read and not rewritten.
            assert_eq!(
                again == body,
                common::output_int(test, "reencodes") == 1,
                "{}: re-encoding",
                comment(test)
            );
            assert_eq!(Manifest::decode(&again).as_ref(), Ok(&manifest));
        }
        Err(error) => assert_eq!(error.name(), expect(test), "{}", comment(test)),
    }
}

fn check_chain_case(test: &Value) {
    let manifest = Manifest::decode(&common::input(test, "body")).expect("a manifest");
    let version = decimal(test, "previousVersion", false);
    let hash = hash32(&common::input(test, "previousBlobHash"));
    let previous = (version != 0).then_some((version, &hash));
    match check_chain(previous, &manifest) {
        Ok(()) => assert_eq!(expect(test), "Ok", "{}", comment(test)),
        Err(error) => assert_eq!(error.name(), expect(test), "{}", comment(test)),
    }
}

fn signing_key(test: &Value) -> SigningKey {
    SigningKey::from_seed(&common::input_array(test, "deviceSeed")).expect("a seed")
}

fn manifest_aad(keys: &ManifestKeys, version: u64, blob_id: &BlobId) -> Aad {
    let context = keys.context();
    Aad::new(AadLabel::Manifest)
        .field(context.vault_id().as_bytes())
        .field(context.object_id().as_bytes())
        .field(context.dek_id().as_bytes())
        .u64be(version)
        .field(blob_id.as_bytes())
}

fn check_seal(test: &Value) {
    let keys = keys(test);
    let device = signing_key(test);
    let verifier = device.verifying_key();
    assert_eq!(
        verifier.as_bytes().as_slice(),
        common::output(test, "publicKey"),
        "{}",
        comment(test)
    );
    assert_eq!(
        verifier.key_id().as_bytes().as_slice(),
        common::output(test, "keyId"),
        "{}",
        comment(test)
    );
    let body = common::input(test, "body");
    let context = Preamble::synthetic_context(NestedType::Manifest);
    let signature = device
        .sign(SigLabel::Manifest, &context, &body)
        .expect("signs");
    assert_eq!(
        signature.as_bytes().as_slice(),
        common::output(test, "signature"),
        "{}",
        comment(test)
    );
    let mut encoder = Encoder::new();
    encoder
        .array(|e| {
            e.bytes(&body);
            e.bytes(verifier.key_id().as_bytes());
            e.bytes(signature.as_bytes());
            Ok(())
        })
        .expect("an envelope");
    let envelope = encoder.finish(&Limits::FORMAT_0).expect("one item");
    assert_eq!(
        envelope,
        common::output(test, "envelope"),
        "{}",
        comment(test)
    );
    let manifest = Manifest::decode(&body).expect("a manifest");
    let id = blob_id(&common::input(test, "blobId"));
    let aad = manifest_aad(&keys, manifest.object_version, &id);
    let a = hash::hash(HashLabel::CxAad, aad.as_bytes());
    let nonce = cx_aead::hedged_nonce(
        keys.seal_key(),
        &a,
        &envelope,
        &common::input_array(test, "rand"),
    );
    assert_eq!(
        nonce.as_slice(),
        common::output(test, "nonce"),
        "{}",
        comment(test)
    );
    let sealed = cx_aead::seal_with_nonce(keys.seal_key(), &aad, &envelope, &nonce);
    assert_eq!(sealed, common::output(test, "sealed"), "{}", comment(test));

    let device_id =
        DeviceId::try_from_bytes(common::input_array(test, "deviceId")).expect("non-zero");
    let signer = ManifestSigner::from_verified(&verifier, device_id);
    let opened =
        open_manifest(&keys, &signer, manifest.object_version, &id, &sealed).expect("opens");
    assert_eq!(opened, manifest, "{}", comment(test));
    // The real writer, with its own randomness and blob ID, gives a manifest that opens too.
    let written = seal_manifest(&keys, &device, device_id, &manifest).expect("seals");
    let again = open_manifest(
        &keys,
        &signer,
        manifest.object_version,
        written.blob_id(),
        written.sealed(),
    )
    .expect("opens");
    assert_eq!(again, manifest, "{}", comment(test));
}

fn check_open(test: &Value) {
    let keys = keys(test);
    let key = VerifyingKey::from_bytes(&common::input_array(test, "signerKey")).expect("a key");
    let device_id =
        DeviceId::try_from_bytes(common::input_array(test, "signerDeviceId")).expect("non-zero");
    let signer = ManifestSigner::from_verified(&key, device_id);
    let result = open_manifest(
        &keys,
        &signer,
        decimal(test, "objectVersion", false),
        &blob_id(&common::input(test, "blobId")),
        &common::input(test, "sealed"),
    );
    match result {
        Ok(manifest) => {
            assert_eq!(expect(test), "Ok", "{}: opened", comment(test));
            assert_eq!(
                Manifest::decode(&common::output(test, "body")).as_ref(),
                Ok(&manifest),
                "{}",
                comment(test)
            );
        }
        Err(error) => assert_eq!(read_name(error), expect(test), "{}", comment(test)),
    }
}

fn check_limit(test: &Value) {
    let keys = keys(test);
    let device = signing_key(test);
    let count = usize_of(common::int(test, "chunkCount"));
    let id_key = XofKey::from_bytes(common::input_array(test, "idKey")).expect("non-zero key");
    let mut stream = vec![0u8; count * 64];
    mac::xof(&id_key, &mut stream);
    let (ct_len, plain_len) = (common::int(test, "ctLen"), common::int(test, "plainLen"));
    let context = keys.context();
    let device_id =
        DeviceId::try_from_bytes(common::input_array(test, "deviceId")).expect("non-zero");
    let manifest = Manifest {
        vault_id: *context.vault_id(),
        object_id: *context.object_id(),
        object_version: 1,
        prev_manifest_hash: None,
        class: ObjectClass::Ordinary,
        dek_id: *context.dek_id(),
        plaintext_len: plain_len * count as u64,
        plaintext_mac: hash32(&common::input(test, "plaintextMac")),
        chunks: stream
            .chunks(64)
            .map(|pair| ManifestChunk {
                blob_id: blob_id(&pair[..32]),
                ct_len,
                plain_len,
                ct_hash: hash32(&pair[32..]),
            })
            .collect(),
        author_device_id: device_id,
        created_at: common::int(test, "createdAt"),
        fs_attrs: None,
    };
    match seal_manifest(&keys, &device, device_id, &manifest) {
        Ok(sealed) => {
            assert_eq!(expect(test), "Ok", "{}: written", comment(test));
            assert_eq!(
                sealed.sealed().len() as u64,
                common::output_int(test, "sealedLen")
            );
            let verifier = device.verifying_key();
            let signer = ManifestSigner::from_verified(&verifier, device_id);
            let opened = open_manifest(&keys, &signer, 1, sealed.blob_id(), sealed.sealed())
                .expect("the largest manifest opens");
            assert_eq!(opened, manifest);
        }
        Err(error) => assert_eq!(write_name(error), expect(test), "{}", comment(test)),
    }
}

fn run(only_limit: bool) {
    let set = VectorSet::load_exact(FILE, &GROUPS);
    for group in &set.test_groups {
        if (group.kind == "ManifestLimit") != only_limit {
            continue;
        }
        for test in &group.tests {
            match group.kind.as_str() {
                "MerkleRoot" => check_merkle(test),
                "ManifestBody" => check_body(test),
                "ChainCheck" => check_chain_case(test),
                "ManifestSeal" => check_seal(test),
                "ManifestOpen" => check_open(test),
                "ManifestLimit" => check_limit(test),
                other => panic!("unknown group {other}"),
            }
        }
    }
}

#[test]
fn manifests() {
    run(false);
}

/// The largest manifest and one chunk more: 16 MiB sealed and opened, so it is a separate test.
#[test]
fn the_most_a_manifest_holds() {
    run(true);
}
