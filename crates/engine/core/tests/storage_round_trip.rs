//! The storage path as a caller sees it, through the public API only: chunk, seal, pack, shard,
//! then back through the shard's hashes, the pack header and the blobs, and a signed manifest
//! over the chunk list. Round trips of empty, small, large and secret-class objects, and the
//! tampering each layer must catch (T-47, FS-63, FS-64, M-8).

use crypthix_core::blob::{
    BlobContext, ChunkEntry, ChunkKeys, ObjectClass, ObjectOpener, ObjectSealer,
};
use crypthix_core::chunk::{Chunks, GearTable};
use crypthix_core::compress::{Compressor, Decompressor};
use crypthix_core::error::ReadError;
use crypthix_core::manifest::{
    Manifest, ManifestChunk, ManifestKeys, ManifestSigner, check_chain, open_manifest,
    seal_manifest,
};
use crypthix_core::pack::{LocKey, PackKeys, PackKind, build_pack, open_pack_header};
use crypthix_core::shard::{ShardExpect, build_shard, open_shard};
use crypthix_crypto::hash::{self, Hash32};
use crypthix_crypto::key::KdfKey;
use crypthix_crypto::label::HashLabel;
use crypthix_crypto::sign::SigningKey;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{DekId, DeviceId, ObjectId, PackId, ShardId, VaultId};

const VAULT: [u8; 16] = [1; 16];
const OBJECT: [u8; 16] = [2; 16];
const DEK: [u8; 16] = [3; 16];
const DEVICE: [u8; 16] = [5; 16];

/// Bytes that do not compress, the same every run.
fn noise(len: usize) -> Vec<u8> {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_be_bytes()[0]
        })
        .collect()
}

fn context() -> BlobContext {
    BlobContext::new(
        VaultId::try_from_bytes(VAULT).expect("non-zero"),
        ObjectId::try_from_bytes(OBJECT).expect("non-zero"),
        DekId::try_from_bytes(DEK).expect("non-zero"),
    )
}

/// A sealed chunk: what the manifest lists and the blob that goes into a pack.
struct Blob {
    entry: ChunkEntry,
    sealed: Vec<u8>,
}

fn seal_object(data: &[u8], class: ObjectClass) -> Vec<Blob> {
    let dek = KdfKey::from_bytes([6; 32]).expect("non-zero");
    let keys = ChunkKeys::derive(&dek, &[7; 32], context()).expect("keys");
    let gear = GearTable::derive(
        &KdfKey::from_bytes([8; 32]).expect("non-zero"),
        context().vault_id(),
    )
    .expect("gear");
    let chunks = Chunks::new(&gear, class, data);
    let mut sealer = ObjectSealer::new(&keys, chunks.object_shape());
    let mut compressor = Compressor::new().expect("zstd");
    let mut blobs = Vec::new();
    for chunk in chunks.chunk_refs() {
        let made = sealer.seal(&mut compressor, chunk).expect("seals");
        blobs.push(Blob {
            entry: *made.entry(),
            sealed: made.into_sealed(),
        });
    }
    sealer.finish().expect("the whole object was sealed");
    blobs
}

fn pack_keys(pack: u8) -> PackKeys {
    PackKeys::derive(
        &KdfKey::from_bytes([9; 32]).expect("non-zero"),
        VaultId::try_from_bytes(VAULT).expect("non-zero"),
        PackId::try_from_bytes([pack; 16]).expect("non-zero"),
    )
    .expect("pack keys")
}

/// Stores `blobs` in packs of at most `per_pack` blobs, each as its one shard, and gives back
/// every blob's bytes as read through the shard and the pack header, in order.
fn through_shards(blobs: &[Blob], per_pack: usize) -> Vec<Vec<u8>> {
    let mut read = Vec::new();
    for (n, group) in blobs.chunks(per_pack).enumerate() {
        let keys = pack_keys(u8::try_from(n + 1).expect("few packs"));
        let to_pack: Vec<(LocKey, &[u8])> = group
            .iter()
            .map(|blob| {
                (
                    LocKey::data(context().object_id(), blob.entry.blob_id()),
                    blob.sealed.as_slice(),
                )
            })
            .collect();
        let pack = build_pack(&keys, PackKind::Data, &to_pack).expect("packs");
        assert_eq!(pack.bytes().len(), 1 << pack.size_class());
        let shard = build_shard(&keys, &pack).expect("shards");
        let expect = ShardExpect::new(
            *shard.shard_id(),
            0,
            1,
            0,
            pack.size_class(),
            hash::hash(HashLabel::Pack, pack.bytes()),
        );
        let verified = open_shard(&keys, &expect, shard.bytes()).expect("the shard opens");
        let entries: Vec<_> = open_pack_header(&keys, PackKind::Data, &verified)
            .expect("the header opens")
            .collect();
        assert_eq!(entries.len(), group.len());
        for entry in &entries {
            read.push(verified.blob(entry).expect("in the body").to_vec());
        }
    }
    read
}

fn manifest_of(
    blobs: &[Blob],
    sealed: &[Vec<u8>],
    plaintext: &[u8],
    class: ObjectClass,
    mac: Hash32,
) -> Manifest {
    let chunks: Vec<ManifestChunk> = blobs
        .iter()
        .zip(sealed)
        .map(|(blob, bytes)| ManifestChunk {
            blob_id: *blob.entry.blob_id(),
            ct_len: bytes.len() as u64,
            plain_len: blob.entry.plain_len(),
            ct_hash: hash::hash(HashLabel::Blob, bytes),
        })
        .collect();
    Manifest {
        vault_id: VaultId::try_from_bytes(VAULT).expect("non-zero"),
        object_id: ObjectId::try_from_bytes(OBJECT).expect("non-zero"),
        object_version: 1,
        prev_manifest_hash: None,
        class,
        dek_id: DekId::try_from_bytes(DEK).expect("non-zero"),
        plaintext_len: plaintext.len() as u64,
        plaintext_mac: mac,
        chunks,
        author_device_id: DeviceId::try_from_bytes(DEVICE).expect("non-zero"),
        created_at: 1_700_000_000,
        fs_attrs: None,
    }
}

/// Writes `data` as an object of `class` and reads it back, checking every step; returns the
/// number of chunks.
fn round_trip(data: &[u8], class: ObjectClass, per_pack: usize) -> usize {
    let blobs = seal_object(data, class);
    let sealed = through_shards(&blobs, per_pack);
    assert_eq!(sealed.len(), blobs.len());

    // The manifest: the plaintext MAC of the source, the chunk list, a device signature.
    let keys = ManifestKeys::derive(
        &KdfKey::from_bytes([6; 32]).expect("non-zero"),
        &[7; 32],
        context(),
    )
    .expect("manifest keys");
    let mac = keys.plaintext_mac().update(data).finalize();
    let manifest = manifest_of(&blobs, &sealed, data, class, mac);
    let device = SigningKey::from_seed(&[8; 32]).expect("seed");
    let author = DeviceId::try_from_bytes(DEVICE).expect("non-zero");
    let stored = seal_manifest(&keys, &device, author, &manifest).expect("seals");
    let verifier = device.verifying_key();
    let signer = ManifestSigner::from_verified(&verifier, author);
    let opened = open_manifest(&keys, &signer, 1, stored.blob_id(), stored.sealed())
        .expect("the manifest opens");
    assert_eq!(opened, manifest);
    assert_eq!(check_chain(None, &opened), Ok(()));

    // The read path: each blob opened under the listed entry, the plaintext rebuilt and its MAC
    // compared with the manifest's (FS-69).
    let chunk_keys = ChunkKeys::derive(
        &KdfKey::from_bytes([6; 32]).expect("non-zero"),
        &[7; 32],
        context(),
    )
    .expect("keys");
    let chunk_opener = ObjectOpener::new(&chunk_keys, class, opened.chunks.len() as u64);
    let mut decompressor = Decompressor::new();
    let mut rebuilt = Vec::new();
    let mut check = keys.plaintext_mac();
    for (listed, bytes) in opened.chunks.iter().zip(&sealed) {
        assert_eq!(hash::hash(HashLabel::Blob, bytes), listed.ct_hash);
        let entry = ChunkEntry::new(listed.blob_id, listed.plain_len);
        let chunk = chunk_opener
            .open(&mut decompressor, &entry, bytes)
            .expect("opens");
        check.update(chunk.as_slice());
        rebuilt.extend_from_slice(chunk.as_slice());
    }
    assert_eq!(rebuilt, data);
    assert_eq!(check.finalize(), opened.plaintext_mac);
    blobs.len()
}

#[test]
fn an_empty_object_has_a_manifest_and_no_blobs() {
    assert_eq!(round_trip(&[], ObjectClass::Ordinary, 8), 0);
    assert_eq!(round_trip(&[], ObjectClass::Secret, 8), 0);
}

#[test]
fn a_small_object_is_one_chunk_in_the_smallest_pack_class() {
    assert_eq!(round_trip(b"hello", ObjectClass::Ordinary, 8), 1);
    let blobs = seal_object(b"hello", ObjectClass::Ordinary);
    let keys = pack_keys(1);
    let entry = (
        LocKey::data(context().object_id(), blobs[0].entry.blob_id()),
        blobs[0].sealed.as_slice(),
    );
    assert_eq!(
        build_pack(&keys, PackKind::Data, &[entry])
            .expect("packs")
            .size_class(),
        18
    );
}

#[test]
fn large_objects_of_both_classes_round_trip_through_several_packs() {
    let data = noise(5 * 1024 * 1024 + 123);
    let chunks = round_trip(&data, ObjectClass::Ordinary, 4);
    assert!(chunks > 4, "{chunks} chunks");
    // Secret objects are cut at fixed 1 MiB: 2.5 MiB is three chunks.
    assert_eq!(
        round_trip(
            &data[..2 * 1024 * 1024 + 512 * 1024],
            ObjectClass::Secret,
            8
        ),
        3
    );
}

#[test]
fn tampering_is_caught_by_the_layer_that_owns_it() {
    let data = noise(300 * 1024);
    let blobs = seal_object(&data, ObjectClass::Ordinary);
    let keys = pack_keys(1);
    let to_pack: Vec<(LocKey, &[u8])> = blobs
        .iter()
        .map(|blob| {
            (
                LocKey::data(context().object_id(), blob.entry.blob_id()),
                blob.sealed.as_slice(),
            )
        })
        .collect();
    let pack = build_pack(&keys, PackKind::Data, &to_pack).expect("packs");
    let shard = build_shard(&keys, &pack).expect("shards");
    let expect = ShardExpect::new(
        *shard.shard_id(),
        0,
        1,
        0,
        pack.size_class(),
        hash::hash(HashLabel::Pack, pack.bytes()),
    );

    // A byte changed in a blob inside the stored shard: its hash no longer matches its name,
    // so nothing is decoded (FS-63), however far into the pack the byte lies.
    for at in [0, 20, 188, 188 + 100, shard.bytes().len() - 1] {
        let mut bytes = shard.bytes().to_vec();
        bytes[at] ^= 1;
        let error = open_shard(&keys, &expect, &bytes).unwrap_err();
        assert_eq!(
            error,
            ReadError::Format(FormatError::ShardHash),
            "byte {at}"
        );
    }
    // The shard under another name, or the right bytes against another pack record.
    let renamed = ShardExpect::new(
        ShardId::try_from_bytes([9; 32]).expect("non-zero"),
        0,
        1,
        0,
        pack.size_class(),
        hash::hash(HashLabel::Pack, pack.bytes()),
    );
    assert!(open_shard(&keys, &renamed, shard.bytes()).is_err());
    let mut other_hash = expect;
    other_hash.pack_hash = Hash32::try_from_bytes([1; 32]).expect("non-zero");
    assert!(open_shard(&keys, &other_hash, shard.bytes()).is_err());

    // A blob changed before it was packed has a pack and shard that hash fine, and the AEAD
    // of the blob still catches it.
    let mut broken = blobs[0].sealed.clone();
    broken[80] ^= 1;
    let chunk_keys = ChunkKeys::derive(
        &KdfKey::from_bytes([6; 32]).expect("non-zero"),
        &[7; 32],
        context(),
    )
    .expect("keys");
    let chunk_opener = ObjectOpener::new(&chunk_keys, ObjectClass::Ordinary, blobs.len() as u64);
    let mut decompressor = Decompressor::new();
    let error = chunk_opener
        .open(&mut decompressor, &blobs[0].entry, &broken)
        .unwrap_err();
    assert_eq!(error, ReadError::Format(FormatError::Decrypt));
}

#[test]
fn a_manifest_is_refused_for_another_object_a_tampered_byte_or_a_wrong_signer() {
    let manifest_keys = ManifestKeys::derive(
        &KdfKey::from_bytes([6; 32]).expect("non-zero"),
        &[7; 32],
        context(),
    )
    .expect("manifest keys");
    let data = noise(200 * 1024);
    let blobs = seal_object(&data, ObjectClass::Ordinary);
    let sealed: Vec<Vec<u8>> = blobs.iter().map(|blob| blob.sealed.clone()).collect();
    let mac = manifest_keys.plaintext_mac().update(&data).finalize();
    let manifest = manifest_of(&blobs, &sealed, &data, ObjectClass::Ordinary, mac);
    let device = SigningKey::from_seed(&[8; 32]).expect("seed");
    let author = DeviceId::try_from_bytes(DEVICE).expect("non-zero");

    // A writer refuses a manifest that no reader would accept.
    let mut wrong_sum = manifest.clone();
    wrong_sum.plaintext_len += 1;
    assert!(seal_manifest(&manifest_keys, &device, author, &wrong_sum).is_err());
    assert!(
        seal_manifest(
            &manifest_keys,
            &device,
            DeviceId::try_from_bytes([6; 16]).expect("non-zero"),
            &manifest
        )
        .is_err()
    );

    let stored = seal_manifest(&manifest_keys, &device, author, &manifest).expect("seals");
    let verifier = device.verifying_key();
    let signer = ManifestSigner::from_verified(&verifier, author);
    assert!(
        open_manifest(
            &manifest_keys,
            &signer,
            1,
            stored.blob_id(),
            stored.sealed()
        )
        .is_ok()
    );
    // Another version in the index entry, a changed byte, and another device's key.
    assert!(
        open_manifest(
            &manifest_keys,
            &signer,
            2,
            stored.blob_id(),
            stored.sealed()
        )
        .is_err()
    );
    for at in [0, 40, stored.sealed().len() - 1] {
        let mut bytes = stored.sealed().to_vec();
        bytes[at] ^= 1;
        assert!(open_manifest(&manifest_keys, &signer, 1, stored.blob_id(), &bytes).is_err());
    }
    let other = SigningKey::from_seed(&[9; 32])
        .expect("seed")
        .verifying_key();
    let wrong = ManifestSigner::from_verified(&other, author);
    assert!(open_manifest(&manifest_keys, &wrong, 1, stored.blob_id(), stored.sealed()).is_err());
}
