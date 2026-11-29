//! Runs TV-12 for k = 1 and m = 0: shards (FS-61 to FS-64).
//!
//! A shard file is `preamble ‖ sealed header ‖ stripe`. The `ShardOpen` group gives the three
//! pieces: the stripe is the first `length` bytes of the keyed XOF under `dataKey`, or `zeros`
//! zero bytes; a test may flip bits of the assembled file (`flipAt`, `flipBy`). The record the
//! reader holds is `shardId`, `shardIndex`, `k`, `m`, `sizeClass` and `packHash`. Erasure coding
//! with m > 0 is Phase 4: a Phase 1 reader refuses a shard with k above 1 or m above 0.

#[allow(dead_code, reason = "each runner uses part of the shared helpers")]
mod common;

use crypthix_core::error::ReadError;
use crypthix_core::pack::{LocKey, PackKeys, PackKind, build_pack};
use crypthix_core::shard::{ShardExpect, build_shard, open_shard};
use crypthix_crypto::aad::Aad;
use crypthix_crypto::cx_aead;
use crypthix_crypto::hash::{self, Hash32};
use crypthix_crypto::key::{KdfKey, XofKey};
use crypthix_crypto::label::{AadLabel, HashLabel};
use crypthix_crypto::mac;
use crypthix_types::id::{PackId, ShardId, VaultId};
use serde_json::Value;

use common::VectorSet;

const FILE: &str = "crypthix/v0/tv-12-shard.json";

/// The groups of TV-12 and their sizes.
const GROUPS: [(&str, usize); 3] = [("ShardHeaderSeal", 3), ("ShardBuild", 3), ("ShardOpen", 54)];

fn comment(test: &Value) -> &str {
    test["comment"].as_str().expect("comment")
}

fn expect(test: &Value) -> &str {
    test["expect"].as_str().expect("expect")
}

fn usize_of(value: u64) -> usize {
    usize::try_from(value).expect("fits")
}

fn keys(test: &Value) -> PackKeys {
    PackKeys::derive(
        &KdfKey::from_bytes(common::input_array(test, "packKey")).expect("non-zero key"),
        VaultId::try_from_bytes(common::input_array(test, "vaultId")).expect("non-zero ID"),
        PackId::try_from_bytes(common::input_array(test, "packId")).expect("non-zero ID"),
    )
    .expect("keys")
}

/// The shard header's AAD (FS-62): the preamble's first 16 bytes, then the IDs and the index.
fn header_aad(keys: &PackKeys, context: &[u8; 16], index: u8) -> Aad {
    Aad::with_preamble(AadLabel::ShardHeader, context)
        .field(keys.vault_id().as_bytes())
        .field(keys.pack_id().as_bytes())
        .u8(index)
}

/// The sealed header: the plaintext under `K_sh` with the synthetic nonce of FS-29.
fn seal(keys: &PackKeys, context: &[u8; 16], index: u8, header: &[u8]) -> ([u8; 24], Vec<u8>) {
    let aad = header_aad(keys, context, index);
    let a = hash::hash(HashLabel::CxAad, aad.as_bytes());
    let nonce = cx_aead::synthetic_nonce(keys.shard_nonce_key(), &a, header);
    let sealed = cx_aead::seal_with_nonce(keys.shard_header_key(), &aad, header, &nonce);
    (nonce, sealed)
}

fn preamble_context(bytes: &[u8]) -> [u8; 16] {
    bytes[..16].try_into().expect("16 bytes")
}

fn xof(key: [u8; 32], len: usize) -> Vec<u8> {
    let key = XofKey::from_bytes(key).expect("non-zero key");
    let mut out = vec![0u8; len];
    mac::xof(&key, &mut out);
    out
}

/// The stripe of a test: `dataKey` and `length`, or `zeros`.
fn stripe(test: &Value) -> Vec<u8> {
    if common::has_input(test, "dataKey") {
        xof(
            common::input_array(test, "dataKey"),
            usize_of(common::int(test, "length")),
        )
    } else {
        vec![0; usize_of(common::int(test, "zeros"))]
    }
}

fn error_name(error: ReadError) -> &'static str {
    match error {
        ReadError::Format(error) => error.name(),
        other => panic!("not a format error: {other:?}"),
    }
}

fn check_seal(test: &Value) {
    let keys = keys(test);
    let preamble = common::input(test, "preamble");
    let index = u8::try_from(common::int(test, "shardIndex")).expect("an index");
    let (nonce, sealed) = seal(
        &keys,
        &preamble_context(&preamble),
        index,
        &common::input(test, "header"),
    );
    assert_eq!(
        nonce.as_slice(),
        common::output(test, "nonce"),
        "{}",
        comment(test)
    );
    assert_eq!(sealed, common::output(test, "sealed"), "{}", comment(test));
}

fn check_build(test: &Value) {
    let keys = keys(test);
    let blob = vec![1u8; usize_of(common::int(test, "blobLen"))];
    let loc = LocKey::from_bytes(&common::input(test, "locKey")).expect("a key");
    let pack = build_pack(&keys, PackKind::Data, &[(loc, &blob)]).expect("builds");
    let shard = build_shard(&keys, &pack).expect("builds");
    let bytes = shard.bytes();
    assert_eq!(
        bytes.len() as u64,
        common::output_int(test, "shardLen"),
        "{}: length",
        comment(test)
    );
    assert_eq!(
        &bytes[..20],
        common::output(test, "preamble"),
        "{}: preamble",
        comment(test)
    );
    // The header's first 28 bytes are the vector's, then the hash of the pack, then zeros.
    let mut header = common::output(test, "headerPrefix");
    header.extend_from_slice(hash::hash(HashLabel::Pack, pack.bytes()).as_bytes());
    header.resize(96, 0);
    let (_, sealed) = seal(&keys, &preamble_context(bytes), 0, &header);
    assert_eq!(
        &bytes[20..188],
        sealed,
        "{}: the sealed header",
        comment(test)
    );
    assert_eq!(
        &bytes[188..],
        pack.bytes(),
        "{}: the stripe is the pack",
        comment(test)
    );
    let id = hash::hash(HashLabel::ShardId, bytes);
    assert_eq!(
        shard.shard_id().as_bytes(),
        id.as_bytes(),
        "{}: shard_id",
        comment(test)
    );
    // A rebuilt shard is byte-identical (FS-62).
    let again = build_shard(&keys, &pack).expect("builds again");
    assert_eq!(again.bytes(), bytes, "{}: rebuilt", comment(test));
}

fn check_open(test: &Value) {
    let keys = keys(test);
    let mut file = common::input(test, "preamble");
    file.extend_from_slice(&common::input(test, "sealedHeader"));
    let stripe = stripe(test);
    file.extend_from_slice(&stripe);
    // A header the generator sealed itself is what its plaintext seals to.
    if common::has_input(test, "header") {
        let index = u8::try_from(common::int(test, "shardIndex")).expect("an index");
        let (_, sealed) = seal(
            &keys,
            &preamble_context(&file),
            index,
            &common::input(test, "header"),
        );
        assert_eq!(&file[20..188], sealed, "{}: sealed header", comment(test));
    }
    if common::has_input(test, "flipAt") {
        let at = usize_of(common::int(test, "flipAt"));
        file[at] ^= u8::try_from(common::int(test, "flipBy")).expect("a byte");
    }
    let to_u8 = |name: &str| u8::try_from(common::int(test, name)).expect("a byte");
    let record = ShardExpect::new(
        ShardId::try_from_bytes(common::input_array(test, "shardId")).expect("non-zero"),
        to_u8("shardIndex"),
        to_u8("k"),
        to_u8("m"),
        to_u8("sizeClass"),
        Hash32::try_from_bytes(common::input_array(test, "packHash")).expect("non-zero"),
    );
    match open_shard(&keys, &record, &file) {
        Ok(pack) => {
            assert_eq!(expect(test), "Ok", "{}: opened", comment(test));
            assert_eq!(
                pack.as_bytes(),
                stripe,
                "{}: the pack is the stripe",
                comment(test)
            );
            assert_eq!(u64::from(pack.size_class()), common::int(test, "sizeClass"));
        }
        Err(error) => assert_eq!(error_name(error), expect(test), "{}", comment(test)),
    }
}

#[test]
fn shards() {
    let set = VectorSet::load_exact(FILE, &GROUPS);
    for group in &set.test_groups {
        for test in &group.tests {
            match group.kind.as_str() {
                "ShardHeaderSeal" => check_seal(test),
                "ShardBuild" => check_build(test),
                "ShardOpen" => check_open(test),
                other => panic!("unknown group {other}"),
            }
        }
    }
}
