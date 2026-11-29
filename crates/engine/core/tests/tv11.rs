//! Runs TV-11: packs and pack headers (FS-59, FS-60).
//!
//! A pack is `body ‖ fill ‖ sealed header ‖ u32be hdr_len`. The `PackBuild` group runs the
//! writer: blob `i` is its length in bytes of the value `i + 1`, and the random fill is not
//! compared. The `PackHeaderOpen` group assembles a pack from its pieces: `body`, then zeros up
//! to the sealed `header` and the trailer `hdrLen`, in `packLen` bytes (2^`sizeClass` unless a
//! test says otherwise), and hands it to the reader as a pack whose hash was checked.

#[allow(dead_code, reason = "each runner uses part of the shared helpers")]
mod common;

use crypthix_core::error::{ReadError, WriteError};
use crypthix_core::pack::{
    LocKey, PackEntry, PackKeys, PackKind, VerifiedPack, build_pack, open_pack_header,
};
use crypthix_crypto::aad::Aad;
use crypthix_crypto::cx_aead::{self, OVERHEAD};
use crypthix_crypto::hash;
use crypthix_crypto::key::KdfKey;
use crypthix_crypto::label::{AadLabel, HashLabel};
use crypthix_types::id::{PackId, VaultId};
use serde_json::Value;

use common::VectorSet;

const FILE: &str = "crypthix/v0/tv-11-pack.json";

/// The groups of TV-11 and their sizes.
const GROUPS: [(&str, usize); 3] = [
    ("PackBuild", 28),
    ("PackHeaderSeal", 3),
    ("PackHeaderOpen", 69),
];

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

fn kind(code: u64) -> PackKind {
    PackKind::from_code(u8::try_from(code).expect("a code")).expect("a pack kind")
}

fn ints(test: &Value, key: &str) -> Vec<u64> {
    test["inputs"][key]
        .as_array()
        .unwrap_or_else(|| panic!("input {key}"))
        .iter()
        .map(|value| value.as_u64().expect("an integer"))
        .collect()
}

/// The error name of a failed read or write; anything else is a bug in the set-up.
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

/// The pack header's AAD (FS-60).
fn header_aad(keys: &PackKeys, kind: PackKind) -> Aad {
    Aad::new(AadLabel::PackHeader)
        .field(keys.vault_id().as_bytes())
        .field(keys.pack_id().as_bytes())
        .u8(kind.code())
}

/// `body ‖ zeros ‖ header ‖ u32be(hdr_len)` in `pack_len` bytes.
fn assemble(pack_len: usize, body: &[u8], header: &[u8], hdr_len: u32) -> Vec<u8> {
    let mut pack = vec![0u8; pack_len - header.len() - 4];
    pack[..body.len()].copy_from_slice(body);
    pack.extend_from_slice(header);
    pack.extend_from_slice(&hdr_len.to_be_bytes());
    pack
}

fn check_build(test: &Value) {
    let keys = keys(test);
    let kind = kind(common::int(test, "packKind"));
    let key_len = usize_of(common::int(test, "locKeyLen"));
    let loc_keys = common::input(test, "locKeys");
    let lens = ints(test, "blobLens");
    let blobs: Vec<(LocKey, Vec<u8>)> = lens
        .iter()
        .zip(loc_keys.chunks(key_len.max(1)))
        .zip(1u8..)
        .map(|((len, key), value)| {
            (
                LocKey::from_bytes(key).expect("a location key"),
                vec![value; usize_of(*len)],
            )
        })
        .collect();
    assert_eq!(
        blobs.len(),
        lens.len(),
        "{}: one key per blob",
        comment(test)
    );
    let refs: Vec<(LocKey, &[u8])> = blobs
        .iter()
        .map(|(key, blob)| (key.clone(), blob.as_slice()))
        .collect();
    let built = match build_pack(&keys, kind, &refs) {
        Ok(built) => built,
        Err(error) => {
            assert_eq!(write_name(error), expect(test), "{}", comment(test));
            return;
        }
    };
    assert_eq!(expect(test), "Ok", "{}: written", comment(test));
    let size_class = common::output_int(test, "sizeClass");
    assert_eq!(
        u64::from(built.size_class()),
        size_class,
        "{}",
        comment(test)
    );
    let pack = built.bytes();
    assert_eq!(
        pack.len(),
        1usize << size_class,
        "{}: length",
        comment(test)
    );
    let trailer = u32::from_be_bytes(pack[pack.len() - 4..].try_into().expect("4 bytes"));
    assert_eq!(
        u64::from(trailer),
        common::output_int(test, "hdrLen"),
        "{}: hdr_len",
        comment(test)
    );
    let offsets: Vec<u64> = built.entries().iter().map(PackEntry::offset).collect();
    assert_eq!(
        offsets,
        common::output_ints(test, "offsets"),
        "{}",
        comment(test)
    );
    for (entry, blob) in built.entries().iter().zip(&blobs) {
        let at = usize_of(entry.offset());
        assert_eq!(
            &pack[at..at + blob.1.len()],
            blob.1,
            "{}: blob",
            comment(test)
        );
    }
    // The header opens to the entries as written.
    let verified = VerifiedPack::assume_verified(pack, built.size_class());
    let opened: Vec<PackEntry> = open_pack_header(&keys, kind, &verified)
        .expect("the header opens")
        .collect();
    assert_eq!(opened, built.entries(), "{}: entries", comment(test));
    // The unused space is random: not all zero, and not the same in a second pack.
    let body_end = refs.iter().map(|(_, blob)| blob.len()).sum::<usize>();
    let fill_end = pack.len() - 4 - usize_of(common::output_int(test, "hdrLen"));
    if fill_end - body_end >= 64 {
        assert!(
            pack[body_end..fill_end].iter().any(|byte| *byte != 0),
            "{}: random fill",
            comment(test)
        );
        let again = build_pack(&keys, kind, &refs).expect("builds again");
        assert_ne!(
            &pack[body_end..fill_end],
            &again.bytes()[body_end..fill_end],
            "{}: the fill is fresh each time",
            comment(test)
        );
    }
}

fn check_seal(test: &Value) {
    let keys = keys(test);
    let kind = kind(common::int(test, "packKind"));
    let hdr_len = usize_of(common::int(test, "hdrLen"));
    let mut plaintext = common::input(test, "cbor");
    plaintext.resize(hdr_len - OVERHEAD, 0);
    let aad = header_aad(&keys, kind);
    let a = hash::hash(HashLabel::CxAad, aad.as_bytes());
    let nonce = cx_aead::hedged_nonce(
        keys.header_key(),
        &a,
        &plaintext,
        &common::input_array(test, "rand"),
    );
    assert_eq!(
        nonce.as_slice(),
        common::output(test, "nonce"),
        "{}",
        comment(test)
    );
    let sealed = cx_aead::seal_with_nonce(keys.header_key(), &aad, &plaintext, &nonce);
    assert_eq!(sealed, common::output(test, "sealed"), "{}", comment(test));
    // And it opens, in a pack of the smallest class.
    let pack = assemble(1 << 18, &[], &sealed, u32::try_from(hdr_len).expect("fits"));
    let verified = VerifiedPack::assume_verified(&pack, 18);
    open_pack_header(&keys, kind, &verified).expect("opens");
}

fn check_open(test: &Value) {
    let keys = keys(test);
    let kind = kind(common::int(test, "packKind"));
    let header = common::input(test, "header");
    let body = common::input(test, "body");
    let pack_len = usize_of(common::int(test, "packLen"));
    // The sealed header is what its plaintext seals to under the nonce it carries.
    if common::has_input(test, "cbor") {
        let hdr_len = header.len();
        let mut plaintext = common::input(test, "cbor");
        if common::has_input(test, "padAt") {
            plaintext.resize(usize_of(common::int(test, "padAt")), 0);
            plaintext.push(1);
        }
        plaintext.resize(hdr_len - OVERHEAD, 0);
        let nonce: [u8; 24] = header[..24].try_into().expect("a nonce");
        let sealed = cx_aead::seal_with_nonce(
            keys.header_key(),
            &header_aad(&keys, kind),
            &plaintext,
            &nonce,
        );
        assert_eq!(
            sealed,
            header,
            "{}: the header is its plaintext sealed",
            comment(test)
        );
    }
    let pack = assemble(
        pack_len,
        &body,
        &header,
        u32::try_from(common::int(test, "hdrLen")).expect("fits"),
    );
    let size_class = u8::try_from(common::int(test, "sizeClass")).expect("a class");
    let verified = VerifiedPack::assume_verified(&pack, size_class);
    let entries: Vec<PackEntry> = match open_pack_header(&keys, kind, &verified) {
        Ok(entries) => entries.collect(),
        Err(error) => {
            assert_eq!(read_name(error), expect(test), "{}", comment(test));
            return;
        }
    };
    assert_eq!(expect(test), "Ok", "{}: opened", comment(test));
    let key_len = usize_of(common::int(test, "locKeyLen"));
    let loc_keys = common::output(test, "locKeys");
    let offsets = common::output_ints(test, "offsets");
    let lengths = common::output_ints(test, "lengths");
    assert_eq!(entries.len(), offsets.len(), "{}: entries", comment(test));
    for (index, entry) in entries.iter().enumerate() {
        assert_eq!(
            entry.offset(),
            offsets[index],
            "{}: offset {index}",
            comment(test)
        );
        assert_eq!(
            entry.length(),
            lengths[index],
            "{}: length {index}",
            comment(test)
        );
        assert_eq!(
            entry.loc_key().as_bytes(),
            &loc_keys[index * key_len..(index + 1) * key_len],
            "{}: loc_key {index}",
            comment(test)
        );
        // A blob inside the given body is the bytes there.
        let (start, end) = (
            usize_of(entry.offset()),
            usize_of(entry.offset() + entry.length()),
        );
        if end <= body.len() {
            assert_eq!(
                verified.blob(entry).expect("in the body"),
                &body[start..end]
            );
        }
    }
}

#[test]
fn packs_and_pack_headers() {
    let set = VectorSet::load_exact(FILE, &GROUPS);
    for group in &set.test_groups {
        for test in &group.tests {
            match group.kind.as_str() {
                "PackBuild" => check_build(test),
                "PackHeaderSeal" => check_seal(test),
                "PackHeaderOpen" => check_open(test),
                other => panic!("unknown group {other}"),
            }
        }
    }
}
