//! TV-13: manifests and the Merkle tree (FS-65 to FS-68).
//!
//! Written from format spec 11, 7 and 5.3 and RFC 9162 section 2.1.1, not from `crypthix-core`:
//! the body CBOR from [`cbor`], the Merkle tree below, the signature input of FS-13 by hand
//! (the Ed25519 signature itself is `ed25519-dalek`'s, deterministic per RFC 8032), the AAD, the
//! hedged nonce and the seal from [`cx`].

use crypthix_crypto::test_rng::Stream;
use ed25519_dalek::SigningKey;
use ed25519_dalek::ed25519::signature::Signer;

use crate::cbor;
use crate::cx;
use crate::labels;
use crate::pre::Pre;
use crate::test_case::{Input, TestCase};
use crate::tv07;
use crate::vector_set::VectorSet;

fn seed() -> [u8; 32] {
    *blake3::hash(b"crypthix-vector-gen TV-13").as_bytes()
}

fn int(value: usize) -> i64 {
    i64::try_from(value).expect("small")
}

fn int64(value: u64) -> i64 {
    i64::try_from(value).expect("small")
}

// ----------------------------------------------------------------------------------------------
// The Merkle tree of FS-66

fn merkle(prefix: u8, parts: &[&[u8]]) -> [u8; 32] {
    let mut data = vec![prefix];
    for part in parts {
        data.extend_from_slice(part);
    }
    cx::h(labels::full("hash", "merkle-manifest"), &data)
}

#[derive(Clone)]
pub(crate) struct Chunk {
    pub(crate) blob_id: [u8; 32],
    pub(crate) ct_len: u64,
    pub(crate) plain_len: u64,
    pub(crate) ct_hash: [u8; 32],
}

fn leaf(index: u64, chunk: &Chunk) -> [u8; 32] {
    let plain = u32::try_from(chunk.plain_len).expect("a length the tree commits to");
    merkle(
        0x00,
        &[
            &index.to_be_bytes(),
            &chunk.blob_id,
            &chunk.ct_hash,
            &plain.to_be_bytes(),
        ],
    )
}

/// RFC 9162 section 2.1.1: split at the largest power of two below n.
fn tree(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => cx::h(labels::full("hash", "merkle-manifest"), b""),
        1 => leaves[0],
        n => {
            let mut k = 1;
            while k * 2 < n {
                k *= 2;
            }
            merkle(0x01, &[&tree(&leaves[..k]), &tree(&leaves[k..])])
        }
    }
}

pub(crate) fn merkle_root(chunks: &[Chunk]) -> [u8; 32] {
    let leaves: Vec<[u8; 32]> = chunks
        .iter()
        .enumerate()
        .map(|(i, chunk)| leaf(i as u64, chunk))
        .collect();
    merkle(
        0x02,
        &[&(chunks.len() as u64).to_be_bytes(), &tree(&leaves)],
    )
}

// ----------------------------------------------------------------------------------------------
// The manifest body of FS-65

#[derive(Clone)]
pub(crate) struct Mf {
    pub(crate) vault_id: [u8; 16],
    pub(crate) object_id: [u8; 16],
    pub(crate) version: u64,
    pub(crate) prev: Option<[u8; 32]>,
    pub(crate) class: u64,
    pub(crate) dek_id: [u8; 16],
    pub(crate) plaintext_len: u64,
    pub(crate) plaintext_mac: [u8; 32],
    pub(crate) chunks: Vec<Chunk>,
    pub(crate) count: u64,
    pub(crate) root: [u8; 32],
    pub(crate) author: [u8; 16],
    pub(crate) created_at: u64,
    /// `fs_attrs`: the mode and the modification time in nanoseconds; key 1 when present.
    pub(crate) fs: Option<(u64, u64)>,
}

impl Mf {
    /// The consistent manifest of these chunks: the count, the length sum and the root follow.
    pub(crate) fn new(base: &Mf, chunks: Vec<Chunk>) -> Self {
        Self {
            plaintext_len: chunks.iter().map(|c| c.plain_len).sum(),
            count: chunks.len() as u64,
            root: merkle_root(&chunks),
            chunks,
            ..base.clone()
        }
    }

    fn chunk_cbor(c: &Chunk) -> Vec<u8> {
        cbor::array(&[
            cbor::bstr(&c.blob_id),
            cbor::uint(c.ct_len),
            cbor::uint(c.plain_len),
            cbor::bstr(&c.ct_hash),
        ])
    }

    /// The body's map entries, key by key.
    fn entries(&self) -> Vec<(i64, Vec<u8>)> {
        let list: Vec<Vec<u8>> = self.chunks.iter().map(Self::chunk_cbor).collect();
        let fs = self.fs.map(|(mode, mtime)| {
            (
                1,
                cbor::map(&[(-1, cbor::uint(mode)), (-2, cbor::uint(mtime))]),
            )
        });
        let mut entries = vec![
            (-1, cbor::bstr(&self.vault_id)),
            (-2, cbor::bstr(&self.object_id)),
            (-3, cbor::uint(self.version)),
            (-4, self.prev.map_or_else(cbor::null, |p| cbor::bstr(&p))),
            (-5, cbor::uint(self.class)),
            (-6, cbor::bstr(&self.dek_id)),
            (-7, cbor::uint(self.plaintext_len)),
            (-8, cbor::bstr(&self.plaintext_mac)),
            (-9, cbor::array(&list)),
            (-10, cbor::uint(self.count)),
            (-11, cbor::bstr(&self.root)),
            (-12, cbor::bstr(&self.author)),
            (-13, cbor::uint(self.created_at)),
        ];
        entries.extend(fs);
        entries
    }

    pub(crate) fn body(&self) -> Vec<u8> {
        cbor::map(&self.entries())
    }
}

fn replaced(entries: Vec<(i64, Vec<u8>)>, key: i64, value: &[u8]) -> Vec<(i64, Vec<u8>)> {
    entries
        .into_iter()
        .map(|(k, v)| {
            if k == key {
                (k, value.to_vec())
            } else {
                (k, v)
            }
        })
        .collect()
}

fn without(entries: Vec<(i64, Vec<u8>)>, key: i64) -> Vec<(i64, Vec<u8>)> {
    entries.into_iter().filter(|(k, _)| *k != key).collect()
}

fn chunks(stream: &mut Stream, plain_lens: &[u64]) -> Vec<Chunk> {
    plain_lens
        .iter()
        .map(|plain_len| Chunk {
            blob_id: stream.bytes(),
            // A sealed chunk is its padded length plus the seal.
            ct_len: plain_len + plain_len / 8 + 72 + 6,
            plain_len: *plain_len,
            ct_hash: stream.bytes(),
        })
        .collect()
}

// ----------------------------------------------------------------------------------------------
// Keys, signing and sealing

#[derive(Clone)]
pub(crate) struct Ctx {
    pub(crate) dek: [u8; 32],
    pub(crate) dek_salt: [u8; 32],
    pub(crate) vault_id: [u8; 16],
    pub(crate) object_id: [u8; 16],
    pub(crate) dek_id: [u8; 16],
}

impl Ctx {
    fn draw(stream: &mut Stream) -> Self {
        Self {
            dek: stream.bytes(),
            dek_salt: stream.bytes(),
            vault_id: stream.bytes(),
            object_id: stream.bytes(),
            dek_id: stream.bytes(),
        }
    }

    fn inputs(&self) -> Vec<(&'static str, Input)> {
        vec![
            ("dek", Input::bytes(&self.dek)),
            ("dekSalt", Input::bytes(&self.dek_salt)),
            ("vaultId", Input::bytes(&self.vault_id)),
            ("objectId", Input::bytes(&self.object_id)),
            ("dekId", Input::bytes(&self.dek_id)),
        ]
    }

    /// `K_man` (FS-38).
    pub(crate) fn manifest_key(&self) -> [u8; 32] {
        let context = [&self.vault_id[..], &self.object_id, &self.dek_id].concat();
        cx::kdf(
            &self.dek,
            Some(&self.dek_salt),
            labels::full("kdf", "manifest-key"),
            &context,
        )
    }

    /// The AAD of FS-65.
    pub(crate) fn aad(&self, version: u64, blob_id: &[u8; 32]) -> Vec<u8> {
        cx::aad(
            labels::full("aad", "manifest"),
            &[
                &self.vault_id,
                &self.object_id,
                &self.dek_id,
                &version.to_be_bytes(),
                blob_id,
            ],
        )
    }
}

/// A device: its Ed25519 seed, ID, public key and key ID.
#[derive(Clone)]
pub(crate) struct Device {
    pub(crate) seed: [u8; 32],
    pub(crate) id: [u8; 16],
}

impl Device {
    fn draw(stream: &mut Stream) -> Self {
        Self {
            seed: stream.bytes(),
            id: stream.bytes(),
        }
    }

    fn public_key(&self) -> [u8; 32] {
        SigningKey::from_bytes(&self.seed)
            .verifying_key()
            .to_bytes()
    }

    /// `key_id = H(hash/key-id, public key)` (4.1).
    fn key_id(&self) -> [u8; 32] {
        cx::h(labels::full("hash", "key-id"), &self.public_key())
    }

    /// The signature of FS-13 over `body` under `label`, with the context `context`.
    fn sign(&self, label: &str, context: &[u8], key_id: &[u8; 32], body: &[u8]) -> [u8; 64] {
        let input = [
            cx::prefix(label),
            context.to_vec(),
            key_id.to_vec(),
            (body.len() as u64).to_be_bytes().to_vec(),
            body.to_vec(),
        ]
        .concat();
        SigningKey::from_bytes(&self.seed).sign(&input).to_bytes()
    }

    /// The signature of a manifest body: `sig/manifest` and the synthetic preamble 0x20.
    fn sign_manifest(&self, body: &[u8]) -> [u8; 64] {
        self.sign(
            labels::full("sig", "manifest"),
            &synthetic(0x20),
            &self.key_id(),
            body,
        )
    }
}

/// The synthetic preamble of a nested type: the magic, `fmt`, `suite`, the type, `sv` 1, flags 0.
fn synthetic(typ: u8) -> Vec<u8> {
    Pre {
        typ,
        body_len: 0,
        ..Pre::KEYRING
    }
    .bytes()[..16]
        .to_vec()
}

fn envelope(body: &[u8], key_id: &[u8], signature: &[u8]) -> Vec<u8> {
    cbor::array(&[cbor::bstr(body), cbor::bstr(key_id), cbor::bstr(signature)])
}

/// The envelope of a manifest body signed by `device`.
pub(crate) fn signed(device: &Device, body: &[u8]) -> Vec<u8> {
    envelope(body, &device.key_id(), &device.sign_manifest(body))
}

/// Seals `envelope` as the blob `blob_id` of version `version` under `ctx`.
pub(crate) fn seal(
    ctx: &Ctx,
    version: u64,
    blob_id: &[u8; 32],
    envelope: &[u8],
    rand: &[u8; 32],
) -> Vec<u8> {
    let key = ctx.manifest_key();
    let aad = ctx.aad(version, blob_id);
    let nonce = cx::hedged_nonce(&key, &aad, envelope, rand);
    cx::seal(&key, &aad, envelope, &nonce)
}

// ----------------------------------------------------------------------------------------------
// Tests

fn merkle_tests(stream: &mut Stream) -> Vec<TestCase> {
    let mut tests = Vec::new();
    for n in [0usize, 1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17, 33] {
        let lens: Vec<u64> = (0..n as u64).map(|i| 65_536 + i * 1000).collect();
        let list = chunks(stream, &lens);
        let root = merkle_root(&list);
        let comment: &'static str = match n {
            0 => "an empty object: no chunks",
            1 => "one chunk: the tree is the leaf",
            2 => "two chunks: one node",
            3 => "three chunks: the odd one is not repeated",
            4 => "four chunks: a full tree",
            5 => "five chunks: split 4 and 1",
            6 => "six chunks: split 4 and 2",
            7 => "seven chunks: split 4 and 3",
            8 => "eight chunks: a full tree",
            9 => "nine chunks: split 8 and 1",
            15 => "fifteen chunks: split 8 and 7",
            16 => "sixteen chunks: a full tree",
            17 => "seventeen chunks: split 16 and 1",
            _ => "thirty-three chunks: split 32 and 1",
        };
        tests.push(
            TestCase::new(
                comment,
                &["MerkleRoot"],
                "Ok",
                vec![
                    (
                        "blobIds",
                        Input::Bytes(list.iter().flat_map(|c| c.blob_id).collect()),
                    ),
                    (
                        "ctHashes",
                        Input::Bytes(list.iter().flat_map(|c| c.ct_hash).collect()),
                    ),
                    (
                        "plainLens",
                        Input::Ints(lens.iter().map(|l| int64(*l)).collect()),
                    ),
                ],
            )
            .with_outputs(vec![("root", Input::bytes(&root))]),
        );
    }
    tests
}

fn base(stream: &mut Stream) -> Mf {
    let lens = [65_536u64, 300_000, 70_000, 12_345];
    let list = chunks(stream, &lens);
    let empty = Mf {
        vault_id: stream.bytes(),
        object_id: stream.bytes(),
        version: 1,
        prev: None,
        class: 0,
        dek_id: stream.bytes(),
        plaintext_len: 0,
        plaintext_mac: stream.bytes(),
        chunks: Vec::new(),
        count: 0,
        root: [0; 32],
        author: stream.bytes(),
        created_at: 1_790_000_000,
        fs: None,
    };
    Mf::new(&empty, list)
}

fn body_ok(comment: &'static str, flag: &'static str, mf: &Mf, reencodes: bool) -> TestCase {
    body_with(comment, flag, "Ok", mf.body(), Some((mf, reencodes)))
}

fn body_with(
    comment: &'static str,
    flag: &'static str,
    expect: &'static str,
    body: Vec<u8>,
    ok: Option<(&Mf, bool)>,
) -> TestCase {
    let test = TestCase::new(comment, &[flag], expect, vec![("body", Input::Bytes(body))]);
    match ok {
        Some((mf, reencodes)) => test.with_outputs(vec![
            ("objectVersion", Input::text(&mf.version.to_string())),
            ("chunkCount", Input::Int(int(mf.chunks.len()))),
            ("reencodes", Input::Int(i64::from(reencodes))),
        ]),
        None => test,
    }
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn body_tests(stream: &mut Stream, mf: &Mf) -> Vec<TestCase> {
    let mut tests = Vec::new();
    let entries = mf.entries();
    let e = |key: i64, value: Vec<u8>| body_with_entries(&entries, key, &value);

    // Bodies that decode.
    tests.push(body_ok("a first version of four chunks", "Opens", mf, true));
    let v2 = Mf {
        version: 2,
        prev: Some(stream.bytes()),
        ..mf.clone()
    };
    tests.push(body_ok(
        "a second version, chained to the first",
        "Opens",
        &v2,
        true,
    ));
    let secret = Mf {
        class: 1,
        ..mf.clone()
    };
    tests.push(body_ok(
        "an object of the secret class",
        "Opens",
        &secret,
        true,
    ));
    let empty = Mf::new(mf, Vec::new());
    tests.push(body_ok(
        "an empty object, with no chunks",
        "Opens",
        &empty,
        true,
    ));
    let one = Mf::new(mf, mf.chunks[..1].to_vec());
    tests.push(body_ok("a single-chunk object", "Opens", &one, true));
    let three = Mf::new(mf, mf.chunks[..3].to_vec());
    tests.push(body_ok("three chunks, an odd count", "Opens", &three, true));
    let mut stream33 = Stream::new(&seed(), "thirty-three");
    let lens33: Vec<u64> = (0..33u64).map(|i| 65_536 + i).collect();
    let many = Mf::new(mf, chunks(&mut stream33, &lens33));
    tests.push(body_ok(
        "thirty-three chunks, split 32 and 1",
        "Opens",
        &many,
        true,
    ));
    let newest = Mf {
        version: u64::MAX,
        prev: Some(stream.bytes()),
        ..mf.clone()
    };
    tests.push(body_ok(
        "the largest version number",
        "Opens",
        &newest,
        true,
    ));
    let mut with_extra = entries.clone();
    with_extra.push((5, cbor::bstr(&[0; 8])));
    tests.push(body_with(
        "an unknown non-critical key is ignored",
        "UnknownKeys",
        "Ok",
        cbor::map(&with_extra),
        Some((mf, false)),
    ));
    let mut reserved = entries.clone();
    reserved.push((4096, cbor::array(&[cbor::bstr(&[7; 32])])));
    tests.push(body_with(
        "the reserved key 4096 is not read in Phase 1",
        "UnknownKeys",
        "Ok",
        cbor::map(&reserved),
        Some((mf, false)),
    ));
    tests.extend(fs_attrs_tests(mf, &entries));

    // The CBOR (FS-08 to FS-11).
    let mut swapped = entries.clone();
    swapped.swap(0, 1);
    tests.push(body_with(
        "keys out of order",
        "Cbor",
        "NonCanonical",
        cbor::map_in_order(&swapped),
        None,
    ));
    let mut twice = entries.clone();
    twice.push(entries[0].clone());
    tests.push(body_with(
        "a key twice",
        "Cbor",
        "NonCanonical",
        cbor::map_in_order(&twice),
        None,
    ));
    tests.push(body_with(
        "a non-minimal version number",
        "Cbor",
        "NonCanonical",
        e(-3, vec![0x18, 0x01]),
        None,
    ));
    let mut indefinite = vec![0x9f];
    for c in &mf.chunks {
        indefinite.extend_from_slice(&Mf::chunk_cbor(c));
    }
    indefinite.push(0xff);
    tests.push(body_with(
        "an indefinite-length chunk list",
        "Cbor",
        "NonCanonical",
        e(-9, indefinite),
        None,
    ));
    let mut unknown_critical = entries.clone();
    unknown_critical.push((-14, cbor::uint(0)));
    tests.push(body_with(
        "an unknown critical key",
        "Schema",
        "UnknownCritical",
        cbor::map(&unknown_critical),
        None,
    ));

    // The schema.
    tests.push(body_with(
        "a missing key",
        "Schema",
        "Schema",
        cbor::map(&without(entries.clone(), -13)),
        None,
    ));
    tests.push(body_with(
        "a vault ID of 15 bytes",
        "Schema",
        "Schema",
        e(-1, cbor::bstr(&mf.vault_id[..15])),
        None,
    ));
    tests.push(body_with(
        "an object ID that is not a byte string",
        "Schema",
        "Schema",
        e(-2, cbor::uint(5)),
        None,
    ));
    tests.push(body_with(
        "a class of 2",
        "Schema",
        "Schema",
        e(-5, cbor::uint(2)),
        None,
    ));
    tests.push(body_with(
        "a null plaintext MAC",
        "Schema",
        "Schema",
        e(-8, cbor::null()),
        None,
    ));
    tests.push(body_with(
        "a previous hash of 31 bytes",
        "Schema",
        "Schema",
        e(-4, cbor::bstr(&[3; 31])),
        None,
    ));
    tests.push(body_with(
        "a chunk count that does not fit 32 bits",
        "Schema",
        "Schema",
        e(-10, cbor::uint(1 << 32)),
        None,
    ));
    let short = cbor::array(&[
        cbor::bstr(&mf.chunks[0].blob_id),
        cbor::uint(1),
        cbor::uint(1),
    ]);
    tests.push(body_with(
        "a chunk of three items",
        "Schema",
        "Schema",
        e(-9, cbor::array(&[short])),
        None,
    ));
    let mut bad_id = mf.chunks[0].clone();
    bad_id.blob_id = [1; 32];
    let bad_chunk = cbor::array(&[
        cbor::bstr(&bad_id.blob_id[..31]),
        cbor::uint(1),
        cbor::uint(1),
        cbor::bstr(&bad_id.ct_hash),
    ]);
    tests.push(body_with(
        "a chunk with a blob ID of 31 bytes",
        "Schema",
        "Schema",
        e(-9, cbor::array(&[bad_chunk])),
        None,
    ));

    // Zero values (FS-03, FS-04).
    for (comment, key, value) in [
        ("a vault ID of zeros", -1, cbor::bstr(&[0; 16])),
        ("an object ID of zeros", -2, cbor::bstr(&[0; 16])),
        ("a version of 0", -3, cbor::uint(0)),
        ("a DEK ID of zeros", -6, cbor::bstr(&[0; 16])),
        ("a plaintext MAC of zeros", -8, cbor::bstr(&[0; 32])),
        ("an author ID of zeros", -12, cbor::bstr(&[0; 16])),
        ("a Merkle root of zeros", -11, cbor::bstr(&[0; 32])),
    ] {
        tests.push(body_with(
            comment,
            "ZeroValue",
            "ZeroValue",
            e(key, value),
            None,
        ));
    }
    let mut zero_blob = mf.chunks.clone();
    zero_blob[1].blob_id = [0; 32];
    let zero_list = cbor::array(&zero_blob.iter().map(Mf::chunk_cbor).collect::<Vec<_>>());
    tests.push(body_with(
        "a chunk with a blob ID of zeros",
        "ZeroValue",
        "ZeroValue",
        e(-9, zero_list),
        None,
    ));
    let mut zero_hash = mf.chunks.clone();
    zero_hash[2].ct_hash = [0; 32];
    let zero_list = cbor::array(&zero_hash.iter().map(Mf::chunk_cbor).collect::<Vec<_>>());
    tests.push(body_with(
        "a chunk with a ct_hash of zeros",
        "ZeroValue",
        "ZeroValue",
        e(-9, zero_list),
        None,
    ));
    let v2_zero = Mf {
        version: 2,
        prev: Some([0; 32]),
        ..mf.clone()
    };
    tests.push(body_with(
        "a previous hash of zeros",
        "ZeroValue",
        "ZeroValue",
        v2_zero.body(),
        None,
    ));

    // The chain fields of one manifest (FS-68).
    let v1_prev = Mf {
        prev: Some(stream.bytes()),
        ..mf.clone()
    };
    tests.push(body_with(
        "version 1 with a previous hash",
        "ChainFields",
        "Rollback",
        v1_prev.body(),
        None,
    ));
    let v2_null = Mf {
        version: 2,
        ..mf.clone()
    };
    tests.push(body_with(
        "version 2 with no previous hash",
        "ChainFields",
        "Rollback",
        v2_null.body(),
        None,
    ));

    // The count and the lengths (FS-67).
    let mut wrong = mf.clone();
    wrong.count = 3;
    tests.push(body_with(
        "a chunk count of 3 for 4 chunks",
        "ChunkList",
        "ChunkList",
        wrong.body(),
        None,
    ));
    wrong.count = 5;
    tests.push(body_with(
        "a chunk count of 5 for 4 chunks",
        "ChunkList",
        "ChunkList",
        wrong.body(),
        None,
    ));
    wrong.count = 0;
    tests.push(body_with(
        "a chunk count of 0 for 4 chunks",
        "ChunkList",
        "ChunkList",
        wrong.body(),
        None,
    ));
    let mut wrong = mf.clone();
    wrong.plaintext_len += 1;
    tests.push(body_with(
        "a plaintext length one too long",
        "ChunkList",
        "ChunkList",
        wrong.body(),
        None,
    ));
    wrong.plaintext_len -= 2;
    tests.push(body_with(
        "a plaintext length one too short",
        "ChunkList",
        "ChunkList",
        wrong.body(),
        None,
    ));
    let mut wrong = mf.clone();
    wrong.plaintext_len = 0;
    tests.push(body_with(
        "a plaintext length of 0 for 4 chunks",
        "ChunkList",
        "ChunkList",
        wrong.body(),
        None,
    ));
    let mut huge = mf.clone();
    huge.chunks[0].plain_len = 1 << 32;
    huge.plaintext_len = huge.chunks.iter().map(|c| c.plain_len).sum();
    tests.push(body_with(
        "a chunk length of 2^32, which the tree cannot commit to",
        "ChunkLenLimit",
        "Limit",
        huge.body(),
        None,
    ));
    // Two lengths of 2^63 add up to 2^64, which wraps to the plaintext length 0 in 64 bits. The
    // limit of a chunk length comes first, so the sum never wraps in a manifest that reaches it.
    let mut wraps = mf.clone();
    wraps.chunks.truncate(2);
    wraps.chunks[0].plain_len = 1 << 63;
    wraps.chunks[1].plain_len = 1 << 63;
    wraps.plaintext_len = 0;
    wraps.count = 2;
    tests.push(body_with(
        "two chunk lengths of 2^63 whose sum wraps to the plaintext length",
        "ChunkLenLimit",
        "Limit",
        wraps.body(),
        None,
    ));
    let mut at_cap = mf.clone();
    at_cap.chunks[0].plain_len = u64::from(u32::MAX);
    at_cap = Mf::new(&at_cap, at_cap.chunks.clone());
    tests.push(body_ok(
        "a chunk length of 2^32 − 1, the most the tree commits to",
        "ChunkLenLimit",
        &at_cap,
        true,
    ));

    // The Merkle root (FS-66) and the list (FS-67, FS-93): the list changes, the root does not.
    let keep_root = |list: Vec<Chunk>| {
        let mut changed = Mf::new(mf, list);
        changed.root = mf.root;
        changed
    };
    let mut wrong = mf.clone();
    wrong.root[31] ^= 1;
    tests.push(body_with(
        "a root that differs in one bit",
        "Merkle",
        "Merkle",
        wrong.body(),
        None,
    ));
    let mut list = mf.chunks.clone();
    list.remove(1);
    tests.push(body_with(
        "a chunk dropped from the middle, count and length fixed",
        "Merkle",
        "Merkle",
        keep_root(list).body(),
        None,
    ));
    let mut list = mf.chunks.clone();
    list.pop();
    tests.push(body_with(
        "the final chunk missing, count and length fixed",
        "Merkle",
        "Merkle",
        keep_root(list).body(),
        None,
    ));
    let mut list = mf.chunks.clone();
    list.insert(2, mf.chunks[1].clone());
    tests.push(body_with(
        "a chunk duplicated, count and length fixed",
        "Merkle",
        "Merkle",
        keep_root(list).body(),
        None,
    ));
    let mut list = mf.chunks.clone();
    list.swap(1, 2);
    tests.push(body_with(
        "two chunks reordered",
        "Merkle",
        "Merkle",
        keep_root(list).body(),
        None,
    ));
    let mut list = mf.chunks.clone();
    list.remove(1);
    let mut dropped = mf.clone();
    dropped.chunks = list;
    tests.push(body_with(
        "a chunk dropped, nothing else changed",
        "ChunkList",
        "ChunkList",
        dropped.body(),
        None,
    ));
    let mut other_len = mf.clone();
    other_len.chunks[1].plain_len += 1;
    other_len.plaintext_len += 1;
    tests.push(body_with(
        "a chunk length changed, sum fixed",
        "Merkle",
        "Merkle",
        other_len.body(),
        None,
    ));
    let mut other_hash = mf.clone();
    other_hash.chunks[1].ct_hash[0] ^= 1;
    tests.push(body_with(
        "a ct_hash changed",
        "Merkle",
        "Merkle",
        other_hash.body(),
        None,
    ));
    // Roots built the wrong way.
    let leaves: Vec<[u8; 32]> = mf
        .chunks
        .iter()
        .enumerate()
        .map(|(i, c)| leaf(i as u64, c))
        .collect();
    let tree_only = Mf {
        root: tree(&leaves),
        ..mf.clone()
    };
    tests.push(body_with(
        "the tree root without the count wrapped around it",
        "Merkle",
        "Merkle",
        tree_only.body(),
        None,
    ));
    let plus_one = Mf {
        root: merkle(0x02, &[&5u64.to_be_bytes(), &tree(&leaves)]),
        ..mf.clone()
    };
    tests.push(body_with(
        "a root that commits to a count of 5",
        "Merkle",
        "Merkle",
        plus_one.body(),
        None,
    ));
    let no_index: Vec<[u8; 32]> = mf
        .chunks
        .iter()
        .map(|c| {
            let plain = u32::try_from(c.plain_len).expect("small");
            merkle(0x00, &[&c.blob_id, &c.ct_hash, &plain.to_be_bytes()])
        })
        .collect();
    let unindexed = Mf {
        root: merkle(0x02, &[&4u64.to_be_bytes(), &tree(&no_index)]),
        ..mf.clone()
    };
    tests.push(body_with(
        "leaves that do not commit to their position",
        "Merkle",
        "Merkle",
        unindexed.body(),
        None,
    ));
    let as_nodes: Vec<[u8; 32]> = mf
        .chunks
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let plain = u32::try_from(c.plain_len).expect("small");
            merkle(
                0x01,
                &[
                    &(i as u64).to_be_bytes(),
                    &c.blob_id,
                    &c.ct_hash,
                    &plain.to_be_bytes(),
                ],
            )
        })
        .collect();
    let node_leaves = Mf {
        root: merkle(0x02, &[&4u64.to_be_bytes(), &tree(&as_nodes)]),
        ..mf.clone()
    };
    tests.push(body_with(
        "leaves hashed with the node prefix",
        "Merkle",
        "Merkle",
        node_leaves.body(),
        None,
    ));
    // The odd node repeated, as Bitcoin's tree does (CVE-2012-2459): not this tree.
    let l3: Vec<[u8; 32]> = three
        .chunks
        .iter()
        .enumerate()
        .map(|(i, c)| leaf(i as u64, c))
        .collect();
    let repeated = merkle(
        0x01,
        &[
            &merkle(0x01, &[&l3[0], &l3[1]]),
            &merkle(0x01, &[&l3[2], &l3[2]]),
        ],
    );
    let odd = Mf {
        root: merkle(0x02, &[&3u64.to_be_bytes(), &repeated]),
        ..three.clone()
    };
    tests.push(body_with(
        "three chunks with the odd leaf repeated",
        "Merkle",
        "Merkle",
        odd.body(),
        None,
    ));
    let leaf_as_root = Mf {
        root: leaves[0],
        ..one.clone()
    };
    tests.push(body_with(
        "a single chunk whose root is its bare leaf hash",
        "Merkle",
        "Merkle",
        leaf_as_root.body(),
        None,
    ));
    let empty_zero = Mf {
        root: [1; 32],
        ..empty.clone()
    };
    tests.push(body_with(
        "an empty object with another root",
        "Merkle",
        "Merkle",
        empty_zero.body(),
        None,
    ));
    // Order of checks: chain fields, then count and lengths, then the root.
    let mut both = v1_prev.clone();
    both.count = 3;
    both.root[0] ^= 1;
    tests.push(body_with(
        "a broken chain, count and root together: the chain first",
        "Order",
        "Rollback",
        both.body(),
        None,
    ));
    let mut both = mf.clone();
    both.count = 3;
    both.root[0] ^= 1;
    tests.push(body_with(
        "a wrong count and root together: the count first",
        "Order",
        "ChunkList",
        both.body(),
        None,
    ));
    tests
}

/// `fs_attrs` (key 1, format spec 11): the map `{-1: mode, -2: mtime_ns}`.
#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn fs_attrs_tests(mf: &Mf, entries: &[(i64, Vec<u8>)]) -> Vec<TestCase> {
    let mut tests = Vec::new();
    let with = |value: Vec<u8>| {
        let mut all = entries.to_vec();
        all.push((1, value));
        cbor::map(&all)
    };
    let nested = |mode: Vec<u8>, mtime: Vec<u8>| cbor::map(&[(-1, mode), (-2, mtime)]);
    // Bodies that decode, with the attributes they carry.
    for (comment, mode, mtime) in [
        (
            "a file with mode 0640 and a time in nanoseconds",
            0o640u64,
            1_790_000_123_456_789_012u64,
        ),
        ("mode 0 and time 0", 0, 0),
        (
            "the largest mode, with the set-user-ID, set-group-ID and sticky bits",
            0o7777,
            1,
        ),
        (
            "the largest time of a signed 64-bit count",
            0o755,
            i64::MAX as u64,
        ),
    ] {
        let body = with(nested(cbor::uint(mode), cbor::uint(mtime)));
        tests.push(
            body_with(comment, "FsAttrs", "Ok", body, Some((mf, true))).with_outputs(vec![
                ("objectVersion", Input::text(&mf.version.to_string())),
                ("chunkCount", Input::Int(int(mf.chunks.len()))),
                ("reencodes", Input::Int(1)),
                ("fsMode", Input::Int(int64(mode))),
                ("fsMtimeNs", Input::Int(int64(mtime))),
            ]),
        );
    }
    // An unknown non-critical key inside the map is ignored, so the body is read and not
    // rewritten as it is.
    let with_extra = cbor::map(&[
        (-1, cbor::uint(0o600)),
        (-2, cbor::uint(9)),
        (5, cbor::uint(1)),
    ]);
    tests.push(
        body_with(
            "an unknown non-critical key inside fs_attrs is ignored",
            "FsAttrs",
            "Ok",
            with(with_extra),
            Some((mf, false)),
        )
        .with_outputs(vec![
            ("objectVersion", Input::text(&mf.version.to_string())),
            ("chunkCount", Input::Int(int(mf.chunks.len()))),
            ("reencodes", Input::Int(0)),
            ("fsMode", Input::Int(0o600)),
            ("fsMtimeNs", Input::Int(9)),
        ]),
    );
    // Bodies that do not.
    let refused = |comment: &'static str, expect: &'static str, value: Vec<u8>| {
        body_with(comment, "FsAttrs", expect, with(value), None)
    };
    tests.push(refused(
        "a mode above 0o7777",
        "Schema",
        nested(cbor::uint(0o10000), cbor::uint(1)),
    ));
    tests.push(refused(
        "a mode that does not fit 16 bits",
        "Schema",
        nested(cbor::uint(1 << 40), cbor::uint(1)),
    ));
    tests.push(refused("an empty map", "Schema", cbor::map(&[])));
    tests.push(refused(
        "the time missing",
        "Schema",
        cbor::map(&[(-1, cbor::uint(0o600))]),
    ));
    tests.push(refused(
        "the mode missing",
        "Schema",
        cbor::map(&[(-2, cbor::uint(1))]),
    ));
    tests.push(refused(
        "the mode a byte string",
        "Schema",
        nested(cbor::bstr(&[6]), cbor::uint(1)),
    ));
    tests.push(refused(
        "the time a byte string",
        "Schema",
        nested(cbor::uint(0o600), cbor::bstr(&[1])),
    ));
    tests.push(refused("fs_attrs an integer", "Schema", cbor::uint(0o600)));
    tests.push(refused(
        "fs_attrs a byte string",
        "Schema",
        cbor::bstr(&[1, 2]),
    ));
    tests.push(refused(
        "an unknown critical key inside fs_attrs (a place for extended attributes, which are not stored)",
        "UnknownCritical",
        cbor::map(&[
            (-1, cbor::uint(0o600)),
            (-2, cbor::uint(1)),
            (-3, cbor::array(&[])),
        ]),
    ));
    tests.push(refused(
        "the two keys out of order",
        "NonCanonical",
        cbor::map_in_order(&[(-2, cbor::uint(1)), (-1, cbor::uint(0o600))]),
    ));
    tests.push(refused(
        "a mode not in its shortest form",
        "NonCanonical",
        nested(vec![0x18, 0x05], cbor::uint(1)),
    ));
    tests
}

fn body_with_entries(entries: &[(i64, Vec<u8>)], key: i64, value: &[u8]) -> Vec<u8> {
    cbor::map(&replaced(entries.to_vec(), key, value))
}

fn chain_tests(stream: &mut Stream, mf: &Mf) -> Vec<TestCase> {
    let hash: [u8; 32] = stream.bytes();
    let other: [u8; 32] = stream.bytes();
    let at = |version: u64, prev: Option<[u8; 32]>| Mf {
        version,
        prev,
        ..mf.clone()
    };
    let case =
        |comment: &'static str, expect: &'static str, m: &Mf, version: u64, prev: &[u8; 32]| {
            TestCase::new(
                comment,
                &["Chain"],
                expect,
                vec![
                    ("body", Input::Bytes(m.body())),
                    ("previousVersion", Input::text(&version.to_string())),
                    ("previousBlobHash", Input::bytes(prev)),
                ],
            )
        };
    vec![
        case(
            "the first version, nothing before it",
            "Ok",
            &at(1, None),
            0,
            &[1; 32],
        ),
        case(
            "version 2 on version 1 with its hash",
            "Ok",
            &at(2, Some(hash)),
            1,
            &hash,
        ),
        case(
            "the largest version on the one before",
            "Ok",
            &at(u64::MAX, Some(hash)),
            u64::MAX - 1,
            &hash,
        ),
        case(
            "version 1 with a version before it",
            "Rollback",
            &at(1, None),
            1,
            &hash,
        ),
        case(
            "a gap: version 3 on version 1",
            "Rollback",
            &at(3, Some(hash)),
            1,
            &hash,
        ),
        case(
            "a repeat: version 2 on version 2",
            "Rollback",
            &at(2, Some(hash)),
            2,
            &hash,
        ),
        case(
            "a step back: version 2 on version 3",
            "Rollback",
            &at(2, Some(hash)),
            3,
            &hash,
        ),
        case(
            "version 2 on version 1 with another hash",
            "Rollback",
            &at(2, Some(hash)),
            1,
            &other,
        ),
        case(
            "version 2 with nothing before it",
            "Rollback",
            &at(2, Some(hash)),
            0,
            &hash,
        ),
        case(
            "the largest version on itself",
            "Rollback",
            &at(u64::MAX, Some(hash)),
            u64::MAX,
            &hash,
        ),
    ]
}

fn seal_tests(stream: &mut Stream, mf: &Mf) -> Vec<TestCase> {
    let mut tests = Vec::new();
    let v2 = Mf {
        version: 2,
        prev: Some(stream.bytes()),
        class: 1,
        ..mf.clone()
    };
    let empty = Mf::new(mf, Vec::new());
    for (comment, m) in [
        ("a first version of four chunks", mf.clone()),
        ("a second version of the secret class", v2),
        ("an empty object", empty),
    ] {
        let ctx = Ctx {
            vault_id: m.vault_id,
            object_id: m.object_id,
            dek_id: m.dek_id,
            ..Ctx::draw(stream)
        };
        let device = Device {
            id: m.author,
            ..Device::draw(stream)
        };
        let body = m.body();
        let blob_id: [u8; 32] = stream.bytes();
        let rand: [u8; 32] = stream.bytes();
        let signature = device.sign_manifest(&body);
        let env = envelope(&body, &device.key_id(), &signature);
        let key = ctx.manifest_key();
        let aad = ctx.aad(m.version, &blob_id);
        let nonce = cx::hedged_nonce(&key, &aad, &env, &rand);
        let mut inputs = ctx.inputs();
        inputs.extend([
            ("deviceSeed", Input::bytes(&device.seed)),
            ("deviceId", Input::bytes(&device.id)),
            ("blobId", Input::bytes(&blob_id)),
            ("body", Input::Bytes(body)),
            ("rand", Input::bytes(&rand)),
        ]);
        tests.push(
            TestCase::new(comment, &["Seal"], "Ok", inputs).with_outputs(vec![
                ("publicKey", Input::bytes(&device.public_key())),
                ("keyId", Input::bytes(&device.key_id())),
                ("signature", Input::bytes(&signature)),
                ("envelope", Input::Bytes(env.clone())),
                ("nonce", Input::bytes(&nonce)),
                ("sealed", Input::Bytes(cx::seal(&key, &aad, &env, &nonce))),
            ]),
        );
    }
    tests
}

/// One `ManifestOpen` test: what the reader holds and the sealed blob it is given.
struct Reader<'a> {
    ctx: Ctx,
    version: u64,
    blob_id: [u8; 32],
    signer: &'a Device,
}

impl Reader<'_> {
    fn case(
        &self,
        comment: &'static str,
        flag: &'static str,
        expect: &'static str,
        sealed: Vec<u8>,
        ok_body: Option<&[u8]>,
    ) -> TestCase {
        let mut inputs = self.ctx.inputs();
        inputs.extend([
            ("objectVersion", Input::text(&self.version.to_string())),
            ("blobId", Input::bytes(&self.blob_id)),
            ("signerKey", Input::bytes(&self.signer.public_key())),
            ("signerDeviceId", Input::bytes(&self.signer.id)),
            ("sealed", Input::Bytes(sealed)),
        ]);
        let test = TestCase::new(comment, &[flag], expect, inputs);
        match ok_body {
            Some(body) => test.with_outputs(vec![("body", Input::bytes(body))]),
            None => test,
        }
    }
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn open_tests(stream: &mut Stream, mf: &Mf) -> Vec<TestCase> {
    let ctx = Ctx {
        vault_id: mf.vault_id,
        object_id: mf.object_id,
        dek_id: mf.dek_id,
        ..Ctx::draw(stream)
    };
    let other_ctx = Ctx::draw(stream);
    let device = Device {
        id: mf.author,
        ..Device::draw(stream)
    };
    let intruder = Device {
        id: stream.bytes(),
        ..Device::draw(stream)
    };
    let blob_id: [u8; 32] = stream.bytes();
    let other_blob: [u8; 32] = stream.bytes();
    let rand: [u8; 32] = stream.bytes();
    let body = mf.body();
    let reader = Reader {
        ctx: ctx.clone(),
        version: 1,
        blob_id,
        signer: &device,
    };
    let good_env = signed(&device, &body);
    let good = seal(&ctx, 1, &blob_id, &good_env, &rand);
    let mut tests = vec![reader.case(
        "a manifest that opens",
        "Opens",
        "Ok",
        good.clone(),
        Some(&body),
    )];
    let v2 = Mf {
        version: 2,
        prev: Some(stream.bytes()),
        ..mf.clone()
    };
    let v2_body = v2.body();
    let v2_reader = Reader {
        ctx: ctx.clone(),
        version: 2,
        blob_id,
        signer: &device,
    };
    tests.push(v2_reader.case(
        "a second version that opens",
        "Opens",
        "Ok",
        seal(&ctx, 2, &blob_id, &signed(&device, &v2_body), &rand),
        Some(&v2_body),
    ));

    // The seal: version, blob ID and keys are all in the AAD or the key (FS-65).
    let at_version = |version: u64| Reader {
        ctx: ctx.clone(),
        version,
        blob_id,
        signer: &device,
    };
    tests.push(at_version(2).case(
        "read as version 2 though sealed as 1",
        "Seal",
        "Decrypt",
        good.clone(),
        None,
    ));
    tests.push(
        Reader {
            ctx: ctx.clone(),
            version: 1,
            blob_id: other_blob,
            signer: &device,
        }
        .case(
            "read under another blob ID",
            "Seal",
            "Decrypt",
            good.clone(),
            None,
        ),
    );
    let by = |c: Ctx| Reader {
        ctx: c,
        version: 1,
        blob_id,
        signer: &device,
    };
    tests.push(
        by(Ctx {
            vault_id: other_ctx.vault_id,
            ..ctx.clone()
        })
        .case(
            "read in another vault",
            "Seal",
            "Decrypt",
            good.clone(),
            None,
        ),
    );
    tests.push(
        by(Ctx {
            object_id: other_ctx.object_id,
            ..ctx.clone()
        })
        .case(
            "read as another object",
            "Seal",
            "Decrypt",
            good.clone(),
            None,
        ),
    );
    tests.push(
        by(Ctx {
            dek_id: other_ctx.dek_id,
            ..ctx.clone()
        })
        .case(
            "read under another DEK ID",
            "Seal",
            "Decrypt",
            good.clone(),
            None,
        ),
    );
    tests.push(
        by(Ctx {
            dek: other_ctx.dek,
            ..ctx.clone()
        })
        .case(
            "read under another DEK",
            "Seal",
            "Decrypt",
            good.clone(),
            None,
        ),
    );
    tests.push(
        by(Ctx {
            dek_salt: other_ctx.dek_salt,
            ..ctx.clone()
        })
        .case(
            "read under another DEK salt",
            "Seal",
            "Decrypt",
            good.clone(),
            None,
        ),
    );
    for (comment, at) in [
        ("a nonce byte changed", 0usize),
        ("a commitment byte changed", 30),
        ("a ciphertext byte changed", 100),
        ("the last tag byte changed", good.len() - 1),
    ] {
        let mut bytes = good.clone();
        bytes[at] ^= 1;
        tests.push(reader.case(comment, "Seal", "Decrypt", bytes, None));
    }
    let mut zero_nonce = good.clone();
    zero_nonce[..24].fill(0);
    tests.push(reader.case("an all-zero nonce", "Seal", "ZeroValue", zero_nonce, None));
    tests.push(reader.case(
        "71 bytes, one short of a seal",
        "Seal",
        "Truncated",
        good[..71].to_vec(),
        None,
    ));

    // The envelope (FS-13).
    let sealed_env = |env: Vec<u8>| seal(&ctx, 1, &blob_id, &env, &rand);
    let sig = device.sign_manifest(&body);
    tests.push(reader.case(
        "an envelope of two items",
        "Envelope",
        "Schema",
        sealed_env(cbor::array(&[
            cbor::bstr(&body),
            cbor::bstr(&device.key_id()),
        ])),
        None,
    ));
    tests.push(reader.case(
        "an envelope of four items",
        "Envelope",
        "Schema",
        sealed_env(cbor::array(&[
            cbor::bstr(&body),
            cbor::bstr(&device.key_id()),
            cbor::bstr(&sig),
            cbor::bstr(&[1]),
        ])),
        None,
    ));
    tests.push(reader.case(
        "a signer field of 31 bytes",
        "Envelope",
        "Schema",
        sealed_env(envelope(&body, &device.key_id()[..31], &sig)),
        None,
    ));
    tests.push(reader.case(
        "a signature of 63 bytes",
        "Envelope",
        "Schema",
        sealed_env(envelope(&body, &device.key_id(), &sig[..63])),
        None,
    ));
    tests.push(reader.case(
        "a signer field of 32 zero bytes",
        "Envelope",
        "ZeroValue",
        sealed_env(envelope(&body, &[0; 32], &sig)),
        None,
    ));
    tests.push(reader.case(
        "a signature of 64 zero bytes under the certified key ID",
        "Envelope",
        "Signature",
        sealed_env(envelope(&body, &device.key_id(), &[0; 64])),
        None,
    ));
    tests.push(reader.case(
        "a body that is a map, not bytes",
        "Envelope",
        "Schema",
        sealed_env(cbor::array(&[
            cbor::map(&[]),
            cbor::bstr(&device.key_id()),
            cbor::bstr(&sig),
        ])),
        None,
    ));
    tests.push(
        reader.case(
            "an indefinite-length envelope",
            "Envelope",
            "NonCanonical",
            sealed_env(
                [
                    vec![0x9f],
                    cbor::bstr(&body),
                    cbor::bstr(&device.key_id()),
                    cbor::bstr(&sig),
                    vec![0xff],
                ]
                .concat(),
            ),
            None,
        ),
    );
    tests.push(reader.case(
        "a byte after the envelope",
        "Envelope",
        "TrailingBytes",
        sealed_env([good_env.clone(), vec![0]].concat()),
        None,
    ));

    // The signer and the signature (FS-13, FS-14, FS-65).
    tests.push(reader.case(
        "signed by another device than the certified one: its key ID in the envelope",
        "Signer",
        "Binding",
        sealed_env(signed(&intruder, &body)),
        None,
    ));
    tests.push(reader.case(
        "the certified key ID over another device's signature",
        "Signer",
        "Signature",
        sealed_env(envelope(
            &body,
            &device.key_id(),
            &intruder.sign_manifest(&body),
        )),
        None,
    ));
    let mut flipped = sig;
    flipped[10] ^= 1;
    tests.push(reader.case(
        "a signature that differs in one bit",
        "Signer",
        "Signature",
        sealed_env(envelope(&body, &device.key_id(), &flipped)),
        None,
    ));
    let mut other_body = body.clone();
    let last = other_body.len() - 1;
    other_body[last] ^= 1;
    tests.push(reader.case(
        "a body changed after it was signed",
        "Signer",
        "Signature",
        sealed_env(envelope(&other_body, &device.key_id(), &sig)),
        None,
    ));
    let as_root = device.sign(
        labels::full("sig", "root"),
        &synthetic(0x20),
        &device.key_id(),
        &body,
    );
    tests.push(reader.case(
        "a manifest signature made under the root's label",
        "Signer",
        "Signature",
        sealed_env(envelope(&body, &device.key_id(), &as_root)),
        None,
    ));
    let as_log = device.sign(
        labels::full("sig", "manifest"),
        &synthetic(0x21),
        &device.key_id(),
        &body,
    );
    tests.push(reader.case(
        "a signature made under the context of a log entry",
        "Signer",
        "Signature",
        sealed_env(envelope(&body, &device.key_id(), &as_log)),
        None,
    ));
    let as_file = device.sign(
        labels::full("sig", "manifest"),
        &Pre {
            typ: 0x08,
            body_len: 0,
            ..Pre::KEYRING
        }
        .bytes()[..16],
        &device.key_id(),
        &body,
    );
    tests.push(reader.case(
        "a signature made under the context of a shard file",
        "Signer",
        "Signature",
        sealed_env(envelope(&body, &device.key_id(), &as_file)),
        None,
    ));
    let mut bad_sig_bad_body = body.clone();
    bad_sig_bad_body[1] ^= 0x40;
    tests.push(reader.case(
        "a bad signature on a body that is not valid CBOR: the signature first",
        "Order",
        "Signature",
        sealed_env(envelope(&bad_sig_bad_body, &device.key_id(), &sig)),
        None,
    ));

    // What the body names, against what opened it (FS-65).
    let signed_body = |m: &Mf| sealed_env(signed(&device, &m.body()));
    tests.push(reader.case(
        "a body of another vault",
        "Binding",
        "Binding",
        signed_body(&Mf {
            vault_id: other_ctx.vault_id,
            ..mf.clone()
        }),
        None,
    ));
    tests.push(reader.case(
        "a body of another object",
        "Binding",
        "Binding",
        signed_body(&Mf {
            object_id: other_ctx.object_id,
            ..mf.clone()
        }),
        None,
    ));
    tests.push(reader.case(
        "a body of another DEK ID",
        "Binding",
        "Binding",
        signed_body(&Mf {
            dek_id: other_ctx.dek_id,
            ..mf.clone()
        }),
        None,
    ));
    tests.push(reader.case(
        "a body that says version 2 in a blob sealed as 1",
        "Binding",
        "Binding",
        signed_body(&v2),
        None,
    ));
    tests.push(reader.case(
        "a body whose author is not the certified device",
        "Binding",
        "Binding",
        signed_body(&Mf {
            author: intruder.id,
            ..mf.clone()
        }),
        None,
    ));

    // The body, once signed and bound.
    let mut swapped = mf.entries();
    swapped.swap(0, 1);
    tests.push(reader.case(
        "a signed body with its keys out of order",
        "Body",
        "NonCanonical",
        sealed_env(signed(&device, &cbor::map_in_order(&swapped))),
        None,
    ));
    tests.push(reader.case(
        "a signed body with a key missing",
        "Body",
        "Schema",
        sealed_env(signed(&device, &cbor::map(&without(mf.entries(), -13)))),
        None,
    ));
    tests.push(reader.case(
        "a signed body with a chunk count of 3",
        "Body",
        "ChunkList",
        signed_body(&Mf {
            count: 3,
            ..mf.clone()
        }),
        None,
    ));
    let mut wrong_root = mf.clone();
    wrong_root.root[5] ^= 1;
    tests.push(reader.case(
        "a signed body with a wrong Merkle root",
        "Body",
        "Merkle",
        signed_body(&wrong_root),
        None,
    ));
    tests.push(reader.case(
        "a signed body of version 1 with a previous hash",
        "Body",
        "Rollback",
        signed_body(&Mf {
            prev: Some([4; 32]),
            ..mf.clone()
        }),
        None,
    ));
    tests
}

fn limit_tests(stream: &mut Stream) -> Vec<TestCase> {
    let ctx = Ctx::draw(stream);
    let device = Device::draw(stream);
    let id_key: [u8; 32] = stream.bytes();
    let plaintext_mac: [u8; 32] = stream.bytes();
    let (ct_len, plain_len, created_at) = (1u64 << 20, 1u64 << 16, 1_790_000_000u64);
    let case = |comment: &'static str, count: usize| {
        let ids = tv07::xof(&id_key, count * 64);
        let list: Vec<Chunk> = ids
            .chunks(64)
            .map(|pair| Chunk {
                blob_id: pair[..32].try_into().expect("32 bytes"),
                ct_len,
                plain_len,
                ct_hash: pair[32..].try_into().expect("32 bytes"),
            })
            .collect();
        let m = Mf {
            vault_id: ctx.vault_id,
            object_id: ctx.object_id,
            version: 1,
            prev: None,
            class: 0,
            dek_id: ctx.dek_id,
            plaintext_len: plain_len * count as u64,
            plaintext_mac,
            count: count as u64,
            root: merkle_root(&list),
            chunks: list,
            author: device.id,
            created_at,
            fs: None,
        };
        // 72 bytes of seal around the envelope of the body, its signer and its signature.
        let envelope_len = envelope(&m.body(), &device.key_id(), &[0; 64]).len();
        let sealed_len = envelope_len + 72;
        let max = (1usize << 24) - 4096 - 4;
        let mut inputs = ctx.inputs();
        inputs.extend([
            ("deviceSeed", Input::bytes(&device.seed)),
            ("deviceId", Input::bytes(&device.id)),
            ("idKey", Input::bytes(&id_key)),
            ("chunkCount", Input::Int(int(count))),
            ("ctLen", Input::Int(int64(ct_len))),
            ("plainLen", Input::Int(int64(plain_len))),
            ("plaintextMac", Input::bytes(&plaintext_mac)),
            ("createdAt", Input::Int(int64(created_at))),
        ]);
        if sealed_len <= max {
            TestCase::new(comment, &["Limit"], "Ok", inputs)
                .with_outputs(vec![("sealedLen", Input::Int(int(sealed_len)))])
        } else {
            TestCase::new(comment, &["Limit"], "Limit", inputs)
        }
    };
    // 212,313 chunks of at least 64 KiB, 79 bytes each, is the most a manifest holds (2.2).
    let most = case("212,313 chunks, the most a manifest holds", 212_313);
    assert_eq!(most.expect, "Ok", "212,313 chunks fit");
    let over = case("212,314 chunks, one more", 212_314);
    assert_eq!(over.expect, "Limit", "212,314 chunks do not fit");
    vec![most, over]
}

fn notes() -> Vec<(&'static str, &'static [&'static str], &'static str)> {
    vec![
        (
            "MerkleRoot",
            &["FS-66", "M-37", "T-83"],
            "the tree of RFC 9162 over the chunk list, with the count committed and leaves and nodes told apart",
        ),
        (
            "Opens",
            &["FS-65", "M-8", "T-35"],
            "a body that passes every check is read back as written",
        ),
        (
            "UnknownKeys",
            &["FS-65", "FS-20", "T-83"],
            "unknown non-critical keys and the reserved keys of later phases are ignored, not rewritten",
        ),
        (
            "FsAttrs",
            &["FS-65", "FS-20", "FS-09", "T-83"],
            "fs_attrs is the map {-1: mode, -2: mtime_ns}: both keys, a mode of at most 0o7777, no critical key besides them",
        ),
        (
            "Cbor",
            &["FS-65", "FS-08", "T-83"],
            "the body is deterministic CBOR",
        ),
        (
            "Schema",
            &["FS-65", "FS-09", "FS-10", "T-83"],
            "the body has the keys, types and sizes of the CDDL",
        ),
        (
            "ZeroValue",
            &["FS-65", "FS-03", "FS-04", "T-35"],
            "no ID, hash or counter is zero",
        ),
        (
            "ChainFields",
            &["FS-68", "M-8", "T-35"],
            "the previous hash is null exactly at version 1",
        ),
        (
            "ChunkList",
            &["FS-67", "M-8", "T-35"],
            "the chunk count and the sum of the lengths agree with the list",
        ),
        (
            "ChunkLenLimit",
            &["FS-66", "FS-67", "T-39"],
            "a chunk length the tree's u32 cannot commit to is refused",
        ),
        (
            "Merkle",
            &["FS-66", "M-8", "M-37", "T-35", "T-83"],
            "the root commits to every chunk, its position, its length and the count",
        ),
        (
            "Order",
            &["FS-93", "FS-66", "FS-67", "FS-68", "M-8", "T-35"],
            "the first failing check decides: signature before body, chain fields, then the list, then the root",
        ),
        (
            "Chain",
            &["FS-68", "M-8", "T-35"],
            "a version follows the previous one by exactly 1 and names its blob hash",
        ),
        (
            "Seal",
            &["FS-65", "FS-13", "FS-29", "M-8", "T-35"],
            "a manifest is signed under sig/manifest and sealed under K_man with the AAD of FS-65",
        ),
        (
            "Envelope",
            &["FS-13", "FS-08", "T-83"],
            "the signed envelope is [body, signer, sig] with the sizes of FS-13",
        ),
        (
            "Signer",
            &["FS-13", "FS-14", "FS-65", "M-37", "T-83"],
            "the signer is the certified key and the signature covers the label, the context, the signer and the body",
        ),
        (
            "Binding",
            &["FS-65", "M-8", "T-35"],
            "the body names the vault, object, DEK, version and author that opened it",
        ),
        (
            "Body",
            &["FS-65", "FS-66", "FS-67", "FS-68", "M-8", "T-35"],
            "after the signature and the binding, the body's own rules apply",
        ),
        (
            "Limit",
            &["FS-65", "FS-11", "T-39"],
            "a sealed manifest is one blob in one pack, so it holds at most 212,313 chunks of 64 KiB or more",
        ),
    ]
}

pub(crate) fn set() -> VectorSet {
    let seed = seed();
    let mut stream = Stream::new(&seed, "manifest-body");
    let mf = base(&mut stream);
    VectorSet {
        file: "tv-13-manifest.json",
        set: "TV-13",
        structure: "manifest",
        seed: Some(seed),
        extra: Vec::new(),
        notes: notes(),
        groups: vec![
            (
                "MerkleRoot",
                merkle_tests(&mut Stream::new(&seed, "merkle")),
            ),
            ("ManifestBody", body_tests(&mut stream, &mf)),
            (
                "ChainCheck",
                chain_tests(&mut Stream::new(&seed, "chain"), &mf),
            ),
            (
                "ManifestSeal",
                seal_tests(&mut Stream::new(&seed, "seal"), &mf),
            ),
            (
                "ManifestOpen",
                open_tests(&mut Stream::new(&seed, "open"), &mf),
            ),
            (
                "ManifestLimit",
                limit_tests(&mut Stream::new(&seed, "limit")),
            ),
        ],
    }
}
