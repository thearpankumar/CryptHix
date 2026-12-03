//! TV-20: the golden tiny vault, a whole `store/` directory written from format spec sections
//! 10, 13, 14 and 18 alone, and the root that follows it (FS-69, FS-87 to FS-92).
//!
//! The vault holds no files: every tree is one empty leaf or two entries, which is the smallest
//! store a reader opens end to end. It has a config, one device certificate, device set 1, an
//! epoch key file, two shards (a meta pack that holds the index, key-table and location nodes,
//! and the pack of the pack table's node) and root 1. Root 2 changes nothing (the same four
//! trees, chained to root 1) and is what the crash vectors put on top.
//!
//! Every byte comes from this crate's own code: the CBOR from [`cbor`], keys, AADs, nonces and
//! seals from [`cx`], the Ed25519 signature from `ed25519-dalek`. Packs are described by their
//! pieces (blobs, a run of zero fill, header), since a pack is at least 256 KiB.

use crypthix_crypto::test_rng::Stream;
use ed25519_dalek::SigningKey;
use ed25519_dalek::ed25519::signature::Signer;

use crate::cbor::{array, bstr, map, uint};
use crate::keyfiles::{public_key, seal};
use crate::pre::{Pre, pre};
use crate::test_case::{Input, TestCase};
use crate::tv10::{Forest, Packed, Sealed, located_ref, packed};
use crate::tv11::PackCtx;
use crate::{cbor, cx, labels, padme, tv06, tv14};

pub(crate) const EPOCH: u32 = 2;
pub(crate) const CREATED: u64 = 1_700_000_000;

/// A shard file as its prefix, a run of zero fill and its suffix.
type ShardPieces = (Vec<u8>, usize, Vec<u8>);

/// The whole vault and what a vector says of it.
pub(crate) struct Golden {
    pub(crate) vault_id: [u8; 16],
    pub(crate) kek: [u8; 32],
    pub(crate) epoch_file_hash: [u8; 32],
    /// Store-relative path and bytes of every small file.
    pub(crate) files: Vec<(String, Vec<u8>)>,
    /// The two shards: path, `(prefix, zeros, suffix)` and shard ID.
    pub(crate) shards: Vec<(String, ShardPieces, [u8; 32])>,
    /// `roots/…2.chx`: a root that changes nothing, chained to root 1.
    pub(crate) root_two: (String, Vec<u8>),
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

pub(crate) fn text(s: &str) -> Vec<u8> {
    let mut out = vec![0x60 | u8::try_from(s.len()).expect("short")];
    out.extend_from_slice(s.as_bytes());
    out
}

pub(crate) fn root_name(seq: u64) -> String {
    format!("roots/{seq:020}.chx")
}

/// `{ref, level, count}` of a tree root in the sealed part of a root (14.1).
pub(crate) fn tree_root(reference: Vec<u8>, level: u64, count: u64) -> Vec<u8> {
    map(&[(-1, reference), (-2, uint(level)), (-3, uint(count))])
}

/// A root file of sequence `seq`: its clear fields, the sealed part under `K_root_s`, and the
/// device's signature over the body (FS-13, FS-79).
pub(crate) struct RootBuild<'a> {
    pub(crate) vault_id: [u8; 16],
    pub(crate) kek: [u8; 32],
    pub(crate) device_seed: [u8; 32],
    pub(crate) device_id: [u8; 16],
    pub(crate) certificate_hash: [u8; 32],
    pub(crate) config_hash: [u8; 32],
    pub(crate) device_set_hash: [u8; 32],
    pub(crate) epoch_file_hash: [u8; 32],
    pub(crate) sealed_map: &'a [u8],
}

impl RootBuild<'_> {
    pub(crate) fn file(
        &self,
        seq: u64,
        prev_root_hash: Option<[u8; 32]>,
        issued_at: u64,
    ) -> Vec<u8> {
        let mut plain = self.sealed_map.to_vec();
        plain.resize(
            usize::try_from(padme::padme(plain.len() as u64)).expect("small"),
            0,
        );
        let key = cx::kdf(
            &self.kek,
            None,
            labels::full("kdf", "root-seal"),
            &[self.vault_id.as_slice(), &seq.to_be_bytes()].concat(),
        );
        let aad = cx::aad(
            labels::full("aad", "root-seal"),
            &[&self.vault_id, &seq.to_be_bytes()],
        );
        let rand = [u8::try_from(seq).expect("small"); 32];
        let nonce = cx::hedged_nonce(&key, &aad, &plain, &rand);
        let sealed = cx::seal(&key, &aad, &plain, &nonce);
        let body = cbor::map(&[
            (-1, bstr(&self.vault_id)),
            (-2, uint(seq)),
            (
                -3,
                prev_root_hash.map_or_else(cbor::null, |hash| bstr(&hash)),
            ),
            (-4, uint(0)),
            (-5, uint(0)),
            (-6, uint(1)),
            (
                -7,
                cbor::map(&[(-1, uint(0)), (-2, uint(0)), (-3, uint(0))]),
            ),
            (
                -8,
                array(&[uint(u64::from(EPOCH)), bstr(&self.epoch_file_hash)]),
            ),
            (-9, bstr(&self.config_hash)),
            (-10, array(&[uint(1), bstr(&self.device_set_hash)])),
            (
                -11,
                array(&[bstr(&self.device_id), bstr(&self.certificate_hash)]),
            ),
            (-12, uint(issued_at)),
            (-13, bstr(&sealed)),
        ]);
        let public = public_key(&self.device_seed);
        let key_id = cx::h(labels::full("hash", "key-id"), &public);
        let input = [
            cx::prefix(labels::full("sig", "root")),
            pre(0x09, 0)[..16].to_vec(),
            key_id.to_vec(),
            (body.len() as u64).to_be_bytes().to_vec(),
            body.clone(),
        ]
        .concat();
        let signature = SigningKey::from_bytes(&self.device_seed)
            .sign(&input)
            .to_bytes();
        let envelope = array(&[bstr(&body), bstr(&key_id), bstr(&signature)]);
        let head = Pre {
            typ: 0x09,
            body_len: u32::try_from(envelope.len()).expect("small"),
            ..Pre::KEYRING
        }
        .bytes();
        [head, envelope].concat()
    }
}

pub(crate) fn root_chain_hash(file: &[u8]) -> [u8; 32] {
    cx::h(labels::full("hash", "root-chain"), file)
}

#[allow(clippy::too_many_lines, reason = "one vault, built step by step")]
pub(crate) fn golden() -> Golden {
    let seed = *blake3::hash(b"crypthix-vector-gen TV-20 golden vault").as_bytes();
    let mut stream = Stream::new(&seed, "vault");
    let master_seed: [u8; 32] = stream.bytes();
    let nonce: [u8; 16] = stream.bytes();
    let device_seed: [u8; 32] = stream.bytes();
    let device_id: [u8; 16] = stream.bytes();
    let (kek, k_cfg, chunker_seed, keyring_key): ([u8; 32], [u8; 32], [u8; 32], [u8; 32]) = (
        stream.bytes(),
        stream.bytes(),
        stream.bytes(),
        stream.bytes(),
    );
    let trust = tv14::golden_trust(
        &master_seed,
        &nonce,
        (&device_seed, device_id),
        (&k_cfg, &chunker_seed),
        &mut stream,
    );
    let vault_id = trust.vault_id;

    // The epoch key file: the KEK under the keyring key (9.4). The root names its hash.
    let aad = tv06::epoch_aad(&vault_id, EPOCH, 1, CREATED);
    let wrap = seal(&keyring_key, &aad, &kek, &mut stream);
    let epoch_file = tv06::epoch_file((EPOCH, 1, CREATED), &wrap, None);
    let epoch_file_hash = cx::h(labels::full("hash", "file"), &epoch_file);

    // The nodes of the trees, sealed under the epoch's keys. Two packs: A holds the index,
    // key-table and location nodes, B the pack table's node (the table cannot list its own).
    let mut forest = Forest::labelled(&seed, "nodes");
    forest.vault = vault_id;
    forest.kek = kek;
    let empty = cbor::map(&[(-1, uint(0)), (-2, array(&[]))]);
    let index_node = forest.seal_as(&empty, 3, EPOCH, b"", 0);
    let key_node = forest.seal_as(&empty, 4, EPOCH, b"", 0);
    let ctx_a = PackCtx {
        pack_key: stream.bytes(),
        vault_id,
        pack_id: stream.bytes(),
    };
    let loc = |kind: u8, node: &Sealed| [&[kind][..], &node.id].concat();
    let entry =
        |kind: u8, node: &Sealed| map(&[(-1, bstr(&loc(kind, node))), (-2, bstr(&ctx_a.pack_id))]);
    let location_cbor = cbor::map(&[
        (-1, uint(0)),
        (-2, array(&[entry(3, &index_node), entry(4, &key_node)])),
    ]);
    let location_node = forest.seal_as(&location_cbor, 5, EPOCH, &loc(3, &index_node), 2);
    let pack_a: Packed = packed(
        &mut stream,
        &kek,
        &ctx_a,
        &[
            (loc(3, &index_node), index_node.bytes.clone()),
            (loc(4, &key_node), key_node.bytes.clone()),
            (loc(5, &location_node), location_node.bytes.clone()),
        ],
        1,
    );
    let table_cbor = cbor::map(&[(-1, uint(0)), (-2, array(&[map(&pack_a.record)]))]);
    let seq_key = 1u64.to_be_bytes();
    let table_node = forest.seal_as(&table_cbor, 6, EPOCH, &seq_key, 1);
    let ctx_b = PackCtx {
        pack_key: stream.bytes(),
        vault_id,
        pack_id: stream.bytes(),
    };
    let pack_b: Packed = packed(
        &mut stream,
        &kek,
        &ctx_b,
        &[(loc(6, &table_node), table_node.bytes.clone())],
        2,
    );

    let content = cbor::map(&[
        (-1, tree_root(index_node.reference(Some(2)), 0, 0)),
        (-2, tree_root(key_node.reference(Some(2)), 0, 0)),
        (
            -3,
            tree_root(
                located_ref(&location_node, Some(2), &pack_a.record, pack_a.at[2]),
                0,
                2,
            ),
        ),
        (
            -4,
            tree_root(
                located_ref(&table_node, Some(2), &pack_b.record, pack_b.at[0]),
                0,
                1,
            ),
        ),
        (
            -5,
            array(&[map(&[
                (-1, uint(u64::from(EPOCH))),
                (-2, bstr(&epoch_file_hash)),
                (-3, uint(1)),
            ])]),
        ),
        (-6, uint(1)),
        (
            1,
            array(&[map(&[(-1, bstr(&device_id)), (-2, text("laptop"))])]),
        ),
        (5, array(&[])),
    ]);
    let build = RootBuild {
        vault_id,
        kek,
        device_seed,
        device_id,
        certificate_hash: trust.certificate_hash,
        config_hash: trust.config_hash,
        device_set_hash: trust.device_set_hash,
        epoch_file_hash,
        sealed_map: &content,
    };
    let root_one = build.file(1, None, CREATED + 10);
    let root_two = build.file(2, Some(root_chain_hash(&root_one)), CREATED + 20);

    let shards: Vec<_> = [&pack_a, &pack_b]
        .into_iter()
        .map(|pack| {
            let id = pack.shard_id;
            let path = format!("shards/{}/{}.chx", hex(&id[..1]), hex(&id));
            (path, pack.shard_pieces(), id)
        })
        .collect();
    let files = vec![
        ("configs/1.chx".to_owned(), trust.config),
        (
            format!("devices/{}.chx", hex(&device_id)),
            trust.certificate,
        ),
        ("devices/set-1.chx".to_owned(), trust.device_set),
        (format!("keys/epoch-{EPOCH}.chx"), epoch_file),
        (root_name(1), root_one),
    ];
    Golden {
        vault_id,
        kek,
        epoch_file_hash,
        files,
        shards,
        root_two: (root_name(2), root_two),
    }
}

/// The inputs that carry the vault: small files, shards as pieces, and the keys a reader holds.
pub(crate) fn vault_inputs(vault: &Golden) -> Vec<(&'static str, Input)> {
    let join = |parts: Vec<&[u8]>| Input::Bytes(parts.concat());
    let lens = |parts: &[&[u8]]| {
        Input::Ints(
            parts
                .iter()
                .map(|part| i64::try_from(part.len()).expect("small"))
                .collect(),
        )
    };
    let small: Vec<&[u8]> = vault.files.iter().map(|(_, bytes)| &bytes[..]).collect();
    let paths: Vec<&str> = vault
        .files
        .iter()
        .map(|(path, _)| path.as_str())
        .chain(vault.shards.iter().map(|(path, _, _)| path.as_str()))
        .collect();
    let prefixes: Vec<&[u8]> = vault.shards.iter().map(|(_, p, _)| &p.0[..]).collect();
    let suffixes: Vec<&[u8]> = vault.shards.iter().map(|(_, p, _)| &p.2[..]).collect();
    vec![
        ("paths", Input::text(&paths.join("\n"))),
        ("files", join(small.clone())),
        ("fileLens", lens(&small)),
        ("shardPrefixes", join(prefixes.clone())),
        ("shardPrefixLens", lens(&prefixes)),
        (
            "shardFills",
            Input::Ints(
                vault
                    .shards
                    .iter()
                    .map(|(_, p, _)| i64::try_from(p.1).expect("small"))
                    .collect(),
            ),
        ),
        ("shardSuffixes", join(suffixes.clone())),
        ("shardSuffixLens", lens(&suffixes)),
        ("kek", Input::bytes(&vault.kek)),
        ("vaultId", Input::bytes(&vault.vault_id)),
        ("epoch", Input::Int(i64::from(EPOCH))),
        ("epochFileHash", Input::bytes(&vault.epoch_file_hash)),
    ]
}

pub(crate) fn vault_tests() -> Vec<TestCase> {
    let vault = golden();
    let shard_ids: Vec<u8> = vault.shards.iter().flat_map(|(_, _, id)| *id).collect();
    vec![
        TestCase::new(
            "the golden tiny vault: config, certificate, device set, epoch file, root 1 and two shards open end to end through the local backend",
            &["Golden", "Layout"],
            "Ok",
            vault_inputs(&vault),
        )
        .with_outputs(vec![
            ("rootSeq", Input::Int(1)),
            ("locationCount", Input::Int(2)),
            ("packRecords", Input::Int(1)),
            ("shardIds", Input::Bytes(shard_ids)),
        ]),
    ]
}

pub(crate) fn crash_tests() -> Vec<TestCase> {
    let vault = golden();
    let mut inputs = vault_inputs(&vault);
    inputs.push(("rootTwoPath", Input::text(&vault.root_two.0)));
    inputs.push(("rootTwo", Input::bytes(&vault.root_two.1)));
    vec![
        TestCase::new(
            "a crash at every file step of the put of root 2 on top of the golden vault, in every image of what the crash loses: root 1 is always there and opens whole, and root 2 is absent or whole",
            &["Crash", "Commit"],
            "Ok",
            inputs,
        )
        .with_outputs(vec![("rootSeq", Input::Int(1))]),
    ]
}
