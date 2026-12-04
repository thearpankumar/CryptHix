//! TV-20: the golden tiny vault with one file, written from the format spec alone.
//!
//! The vault of [`crate::tv20_vault`] holds no files. This one holds `a.txt`, an ordinary file of
//! two chunks (1,000 and 400 bytes, stored raw), so a reader that opens it end to end also
//! walks every step of a read (FS-93): the index entry, the DEK of the key table, the manifest
//! through the location tree and the pack table, its signature and Merkle root, each data blob
//! with its keyed blob ID, and the plaintext MAC. Its three packs are the data pack, the meta
//! pack of the manifest and the nodes of the index, key table and location tree, and the pack of
//! the pack table's node. The bytes come from this crate's own code, as in `tv20_vault`.

use crypthix_crypto::test_rng::Stream;

use crate::cbor::{array, bstr, map, uint};
use crate::test_case::{Input, TestCase};
use crate::tv10::{Forest, Packed, Sealed, located_ref, packed, packed_of_kind};
use crate::tv11::PackCtx;
use crate::tv13::{Chunk, Ctx, Device, Mf, merkle_root, seal, signed};
use crate::tv20_vault::{
    CREATED, EPOCH, Golden, RootBuild, root_chain_hash, root_name, text, tree_root, vault_inputs,
};
use crate::{cbor, cx, inner, keyfiles, labels, tv06, tv14};

/// The path of the file.
const PATH: &str = "a.txt";

/// The chunks of the file, as plaintext.
fn chunk_texts() -> [Vec<u8>; 2] {
    let first: Vec<u8> = (0..1_000u32).map(|i| b'a' + (i % 26) as u8).collect();
    let second: Vec<u8> = (0..400u32).map(|i| b'0' + (i % 10) as u8).collect();
    [first, second]
}

/// The vault and what a vector says of its file.
pub(crate) struct GoldenFile {
    pub(crate) vault: Golden,
    pub(crate) plaintext: Vec<u8>,
}

/// `kdf(dek, salt, purpose, vault ‖ object ‖ dek_id)`: the key of one purpose of an object (FS-38).
fn object_key(
    purpose: &str,
    dek: &[u8; 32],
    salt: &[u8; 32],
    (vault, object, dek_id): (&[u8; 16], &[u8; 16], &[u8; 16]),
) -> [u8; 32] {
    let context = [&vault[..], object, dek_id].concat();
    cx::kdf(dek, Some(salt), labels::full("kdf", purpose), &context)
}

#[allow(clippy::too_many_lines, reason = "one vault, built step by step")]
pub(crate) fn golden_file() -> GoldenFile {
    let seed = *blake3::hash(b"crypthix-vector-gen TV-20 golden vault with a file").as_bytes();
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

    let aad = tv06::epoch_aad(&vault_id, EPOCH, 1, CREATED);
    let wrap = keyfiles::seal(&keyring_key, &aad, &kek, &mut stream);
    let epoch_file = tv06::epoch_file((EPOCH, 1, CREATED), &wrap, None);
    let epoch_file_hash = cx::h(labels::full("hash", "file"), &epoch_file);

    // The object: its DEK, its two chunks as data blobs with keyed IDs (FS-55), and the sealed
    // manifest that lists them (FS-65 to FS-67).
    let object_id: [u8; 16] = stream.bytes();
    let dek_id: [u8; 16] = stream.bytes();
    let dek: [u8; 32] = stream.bytes();
    let dek_salt: [u8; 32] = stream.bytes();
    let parts = (&vault_id, &object_id, &dek_id);
    let chunk_key = object_key("chunk-key", &dek, &dek_salt, parts);
    let blob_id_key = object_key("blob-id-key", &dek, &dek_salt, parts);
    let mac_key = object_key("plaintext-mac-key", &dek, &dek_salt, parts);
    let texts = chunk_texts();
    let plaintext: Vec<u8> = texts.concat();
    let mut chunks = Vec::new();
    let mut data_blobs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for chunk in &texts {
        let blob_id = cx::mac(&blob_id_key, chunk);
        let padded = inner::inner(0, chunk);
        let aad = cx::aad(
            labels::full("aad", "blob-data"),
            &[&vault_id, &[0x01], &object_id, &dek_id, &blob_id],
        );
        let rand: [u8; 32] = stream.bytes();
        let nonce = cx::hedged_nonce(&chunk_key, &aad, &padded, &rand);
        let sealed = cx::seal(&chunk_key, &aad, &padded, &nonce);
        chunks.push(Chunk {
            blob_id,
            ct_len: sealed.len() as u64,
            plain_len: chunk.len() as u64,
            ct_hash: cx::h(labels::full("hash", "blob"), &sealed),
        });
        let key = [&[0x01u8][..], &object_id, &blob_id].concat();
        data_blobs.push((key, sealed));
    }
    data_blobs.sort_by(|a, b| a.0.cmp(&b.0));
    let device = Device {
        seed: device_seed,
        id: device_id,
    };
    let base = Mf {
        vault_id,
        object_id,
        version: 1,
        prev: None,
        class: 0,
        dek_id,
        plaintext_len: 0,
        plaintext_mac: cx::mac(&mac_key, &plaintext),
        chunks: Vec::new(),
        count: 0,
        root: merkle_root(&[]),
        author: device_id,
        created_at: CREATED + 5,
        fs: None,
    };
    let manifest = Mf::new(&base, chunks);
    let manifest_ctx = Ctx {
        dek,
        dek_salt,
        vault_id,
        object_id,
        dek_id,
    };
    let manifest_id: [u8; 32] = stream.bytes();
    let manifest_rand: [u8; 32] = stream.bytes();
    let manifest_sealed = seal(
        &manifest_ctx,
        1,
        &manifest_id,
        &signed(&device, &manifest.body()),
        &manifest_rand,
    );
    let manifest_hash = cx::h(labels::full("hash", "blob"), &manifest_sealed);

    // The DEK wrap of the key table (9.7).
    let wrap_rand: [u8; 32] = stream.bytes();
    let wrap_key = cx::kdf(
        &kek,
        None,
        labels::full("kdf", "dek-wrap"),
        &[&vault_id[..], &EPOCH.to_be_bytes()].concat(),
    );
    let wrap_aad = cx::aad(
        labels::full("aad", "dek-wrap"),
        &[
            &vault_id,
            &object_id,
            &dek_id,
            &dek_salt,
            &EPOCH.to_be_bytes(),
        ],
    );
    let wrap_nonce = cx::hedged_nonce(&wrap_key, &wrap_aad, &dek, &wrap_rand);
    let dek_wrap = cx::seal(&wrap_key, &wrap_aad, &dek, &wrap_nonce);

    // The nodes, sealed under the epoch's keys.
    let mut forest = Forest::labelled(&seed, "nodes");
    forest.vault = vault_id;
    forest.kek = kek;
    let index_entry = map(&[
        (-1, bstr(PATH.as_bytes())),
        (-2, uint(1)),
        (-3, bstr(&object_id)),
        (-4, uint(1)),
        (
            -5,
            map(&[
                (-1, bstr(&manifest_id)),
                (-2, bstr(&manifest_hash)),
                (-3, bstr(&dek_id)),
            ]),
        ),
        (-6, uint(0)),
    ]);
    let index_node = forest.seal_as(
        &cbor::map(&[(-1, uint(0)), (-2, array(&[index_entry]))]),
        3,
        EPOCH,
        PATH.as_bytes(),
        1,
    );
    let key_entry = map(&[
        (-1, bstr(&object_id)),
        (-2, bstr(&dek_id)),
        (-3, bstr(&dek_salt)),
        (-4, uint(u64::from(EPOCH))),
        (-5, bstr(&dek_wrap)),
    ]);
    let key_node = forest.seal_as(
        &cbor::map(&[(-1, uint(0)), (-2, array(&[key_entry]))]),
        4,
        EPOCH,
        &[&object_id[..], &dek_id].concat(),
        1,
    );
    let ctx_data = PackCtx {
        pack_key: stream.bytes(),
        vault_id,
        pack_id: stream.bytes(),
    };
    let ctx_a = PackCtx {
        pack_key: stream.bytes(),
        vault_id,
        pack_id: stream.bytes(),
    };
    let ctx_b = PackCtx {
        pack_key: stream.bytes(),
        vault_id,
        pack_id: stream.bytes(),
    };
    // The location tree: the data blobs in the data pack, the manifest and the nodes in the meta
    // pack, sorted by location key.
    let meta_loc = |kind: u8, id: &[u8; 32]| [&[kind][..], id].concat();
    let mut locations: Vec<(Vec<u8>, [u8; 16])> = data_blobs
        .iter()
        .map(|(key, _)| (key.clone(), ctx_data.pack_id))
        .collect();
    locations.push((meta_loc(2, &manifest_id), ctx_a.pack_id));
    locations.push((meta_loc(3, &index_node.id), ctx_a.pack_id));
    locations.push((meta_loc(4, &key_node.id), ctx_a.pack_id));
    locations.sort_by(|a, b| a.0.cmp(&b.0));
    let location_entries: Vec<Vec<u8>> = locations
        .iter()
        .map(|(key, pack)| map(&[(-1, bstr(key)), (-2, bstr(pack))]))
        .collect();
    let location_count = location_entries.len() as u64;
    let location_node = forest.seal_as(
        &cbor::map(&[(-1, uint(0)), (-2, array(&location_entries))]),
        5,
        EPOCH,
        &locations[0].0,
        location_count,
    );
    let pack_data: Packed = packed_of_kind(&mut stream, &kek, &ctx_data, &data_blobs, 1, 1);
    let pack_a: Packed = packed(
        &mut stream,
        &kek,
        &ctx_a,
        &[
            (meta_loc(3, &index_node.id), index_node.bytes.clone()),
            (meta_loc(4, &key_node.id), key_node.bytes.clone()),
            (meta_loc(2, &manifest_id), manifest_sealed.clone()),
            (meta_loc(5, &location_node.id), location_node.bytes.clone()),
        ],
        2,
    );
    let table_cbor = cbor::map(&[
        (-1, uint(0)),
        (-2, array(&[map(&pack_data.record), map(&pack_a.record)])),
    ]);
    let table_node: Sealed = forest.seal_as(&table_cbor, 6, EPOCH, &1u64.to_be_bytes(), 2);
    let pack_b: Packed = packed(
        &mut stream,
        &kek,
        &ctx_b,
        &[(meta_loc(6, &table_node.id), table_node.bytes.clone())],
        3,
    );

    let content = cbor::map(&[
        (-1, tree_root(index_node.reference(Some(2)), 0, 1)),
        (-2, tree_root(key_node.reference(Some(2)), 0, 1)),
        (
            -3,
            tree_root(
                located_ref(&location_node, Some(2), &pack_a.record, pack_a.at[3]),
                0,
                location_count,
            ),
        ),
        (
            -4,
            tree_root(
                located_ref(&table_node, Some(2), &pack_b.record, pack_b.at[0]),
                0,
                2,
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

    let shards: Vec<_> = [&pack_data, &pack_a, &pack_b]
        .into_iter()
        .map(|pack| {
            let id = pack.shard_id;
            let path = format!(
                "shards/{}/{}.chx",
                crate::tv20_vault::hex(&id[..1]),
                crate::tv20_vault::hex(&id)
            );
            (path, pack.shard_pieces(), id)
        })
        .collect();
    let files = vec![
        ("configs/1.chx".to_owned(), trust.config),
        (
            format!("devices/{}.chx", crate::tv20_vault::hex(&device_id)),
            trust.certificate,
        ),
        ("devices/set-1.chx".to_owned(), trust.device_set),
        (format!("keys/epoch-{EPOCH}.chx"), epoch_file),
        (root_name(1), root_one),
    ];
    GoldenFile {
        vault: Golden {
            vault_id,
            kek,
            epoch_file_hash,
            files,
            shards,
            root_two: (root_name(2), root_two),
        },
        plaintext,
    }
}

pub(crate) fn file_tests() -> Vec<TestCase> {
    let golden = golden_file();
    let shard_ids: Vec<u8> = golden
        .vault
        .shards
        .iter()
        .flat_map(|(_, _, id)| *id)
        .collect();
    let mut inputs = vault_inputs(&golden.vault);
    inputs.push(("filePath", Input::text(PATH)));
    vec![
        TestCase::new(
            "the golden tiny vault with one file of two chunks: the file reads end to end through the local backend, every check of a read passing, and its plaintext is the one written",
            &["GoldenFile", "Golden"],
            "Ok",
            inputs,
        )
        .with_outputs(vec![
            ("rootSeq", Input::Int(1)),
            ("locationCount", Input::Int(5)),
            ("packRecords", Input::Int(2)),
            ("shardIds", Input::Bytes(shard_ids)),
            ("plaintext", Input::Bytes(golden.plaintext)),
        ]),
    ]
}
