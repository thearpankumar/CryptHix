//! Write and read pipeline: chunk, compress, pad, encrypt, hash and sign.
//!
//! This crate holds the data path, in the fixed order of FS-51: chunk → compress → pad →
//! encrypt → pack → shard. Manifests, packs, the storage tables, the path index, the signed vault
//! root and the whole write and read path over the `Backend` trait of `crypthix-types` are here.
//! The crate stays a pure library: keys, signers, verified certificates and the last accepted
//! root come in as typed inputs from the key hierarchy (E6) and the local storage item, which
//! add real files, locking and garbage collection.
//!
//! - [`chunk`]: FastCDC 2020 with a secret per-vault gear table, 64 KiB / 256 KiB / 1 MiB, for
//!   ordinary objects, and fixed 1 MiB chunks for secret-class objects (FS-52), over memory
//!   ([`Chunks`](chunk::Chunks)) or a reader ([`StreamChunker`](chunk::StreamChunker));
//! - [`compress`]: one zstd frame per chunk, kept only if it saves 1/16, never for the secret
//!   class, and checked strictly before it is decoded (FS-53);
//! - [`pad`] and [`inner`]: the inner plaintext `comp ‖ rsv ‖ payload_len ‖ payload`, padded
//!   with Padmé (FS-54);
//! - [`blob`]: data blobs sealed under `K_chunk` with keyed or random blob IDs (FS-55, FS-56)
//!   and meta blobs sealed under their epoch's key (FS-57);
//! - [`pack`]: size-class packs with a sealed header (FS-59, FS-60);
//! - [`shard`]: the shard file that holds a pack, k = 1 and m = 0 in Phase 1 (FS-61 to FS-64);
//! - [`manifest`]: the signed, sealed manifest of an object version and its Merkle root
//!   (FS-65 to FS-68);
//! - [`index`]: the path rules of FS-71, the leaf entry of the path index (FS-73), the index root,
//!   building and rebuilding an index, and its lookups, listings and walks (FS-72);
//! - [`root`]: the signed vault root (FS-77 to FS-80): a [`ParsedRoot`](root::ParsedRoot), then a
//!   [`VerifiedRoot`](root::VerifiedRoot), then an [`OpenedRoot`](root::OpenedRoot), each made only
//!   from the one before, so nothing sealed is reachable before the checks of FS-79 passed, and
//!   [`seal_root`](root::seal_root) for the writer;
//! - [`trust`]: the config, device certificates and device set (format spec 13), each read by one
//!   function that makes the verified type [`root`] and the manifest reader take, and the writers
//!   that read their file back; the keys come from `crypthix-keys`;
//! - [`table`]: the storage tables and references of 10.5 (key table, location tree and pack
//!   table, the pack record, `ref`, `located-ref` and `manifest-ref`), the keys of an epoch and
//!   the cross-checks of FS-58 that find a blob through them;
//! - [`tree`]: the one deterministic tree those tables share, written level by level with at
//!   most 4,096 entries and 2 MiB of CBOR a node (FS-95) and read with every check of FS-72.
//!
//! Plaintext, compressed chunks and inner plaintexts live only in fixed-size
//! [`SecretBuf`](crypthix_crypto::secure_mem::SecretBuf)s, wiped on free; a `Vec` holds only
//! ciphertext and the metadata the CBOR encoder builds before it is sealed (a manifest's body
//! and envelope, a pack header's plaintext: chunk lists, `loc_key`s, keyed blob IDs and the
//! keyed plaintext MAC), which no code wipes. That metadata is hidden from backends (M-39), not
//! from a memory dump of the daemon, which holds file plaintext anyway. On Linux a `SecretBuf` is also locked where `RLIMIT_MEMLOCK` allows and kept out
//! of core dumps; elsewhere, and under Miri, it is plain heap memory
//! ([`secure_mem`](crypthix_crypto::secure_mem)). zstd's working memory (its compression and decompression contexts, which keep
//! pieces of chunk plaintext) comes from the same protected memory through a `ZSTD_customMem`
//! allocator in `crypthix-crypto` (R-26, see [`compress`]). Residuals remain: copies in registers and on
//! the stack that no allocator reaches (inside libzstd and in the compiler's spills); the bytes of the
//! last chunk in a kept zstd context, protected but not wiped until `Compressor::wipe`,
//! `Decompressor::wipe` or a drop; and the gear
//! table, kept in a `SecretBuf` rather than secret pages, is assumed to leak, since keyed
//! chunkers have been attacked from observed chunk sizes; Padmé only coarsens those sizes and
//! packs hide them (T-84).
//!
//! - [`mod@write`]: [`Writer::commit`](write::Writer::commit), the write path in the order of FS-87
//!   with the read-after-write check of FS-88 and chunk reuse, from a source of plaintext bytes to
//!   a signed root put with `IfAbsent`;
//! - [`mod@read`]: [`VaultReader`](read::VaultReader) and [`ObjectRead`](read::ObjectRead), the read
//!   path from the trees of a verified root to one authentic chunk at a time, complete and
//!   trusted as a whole only when [`finish`](read::ObjectRead::finish) has checked
//!   `plaintext_mac`.
//!
//! Errors are [`WriteError`](error::WriteError) and [`ReadError`](error::ReadError). A blob
//! that does not match what refers to it is always a
//! [`FormatError`](crypthix_types::format_error::FormatError), the first failing check of
//! FS-93; running out of memory, a zstd failure of its own and a libzstd other than the pinned
//! version are reported apart, so they never look like tampering.
//!
//! ```
//! use crypthix_core::blob::{ChunkKeys, ObjectClass, ObjectOpener, ObjectSealer};
//! use crypthix_core::blob::BlobContext;
//! use crypthix_core::chunk::{Chunks, GearTable};
//! use crypthix_core::compress::{Compressor, Decompressor};
//! use crypthix_crypto::key::KdfKey;
//! use crypthix_crypto::random;
//! use crypthix_types::id::{DekId, ObjectId, VaultId};
//!
//! let vault_id = VaultId::try_from_bytes(random::bytes()?)?;
//! let gear = GearTable::derive(&KdfKey::random()?, &vault_id)?;
//! let context = BlobContext::new(
//!     vault_id,
//!     ObjectId::try_from_bytes(random::bytes()?)?,
//!     DekId::try_from_bytes(random::bytes()?)?,
//! );
//! let keys = ChunkKeys::derive(&KdfKey::random()?, &random::bytes()?, context)?;
//!
//! let file = b"some file contents ".repeat(20_000);
//! let chunks = Chunks::new(&gear, ObjectClass::Ordinary, &file);
//! // The writer takes the object's shape from the chunker and seals the chunks it cut, in
//! // order; `finish` gives the chunk count for the manifest, from which the reader takes it.
//! let mut sealer = ObjectSealer::new(&keys, chunks.object_shape());
//! let mut compressor = Compressor::new()?;
//! let mut written = Vec::new();
//! for chunk in chunks.chunk_refs() {
//!     written.push((chunk.bytes(), sealer.seal(&mut compressor, chunk)?));
//! }
//! let chunk_count = sealer.finish()?;
//! let opener = ObjectOpener::new(&keys, ObjectClass::Ordinary, chunk_count);
//! let mut decompressor = Decompressor::new();
//! for (chunk, sealed) in written {
//!     let opened = opener.open(&mut decompressor, sealed.entry(), sealed.sealed())?;
//!     assert_eq!(opened.as_slice(), chunk);
//! }
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! A complete write and read: a vault with one device and one epoch (every verified input a key
//! hierarchy would make is built by hand here), one commit of a file, the root opened as a reader
//! opens it, and the file read back whole and checked.
//!
//! ```
//! use std::io::Cursor;
//!
//! use crypthix_core::blob::ObjectClass;
//! use crypthix_core::chunk::GearTable;
//! use crypthix_core::index::{EntryKind, IndexPath};
//! use crypthix_core::manifest::ManifestSigner;
//! use crypthix_core::read::{TreeRoots, VaultReader};
//! use crypthix_core::root::{
//!     ActiveEpoch, ConfigFacts, DeviceSetEntry, DeviceSetFacts, DeviceStatus, EpochEntry,
//!     EpochState, LastAccepted, ParsedRoot, RootInputs, VerifiedCertificate, VerifiedConfig,
//!     VerifiedDeviceSet,
//! };
//! use crypthix_core::table::{EpochKeyring, EpochKeys};
//! use crypthix_core::write::{
//!     Base, Change, CommitOutcome, CommitParams, RootExtras, Writer, WriterLimits,
//! };
//! use crypthix_crypto::hash::Hash32;
//! use crypthix_crypto::key::KdfKey;
//! use crypthix_crypto::sign::SigningKey;
//! use crypthix_testkit::MemoryBackend;
//! use crypthix_types::backend::ReadMode;
//! use crypthix_types::id::{DeviceId, DeviceSetSeq, Epoch, KeyringGen, VaultId};
//! use crypthix_types::registry::{Features, FormatVersion, SuiteId};
//!
//! // The vault's identity and the device that writes: inputs of the key hierarchy (E6).
//! let hash = |n: u8| Hash32::try_from_bytes([n; 32]);
//! let vault_id = VaultId::try_from_bytes([1; 16])?;
//! let device_id = DeviceId::try_from_bytes([8; 16])?;
//! let signer = SigningKey::from_seed(&[8; 32])?;
//! let epoch = Epoch::try_new(2)?;
//! let kek = KdfKey::from_bytes([5; 32])?;
//! let mut ring = EpochKeyring::new(vault_id);
//! ring.insert(EpochKeys::derive(&kek, vault_id, epoch)?)?;
//! let config = VerifiedConfig::from_verified(ConfigFacts {
//!     vault_id,
//!     config_hash: hash(5)?,
//!     format_version: FormatVersion::V0,
//!     min_format_version: 0,
//!     suite_id: SuiteId::SUITE_0001,
//!     features: Features::EMPTY,
//!     min_device_set_seq: DeviceSetSeq::try_new(1)?,
//!     min_device_set_hash: hash(0x31)?,
//! });
//! let device_set = VerifiedDeviceSet::from_verified(DeviceSetFacts {
//!     vault_id,
//!     seq: DeviceSetSeq::try_new(6)?,
//!     hash: hash(7)?,
//!     devices: vec![DeviceSetEntry { device_id, cert_hash: hash(9)?, status: DeviceStatus::Active, revoked_at: None }],
//! });
//! let certificates = [VerifiedCertificate::from_verified(
//!     signer.verifying_key(), vault_id, device_id, hash(9)?, 0b11,
//! )];
//! let active = ActiveEpoch::from_verified(epoch, hash(12)?, &kek);
//! let inputs = RootInputs {
//!     config: &config,
//!     device_set: &device_set,
//!     certificates: &certificates,
//!     active_epoch: &active,
//! };
//!
//! // Write: one file, as a stream, into a backend. The root is put last, with `IfAbsent`.
//! let gear = GearTable::derive(&KdfKey::from_bytes([7; 32])?, &vault_id)?;
//! let backend = MemoryBackend::new();
//! let file = b"the contents of a file ".repeat(50_000);
//! let params = CommitParams {
//!     inputs,
//!     signer: &signer,
//!     device_id,
//!     other_signers: &[],
//!     extras: RootExtras {
//!         log_head: None,
//!         snapshot_set: None,
//!         snapshot_lock: crypthix_types::snapshot_lock::SnapshotLock::default(),
//!         epochs: vec![EpochEntry { epoch, file_hash: hash(12)?, state: EpochState::Active }],
//!         keyring_gen: KeyringGen::try_new(1)?,
//!         gc_candidates: None,
//!         device_names: Vec::new(),
//!         superseded_share_sets: Vec::new(),
//!     },
//!     min_format_version: 0,
//!     features: Features::EMPTY,
//!     now: 1_700_000_000,
//!     log: None,
//! };
//! let writer = Writer::new(&backend, &ring, &gear, WriterLimits::DEFAULT);
//! let change = Change::PutFile {
//!     fs_attrs: None,
//!     path: IndexPath::try_new(b"docs/notes.txt")?,
//!     class: ObjectClass::Ordinary,
//!     source: Box::new(Cursor::new(file.clone())),
//! };
//! let CommitOutcome::Committed(root_file) = writer.commit(Base::Empty, vec![change], &params)?
//! else {
//!     panic!("a first commit cannot lose a race");
//! };
//!
//! // Read: verify and open the root (FS-79), look up the path, read the file chunk by chunk and
//! // finish, which checks `plaintext_mac`. Only then is the file complete.
//! let opened = ParsedRoot::parse(root_file.bytes(), &config)?
//!     .verify(&params.inputs, &LastAccepted::Nothing)?
//!     .open(&active)?;
//! let reader = VaultReader::open(&backend, &ring, TreeRoots::from(&opened), ReadMode::Cached, None)?;
//! let entry = reader.entry(b"docs/notes.txt")?.expect("the file is in the index");
//! let EntryKind::File(file_entry) = entry.kind() else { panic!("a file") };
//! let verifying = signer.verifying_key();
//! let mut read = reader.open_file(file_entry, &[ManifestSigner::from_verified(&verifying, device_id)])?;
//! // Each chunk is compared with the source where it lies and dropped (wiped), so no plaintext
//! // is gathered in a growing `Vec`; a caller that keeps the plaintext holds it in a `SecretBuf`.
//! let mut at = 0;
//! while let Some(chunk) = read.next_chunk()? {
//!     assert_eq!(chunk.as_slice(), &file[at..at + chunk.len()]);
//!     at += chunk.len();
//! }
//! let complete = read.finish()?;
//! assert_eq!(complete.plaintext_len, file.len() as u64);
//! assert_eq!(at, file.len());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

pub mod blob;
pub mod chunk;
pub mod compress;
pub mod error;
#[cfg(test)]
mod fault;
pub mod index;
pub mod inner;
pub mod limits;
pub mod manifest;
pub mod pack;
pub mod pad;
pub mod read;
pub mod root;
pub mod shard;
mod spawn;
pub mod table;
#[cfg(test)]
mod test_data;
// The end-to-end test vault of `tests/vault`, so unit tests can build real stores and then
// reach private state to build inputs the public API cannot.
#[cfg(test)]
extern crate self as crypthix_core;
#[cfg(test)]
#[path = "../tests/vault/mod.rs"]
mod test_vault;
pub mod tree;
pub mod trust;
pub mod write;
