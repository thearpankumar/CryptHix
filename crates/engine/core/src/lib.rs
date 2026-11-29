//! Write and read pipeline: chunk, compress, pad, encrypt, hash and sign.
//!
//! This crate holds the data path, in the fixed order of FS-51: chunk → compress → pad →
//! encrypt → pack → shard. Manifests, packs, the storage tables, the path index and the signed
//! vault root are here; the whole write and read path comes later in the same item. The crate stays a
//! pure library: keys and verified certificates come in as typed inputs from the key hierarchy
//! (E6). Nothing here stores anything yet; the write and read path, which will go through the
//! `Backend` trait of `crypthix-types`, comes later in the same item.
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
pub mod table;
#[cfg(test)]
mod test_data;
pub mod tree;
pub mod write;
