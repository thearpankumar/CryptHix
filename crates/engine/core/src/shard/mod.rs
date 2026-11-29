//! Shards: the files that hold a pack on a backend (format spec 10.7).
//!
//! Phase 1 uses k = 1 and m = 0: the one shard holds the whole pack and the Reed-Solomon coder
//! is skipped (FS-61); the `reed-solomon-simd` crate comes with P4. A shard is the 20-byte
//! preamble, a sealed 96-byte header and the stripe. [`build_shard`] writes one and
//! [`open_shard`] checks it against the pack record, hash first (T-47, FS-63), and returns the
//! pack once `pack_hash` holds (FS-64).

mod build_shard;
mod open_shard;
mod shard_expect;
mod shard_header;

pub use build_shard::{BuiltShard, build_shard};
pub use open_shard::open_shard;
pub use shard_expect::ShardExpect;

/// Bytes of the sealed shard header: the 96-byte plaintext and the 72-byte CX-AEAD overhead.
pub const SEALED_HEADER_LEN: usize = 168;
/// Bytes of the shard header plaintext.
pub const HEADER_LEN: usize = 96;
