//! Packs: blobs stored together in a file of a fixed size class (format spec 10.6).
//!
//! A pack is `blob 1 ‖ … ‖ blob n ‖ random fill ‖ sealed header ‖ u32be hdr_len`, exactly
//! 2^18 to 2^24 bytes long, so a backend sees a size class and nothing about chunk boundaries
//! (FS-59, M-39). The header lists every blob's `loc_key`, offset and length and is sealed under
//! a key derived from the pack's own random key (FS-35, FS-60). [`build_pack`] writes one and
//! [`open_pack_header`] reads one back, checking the layout in u64 arithmetic before anything is
//! decrypted or used.
//!
//! The pack key itself comes in as a typed input ([`PackKeys`]); wrapping it in the pack table
//! is the key hierarchy's work (E6).

mod build_pack;
mod loc_key;
mod open_pack;
mod pack_entry;
mod pack_keys;
mod pack_kind;

pub use build_pack::{BuiltPack, build_pack};
pub use loc_key::LocKey;
pub use open_pack::open_pack_header;
pub use pack_entry::PackEntry;
pub use pack_keys::PackKeys;
pub use pack_kind::PackKind;

/// The smallest size class, 2^18 = 256 KiB (FS-59).
pub const MIN_SIZE_CLASS: u8 = 18;
/// The largest size class, 2^24 = 16 MiB (FS-59).
pub const MAX_SIZE_CLASS: u8 = 24;
/// The smallest sealed header, 4 KiB (FS-60).
pub const MIN_HEADER_LEN: u64 = 4096;
/// The smallest length of a sealed blob in a pack: the CX-AEAD overhead (FS-60).
pub const MIN_BLOB_LEN: u64 = 72;

#[cfg(test)]
pub(crate) use build_pack::{assemble, tests as test_support};
