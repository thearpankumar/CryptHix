//! zstd per chunk (FS-53): one frame at level 3 with its content size, no checksum, no
//! dictionary ID and a window of at most 1 MiB, kept only if it saves at least 1/16 of the
//! chunk; never for objects of the secret class (T-40).
//!
//! zstd's working memory is protected memory (R-26). It holds pieces of chunk plaintext: the
//! compression context keeps literals and match-finder tables, and the decompression context
//! keeps decoded literals (its `litExtraBuffer`) and any stream buffer. [`Compressor`] and
//! [`Decompressor`] hold `ZstdCctx` and `ZstdDctx` contexts of `crypthix-crypto`, whose every
//! allocation, the context itself and its workspace, is a mapping of
//! [`secure_mem`](crypthix_crypto::secure_mem): locked where the buffers' share of
//! `RLIMIT_MEMLOCK` allows, left out of core dumps and forked children, between guard pages, and
//! wiped when libzstd frees it (when a context is dropped, and when libzstd replaces a workspace
//! that no longer fits or has been far too large for 128 resets). Where there is no such memory
//! (off Linux, under Miri) it is wiped heap memory, as plaintext buffers are, and the fallback is
//! reported by `secure_mem::status`. The `unsafe` code that hands the memory to libzstd lives in
//! `crypthix-crypto`; this crate only picks the parameters (FS-53), checks the version before the
//! first call and reuses one context per [`Compressor`] and [`Decompressor`].
//!
//! A failed allocation is the `Memory` kind of [`WriteError`](crate::error::WriteError) and
//! [`ReadError`](crate::error::ReadError), never a zstd error, a format error or a chunk stored
//! raw, and the frames are byte for byte those of a context from libzstd's own allocator (TV-07).
//!
//! Wiping: libzstd frees nothing when a chunk is done, so a context that is kept holds the bytes
//! of its last chunk (literals and match tables when compressing, decoded literals and stream
//! buffers when decompressing) in its protected memory until they are overwritten or it is freed.
//! [`Compressor::wipe`] and [`Decompressor::wipe`] free the context, which wipes every block, and
//! the next chunk makes it again: call them when work pauses. Wiping after every chunk would cost
//! the mappings of a context per chunk (see `benches/inner.rs`, `encode+wipe` and `decode+wipe`).
//!
//! Not covered: libzstd's own stack variables and registers, and the compiler's spills in this
//! crate, hold pieces of plaintext for a moment and are not wiped; a block that could be locked
//! only below the buffers' share of `RLIMIT_MEMLOCK` is dump-excluded but can be swapped out, and
//! hibernation images of locked pages are out of reach (AS-6).

mod compress_error;
mod compressor;
mod decompressor;
mod frame_check;
mod keep_compressed;

pub use compress_error::CompressError;
pub use compressor::{Compressor, InnerPlaintext};
pub use decompressor::Decompressor;
pub use keep_compressed::keep_compressed;
