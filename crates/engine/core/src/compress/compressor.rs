//! The write side of FS-53.

use std::fmt;

use crypthix_crypto::secure_mem::{SecretBuf, ZstdCParameter, ZstdCctx};
use crypthix_types::format_error::FormatError;

use crate::blob::ObjectClass;
use crate::compress::{self, CompressError};
use crate::error::WriteError;
use crate::inner::{self, Comp};
use crate::limits::{MAX_CHUNK, WINDOW_LOG, ZSTD_LEVEL};

/// Turns chunks into inner plaintexts (FS-53, FS-54), reusing one zstd context, one scratch
/// buffer of protected memory for the frame and one for the inner plaintext.
///
/// The frame is one zstd frame at level 3 with its content size, no checksum, no dictionary
/// ID and a window of at most 1 MiB. It is kept only if `16 × frame ≤ 15 × chunk`
/// ([`keep_compressed`](compress::keep_compressed)); otherwise, and always for the secret
/// class, the chunk is stored raw.
pub struct Compressor {
    /// `None` after [`wipe`](Compressor::wipe), until the next chunk makes it again.
    cctx: Option<ZstdCctx>,
    /// Large enough for the frame of a maximum chunk. The part zstd is given, the bound of the
    /// chunk, is wiped after each use.
    scratch: SecretBuf,
    /// The inner plaintext of the chunk being sealed, kept between chunks.
    inner: Option<SecretBuf>,
}

impl Compressor {
    /// A compressor with the parameters of FS-53.
    ///
    /// # Errors
    ///
    /// - [`WriteError::Zstd`] with [`CompressError::Version`] if the linked libzstd is not
    ///   the version FS-53 pins, as its output could then differ from the test vectors.
    /// - [`WriteError::Zstd`] if zstd refuses a parameter.
    /// - [`WriteError::Memory`] if protected memory cannot be allocated for zstd's context or the
    ///   scratch buffer.
    pub fn new() -> Result<Self, WriteError> {
        CompressError::check_version(zstd_safe::version_number())?;
        let cctx = Self::make_context()?;
        #[cfg(test)]
        crate::fault::allocation()?;
        let scratch = SecretBuf::try_zeroed(zstd_safe::compress_bound(MAX_CHUNK))?;
        Ok(Self {
            cctx: Some(cctx),
            scratch,
            inner: None,
        })
    }

    /// A context with every parameter the zstd-safe constructor set: it is built by the same
    /// libzstd code (`ZSTD_createCCtx` is `ZSTD_createCCtx_advanced` with no allocator), so these
    /// are all that differs from libzstd's defaults, the stored compression level included.
    fn make_context() -> Result<ZstdCctx, WriteError> {
        let mut cctx = ZstdCctx::new()?;
        let parameters = [
            ZstdCParameter::CompressionLevel(ZSTD_LEVEL),
            ZstdCParameter::ContentSizeFlag(true),
            ZstdCParameter::ChecksumFlag(false),
            ZstdCParameter::DictIdFlag(false),
            ZstdCParameter::WindowLog(WINDOW_LOG),
        ];
        for parameter in parameters {
            cctx.set_parameter(parameter)?;
        }
        Ok(cctx)
    }

    /// Wipes everything zstd holds for this compressor: its context and workspace are freed, and
    /// libzstd's allocator wipes each block before it unmaps it, so no byte of the last chunk is
    /// left in zstd's working memory. The next chunk makes a context again, which costs a few
    /// mappings; call this when compressing pauses (the end of an object, an idle writer), not
    /// between the chunks of one (a kept context holds the bytes of its last chunk, in
    /// protected memory, until this or its drop: libzstd frees nothing when a session ends).
    pub fn wipe(&mut self) {
        self.cctx = None;
    }

    /// The inner plaintext of `chunk`: its zstd frame where that is kept, else the chunk itself
    /// (FS-53, FS-54). Objects of the secret class are never compressed. It is written into the
    /// compressor's own buffer of protected memory, which is mapped again only for a longer chunk,
    /// and the bytes used are zeroed when the [`InnerPlaintext`] is let go.
    ///
    /// # Errors
    ///
    /// - [`WriteError::Format`] with `Limit` if `chunk` is longer than 1 MiB.
    /// - [`WriteError::Zstd`] if zstd fails. The chunk is then not stored raw instead.
    /// - [`WriteError::Memory`] if protected memory cannot be allocated for the inner plaintext or
    ///   for zstd's workspace (a failed allocation is never reported as a zstd or format error).
    pub fn encode_chunk(
        &mut self,
        chunk: &[u8],
        class: ObjectClass,
    ) -> Result<InnerPlaintext<'_>, WriteError> {
        if chunk.len() > MAX_CHUNK {
            return Err(FormatError::Limit.into());
        }
        let len = match class {
            ObjectClass::Secret => inner::encode_inner_into(&mut self.inner, Comp::Raw, chunk)?,
            ObjectClass::Ordinary => self.encode_ordinary(chunk)?,
        };
        let buffer = self.inner.as_mut().ok_or(FormatError::Limit)?;
        Ok(InnerPlaintext { buffer, len })
    }

    /// The inner plaintext of a chunk of the ordinary class, in `self.inner`: its length.
    fn encode_ordinary(&mut self, chunk: &[u8]) -> Result<usize, WriteError> {
        // zstd is given only the bound of this chunk, so the slice to wipe afterwards grows with
        // the chunk, not with the buffer. The scratch buffer holds the bound of a maximum chunk,
        // so this cannot fail; failing instead keeps this panic-free.
        let bound = zstd_safe::compress_bound(chunk.len());
        let Some(scratch) = self.scratch.as_mut_slice().get_mut(..bound) else {
            return Err(CompressError::Zstd("chunk bound longer than the scratch buffer").into());
        };
        let compressed = match &mut self.cctx {
            Some(cctx) => cctx.compress2(&mut *scratch, chunk),
            slot @ None => {
                let made = Self::make_context()?;
                slot.insert(made).compress2(&mut *scratch, chunk)
            }
        };
        #[cfg(test)]
        let compressed = crate::fault::compress(compressed);
        let inner = match compressed {
            // zstd never reports more than the buffer it was given; failing instead keeps this
            // panic-free.
            Ok(written) => match scratch.get(..written) {
                Some(frame)
                    if compress::keep_compressed(frame.len() as u64, chunk.len() as u64) =>
                {
                    inner::encode_inner_into(&mut self.inner, Comp::Zstd, frame)
                }
                Some(_) => inner::encode_inner_into(&mut self.inner, Comp::Raw, chunk),
                None => Err(CompressError::Zstd("frame longer than its buffer").into()),
            },
            Err(failure) => Err(failure.into()),
        };
        // libzstd writes past the length it returns: its bit streams flush whole words, 3 to 7
        // bytes past the frame, and the tests below see up to 53 for some chunks. It never
        // writes past the slice it was given, so that whole slice is wiped on every path, not
        // only the frame.
        scratch.fill(0);
        inner
    }
}

/// The inner plaintext of one chunk, in the compressor's buffer, which it wipes when it is let
/// go: the buffer is mapped once and serves every chunk that fits it, since a mapping costs more
/// than the work on a small chunk (about 11 µs at 4 KiB, 450 µs at 1 MiB).
pub struct InnerPlaintext<'c> {
    buffer: &'c mut SecretBuf,
    len: usize,
}

impl std::ops::Deref for InnerPlaintext<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.buffer.get(..self.len).unwrap_or_default()
    }
}

impl Drop for InnerPlaintext<'_> {
    fn drop(&mut self) {
        if let Some(used) = self.buffer.as_mut_slice().get_mut(..self.len) {
            used.fill(0);
        }
    }
}

/// Prints nothing of the plaintext.
impl fmt::Debug for InnerPlaintext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InnerPlaintext(..)")
    }
}

/// Prints nothing of the scratch buffer.
impl fmt::Debug for Compressor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Compressor(..)")
    }
}

#[cfg(test)]
mod tests {
    use crypthix_crypto::secure_mem::MemError;
    use zstd_safe::{CCtx, CParameter};

    use super::*;
    use crate::compress::frame_check;
    use crate::fault::{self, Fault};
    use crate::test_data::pseudo_random;

    fn text(len: usize) -> Vec<u8> {
        b"the quick brown fox jumps over the lazy dog. "
            .iter()
            .copied()
            .cycle()
            .take(len)
            .collect()
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn compressible_chunks_are_kept_as_one_checked_frame() {
        let mut compressor = Compressor::new().expect("context");
        let chunk = text(100_000);
        let inner = compressor
            .encode_chunk(&chunk, ObjectClass::Ordinary)
            .expect("encodes")
            .to_vec();
        let view = inner::decode_inner(&inner).expect("well formed");
        assert_eq!(view.comp(), Comp::Zstd);
        assert!(view.payload().len() < 1_000);
        assert_eq!(frame_check::frame_check(view.payload(), 100_000), Ok(()));
        // No checksum, no dictionary ID, content size declared.
        assert_eq!(view.payload()[4] & 0x0F, 0);
        let again = compressor
            .encode_chunk(&chunk, ObjectClass::Ordinary)
            .expect("encodes");
        assert_eq!(&inner[..], &again[..], "the encoder is deterministic");
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn frames_pass_the_reader_checks_at_every_content_size_field() {
        // One, two and four-byte content sizes, at the edges where the field widens.
        let mut compressor = Compressor::new().expect("context");
        for len in [0, 1, 255, 256, 257, 65_791, 65_792, MAX_CHUNK] {
            let chunk = text(len);
            let mut frame = vec![0u8; zstd_safe::compress_bound(len)];
            let written = compressor
                .cctx
                .as_mut()
                .expect("made")
                .compress2(&mut frame[..], &chunk)
                .expect("compresses");
            frame.truncate(written);
            assert_eq!(
                frame_check::frame_check(&frame, len as u64),
                Ok(()),
                "{len}"
            );
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn incompressible_chunks_are_raw() {
        let mut compressor = Compressor::new().expect("context");
        let chunk = pseudo_random(1, 70_000);
        let inner = compressor
            .encode_chunk(&chunk, ObjectClass::Ordinary)
            .expect("encodes");
        let view = inner::decode_inner(&inner).expect("well formed");
        assert_eq!(view.comp(), Comp::Raw);
        assert_eq!(view.payload(), chunk.as_slice());
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn secret_chunks_are_never_compressed() {
        let mut compressor = Compressor::new().expect("context");
        let chunk = text(100_000);
        let inner = compressor
            .encode_chunk(&chunk, ObjectClass::Secret)
            .expect("encodes");
        let view = inner::decode_inner(&inner).expect("well formed");
        assert_eq!(view.comp(), Comp::Raw);
        assert_eq!(view.payload(), chunk.as_slice());
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn chunks_up_to_one_mib_and_no_longer() {
        let mut compressor = Compressor::new().expect("context");
        let largest = text(MAX_CHUNK);
        let inner = compressor
            .encode_chunk(&largest, ObjectClass::Ordinary)
            .expect("1 MiB");
        assert_eq!(
            inner::decode_inner(&inner).map(|view| view.comp()),
            Ok(Comp::Zstd)
        );
        drop(inner);
        let random = pseudo_random(2, MAX_CHUNK);
        let raw = compressor
            .encode_chunk(&random, ObjectClass::Ordinary)
            .expect("1 MiB");
        assert_eq!(raw.len(), MAX_CHUNK + (1 << 15));
        drop(raw);
        for class in [ObjectClass::Ordinary, ObjectClass::Secret] {
            let over = text(MAX_CHUNK + 1);
            assert_eq!(
                compressor.encode_chunk(&over, class).map(|_| ()),
                Err(WriteError::Format(FormatError::Limit))
            );
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn a_chunk_that_compresses_too_little_is_raw() {
        // Random bytes with a compressible run: zstd saves something, but less than 1/16.
        let mut compressor = Compressor::new().expect("context");
        let mut chunk = pseudo_random(3, 16_000);
        chunk[..600].fill(0);
        let inner = compressor
            .encode_chunk(&chunk, ObjectClass::Ordinary)
            .expect("encodes");
        assert_eq!(
            inner::decode_inner(&inner).map(|view| view.comp()),
            Ok(Comp::Raw)
        );
        let mut frame = vec![0u8; zstd_safe::compress_bound(chunk.len())];
        let mut cctx = CCtx::create();
        cctx.set_parameter(CParameter::CompressionLevel(ZSTD_LEVEL))
            .expect("sets");
        let written = cctx
            .compress2(frame.as_mut_slice(), &chunk)
            .expect("compresses");
        assert!(written < chunk.len(), "zstd did save a little");
    }

    /// Chunks of text, random bytes and both, at which zstd writes past the length it returns.
    fn residue_chunks() -> Vec<Vec<u8>> {
        let mut chunks = Vec::new();
        for len in [100, 1_000, 5_000, 70_000, 300_000] {
            chunks.push(text(len));
            chunks.push(pseudo_random(4, len));
            let mut mixed = pseudo_random(5, len / 2);
            mixed.extend(b"abc".iter().copied().cycle().take(len - len / 2));
            chunks.push(mixed);
        }
        chunks
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn zstd_writes_past_the_frame_it_reports() {
        const MARK: u8 = 0xA5;
        let mut compressor = Compressor::new().expect("context");
        let mut most = 0;
        for chunk in residue_chunks() {
            let mut out = vec![MARK; zstd_safe::compress_bound(chunk.len())];
            let written = compressor
                .cctx
                .as_mut()
                .expect("made")
                .compress2(&mut out[..], &chunk)
                .expect("compresses");
            let touched = out
                .iter()
                .rposition(|byte| *byte != MARK)
                .map_or(0, |at| at + 1);
            most = most.max(touched.saturating_sub(written));
        }
        // More than a word: wiping the frame and a word after it would leave bytes behind.
        assert!(most > 8, "zstd wrote at most {most} bytes past the frame");
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn nothing_zstd_wrote_survives_in_the_scratch_buffer() {
        const MARK: u8 = 0xA5;
        let mut compressor = Compressor::new().expect("context");
        for chunk in residue_chunks() {
            compressor.scratch.as_mut_slice().fill(MARK);
            compressor
                .encode_chunk(&chunk, ObjectClass::Ordinary)
                .expect("encodes");
            let bound = zstd_safe::compress_bound(chunk.len());
            let (given, beyond) = compressor.scratch.as_slice().split_at(bound);
            assert!(
                given.iter().all(|byte| *byte == 0),
                "residue in the slice zstd was given, for {} bytes",
                chunk.len()
            );
            assert!(
                beyond.iter().all(|byte| *byte == MARK),
                "zstd wrote past its slice for {} bytes",
                chunk.len()
            );
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn frames_are_single_segment_at_every_size() {
        // libzstd shrinks the window to the content size, so it writes no window descriptor
        // (FS-53): at every size near a power of two and at a stride up to 1 MiB.
        let mut compressor = Compressor::new().expect("context");
        let mut lengths: Vec<usize> = (0..300).collect();
        lengths.extend((10..=20).flat_map(|log| [(1 << log) - 1, 1 << log, (1 << log) + 1]));
        lengths.extend((1..64).map(|step| step * 16_411));
        lengths.retain(|len| *len <= MAX_CHUNK);
        let random = pseudo_random(6, MAX_CHUNK);
        for len in lengths {
            for chunk in [text(len), random[..len].to_vec(), vec![0; len]] {
                let mut frame = vec![0u8; zstd_safe::compress_bound(len)];
                let written = compressor
                    .cctx
                    .as_mut()
                    .expect("made")
                    .compress2(&mut frame[..], &chunk)
                    .expect("compresses");
                frame.truncate(written);
                assert_eq!(frame[4] & 0x20, 0x20, "{len} bytes");
                assert_eq!(
                    frame_check::frame_check(&frame, len as u64),
                    Ok(()),
                    "{len} bytes"
                );
            }
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn a_zstd_error_wipes_the_scratch_and_never_stores_raw() {
        const MARK: u8 = 0xA5;
        // ZSTD_error_GENERIC, as a negated size_t; injected after zstd has written its frame.
        let code = 0usize.wrapping_sub(1);
        let mut compressor = Compressor::new().expect("context");
        for (chunk, class) in [
            (text(100_000), ObjectClass::Ordinary),
            (pseudo_random(7, 70_000), ObjectClass::Ordinary),
        ] {
            compressor.scratch.as_mut_slice().fill(MARK);
            let guard = fault::inject(Fault::Compress(code));
            assert_eq!(
                compressor.encode_chunk(&chunk, class).map(|_| ()),
                Err(WriteError::Zstd(CompressError::from_code(code))),
                "a failed frame is an error, not a raw chunk"
            );
            assert!(fault::fired(), "the compressor called zstd");
            drop(guard);
            let bound = zstd_safe::compress_bound(chunk.len());
            let (given, beyond) = compressor.scratch.as_slice().split_at(bound);
            assert!(
                given.iter().all(|byte| *byte == 0),
                "zstd's output survives a failed call"
            );
            assert!(beyond.iter().all(|byte| *byte == MARK));
            let again = compressor
                .encode_chunk(&chunk, class)
                .expect("the next call works");
            assert!(inner::decode_inner(&again).is_ok());
        }
        // A secret chunk never reaches zstd, so the fault stays armed.
        let _guard = fault::inject(Fault::Compress(code));
        compressor
            .encode_chunk(&text(1_000), ObjectClass::Secret)
            .expect("no zstd for the secret class");
        assert!(!fault::fired());
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn no_protected_memory_fails_with_memory() {
        {
            let _guard = fault::inject(Fault::Allocation(0));
            assert_eq!(
                Compressor::new().map(|_| ()),
                Err(WriteError::Memory(MemError::MapFailed)),
                "the scratch buffer"
            );
        }
        let mut compressor = Compressor::new().expect("context");
        for class in [ObjectClass::Ordinary, ObjectClass::Secret] {
            let _guard = fault::inject(Fault::Allocation(0));
            assert_eq!(
                compressor.encode_chunk(&text(10_000), class).map(|_| ()),
                Err(WriteError::Memory(MemError::MapFailed)),
                "the inner plaintext"
            );
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn zstd_gets_its_working_memory_from_protected_memory_only() {
        use crypthix_crypto::secure_mem::zstd_probe;
        let mut compressor = Compressor::new().expect("context");
        compressor
            .encode_chunk(&text(100_000), ObjectClass::Ordinary)
            .expect("encodes");
        // The context and its workspace, both made by the protected allocator (R-26).
        assert!(zstd_probe::live_blocks().len() >= 2);
        drop(compressor);
        assert_eq!(zstd_probe::live_blocks().len(), 0, "nothing leaks");
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn each_zstd_allocation_failing_in_turn_is_the_memory_error_and_leaks_nothing() {
        use crypthix_crypto::secure_mem::zstd_probe;
        let chunk = text(70_000);
        let mut after = 0;
        loop {
            let guard = zstd_probe::fail_allocation(after);
            let outcome = Compressor::new().and_then(|mut compressor| {
                compressor
                    .encode_chunk(&chunk, ObjectClass::Ordinary)
                    .map(|inner| inner.len())
            });
            let failed = zstd_probe::failures();
            drop(guard);
            assert_eq!(zstd_probe::live_blocks().len(), 0, "leak after {after}");
            if failed == 0 {
                assert!(outcome.is_ok());
                break;
            }
            assert_eq!(
                outcome.map(|_| ()),
                Err(WriteError::Memory(MemError::MapFailed)),
                "allocation {after}: never a zstd error, a format error or a raw chunk"
            );
            after += 1;
        }
        assert!(after >= 2, "the context and its workspace: {after}");
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn a_compressor_whose_workspace_failed_works_on_the_next_chunk() {
        use crypthix_crypto::secure_mem::zstd_probe;
        let mut compressor = Compressor::new().expect("context");
        let chunk = text(70_000);
        {
            let _guard = zstd_probe::fail_allocation(0);
            assert_eq!(
                compressor
                    .encode_chunk(&chunk, ObjectClass::Ordinary)
                    .map(|_| ()),
                Err(WriteError::Memory(MemError::MapFailed))
            );
        }
        let inner = compressor
            .encode_chunk(&chunk, ObjectClass::Ordinary)
            .expect("the next call works");
        assert_eq!(
            inner::decode_inner(&inner).map(|view| view.comp()),
            Ok(Comp::Zstd)
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn wiping_frees_every_block_and_the_next_chunk_gives_the_same_frame() {
        use crypthix_crypto::secure_mem::zstd_probe;
        let mut compressor = Compressor::new().expect("context");
        let chunk = text(70_000);
        let before = compressor
            .encode_chunk(&chunk, ObjectClass::Ordinary)
            .expect("encodes")
            .to_vec();
        assert_ne!(zstd_probe::live_blocks().len(), 0);
        compressor.wipe();
        assert_eq!(
            zstd_probe::live_blocks().len(),
            0,
            "nothing of zstd's is left alive, and each block was wiped as it was freed"
        );
        compressor.wipe();
        let after = compressor
            .encode_chunk(&chunk, ObjectClass::Ordinary)
            .expect("a context is made again");
        assert_eq!(&before[..], &after[..], "TV-07 bytes, wiped or not");
        assert_ne!(zstd_probe::live_blocks().len(), 0);
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn a_wiped_compressor_that_cannot_make_its_context_says_memory_and_recovers() {
        use crypthix_crypto::secure_mem::zstd_probe;
        let mut compressor = Compressor::new().expect("context");
        compressor.wipe();
        let chunk = text(70_000);
        {
            let _guard = zstd_probe::fail_allocation(0);
            assert_eq!(
                compressor
                    .encode_chunk(&chunk, ObjectClass::Ordinary)
                    .map(|_| ()),
                Err(WriteError::Memory(MemError::MapFailed)),
                "the context"
            );
        }
        assert_eq!(zstd_probe::live_blocks().len(), 0, "nothing leaked");
        let inner = compressor
            .encode_chunk(&chunk, ObjectClass::Ordinary)
            .expect("the next call works");
        assert_eq!(
            inner::decode_inner(&inner).map(|view| view.comp()),
            Ok(Comp::Zstd)
        );
        drop(inner);
        // The secret class never needs a context.
        compressor.wipe();
        compressor
            .encode_chunk(&chunk, ObjectClass::Secret)
            .expect("raw");
        assert_eq!(zstd_probe::live_blocks().len(), 0);
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn chunks_that_fit_the_inner_buffer_map_no_memory() {
        // One mapping for the inner plaintext serves every chunk that fits it, of either class:
        // a mapping costs about 11 µs at 4 KiB and 450 µs at 1 MiB, more than the reuse.
        let mut compressor = Compressor::new().expect("context");
        let big = pseudo_random(9, 200_000);
        let first = compressor
            .encode_chunk(&big, ObjectClass::Ordinary)
            .expect("encodes")
            .to_vec();
        let _guard = fault::inject(Fault::Allocation(0));
        for (chunk, class) in [
            (big.clone(), ObjectClass::Ordinary),
            (text(100_000), ObjectClass::Ordinary),
            (text(10), ObjectClass::Secret),
        ] {
            let inner = compressor
                .encode_chunk(&chunk, class)
                .expect("no new mapping");
            let view = inner::decode_inner(&inner).expect("well formed after a longer chunk");
            assert!(view.payload().len() + 6 <= inner.len());
            assert!(
                inner[6 + view.payload().len()..]
                    .iter()
                    .all(|byte| *byte == 0),
                "the pad is zero after a longer chunk"
            );
        }
        assert_eq!(
            compressor
                .encode_chunk(&big, ObjectClass::Ordinary)
                .expect("encodes")
                .to_vec(),
            first
        );
        assert!(!fault::fired());
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn the_pad_is_zero_even_if_a_longer_chunk_was_never_wiped() {
        // A forgotten guard never zeroes its bytes: the next, shorter chunk zeroes its own pad.
        let mut compressor = Compressor::new().expect("context");
        std::mem::forget(
            compressor
                .encode_chunk(&pseudo_random(4, 60_000), ObjectClass::Secret)
                .expect("encodes"),
        );
        let inner = compressor
            .encode_chunk(b"short", ObjectClass::Secret)
            .expect("encodes");
        assert_eq!(
            &inner[..],
            &[0, 0, 0, 0, 0, 5, b's', b'h', b'o', b'r', b't', 0]
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn the_inner_buffer_is_wiped_when_its_chunk_is_let_go() {
        let mut compressor = Compressor::new().expect("context");
        let len = compressor
            .encode_chunk(&pseudo_random(3, 50_000), ObjectClass::Ordinary)
            .expect("encodes")
            .len();
        assert!(len > 50_000);
        let held = compressor.inner.as_ref().expect("kept");
        assert!(held.as_slice().iter().all(|byte| *byte == 0));
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn debug_prints_nothing() {
        let compressor = Compressor::new().expect("context");
        assert_eq!(format!("{compressor:?}"), "Compressor(..)");
    }
}
