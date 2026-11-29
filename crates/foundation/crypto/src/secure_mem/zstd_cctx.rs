//! A libzstd compression context whose working memory is protected memory (R-26).
#![expect(
    unsafe_code,
    reason = "calls into libzstd on a raw context pointer that this type owns"
)]

use std::ffi::{c_int, c_void};

use zstd_sys::{ZSTD_CCtx, ZSTD_cParameter};

use crate::secure_mem::zstd_failure::ZstdFailure;
use crate::secure_mem::zstd_ffi::{self, Owned};

/// A compression parameter, as `ZSTD_CCtx_setParameter` takes it.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ZstdCParameter {
    /// `ZSTD_c_compressionLevel`.
    CompressionLevel(i32),
    /// `ZSTD_c_windowLog`.
    WindowLog(u32),
    /// `ZSTD_c_contentSizeFlag`.
    ContentSizeFlag(bool),
    /// `ZSTD_c_checksumFlag`.
    ChecksumFlag(bool),
    /// `ZSTD_c_dictIDFlag`.
    DictIdFlag(bool),
}

/// A libzstd compression context (`ZSTD_CCtx`), all of whose memory, the context itself and its
/// workspace, comes from protected memory (R-26): locked where `RLIMIT_MEMLOCK` allows, left out of
/// core dumps and forked children, behind guard pages, wiped when libzstd frees it (when the
/// context is dropped, or when libzstd replaces a workspace that no longer fits or has been far
/// too large for a long time). Memory libzstd keeps in the context between calls stays in
/// protected memory too, with the bytes of the last chunk in it until it is overwritten or the
/// context is dropped: libzstd frees nothing on a reset, so nothing is wiped then. Drop the
/// context to wipe it.
///
/// One allocation is one mapping (see [`SecretBuf`](crate::secure_mem::SecretBuf) for its cost),
/// and a context holds two (itself and its workspace) once it has compressed. Keep and reuse a
/// context rather than make one per chunk.
///
/// It can be moved to another thread but not shared (`Send`, not `Sync`). In a child forked
/// without `exec` after it was made its memory is not there ([`secure_mem`](crate::secure_mem#fork)):
/// every method fails with [`ZstdFailure::Forked`], and dropping it frees nothing.
pub struct ZstdCctx {
    context: Owned<ZSTD_CCtx>,
}

impl ZstdCctx {
    /// A context with libzstd's defaults, which are what `ZSTD_createCCtx` gives: the same code
    /// builds both, only the allocator differs.
    ///
    /// # Errors
    ///
    /// - [`ZstdFailure::Version`] if the linked libzstd is not 1.5.7.
    /// - [`ZstdFailure::Memory`] if protected memory cannot be had for the context.
    pub fn new() -> Result<Self, ZstdFailure> {
        // SAFETY: the matching constructor and destructor of libzstd.
        let context =
            unsafe { Owned::new(zstd_ffi::ZSTD_createCCtx_advanced, zstd_sys::ZSTD_freeCCtx) }?;
        Ok(Self { context })
    }

    /// Sets a parameter.
    ///
    /// # Errors
    ///
    /// - [`ZstdFailure::Code`] if libzstd refuses the value.
    /// - [`ZstdFailure::Forked`] in a child forked without `exec` after the context was made.
    pub fn set_parameter(&mut self, parameter: ZstdCParameter) -> Result<(), ZstdFailure> {
        use ZSTD_cParameter::{
            ZSTD_c_checksumFlag, ZSTD_c_compressionLevel, ZSTD_c_contentSizeFlag,
            ZSTD_c_dictIDFlag, ZSTD_c_windowLog,
        };
        let (name, value) = match parameter {
            ZstdCParameter::CompressionLevel(level) => (ZSTD_c_compressionLevel, level),
            ZstdCParameter::WindowLog(log) => {
                (ZSTD_c_windowLog, c_int::try_from(log).unwrap_or(c_int::MAX))
            }
            ZstdCParameter::ContentSizeFlag(on) => (ZSTD_c_contentSizeFlag, c_int::from(on)),
            ZstdCParameter::ChecksumFlag(on) => (ZSTD_c_checksumFlag, c_int::from(on)),
            ZstdCParameter::DictIdFlag(on) => (ZSTD_c_dictIDFlag, c_int::from(on)),
        };
        let context = self.context.live()?;
        // SAFETY: `context` is one this value owns and no one else uses (`&mut self`).
        let result = unsafe { zstd_sys::ZSTD_CCtx_setParameter(context, name, value) };
        zstd_ffi::check(result).map(|_| ())
    }

    /// Compresses `src` into one frame at the start of `dst`, returning the frame's length. Bytes
    /// of `dst` past it may have been written to too (libzstd's bit streams flush whole words),
    /// so the caller wipes all of `dst`, not only the frame. A failed call leaves the context
    /// ready for the next one.
    ///
    /// # Errors
    ///
    /// - [`ZstdFailure::Memory`] if libzstd needed protected memory it could not get.
    /// - [`ZstdFailure::Code`] for any other failure, such as `dst` too small.
    /// - [`ZstdFailure::Forked`] in a child forked without `exec` after the context was made.
    pub fn compress2(&mut self, dst: &mut [u8], src: &[u8]) -> Result<usize, ZstdFailure> {
        let context = self.context.live()?;
        // SAFETY: `context` is owned and exclusive (`&mut self`); the pointers and lengths come
        // from live slices, `dst` writable for its length and `src` readable for its length,
        // and libzstd keeps neither after the call returns (the session is reset on failure,
        // and a successful one-shot call ends its frame).
        let result = unsafe {
            zstd_sys::ZSTD_compress2(
                context,
                dst.as_mut_ptr().cast::<c_void>(),
                dst.len(),
                src.as_ptr().cast::<c_void>(),
                src.len(),
            )
        };
        let result = zstd_ffi::check(result);
        if result.is_err() {
            // A failed one-shot call stays mid-frame and points at `dst` and `src`; end it.
            // SAFETY: as above.
            unsafe {
                zstd_sys::ZSTD_CCtx_reset(
                    context,
                    zstd_sys::ZSTD_ResetDirective::ZSTD_reset_session_only,
                );
            }
        }
        result
    }
}

impl std::fmt::Debug for ZstdCctx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ZstdCctx(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(len: usize) -> Vec<u8> {
        b"the quick brown fox jumps over the lazy dog. "
            .iter()
            .copied()
            .cycle()
            .take(len)
            .collect()
    }

    fn random(len: usize) -> Vec<u8> {
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                u8::try_from((state >> 24) & 0xFF).expect("masked")
            })
            .collect()
    }

    /// The parameters FS-53 sets, which the compressor in `crypthix-core` sets.
    fn fs53(cctx: &mut ZstdCctx) {
        for parameter in [
            ZstdCParameter::CompressionLevel(3),
            ZstdCParameter::ContentSizeFlag(true),
            ZstdCParameter::ChecksumFlag(false),
            ZstdCParameter::DictIdFlag(false),
            ZstdCParameter::WindowLog(20),
        ] {
            cctx.set_parameter(parameter).expect("sets");
        }
    }

    fn bound(len: usize) -> usize {
        // SAFETY: a pure function of its argument.
        unsafe { zstd_sys::ZSTD_compressBound(len) }
    }

    /// A frame by libzstd's own constructor, the one that uses the C heap: the reference the
    /// protected context must equal byte for byte (TV-07).
    fn reference(src: &[u8], parameters: bool) -> Vec<u8> {
        use zstd_sys::ZSTD_cParameter::{
            ZSTD_c_checksumFlag, ZSTD_c_compressionLevel, ZSTD_c_contentSizeFlag,
            ZSTD_c_dictIDFlag, ZSTD_c_windowLog,
        };
        // SAFETY: the plain C API on a context made and freed here, with buffers that outlive
        // each call.
        unsafe {
            let cctx = zstd_sys::ZSTD_createCCtx();
            assert!(!cctx.is_null());
            if parameters {
                for (parameter, value) in [
                    (ZSTD_c_compressionLevel, 3),
                    (ZSTD_c_contentSizeFlag, 1),
                    (ZSTD_c_checksumFlag, 0),
                    (ZSTD_c_dictIDFlag, 0),
                    (ZSTD_c_windowLog, 20),
                ] {
                    let code = zstd_sys::ZSTD_CCtx_setParameter(cctx, parameter, value);
                    assert_eq!(zstd_sys::ZSTD_isError(code), 0);
                }
            }
            let mut frame = vec![0u8; bound(src.len())];
            let written = zstd_sys::ZSTD_compress2(
                cctx,
                frame.as_mut_ptr().cast(),
                frame.len(),
                src.as_ptr().cast(),
                src.len(),
            );
            assert_eq!(zstd_sys::ZSTD_isError(written), 0);
            zstd_sys::ZSTD_freeCCtx(cctx);
            frame.truncate(written);
            frame
        }
    }

    fn ours(cctx: &mut ZstdCctx, src: &[u8]) -> Vec<u8> {
        let mut frame = vec![0u8; bound(src.len())];
        let written = cctx.compress2(&mut frame, src).expect("compresses");
        frame.truncate(written);
        frame
    }

    fn inputs() -> Vec<Vec<u8>> {
        let mut all = Vec::new();
        for len in [0, 1, 255, 256, 257, 65_791, 65_792, 300_000, 1 << 20] {
            all.push(text(len));
            all.push(random(len));
            all.push(vec![0; len]);
        }
        all
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn frames_equal_those_of_the_c_heap_context_byte_for_byte() {
        let mut with = ZstdCctx::new().expect("context");
        fs53(&mut with);
        let mut without = ZstdCctx::new().expect("context");
        for input in inputs() {
            assert_eq!(
                ours(&mut with, &input),
                reference(&input, true),
                "{}",
                input.len()
            );
            // No parameter set: the defaults, among them the stored compression level.
            assert_eq!(
                ours(&mut without, &input),
                reference(&input, false),
                "{}",
                input.len()
            );
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn a_context_reused_and_one_made_new_give_the_same_frame() {
        let mut reused = ZstdCctx::new().expect("context");
        fs53(&mut reused);
        for input in inputs() {
            let again = {
                let mut fresh = ZstdCctx::new().expect("context");
                fs53(&mut fresh);
                ours(&mut fresh, &input)
            };
            assert_eq!(ours(&mut reused, &input), again, "{}", input.len());
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn nothing_stays_live_after_the_context_is_dropped() {
        use crate::secure_mem::zstd_probe;
        {
            let mut cctx = ZstdCctx::new().expect("context");
            fs53(&mut cctx);
            ours(&mut cctx, &text(100_000));
            assert_ne!(zstd_probe::live_blocks().len(), 0);
        }
        assert_eq!(zstd_probe::live_blocks().len(), 0);
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn each_allocation_failing_in_turn_is_a_memory_error_and_leaks_nothing() {
        use crate::secure_mem::MemError;
        use crate::secure_mem::zstd_probe;
        let chunk = text(70_000);
        let mut after = 0;
        loop {
            let guard = zstd_probe::fail_allocation(after);
            let outcome = (|| -> Result<Vec<u8>, ZstdFailure> {
                let mut cctx = ZstdCctx::new()?;
                fs53(&mut cctx);
                let mut frame = vec![0u8; bound(chunk.len())];
                let written = cctx.compress2(&mut frame, &chunk)?;
                frame.truncate(written);
                Ok(frame)
            })();
            let failed = zstd_probe::failures();
            drop(guard);
            assert_eq!(zstd_probe::live_blocks().len(), 0, "leak after {after}");
            if failed == 0 {
                assert_eq!(outcome, Ok(reference(&chunk, true)));
                break;
            }
            assert_eq!(
                outcome,
                Err(ZstdFailure::Memory(MemError::MapFailed)),
                "{after}"
            );
            after += 1;
        }
        assert!(
            after >= 2,
            "a context takes at least two allocations: {after}"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn a_workspace_that_shrinks_or_regrows_is_wiped_before_it_is_freed() {
        use crate::secure_mem::zstd_probe;
        let (frees_before, _) = zstd_probe::frees_and_unwiped();
        let mut cctx = ZstdCctx::new().expect("context");
        fs53(&mut cctx);
        let big = text(1 << 20);
        ours(&mut cctx, &big);
        let workspace = zstd_probe::live_blocks();
        // libzstd frees a workspace that has been far too large for 128 resets in a row and
        // makes a smaller one.
        let small = text(500);
        for _ in 0..200 {
            ours(&mut cctx, &small);
        }
        assert_ne!(
            workspace,
            zstd_probe::live_blocks(),
            "the workspace was replaced"
        );
        // And one that no longer fits, for a larger chunk, is replaced by a larger one.
        ours(&mut cctx, &big);
        let (frees, unwiped) = zstd_probe::frees_and_unwiped();
        assert!(frees >= frees_before + 2, "{frees} frees");
        assert_eq!(unwiped, 0, "every freed block was wiped first");
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn a_failed_call_leaves_a_context_that_works_and_wipes_what_it_frees() {
        use crate::secure_mem::zstd_probe;
        let mut cctx = ZstdCctx::new().expect("context");
        fs53(&mut cctx);
        let chunk = text(100_000);
        let mut too_small = vec![0u8; 10];
        assert!(matches!(
            cctx.compress2(&mut too_small, &chunk),
            Err(ZstdFailure::Code(_))
        ));
        assert_eq!(ours(&mut cctx, &chunk), reference(&chunk, true));
        drop(cctx);
        assert_eq!(zstd_probe::live_blocks().len(), 0);
        assert_eq!(zstd_probe::frees_and_unwiped().1, 0);
    }

    /// A failed `compress2` ends the session (F-021): a parameter libzstd refuses mid-frame
    /// (`stage_wrong`) can be set right after, and the next frame is still right.
    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn a_failed_compress_ends_the_session_so_a_parameter_can_be_set() {
        let mut cctx = ZstdCctx::new().expect("context");
        fs53(&mut cctx);
        let chunk = text(100_000);
        let mut too_small = vec![0u8; 10];
        assert!(cctx.compress2(&mut too_small, &chunk).is_err());
        assert_eq!(
            cctx.set_parameter(ZstdCParameter::WindowLog(19)),
            Ok(()),
            "the session was reset, so the window can change"
        );
        assert_eq!(cctx.set_parameter(ZstdCParameter::WindowLog(20)), Ok(()));
        assert_eq!(ours(&mut cctx, &chunk), reference(&chunk, true));
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn contexts_move_between_threads_and_work_on_many_at_once() {
        let workers: Vec<_> = (0..4)
            .map(|worker| {
                let mut cctx = ZstdCctx::new().expect("context");
                fs53(&mut cctx);
                std::thread::spawn(move || {
                    for round in 0..20 {
                        let chunk = text(1000 * (worker + 1) + round);
                        assert_eq!(ours(&mut cctx, &chunk), reference(&chunk, true));
                    }
                })
            })
            .collect();
        for worker in workers {
            worker.join().expect("no panic");
        }
    }

    /// A context made here and dropped on another thread leaves no live block behind on this
    /// one, and what that thread frees is wiped first.
    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn a_context_dropped_on_another_thread_leaves_nothing_live_and_wiped() {
        use crate::secure_mem::zstd_probe;
        let mut cctx = ZstdCctx::new().expect("context");
        fs53(&mut cctx);
        ours(&mut cctx, &text(100_000));
        assert_ne!(zstd_probe::live_blocks().len(), 0);
        let (frees, unwiped) = std::thread::spawn(move || {
            drop(cctx);
            zstd_probe::frees_and_unwiped()
        })
        .join()
        .expect("no panic");
        assert!(frees >= 2, "the context and its workspace: {frees}");
        assert_eq!(unwiped, 0, "freed wiped, on the thread that freed them");
        assert_eq!(zstd_probe::live_blocks().len(), 0, "and gone from this one");
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn contexts_drop_in_any_order() {
        let mut contexts: Vec<ZstdCctx> =
            (0..4).map(|_| ZstdCctx::new().expect("context")).collect();
        for cctx in &mut contexts {
            fs53(cctx);
            ours(cctx, &text(50_000));
        }
        for index in [2, 0, 1, 0] {
            drop(contexts.remove(index));
        }
        assert_eq!(crate::secure_mem::zstd_probe::live_blocks().len(), 0);
    }
}
