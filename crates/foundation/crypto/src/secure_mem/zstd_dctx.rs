//! A libzstd decompression context whose working memory is protected memory (R-26).
#![expect(
    unsafe_code,
    reason = "calls into libzstd on a raw context pointer that this type owns"
)]

use std::ffi::{c_int, c_void};
use std::ptr::NonNull;

use zstd_sys::{ZSTD_DCtx, ZSTD_inBuffer, ZSTD_outBuffer};

use crate::secure_mem::fork_generation::{self, Generation};
use crate::secure_mem::zstd_failure::ZstdFailure;
use crate::secure_mem::{MemError, zstd_ffi};

/// A decompression parameter, as `ZSTD_DCtx_setParameter` takes it.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ZstdDParameter {
    /// `ZSTD_d_windowLogMax`.
    WindowLogMax(u32),
}

/// A libzstd decompression context (`ZSTD_DCtx`), all of whose memory comes from protected memory
/// (R-26), as for [`ZstdCctx`](crate::secure_mem::ZstdCctx): the context, which holds decoded
/// literals, and the buffers libzstd makes for a stream on first use.
///
/// `Send`, not `Sync`; unusable in a child forked without `exec` after it was made.
pub struct ZstdDctx {
    context: NonNull<ZSTD_DCtx>,
    generation: Generation,
}

// SAFETY: as for `ZstdCctx`.
unsafe impl Send for ZstdDctx {}

impl ZstdDctx {
    /// A context with libzstd's defaults, which are what `ZSTD_createDCtx` gives: the same code
    /// builds both, only the allocator differs.
    ///
    /// # Errors
    ///
    /// - [`ZstdFailure::Version`] if the linked libzstd is not 1.5.7.
    /// - [`ZstdFailure::Memory`] if protected memory cannot be had for the context.
    pub fn new() -> Result<Self, ZstdFailure> {
        zstd_ffi::check_version()?;
        let generation = fork_generation::current();
        // SAFETY: the callbacks are sound for any call libzstd makes (`zstd_block`), match the
        // declared signatures, and need no state, so `opaque` null and no lifetime to keep.
        let context = unsafe { zstd_ffi::ZSTD_createDCtx_advanced(zstd_ffi::custom_mem()) };
        let context = NonNull::new(context).ok_or(ZstdFailure::Memory(MemError::MapFailed))?;
        Ok(Self {
            context,
            generation,
        })
    }

    /// The raw context, after checking this process made it.
    fn live(&self) -> *mut ZSTD_DCtx {
        assert!(
            self.generation == fork_generation::current(),
            "a zstd context made before fork is not in the child"
        );
        self.context.as_ptr()
    }

    /// Sets a parameter.
    ///
    /// # Errors
    ///
    /// [`ZstdFailure::Code`] if libzstd refuses the value.
    ///
    /// # Panics
    ///
    /// In a child forked without `exec` after the context was made.
    pub fn set_parameter(&mut self, parameter: ZstdDParameter) -> Result<(), ZstdFailure> {
        let (name, value) = match parameter {
            ZstdDParameter::WindowLogMax(log) => (
                zstd_sys::ZSTD_dParameter::ZSTD_d_windowLogMax,
                c_int::try_from(log).unwrap_or(c_int::MAX),
            ),
        };
        // SAFETY: `live` is a context this value owns and no one else uses (`&mut self`).
        let result = unsafe { zstd_sys::ZSTD_DCtx_setParameter(self.live(), name, value) };
        zstd_ffi::check(result).map(|_| ())
    }

    /// Ends the current frame, if any, so the next call starts a new one. A failed call leaves
    /// the context unusable until this is called (`zstd.h`).
    ///
    /// # Errors
    ///
    /// [`ZstdFailure::Code`] if libzstd refuses.
    ///
    /// # Panics
    ///
    /// In a child forked without `exec` after the context was made.
    pub fn reset_session(&mut self) -> Result<(), ZstdFailure> {
        // SAFETY: as for `set_parameter`.
        let result = unsafe {
            zstd_sys::ZSTD_DCtx_reset(
                self.live(),
                zstd_sys::ZSTD_ResetDirective::ZSTD_reset_session_only,
            )
        };
        zstd_ffi::check(result).map(|_| ())
    }

    /// One `ZSTD_decompressStream` call: reads `input` from `in_pos`, writes `out` from
    /// `out_pos`, advances both and returns libzstd's hint (0 once the frame is complete).
    ///
    /// # Errors
    ///
    /// - [`ZstdFailure::Position`] if a position is past its buffer.
    /// - [`ZstdFailure::Memory`] if libzstd needed protected memory it could not get (it makes
    ///   its stream buffers at the first call of a frame).
    /// - [`ZstdFailure::Code`] for any other failure; the context is unusable until
    ///   [`reset_session`](ZstdDctx::reset_session).
    ///
    /// # Panics
    ///
    /// In a child forked without `exec` after the context was made.
    pub fn decompress_stream(
        &mut self,
        out: &mut [u8],
        out_pos: &mut usize,
        input: &[u8],
        in_pos: &mut usize,
    ) -> Result<usize, ZstdFailure> {
        if *out_pos > out.len() || *in_pos > input.len() {
            return Err(ZstdFailure::Position);
        }
        let mut output = ZSTD_outBuffer {
            dst: out.as_mut_ptr().cast::<c_void>(),
            size: out.len(),
            pos: *out_pos,
        };
        let mut source = ZSTD_inBuffer {
            src: input.as_ptr().cast::<c_void>(),
            size: input.len(),
            pos: *in_pos,
        };
        // SAFETY: the context is owned and exclusive (`&mut self`); both buffer structs describe
        // live slices, `dst` writable and `src` readable for their `size`, with `pos <= size`
        // as checked above; libzstd keeps neither pointer after the call.
        let result = unsafe {
            zstd_sys::ZSTD_decompressStream(self.live(), &raw mut output, &raw mut source)
        };
        let result = zstd_ffi::check(result)?;
        // libzstd promises `pos <= size`; the slices are only indexed through these, so check.
        if output.pos > out.len() || source.pos > input.len() {
            return Err(ZstdFailure::Position);
        }
        *out_pos = output.pos;
        *in_pos = source.pos;
        Ok(result)
    }
}

impl Drop for ZstdDctx {
    fn drop(&mut self) {
        // As for `ZstdCctx`: not in a forked child; otherwise every block is wiped as it is freed.
        if self.generation == fork_generation::current() {
            // SAFETY: made by `ZSTD_createDCtx_advanced`, freed once, here.
            unsafe { zstd_sys::ZSTD_freeDCtx(self.context.as_ptr()) };
        }
    }
}

impl std::fmt::Debug for ZstdDctx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ZstdDctx(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secure_mem::zstd_probe;

    fn text(len: usize) -> Vec<u8> {
        b"0123456789abcdef"
            .iter()
            .copied()
            .cycle()
            .take(len)
            .collect()
    }

    /// A frame of `data` by libzstd's own C-heap constructor.
    fn frame_of(data: &[u8]) -> Vec<u8> {
        // SAFETY: the plain C API on a context made and freed here.
        unsafe {
            let cctx = zstd_sys::ZSTD_createCCtx();
            let mut frame = vec![0u8; zstd_sys::ZSTD_compressBound(data.len())];
            let written = zstd_sys::ZSTD_compress2(
                cctx,
                frame.as_mut_ptr().cast(),
                frame.len(),
                data.as_ptr().cast(),
                data.len(),
            );
            assert_eq!(zstd_sys::ZSTD_isError(written), 0);
            zstd_sys::ZSTD_freeCCtx(cctx);
            frame.truncate(written);
            frame
        }
    }

    /// Decodes `frame` into `len` bytes, offering the output `step` bytes at a time, so a step
    /// below `len` makes libzstd buffer the frame's window and a step of `len` does not.
    fn decode_by(
        dctx: &mut ZstdDctx,
        frame: &[u8],
        len: usize,
        step: usize,
    ) -> Result<Vec<u8>, ZstdFailure> {
        dctx.reset_session()?;
        let mut out = vec![0u8; len];
        let (mut out_pos, mut in_pos) = (0, 0);
        loop {
            let end = (out_pos + step).min(len);
            let hint = dctx.decompress_stream(&mut out[..end], &mut out_pos, frame, &mut in_pos)?;
            if hint == 0 {
                break;
            }
        }
        assert_eq!((out_pos, in_pos), (len, frame.len()));
        Ok(out)
    }

    fn decode(dctx: &mut ZstdDctx, frame: &[u8], len: usize) -> Result<Vec<u8>, ZstdFailure> {
        decode_by(dctx, frame, len, len)
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn frames_decode_to_what_was_compressed() {
        let mut dctx = ZstdDctx::new().expect("context");
        dctx.set_parameter(ZstdDParameter::WindowLogMax(20))
            .expect("sets");
        for len in [0, 1, 255, 256, 65_792, 300_000, 1 << 20] {
            let data = text(len);
            assert_eq!(decode(&mut dctx, &frame_of(&data), len), Ok(data), "{len}");
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn nothing_stays_live_after_the_context_is_dropped() {
        {
            let mut dctx = ZstdDctx::new().expect("context");
            let data = text(100_000);
            assert_eq!(decode(&mut dctx, &frame_of(&data), data.len()), Ok(data));
            assert_ne!(zstd_probe::live_blocks().len(), 0);
        }
        assert_eq!(zstd_probe::live_blocks().len(), 0);
    }

    /// Every allocation of a context that decodes `data` `step` bytes at a time, made to fail
    /// in turn: the first, each one after, and the last. Returns how many there were.
    fn fail_each_in_turn(data: &[u8], step: usize) -> usize {
        let frame = frame_of(data);
        let mut after = 0;
        loop {
            let guard = zstd_probe::fail_allocation(after);
            let outcome =
                ZstdDctx::new().and_then(|mut dctx| decode_by(&mut dctx, &frame, data.len(), step));
            let failed = zstd_probe::failures();
            drop(guard);
            assert_eq!(zstd_probe::live_blocks().len(), 0, "leak after {after}");
            if failed == 0 {
                assert_eq!(outcome, Ok(data.to_vec()));
                return after;
            }
            assert_eq!(
                outcome,
                Err(ZstdFailure::Memory(MemError::MapFailed)),
                "{after}"
            );
            after += 1;
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn each_allocation_failing_in_turn_is_a_memory_error_and_leaks_nothing() {
        let data = text(300_000);
        // Output room for the whole frame: libzstd decodes straight into it, so the context is
        // the only allocation.
        assert_eq!(fail_each_in_turn(&data, data.len()), 1);
        // Output offered in pieces: libzstd also buffers the window, an allocation made at the
        // first call of the frame, in the middle of the work.
        assert_eq!(fail_each_in_turn(&data, 4096), 2);
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn a_context_whose_stream_buffer_failed_decodes_after_a_reset() {
        let data = text(300_000);
        let frame = frame_of(&data);
        let mut dctx = ZstdDctx::new().expect("context");
        {
            let _guard = zstd_probe::fail_allocation(0);
            assert_eq!(
                decode_by(&mut dctx, &frame, data.len(), 4096),
                Err(ZstdFailure::Memory(MemError::MapFailed))
            );
        }
        assert_eq!(decode_by(&mut dctx, &frame, data.len(), 4096), Ok(data));
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn positions_past_their_buffers_are_refused() {
        let mut dctx = ZstdDctx::new().expect("context");
        let mut out = [0u8; 4];
        assert_eq!(
            dctx.decompress_stream(&mut out, &mut 5, &[0; 4], &mut 0),
            Err(ZstdFailure::Position)
        );
        assert_eq!(
            dctx.decompress_stream(&mut out, &mut 0, &[0; 4], &mut 5),
            Err(ZstdFailure::Position)
        );
    }

    /// A context kept in a `thread_local!`, as a long-lived reader keeps one, is freed while the
    /// thread's locals are being destroyed, when no other thread-local can be touched: the free
    /// callback must not need one (a panic there aborts the process).
    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn a_context_in_a_thread_local_is_freed_at_thread_exit() {
        std::thread_local! {
            static KEPT: std::cell::RefCell<Option<ZstdDctx>> = const { std::cell::RefCell::new(None) };
        }
        std::thread::spawn(|| {
            // Registered first, so destroyed after the probe's own thread-locals.
            KEPT.with_borrow(|_| ());
            let data = text(300_000);
            let frame = frame_of(&data);
            let mut dctx = ZstdDctx::new().expect("context");
            assert_eq!(decode_by(&mut dctx, &frame, data.len(), 4096), Ok(data));
            KEPT.with_borrow_mut(|slot| *slot = Some(dctx));
        })
        .join()
        .expect("the thread exits without aborting");
    }
}
