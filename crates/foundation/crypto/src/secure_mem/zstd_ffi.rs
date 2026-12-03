//! The few libzstd symbols that `zstd-sys` does not bind without its `experimental` feature,
//! declared by hand against the vendored `zstd.h` of libzstd 1.5.7.
//!
//! `zstd.h` (section "Custom memory allocation", under `ZSTD_STATIC_LINKING_ONLY`):
//!
//! ```c
//! typedef void* (*ZSTD_allocFunction) (void* opaque, size_t size);
//! typedef void  (*ZSTD_freeFunction) (void* opaque, void* address);
//! typedef struct { ZSTD_allocFunction customAlloc; ZSTD_freeFunction customFree; void* opaque; } ZSTD_customMem;
//! ZSTDLIB_STATIC_API ZSTD_CCtx* ZSTD_createCCtx_advanced(ZSTD_customMem customMem);
//! ZSTDLIB_STATIC_API ZSTD_DCtx* ZSTD_createDCtx_advanced(ZSTD_customMem customMem);
//! ```
//!
//! They are compiled into the static library whatever features `zstd-sys` has. The calling
//! convention is the platform's C one (`extern "C"`), the struct is passed by value, and its
//! layout is three pointers in this order. Nothing here is checked at run time against another
//! libzstd: `crypthix-core` refuses any other version before the first call, `ZstdCctx::new` and
//! `ZstdDctx::new` check it again, and a test reads the declarations out of the vendored header.
#![expect(
    unsafe_code,
    reason = "declarations of C functions and the C struct they take"
)]

use std::ffi::c_void;
use std::mem;
use std::ptr::NonNull;

use zstd_sys::{ZSTD_CCtx, ZSTD_DCtx};

use crate::secure_mem::fork_generation::{self, Generation};
use crate::secure_mem::zstd_block;
use crate::secure_mem::zstd_failure::ZstdFailure;

/// `ZSTD_allocFunction`: a block of `size` bytes, or null; never aborts.
pub(super) type AllocFunction = extern "C" fn(opaque: *mut c_void, size: usize) -> *mut c_void;
/// `ZSTD_freeFunction`: takes a block back, without its size.
pub(super) type FreeFunction = extern "C" fn(opaque: *mut c_void, address: *mut c_void);

/// `ZSTD_customMem`.
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct CustomMem {
    pub(super) custom_alloc: Option<AllocFunction>,
    pub(super) custom_free: Option<FreeFunction>,
    pub(super) opaque: *mut c_void,
}

// The layout in zstd.h: three pointers, in this order, with no padding.
const _: () = {
    let pointer = mem::size_of::<usize>();
    assert!(mem::size_of::<CustomMem>() == 3 * pointer);
    assert!(mem::align_of::<CustomMem>() == mem::align_of::<usize>());
    assert!(mem::offset_of!(CustomMem, custom_alloc) == 0);
    assert!(mem::offset_of!(CustomMem, custom_free) == pointer);
    assert!(mem::offset_of!(CustomMem, opaque) == 2 * pointer);
    assert!(mem::size_of::<Option<AllocFunction>>() == pointer);
};

// The header these declarations were checked against is the one of libzstd 1.5.7, which is what
// `zstd-sys` 2.1.2 bundles and `crypthix-core` pins (FS-53). Another bundled version fails the
// build here, so a changed signature cannot go unreviewed.
const _: () = assert!(
    zstd_sys::ZSTD_VERSION_NUMBER == 10_507,
    "re-check zstd_ffi.rs against the new zstd.h"
);

unsafe extern "C" {
    /// `ZSTD_createCCtx_advanced`: null if an allocation or the arguments fail.
    pub(super) fn ZSTD_createCCtx_advanced(custom_mem: CustomMem) -> *mut ZSTD_CCtx;
    /// `ZSTD_createDCtx_advanced`: null if an allocation or the arguments fail.
    pub(super) fn ZSTD_createDCtx_advanced(custom_mem: CustomMem) -> *mut ZSTD_DCtx;
}

/// The allocator libzstd is given: the protected blocks of `zstd_block`. It keeps no state, so
/// `opaque` is null and no allocator has to outlive the contexts that use it.
pub(super) fn custom_mem() -> CustomMem {
    CustomMem {
        custom_alloc: Some(zstd_block::alloc_callback),
        custom_free: Some(zstd_block::free_callback),
        opaque: std::ptr::null_mut(),
    }
}

/// The version rule for a linked version number: only the pinned one passes.
fn check_linked(linked: u32) -> Result<(), ZstdFailure> {
    if linked == zstd_sys::ZSTD_VERSION_NUMBER {
        Ok(())
    } else {
        Err(ZstdFailure::Version(linked))
    }
}

/// A libzstd context (`ZSTD_CCtx` or `ZSTD_DCtx`) that this process made with the protected
/// allocator and owns alone: the one place that checks the version before the first call, the
/// fork rule and the drop, for both context types.
pub(super) struct Owned<T> {
    context: NonNull<T>,
    generation: Generation,
    free: unsafe extern "C" fn(*mut T) -> usize,
}

// SAFETY: the context is memory this value owns alone and libzstd keeps no thread-local state
// for it, so it may be used from any one thread at a time, which the `&mut self` of every
// method of the types that hold it ensures. Its allocator callbacks are thread safe
// (`zstd_block`). Not `Sync`: the pointer makes it neither, and nothing here changes that.
unsafe impl<T> Send for Owned<T> {}

/// The version number of the libzstd that is linked; a test replaces it for its own thread to
/// show that [`Owned::new`] asks the library and passes the answer to the check.
fn linked_version() -> u32 {
    #[cfg(test)]
    if let Some(seam) = tests::LINKED_SEAM.with(std::cell::Cell::get) {
        return seam;
    }
    // SAFETY: a pure function with no arguments.
    unsafe { zstd_sys::ZSTD_versionNumber() }
}

impl<T> Owned<T> {
    /// Makes a context with `create`, after the version check: libzstd is not called before it.
    ///
    /// # Safety
    ///
    /// `create` is `ZSTD_createCCtx_advanced` or `ZSTD_createDCtx_advanced`, and `free` the
    /// matching `ZSTD_freeCCtx` or `ZSTD_freeDCtx`.
    pub(super) unsafe fn new(
        create: unsafe extern "C" fn(CustomMem) -> *mut T,
        free: unsafe extern "C" fn(*mut T) -> usize,
    ) -> Result<Self, ZstdFailure> {
        // SAFETY: a pure function with no arguments; the caller's promise about `create` and
        // `free` is passed on.
        unsafe { Self::new_linked(linked_version(), create, free) }
    }

    /// [`new`](Self::new) for a given linked version number: a seam, so a test can show that
    /// no context is made when the version is not the pinned one.
    ///
    /// # Safety
    ///
    /// As [`new`](Self::new).
    unsafe fn new_linked(
        linked: u32,
        create: unsafe extern "C" fn(CustomMem) -> *mut T,
        free: unsafe extern "C" fn(*mut T) -> usize,
    ) -> Result<Self, ZstdFailure> {
        check_linked(linked)?;
        let generation = fork_generation::current();
        // SAFETY: the callbacks are sound for any call libzstd makes (`zstd_block`), match the
        // declared signatures, and need no state, so `opaque` null and no lifetime to keep; the
        // caller says `create` is a libzstd constructor.
        let context = unsafe { create(custom_mem()) };
        let context =
            NonNull::new(context).ok_or_else(|| ZstdFailure::Memory(zstd_block::take_refusal()))?;
        Ok(Self {
            context,
            generation,
            free,
        })
    }

    /// The raw context, or [`ZstdFailure::Forked`] in a child forked without `exec` since it was
    /// made, whose memory is not there.
    pub(super) fn live(&self) -> Result<*mut T, ZstdFailure> {
        if self.generation == fork_generation::current() {
            Ok(self.context.as_ptr())
        } else {
            Err(ZstdFailure::Forked)
        }
    }
}

impl<T> Drop for Owned<T> {
    fn drop(&mut self) {
        // In a child forked after it was made the memory is not there and, once reused, is
        // someone else's: leave it. Otherwise libzstd hands every block back to `zstd_block`,
        // which wipes it.
        if self.generation == fork_generation::current() {
            // SAFETY: made by the matching constructor, freed once, here.
            unsafe { (self.free)(self.context.as_ptr()) };
        }
    }
}

/// A libzstd `size_t` result as a `Result`: an error code, or the count it returned. Running out
/// of memory is [`ZstdFailure::Memory`], with the cause the allocator recorded.
pub(super) fn check(result: usize) -> Result<usize, ZstdFailure> {
    // SAFETY: pure functions of their argument.
    let (is_error, code) = unsafe {
        (
            zstd_sys::ZSTD_isError(result) != 0,
            zstd_sys::ZSTD_getErrorCode(result),
        )
    };
    if !is_error {
        Ok(result)
    } else if code == zstd_sys::ZSTD_ErrorCode::ZSTD_error_memory_allocation {
        Err(ZstdFailure::Memory(zstd_block::take_refusal()))
    } else {
        Err(ZstdFailure::Code(result))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secure_mem::MemError;

    /// `zstd.h` of the libzstd that `zstd-sys` builds, whose path the build script of this crate
    /// takes from `zstd-sys`'s own report (`DEP_ZSTD_INCLUDE`).
    const HEADER: &str = include_str!(env!("CRYPTHIX_ZSTD_HEADER"));

    thread_local! {
        pub(super) static LINKED_SEAM: std::cell::Cell<Option<u32>> =
            const { std::cell::Cell::new(None) };
    }

    /// Replaces the linked version for this thread until it is dropped.
    struct LinkedVersionSeam;

    impl LinkedVersionSeam {
        fn set(version: u32) -> Self {
            LINKED_SEAM.with(|seam| seam.set(Some(version)));
            Self
        }
    }

    impl Drop for LinkedVersionSeam {
        fn drop(&mut self) {
            LINKED_SEAM.with(|seam| seam.set(None));
        }
    }

    /// `Owned::new` refuses every version but the pinned one before it makes a context:
    /// the seam takes the linked version, nothing is allocated for another one, and the pinned
    /// one still works.
    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn a_context_is_made_only_for_the_pinned_version() {
        use crate::secure_mem::zstd_probe;
        let pinned = zstd_sys::ZSTD_VERSION_NUMBER;
        for other in [0, pinned - 1, pinned + 1, 10_506, 10_508, 10_600, u32::MAX] {
            // SAFETY: the matching constructor and destructor of libzstd.
            let made = unsafe {
                Owned::<zstd_sys::ZSTD_CCtx>::new_linked(
                    other,
                    ZSTD_createCCtx_advanced,
                    zstd_sys::ZSTD_freeCCtx,
                )
            };
            assert!(
                matches!(made, Err(ZstdFailure::Version(found)) if found == other),
                "version {other}"
            );
            assert_eq!(zstd_probe::live_blocks().len(), 0, "nothing was allocated");
        }
        // SAFETY: as above.
        let made = unsafe {
            Owned::<zstd_sys::ZSTD_CCtx>::new_linked(
                pinned,
                ZSTD_createCCtx_advanced,
                zstd_sys::ZSTD_freeCCtx,
            )
        };
        assert!(made.is_ok());
    }

    /// The same through `Owned::new` itself, so a `new` that passed the build's version number
    /// (or any number but the linked library's own) to the check would be caught: the linked
    /// version is replaced for this thread only.
    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn new_asks_the_linked_library_for_its_version() {
        use crate::secure_mem::zstd_probe;
        let pinned = zstd_sys::ZSTD_VERSION_NUMBER;
        for other in [0, pinned - 1, pinned + 1, u32::MAX] {
            let _seam = LinkedVersionSeam::set(other);
            // SAFETY: the matching constructor and destructor of libzstd.
            let made = unsafe {
                Owned::<zstd_sys::ZSTD_CCtx>::new(ZSTD_createCCtx_advanced, zstd_sys::ZSTD_freeCCtx)
            };
            assert!(
                matches!(made, Err(ZstdFailure::Version(found)) if found == other),
                "version {other}"
            );
            assert_eq!(zstd_probe::live_blocks().len(), 0, "nothing was allocated");
        }
        // SAFETY: as above.
        let made = unsafe {
            Owned::<zstd_sys::ZSTD_CCtx>::new(ZSTD_createCCtx_advanced, zstd_sys::ZSTD_freeCCtx)
        };
        assert!(made.is_ok(), "the real linked version is accepted");
    }

    /// With no seam the number is the linked library's own answer, read two ways that share no
    /// code with `linked_version`: `ZSTD_versionNumber` and the text of `ZSTD_versionString`.
    /// A process whose library is the pinned one cannot tell that answer from the build's
    /// constant, so a `linked_version` that returned the constant is caught by
    /// `cargo xtask check-zstd-link` (the library linked is the one `zstd-sys` built), and by
    /// `new_asks_the_linked_library_for_its_version` for everything else.
    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn the_linked_version_is_what_the_library_says_at_run_time() {
        // SAFETY: a pure function with no arguments, as is `ZSTD_versionString`, whose result is
        // a static NUL-terminated string.
        let (number, text) = unsafe {
            (
                zstd_sys::ZSTD_versionNumber(),
                std::ffi::CStr::from_ptr(zstd_sys::ZSTD_versionString()),
            )
        };
        let parts: Vec<u32> = text
            .to_str()
            .expect("ascii")
            .split('.')
            .map(|part| part.parse().expect("a number"))
            .collect();
        let from_text = parts[0] * 10_000 + parts[1] * 100 + parts[2];
        assert_eq!(linked_version(), number);
        assert_eq!(linked_version(), from_text);
        assert_eq!(linked_version(), zstd_sys::ZSTD_VERSION_NUMBER);
    }

    /// The declarations above are what the vendored header of libzstd 1.5.7 says, line for line.
    #[test]
    fn the_declarations_are_the_ones_of_the_vendored_header() {
        for line in [
            "typedef void* (*ZSTD_allocFunction) (void* opaque, size_t size);",
            "typedef void  (*ZSTD_freeFunction) (void* opaque, void* address);",
            "typedef struct { ZSTD_allocFunction customAlloc; ZSTD_freeFunction customFree; void* opaque; } ZSTD_customMem;",
            "ZSTDLIB_STATIC_API ZSTD_CCtx*    ZSTD_createCCtx_advanced(ZSTD_customMem customMem);",
            "ZSTDLIB_STATIC_API ZSTD_DCtx*    ZSTD_createDCtx_advanced(ZSTD_customMem customMem);",
            "#define ZSTD_VERSION_MAJOR    1",
            "#define ZSTD_VERSION_MINOR    5",
            "#define ZSTD_VERSION_RELEASE  7",
        ] {
            assert!(HEADER.contains(line), "zstd.h no longer says: {line}");
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn the_pinned_version_is_linked() {
        // SAFETY: a pure function with no arguments.
        let linked = unsafe { zstd_sys::ZSTD_versionNumber() };
        assert_eq!(check_linked(linked), Ok(()));
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn only_the_allocation_error_is_a_memory_error() {
        let memory =
            (zstd_sys::ZSTD_ErrorCode::ZSTD_error_memory_allocation as usize).wrapping_neg();
        let other = (zstd_sys::ZSTD_ErrorCode::ZSTD_error_dstSize_tooSmall as usize).wrapping_neg();
        let _ = zstd_block::take_refusal();
        assert_eq!(check(memory), Err(ZstdFailure::Memory(MemError::MapFailed)));
        assert_eq!(check(other), Err(ZstdFailure::Code(other)));
        assert_eq!(check(0), Ok(0));
        assert_eq!(check(1234), Ok(1234));
    }

    /// The cause the allocator recorded is the one reported, and a refusal is reported once.
    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn the_memory_error_names_the_refusal_that_caused_it() {
        let memory =
            (zstd_sys::ZSTD_ErrorCode::ZSTD_error_memory_allocation as usize).wrapping_neg();
        assert!(zstd_block::allocate(usize::MAX).is_null());
        assert_eq!(check(memory), Err(ZstdFailure::Memory(MemError::TooLarge)));
        assert_eq!(check(memory), Err(ZstdFailure::Memory(MemError::MapFailed)));
    }
}
