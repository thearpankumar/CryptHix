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

use zstd_sys::{ZSTD_CCtx, ZSTD_DCtx};

use crate::secure_mem::zstd_failure::ZstdFailure;
use crate::secure_mem::{MemError, zstd_block};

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

/// Refuses any libzstd but the pinned one, before anything else is called into it.
pub(super) fn check_version() -> Result<(), ZstdFailure> {
    // SAFETY: a pure function with no arguments.
    let linked = unsafe { zstd_sys::ZSTD_versionNumber() };
    if linked == zstd_sys::ZSTD_VERSION_NUMBER {
        Ok(())
    } else {
        Err(ZstdFailure::Version(linked))
    }
}

/// A libzstd `size_t` result as a `Result`: an error code, or the count it returned. Running out
/// of memory is [`ZstdFailure::Memory`].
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
        Err(ZstdFailure::Memory(MemError::MapFailed))
    } else {
        Err(ZstdFailure::Code(result))
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::process::Command;

    use super::*;

    /// `zstd.h` of the libzstd that `zstd-sys` builds, found through `cargo metadata`.
    fn vendored_header() -> String {
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
        let output = Command::new(cargo)
            .args([
                "metadata",
                "--format-version",
                "1",
                "--offline",
                "--manifest-path",
            ])
            .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
            .output()
            .expect("cargo runs");
        assert!(output.status.success(), "cargo metadata failed");
        let metadata: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("cargo metadata is JSON");
        let manifest = metadata["packages"]
            .as_array()
            .expect("packages")
            .iter()
            .find(|package| package["name"] == "zstd-sys")
            .and_then(|package| package["manifest_path"].as_str())
            .expect("zstd-sys is a dependency");
        let header = PathBuf::from(manifest).with_file_name("zstd/lib/zstd.h");
        std::fs::read_to_string(header).expect("the vendored zstd.h")
    }

    /// The declarations above are what the vendored header of libzstd 1.5.7 says, line for line.
    #[test]
    #[cfg_attr(miri, ignore = "runs cargo")]
    fn the_declarations_are_the_ones_of_the_vendored_header() {
        let header = vendored_header();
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
            assert!(header.contains(line), "zstd.h no longer says: {line}");
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn the_pinned_version_is_linked() {
        assert_eq!(check_version(), Ok(()));
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn only_the_allocation_error_is_a_memory_error() {
        let memory =
            (zstd_sys::ZSTD_ErrorCode::ZSTD_error_memory_allocation as usize).wrapping_neg();
        let other = (zstd_sys::ZSTD_ErrorCode::ZSTD_error_dstSize_tooSmall as usize).wrapping_neg();
        assert_eq!(check(memory), Err(ZstdFailure::Memory(MemError::MapFailed)));
        assert_eq!(check(other), Err(ZstdFailure::Code(other)));
        assert_eq!(check(0), Ok(0));
        assert_eq!(check(1234), Ok(1234));
    }
}
