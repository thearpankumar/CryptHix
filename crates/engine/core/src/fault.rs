//! Faults the unit tests inject where nothing else makes a dependency fail: protected memory
//! that cannot be allocated, and zstd calls that return an error.
//!
//! The module exists only under `cfg(test)`. Each call site that can fail this way checks it
//! in a `#[cfg(test)]` statement, so a build outside the unit tests has neither the check nor
//! this state. A fault is per thread, is consumed when it fires, and is cleared when the guard
//! [`inject`] returns is dropped, so it never reaches another test.
//!
//! Only the allocations `crypthix-core` makes itself are counted: the inner plaintext, the
//! compressor's scratch buffer, the decompressor's output, a raw chunk's opened copy, the
//! gear table and the stream window. Those inside `crypthix-crypto` (the CX-AEAD open buffer,
//! derived keys) have no seam here; that crate's own tests cover them.

use std::cell::Cell;

use crypthix_crypto::hash::{self, Hash32};
use crypthix_crypto::label::HashLabel;
use crypthix_crypto::secure_mem::{MemError, ZstdFailure};

/// A fault to inject.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Fault {
    /// After this many more allocations of protected memory succeed, the next fails with
    /// [`MemError::MapFailed`].
    Allocation(usize),
    /// The next `ZSTD_compress2` returns this error code, after it has written its output.
    Compress(usize),
    /// The next `ZSTD_DCtx_reset` returns this error code.
    Reset(usize),
}

thread_local! {
    static FAULT: Cell<Option<Fault>> = const { Cell::new(None) };
    static MANIFEST_LIE: Cell<Option<ManifestLie>> = const { Cell::new(None) };
    static EXPECTED_LIE: Cell<bool> = const { Cell::new(false) };
    static PREVIOUS_HASH_LIE: Cell<bool> = const { Cell::new(false) };
    static BEFORE_FINAL_CHECK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Runs `hook` once, when this thread's next commit starts its final check: after every read and
/// write the commit made itself, before the first read of the check.
pub(crate) fn before_final_check(hook: impl FnOnce() + 'static) {
    BEFORE_FINAL_CHECK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

/// Runs the hook of [`before_final_check`], if one is set.
pub(crate) fn run_before_final_check() {
    let hook = BEFORE_FINAL_CHECK.with(|slot| slot.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

/// Lengths a hostile signer puts in the first chunk entry of every manifest it makes: only a
/// device holding a signing key can sign such a manifest, so a test cannot ask the writer for one
/// and a seam makes it (the writer itself never gives a length out of the format's limits).
#[derive(Clone, Copy, Default)]
pub(crate) struct ManifestLie {
    /// The first chunk's `plain_len`, if it is to be changed.
    pub(crate) plain_len: Option<u64>,
    /// The first chunk's `ct_len`, if it is to be changed.
    pub(crate) ct_len: Option<u64>,
    /// Whether the `plaintext_mac` is not the one of the source (a writer that computed it from
    /// something else).
    pub(crate) mac: bool,
}

/// Makes every manifest this thread seals carry `lie`, until the guard is dropped.
pub(crate) fn lie_in_manifests(lie: ManifestLie) -> impl Drop {
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            MANIFEST_LIE.with(|slot| slot.set(None));
        }
    }
    MANIFEST_LIE.with(|slot| slot.set(Some(lie)));
    Guard
}

/// Makes the manifest the writer expects to read back differ from the one it sealed, until the
/// guard is dropped: the read-back compares them, and a commit under this lie must fail there.
pub(crate) fn lie_about_the_manifest_written() -> impl Drop {
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            EXPECTED_LIE.with(|lie| lie.set(false));
        }
    }
    EXPECTED_LIE.with(|lie| lie.set(true));
    Guard
}

/// Changes the manifest a writer expects to read back, if [`lie_about_the_manifest_written`].
pub(crate) fn tamper_expected(manifest: &mut crate::manifest::Manifest) {
    if EXPECTED_LIE.with(Cell::get) {
        manifest.plaintext_len = manifest.plaintext_len.wrapping_add(1);
    }
}

/// Applies the injected [`ManifestLie`] to a manifest's chunk list (and keeps the plaintext
/// length equal to the sum, so the list is otherwise a valid one).
pub(crate) fn tamper_manifest(
    chunks: &mut [crate::manifest::ManifestChunk],
    plaintext_len: &mut u64,
    plaintext_mac: &mut Hash32,
) {
    let Some(lie) = MANIFEST_LIE.with(Cell::get) else {
        return;
    };
    if let Some(first) = chunks.first_mut() {
        first.plain_len = lie.plain_len.unwrap_or(first.plain_len);
        first.ct_len = lie.ct_len.unwrap_or(first.ct_len);
    }
    *plaintext_len = chunks.iter().map(|chunk| chunk.plain_len).sum();
    if lie.mac {
        *plaintext_mac = hash::hash(HashLabel::Blob, b"not the plaintext of the source");
    }
}

/// Makes the hash a writer takes from a previous manifest for a chunk's blob another one, until
/// the guard is dropped: a blob that is not the one the manifest names must not be reused.
pub(crate) fn lie_about_the_previous_hash() -> impl Drop {
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            PREVIOUS_HASH_LIE.with(|lie| lie.set(false));
        }
    }
    PREVIOUS_HASH_LIE.with(|lie| lie.set(true));
    Guard
}

/// `hash`, or another hash if [`lie_about_the_previous_hash`] is on.
pub(crate) fn previous_hash(hash: Hash32) -> Hash32 {
    if PREVIOUS_HASH_LIE.with(Cell::get) {
        self::hash::hash(HashLabel::Blob, b"not the hash of the blob")
    } else {
        hash
    }
}

/// Clears the injected fault when dropped.
#[must_use = "the fault is cleared when the guard is dropped"]
pub(crate) struct Injected(());

impl Drop for Injected {
    fn drop(&mut self) {
        FAULT.with(|fault| fault.set(None));
    }
}

/// Injects `fault` on this thread until it fires or the guard is dropped.
pub(crate) fn inject(fault: Fault) -> Injected {
    FAULT.with(|slot| slot.set(Some(fault)));
    Injected(())
}

/// Whether the fault has fired.
pub(crate) fn fired() -> bool {
    FAULT.with(|fault| fault.get().is_none())
}

/// Called before each allocation of protected memory: fails it if an injected
/// [`Fault::Allocation`] has counted down to it.
pub(crate) fn allocation() -> Result<(), MemError> {
    FAULT.with(|fault| match fault.get() {
        Some(Fault::Allocation(0)) => {
            fault.set(None);
            Err(MemError::MapFailed)
        }
        Some(Fault::Allocation(left)) => {
            fault.set(Some(Fault::Allocation(left - 1)));
            Ok(())
        }
        _ => Ok(()),
    })
}

/// The result of `ZSTD_compress2`, or the injected [`Fault::Compress`] error in its place.
pub(crate) fn compress(result: Result<usize, ZstdFailure>) -> Result<usize, ZstdFailure> {
    FAULT.with(|fault| match fault.get() {
        Some(Fault::Compress(code)) => {
            fault.set(None);
            Err(ZstdFailure::Code(code))
        }
        _ => result,
    })
}

/// The result of `ZSTD_DCtx_reset`, or the injected [`Fault::Reset`] error in its place.
pub(crate) fn reset(result: Result<(), ZstdFailure>) -> Result<(), ZstdFailure> {
    FAULT.with(|fault| match fault.get() {
        Some(Fault::Reset(code)) => {
            fault.set(None);
            Err(ZstdFailure::Code(code))
        }
        _ => result,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_allocation_fault_counts_down_then_fires_once() {
        let guard = inject(Fault::Allocation(2));
        assert_eq!(allocation(), Ok(()));
        assert_eq!(allocation(), Ok(()));
        assert!(!fired());
        assert_eq!(allocation(), Err(MemError::MapFailed));
        assert!(fired());
        assert_eq!(allocation(), Ok(()), "a fault fires once");
        drop(guard);
    }

    #[test]
    fn zstd_faults_replace_only_their_own_call() {
        let _guard = inject(Fault::Compress(7));
        assert_eq!(reset(Ok(())), Ok(()), "a compress fault leaves reset alone");
        assert_eq!(allocation(), Ok(()));
        assert_eq!(compress(Ok(5)), Err(ZstdFailure::Code(7)));
        assert_eq!(compress(Ok(5)), Ok(5));
        let _guard = inject(Fault::Reset(9));
        assert_eq!(compress(Ok(5)), Ok(5));
        assert_eq!(reset(Ok(())), Err(ZstdFailure::Code(9)));
        assert_eq!(reset(Ok(())), Ok(()));
    }

    #[test]
    fn dropping_the_guard_clears_the_fault() {
        drop(inject(Fault::Allocation(0)));
        assert_eq!(allocation(), Ok(()));
    }
}
