//! A plaintext buffer in protected memory.

use std::fmt;
use std::ops::Deref;
use std::sync::Arc;

use crate::secure_mem::buffer_pool::{BufferPool, POOLED_MAX_BYTES};
use crate::secure_mem::global;
use crate::secure_mem::lock_budget;
use crate::secure_mem::region::Region;
use crate::secure_mem::secret_vec::SecretVec;
use crate::secure_mem::{Level, MemError};

/// Bytes of plaintext, wiped before they are freed (T-31).
///
/// On Linux they are in their own protected mapping: locked if `RLIMIT_MEMLOCK` allows, left
/// out of core dumps and forked children, between two guard pages. A buffer the kernel will not
/// map is refused, never put on the heap.
///
/// The first buffer of a process, even an empty one, sets up the key pool with
/// [`Config::default`](crate::secure_mem::Config::default) if
/// [`init`](crate::secure_mem::init) has not, as the first key does, so an `init` after it
/// fails with [`MemError::AlreadyInitialised`].
///
/// On Linux each buffer costs what its own mapping costs: three kernel memory areas (two guard
/// pages and its data), up to seven system calls over its life (`mmap`, two `mprotect`s, two
/// `madvise`s, `mlock` when it is locked, and `munmap`), and at least one whole page however few
/// bytes it holds. With the default `vm.max_map_count` of 65530 a process runs out of memory
/// areas at about 21 000 live buffers, so a hot path should reuse its buffers (or take a node-sized
/// one from the pool of idle buffers, [`try_zeroed_pooled`](SecretBuf::try_zeroed_pooled)) rather than make
/// one per small value.
///
/// Under Miri and on other systems it is plain heap memory ([`Level::Heap`]): wiped before it
/// is freed, but not locked, guarded, or kept out of core dumps and forked children.
///
/// The length is fixed when it is made, so the bytes are never copied by a reallocation. It
/// never prints its bytes. Reading it in any way (`Deref` and `AsRef` too) panics on Linux in a
/// child forked without `exec` after it was made ([`secure_mem`](crate::secure_mem#fork)).
///
/// ```
/// use crypthix_crypto::secure_mem::SecretBuf;
///
/// let buf = SecretBuf::try_copy_from(b"plaintext")?;
/// assert_eq!(buf.as_slice(), b"plaintext");
/// assert_eq!(format!("{buf:?}"), "SecretBuf(9 bytes)");
/// # Ok::<(), crypthix_crypto::secure_mem::MemError>(())
/// ```
pub struct SecretBuf(Repr);

/// A buffer of its own mapping, or one taken from the pool of idle buffers and given back to it.
enum Repr {
    Own(SecretVec<u8>),
    Pooled {
        /// Always `Some` until the buffer is dropped, which hands it to the pool.
        vec: Option<SecretVec<u8>>,
        /// The bytes asked for; the mapping holds a whole number of pages.
        len: usize,
        pool: Arc<BufferPool>,
    },
}

impl SecretBuf {
    /// A buffer of `len` zero bytes.
    ///
    /// # Errors
    ///
    /// - [`MemError::TooLarge`] if `len`, rounded up to whole pages and with two guard pages,
    ///   passes `isize::MAX` bytes.
    /// - [`MemError::MapFailed`] if the kernel maps neither a locked nor a dump-excluded buffer
    ///   of `len` bytes (heap memory under Miri and off Linux).
    ///   [`Status::buffer_reason`](crate::secure_mem::Status::buffer_reason) says why.
    pub fn try_zeroed(len: usize) -> Result<Self, MemError> {
        SecretVec::try_new(len).map(|vec| Self(Repr::Own(vec)))
    }

    /// A buffer of `len` zero bytes taken from the pool of idle buffers when `len` is that of a
    /// tree node or smaller (at most 16 KiB), else as [`try_zeroed`](SecretBuf::try_zeroed).
    ///
    /// A pooled buffer is protected as a cache entry is (its own mapping between two guard pages,
    /// locked, out of core dumps and forked children), charged to the caches' share of
    /// `RLIMIT_MEMLOCK`, and wiped whole when it is dropped, which keeps the mapping for the next
    /// buffer of that many pages instead of unmapping it (see the `buffer_pool` module): it saves
    /// the 16 microseconds a mapping takes at 9 KB. When the share has no room or the kernel will
    /// not lock the mapping, the buffer is an ordinary one, whatever level that gets.
    ///
    /// # Errors
    ///
    /// As for [`try_zeroed`](SecretBuf::try_zeroed).
    pub fn try_zeroed_pooled(len: usize) -> Result<Self, MemError> {
        if len == 0 || len > POOLED_MAX_BYTES {
            return Self::try_zeroed(len);
        }
        let pool = global::buffer_pool();
        match pool.take(len)? {
            Some(vec) => Ok(Self(Repr::Pooled {
                vec: Some(vec),
                len,
                pool,
            })),
            None => Self::try_zeroed(len),
        }
    }

    /// Whether the buffer came from the pool of idle buffers.
    #[cfg(test)]
    pub(crate) const fn is_pooled(&self) -> bool {
        matches!(self.0, Repr::Pooled { .. })
    }

    /// A buffer holding a copy of `bytes`. The caller wipes the original if it is secret.
    ///
    /// # Errors
    ///
    /// As for [`try_zeroed`](SecretBuf::try_zeroed).
    pub fn try_copy_from(bytes: &[u8]) -> Result<Self, MemError> {
        let mut buf = Self::try_zeroed(bytes.len())?;
        buf.as_mut_slice().copy_from_slice(bytes);
        Ok(buf)
    }

    /// The system's page size, which buffers are mapped and locked in.
    #[must_use]
    pub fn page_size() -> usize {
        Region::page_size()
    }

    /// [`mapped_bytes`](Self::mapped_bytes) on pages of `page` bytes, for arithmetic that must
    /// hold on systems with other page sizes (some arm64 Linux systems have 16 KiB or 64 KiB
    /// pages); `None` for a page of 0, an overflow, or more than `isize::MAX`.
    #[must_use]
    pub fn mapped_bytes_on(page: usize, len: usize) -> Option<usize> {
        lock_budget::mapped_bytes_with(page, len)
    }

    /// The bytes a buffer of `len` bytes maps: its data pages and its two guard pages, in the
    /// system's page size; `None` if that overflows or passes `isize::MAX`.
    #[must_use]
    pub fn mapped_bytes(len: usize) -> Option<usize> {
        lock_budget::mapped_bytes_with(Region::page_size(), len)
    }

    /// The bytes of the locked-memory limit a buffer of `len` bytes takes when it is locked: its
    /// data pages, never its guard pages.
    #[must_use]
    pub fn locked_len_for(len: usize) -> usize {
        len.div_ceil(Region::page_size())
            .saturating_mul(Region::page_size())
    }

    /// The bytes of the locked-memory limit this buffer holds: its data pages if it is
    /// [`Level::Locked`], else 0.
    #[must_use]
    pub fn locked_len(&self) -> usize {
        match self.level() {
            Some(Level::Locked) => Self::locked_len_for(self.len()),
            _ => 0,
        }
    }

    /// A copy of `bytes` for a long-lived cache, or `Ok(None)` if no locked memory is left in the
    /// caches' share.
    ///
    /// # Errors
    ///
    /// [`MemError::TooLarge`].
    pub fn try_copy_for_cache(bytes: &[u8]) -> Result<Option<Self>, MemError> {
        let mut buf = if (1..=POOLED_MAX_BYTES).contains(&bytes.len()) {
            // A node is kept for a while and let go when another needs the room, which is when
            // its mapping serves the next one: from the pool, charged to the same share.
            let pool = global::buffer_pool();
            let Some(vec) = pool.take(bytes.len())? else {
                return Ok(None);
            };
            Self(Repr::Pooled {
                vec: Some(vec),
                len: bytes.len(),
                pool,
            })
        } else {
            let Some(vec) = SecretVec::try_new_cached(bytes.len())? else {
                return Ok(None);
            };
            Self(Repr::Own(vec))
        };
        buf.as_mut_slice().copy_from_slice(bytes);
        Ok(Some(buf))
    }

    /// The bytes.
    ///
    /// # Panics
    ///
    /// On Linux, in a child forked without `exec` after the buffer was made
    /// ([`secure_mem`](crate::secure_mem#fork)).
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        match &self.0 {
            Repr::Own(vec) => vec.as_slice(),
            Repr::Pooled { vec, len, .. } => {
                vec.as_ref().map_or(&[], |vec| &vec.as_slice()[..*len])
            }
        }
    }

    /// The bytes, to fill or change in place.
    ///
    /// # Panics
    ///
    /// On Linux, in a child forked without `exec` after the buffer was made
    /// ([`secure_mem`](crate::secure_mem#fork)).
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        match &mut self.0 {
            Repr::Own(vec) => vec.as_mut_slice(),
            Repr::Pooled { vec, len, .. } => vec
                .as_mut()
                .map_or(&mut [], |vec| &mut vec.as_mut_slice()[..*len]),
        }
    }

    /// The protection the bytes got; `None` for an empty buffer, which maps nothing.
    #[must_use]
    pub fn level(&self) -> Option<Level> {
        match &self.0 {
            Repr::Own(vec) => vec.level(),
            Repr::Pooled { vec, .. } => vec.as_ref().and_then(SecretVec::level),
        }
    }
}

impl Drop for SecretBuf {
    fn drop(&mut self) {
        if let Repr::Pooled { vec, pool, .. } = &mut self.0
            && let Some(vec) = vec.take()
        {
            pool.give(vec);
        }
    }
}

impl Deref for SecretBuf {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl AsRef<[u8]> for SecretBuf {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl fmt::Debug for SecretBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBuf({} bytes)", self.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zeroed_is_zero_and_writable() {
        let mut buf = SecretBuf::try_zeroed(5).expect("five bytes can be had");
        assert_eq!(buf.as_slice(), &[0; 5]);
        buf.as_mut_slice()[4] = 1;
        assert_eq!(&*buf, &[0, 0, 0, 0, 1]);
        assert!(buf.level().is_some(), "a non-empty buffer maps memory");
    }

    #[test]
    fn a_copy_holds_the_bytes() {
        let buf = SecretBuf::try_copy_from(b"abc").expect("three bytes can be had");
        assert_eq!(buf.as_slice(), b"abc");
        assert_eq!(AsRef::<[u8]>::as_ref(&buf), b"abc");
    }

    #[test]
    fn an_impossible_length_is_an_error_not_an_abort() {
        assert_eq!(
            SecretBuf::try_zeroed(usize::MAX).err(),
            Some(MemError::TooLarge)
        );
        assert_eq!(
            SecretBuf::try_zeroed(isize::MAX.unsigned_abs()).err(),
            Some(MemError::TooLarge)
        );
    }

    /// A cache copy is locked and holds the bytes, or is not made: never a weaker level.
    #[test]
    fn a_cache_copy_is_locked_or_not_made() {
        match SecretBuf::try_copy_for_cache(b"path names").expect("ten bytes are not too large") {
            Some(buf) => {
                assert_eq!(buf.as_slice(), b"path names");
                assert_eq!(buf.level(), Some(Level::Locked));
            }
            None => assert!(
                !cfg!(all(target_os = "linux", not(miri))) || SecretBuf::try_zeroed(1).is_ok(),
                "only a share with no room or no locking gives nothing"
            ),
        }
        let empty = SecretBuf::try_copy_for_cache(&[]).expect("an empty buffer maps nothing");
        assert!(empty.is_none(), "an empty node is not cached");
    }

    /// A pooled buffer has the length asked for, zeros, and a locked mapping: or is an ordinary
    /// buffer where no locked memory is to be had.
    #[test]
    #[expect(clippy::print_stderr, reason = "a skipped check says so")]
    fn a_pooled_buffer_is_whole_zero_and_locked() {
        let buf = SecretBuf::try_zeroed_pooled(9_000).expect("a node-sized buffer");
        assert_eq!(buf.len(), 9_000);
        assert!(buf.iter().all(|byte| *byte == 0));
        if cfg!(all(target_os = "linux", not(miri))) {
            let strict = std::env::var_os("CRYPTHIX_REQUIRE_SECRETMEM").is_some_and(|v| v == "1");
            assert!(
                buf.is_pooled() || !strict,
                "a pooled buffer where locking works"
            );
            if !buf.is_pooled() {
                eprintln!("skipped: no locked memory for a pooled buffer");
            }
        }
        if buf.is_pooled() {
            assert_eq!(buf.level(), Some(Level::Locked));
            assert_eq!(
                buf.locked_len(),
                9_000_usize.div_ceil(SecretBuf::page_size()) * SecretBuf::page_size()
            );
        }
    }

    /// The largest size that is pooled is 16 KiB itself, a node of the largest size a pool keeps.
    #[test]
    #[expect(clippy::print_stderr, reason = "a skipped check says so")]
    fn a_buffer_of_exactly_the_largest_size_is_pooled_where_locking_works() {
        let buf = SecretBuf::try_zeroed_pooled(POOLED_MAX_BYTES).expect("a buffer");
        assert_eq!(buf.len(), POOLED_MAX_BYTES);
        let strict = std::env::var_os("CRYPTHIX_REQUIRE_SECRETMEM").is_some_and(|v| v == "1");
        if cfg!(all(target_os = "linux", not(miri))) && strict {
            assert!(buf.is_pooled());
        } else if !buf.is_pooled() {
            eprintln!("skipped: no locked memory for a pooled buffer");
        }
    }

    #[test]
    fn nothing_is_pooled_for_an_empty_buffer_or_one_past_the_largest_node() {
        let empty = SecretBuf::try_zeroed_pooled(0).expect("maps nothing");
        assert!(!empty.is_pooled() && empty.level().is_none());
        let large = SecretBuf::try_zeroed_pooled(POOLED_MAX_BYTES + 1).expect("a buffer");
        assert!(!large.is_pooled());
        assert_eq!(large.len(), POOLED_MAX_BYTES + 1);
    }

    #[test]
    fn empty_buffers_work() {
        let buf = SecretBuf::try_copy_from(&[]).expect("an empty buffer maps nothing");
        assert!(buf.is_empty());
        assert_eq!(buf.level(), None);
    }
}
