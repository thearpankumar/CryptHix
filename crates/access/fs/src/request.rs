//! What a request of the kernel may carry, checked before anything is allocated or looked up
//! (M-29, T-39): names, paths, sizes and offsets.
//!
//! The kernel's own file-system layer already refuses most of these (a name with a `/`, one over
//! 255 bytes), but a server must not rely on it: a name is the one thing a caller chooses, and
//! it becomes a path in the vault's index. Every limit is tested at its value and one above.

use crate::errno::Errno;

/// The longest name of one directory entry, in bytes (FS-71).
pub const MAX_NAME: usize = 255;
/// The longest path, in bytes (FS-71).
pub const MAX_PATH: usize = 4096;
/// The most bytes one read returns, and the most one write carries.
pub const MAX_IO: usize = 1 << 20;
/// The longest target of a symbolic link, in bytes (FS-73).
pub const MAX_TARGET: usize = 4096;
/// The longest name of an extended attribute, in bytes.
pub const MAX_XATTR_NAME: usize = 255;
/// The largest offset: file sizes are signed 64-bit numbers.
pub const MAX_OFFSET: u64 = i64::MAX as u64;

/// A name of one entry: not empty, not `.` or `..`, no `/`, no NUL, at most [`MAX_NAME`] bytes.
///
/// # Errors
///
/// [`Errno::ENAMETOOLONG`] for a name over the limit, [`Errno::EINVAL`] for any other.
pub fn check_name(name: &[u8]) -> Result<&[u8], Errno> {
    if name.len() > MAX_NAME {
        return Err(Errno::ENAMETOOLONG);
    }
    if name.is_empty()
        || name == b"."
        || name == b".."
        || name.iter().any(|b| *b == b'/' || *b == 0)
    {
        return Err(Errno::EINVAL);
    }
    Ok(name)
}

/// The path of `name` in `parent` (`b""` is the root), checked as a whole.
///
/// # Errors
///
/// As [`check_name`], and [`Errno::ENAMETOOLONG`] for a path over [`MAX_PATH`].
pub fn join(parent: &[u8], name: &[u8]) -> Result<Vec<u8>, Errno> {
    check_name(name)?;
    let mut path = Vec::with_capacity(parent.len() + 1 + name.len());
    path.extend_from_slice(parent);
    if !parent.is_empty() {
        path.push(b'/');
    }
    path.extend_from_slice(name);
    if path.len() > MAX_PATH {
        return Err(Errno::ENAMETOOLONG);
    }
    Ok(path)
}

/// A read of `size` bytes at `offset`.
///
/// # Errors
///
/// [`Errno::EINVAL`] for a size over [`MAX_IO`] or a range that passes [`MAX_OFFSET`].
pub fn check_read(offset: u64, size: u32) -> Result<(), Errno> {
    if size as usize > MAX_IO
        || offset
            .checked_add(u64::from(size))
            .is_none_or(|end| end > MAX_OFFSET)
    {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

/// A write of `len` bytes at `offset`, ending at most at `max_file`.
///
/// # Errors
///
/// [`Errno::EINVAL`] for a length over [`MAX_IO`] or a range that passes [`MAX_OFFSET`],
/// [`Errno::EFBIG`] for a file that would pass `max_file`.
pub fn check_write(offset: u64, len: usize, max_file: u64) -> Result<(), Errno> {
    let end = u64::try_from(len)
        .ok()
        .and_then(|len| offset.checked_add(len))
        .filter(|end| *end <= MAX_OFFSET);
    match end {
        _ if len > MAX_IO => Err(Errno::EINVAL),
        None => Err(Errno::EINVAL),
        Some(end) if end > max_file => Err(Errno::EFBIG),
        Some(_) => Ok(()),
    }
}

/// The name of an extended attribute: not empty, no NUL, at most [`MAX_XATTR_NAME`] bytes.
///
/// # Errors
///
/// [`Errno::EINVAL`].
pub fn check_xattr_name(name: &[u8]) -> Result<(), Errno> {
    if name.is_empty() || name.len() > MAX_XATTR_NAME || name.contains(&0) {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

/// The target of a symbolic link: at most [`MAX_TARGET`] bytes, no NUL.
///
/// # Errors
///
/// [`Errno::ENAMETOOLONG`] over the limit, [`Errno::EINVAL`] for an empty target or a NUL.
pub fn check_target(target: &[u8]) -> Result<(), Errno> {
    if target.len() > MAX_TARGET {
        return Err(Errno::ENAMETOOLONG);
    }
    if target.is_empty() || target.contains(&0) {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_that_are_fine() {
        for name in [
            &b"a"[..],
            b"..a",
            b"a..",
            b".hidden",
            b"a b",
            b"\xff\xfe",
            &[b'x'; MAX_NAME],
        ] {
            assert_eq!(check_name(name), Ok(name), "{name:?}");
        }
    }

    #[test]
    fn names_that_are_not() {
        for name in [&b""[..], b".", b"..", b"a/b", b"/", b"a\0", b"\0", b"a/"] {
            assert_eq!(check_name(name), Err(Errno::EINVAL), "{name:?}");
        }
        assert_eq!(check_name(&[b'x'; MAX_NAME + 1]), Err(Errno::ENAMETOOLONG));
    }

    #[test]
    fn a_path_is_checked_whole() {
        assert_eq!(join(b"", b"a"), Ok(b"a".to_vec()));
        assert_eq!(join(b"d/e", b"f"), Ok(b"d/e/f".to_vec()));
        assert_eq!(join(b"d", b".."), Err(Errno::EINVAL));
        // A path of exactly MAX_PATH bytes, made of components of 255 bytes, and one byte more.
        let mut parent = vec![b'p'; 254];
        for _ in 1..15 {
            parent.push(b'/');
            parent.extend_from_slice(&[b'p'; 254]);
        }
        parent.push(b'/');
        parent.extend_from_slice(&[b'q'; 15]);
        assert_eq!(parent.len(), 3840);
        let name = vec![b'n'; MAX_NAME];
        assert_eq!(join(&parent, &name).map(|p| p.len()), Ok(MAX_PATH));
        parent.push(b'q');
        assert_eq!(join(&parent, &name), Err(Errno::ENAMETOOLONG));
    }

    #[test]
    fn read_sizes_and_offsets() {
        const IO: u32 = 1 << 20;
        assert_eq!(usize::try_from(IO), Ok(MAX_IO));
        assert_eq!(check_read(0, 0), Ok(()));
        assert_eq!(check_read(0, IO), Ok(()));
        assert_eq!(check_read(0, IO + 1), Err(Errno::EINVAL));
        assert_eq!(check_read(MAX_OFFSET - MAX_IO as u64, IO), Ok(()));
        assert_eq!(
            check_read(MAX_OFFSET - MAX_IO as u64 + 1, IO),
            Err(Errno::EINVAL)
        );
        assert_eq!(check_read(u64::MAX, 1), Err(Errno::EINVAL));
    }

    #[test]
    fn write_lengths_offsets_and_the_file_limit() {
        let max = 10 << 20;
        assert_eq!(check_write(0, MAX_IO, max), Ok(()));
        assert_eq!(check_write(0, MAX_IO + 1, max), Err(Errno::EINVAL));
        assert_eq!(check_write(max - 5, 5, max), Ok(()));
        assert_eq!(check_write(max - 5, 6, max), Err(Errno::EFBIG));
        assert_eq!(check_write(u64::MAX, 1, u64::MAX), Err(Errno::EINVAL));
        assert_eq!(check_write(MAX_OFFSET, 1, u64::MAX), Err(Errno::EINVAL));
        assert_eq!(check_write(MAX_OFFSET - 1, 1, u64::MAX), Ok(()));
    }

    #[test]
    fn extended_attribute_names_and_link_targets() {
        assert_eq!(check_xattr_name(b"user.x"), Ok(()));
        assert_eq!(check_xattr_name(b""), Err(Errno::EINVAL));
        assert_eq!(check_xattr_name(b"a\0b"), Err(Errno::EINVAL));
        assert_eq!(check_xattr_name(&[b'a'; MAX_XATTR_NAME]), Ok(()));
        assert_eq!(
            check_xattr_name(&[b'a'; MAX_XATTR_NAME + 1]),
            Err(Errno::EINVAL)
        );
        assert_eq!(check_target(b"../x"), Ok(()));
        assert_eq!(check_target(&[b'a'; MAX_TARGET]), Ok(()));
        assert_eq!(
            check_target(&[b'a'; MAX_TARGET + 1]),
            Err(Errno::ENAMETOOLONG)
        );
        assert_eq!(check_target(b""), Err(Errno::EINVAL));
        assert_eq!(check_target(b"a\0"), Err(Errno::EINVAL));
    }
}
