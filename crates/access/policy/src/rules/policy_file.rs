//! Loading the policy file the daemon owns (M-7, FS-92).

use std::fs::File;
use std::io::Read;
use std::path::Path;

use rustix::fs::{self, CWD, FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;

use crate::denylog::tagged_hash;
use crate::rules::{MAX_POLICY_BYTES, Policy, PolicyError};

/// Loads and checks `policy.toml` from `path`, a file that only the daemon's user may have
/// made: policy changes only through the API (M-7), so a file that anyone else could have
/// written is not policy. The file must
///
/// - be reached without following a link anywhere on the path (`openat2` with
///   `RESOLVE_NO_SYMLINKS`, so a link in any component is refused, not only in the last one),
///   which asks the daemon for the canonical path of its own directory; a kernel without
///   `openat2` (before Linux 5.6) refuses to load anything;
/// - be a regular file with one name (no hard link made elsewhere);
/// - be owned by `owner`, the daemon's user, and have no group or other permission bits (the
///   mode `0600` that FS-92 gives it); the directory likewise owned by `owner` with no group or
///   other write bit.
///
/// A file that fails these is not read at all; the daemon keeps the policy it has and treats
/// the file as an edit outside the API (signal S7 of the guard). Reading is bounded by
/// [`MAX_POLICY_BYTES`](crate::rules::MAX_POLICY_BYTES). This function is a check on a file, not
/// a way to reload policy from a path a user chooses: the caller names the daemon's own file.
///
/// # Errors
///
/// [`PolicyError::Untrusted`] for a file or directory that fails the checks,
/// [`PolicyError::Unreadable`] for a file that does not exist or cannot be read, and what
/// [`Policy::parse`] gives for the text.
pub fn load_policy_file(path: &Path, owner: u32) -> Result<Policy, PolicyError> {
    Policy::parse(&read_policy_file(path, owner)?)
}

/// The hash a policy text has in the log: what the log's policy changes name and what a file is
/// held to (M-7).
#[must_use]
pub fn policy_hash(text: &[u8]) -> [u8; 32] {
    tagged_hash("policy", text)
}

/// As [`load_policy_file`], and the text must be the one the log names as approved: a file that
/// anyone with the daemon's user could have written is not policy unless a protected action put
/// its hash in the log (M-7, F-103). `approved` is the newest hash the log holds, `None` when
/// it holds none. Returns the policy, its text and its hash.
///
/// # Errors
///
/// [`PolicyError::NotApproved`] when the hash is not `approved`, and those of
/// [`load_policy_file`].
pub fn load_approved_policy(
    path: &Path,
    owner: u32,
    approved: Option<&[u8; 32]>,
) -> Result<(Policy, Vec<u8>, [u8; 32]), PolicyError> {
    let text = read_policy_file(path, owner)?;
    let hash = policy_hash(&text);
    if approved != Some(&hash) {
        return Err(PolicyError::NotApproved);
    }
    Ok((Policy::parse(&text)?, text, hash))
}

/// The checks of [`load_policy_file`] and the bytes of the file, which are not parsed here.
///
/// # Errors
///
/// As [`load_policy_file`], except for the text's own errors.
pub fn read_policy_file(path: &Path, owner: u32) -> Result<Vec<u8>, PolicyError> {
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let name = path.file_name().ok_or(PolicyError::Unreadable)?;
    let refused = |errno: rustix::io::Errno| match errno {
        Errno::LOOP | Errno::NOTDIR | Errno::ISDIR | Errno::XDEV => PolicyError::Untrusted,
        _ => PolicyError::Unreadable,
    };
    let dir = fs::openat2(
        CWD,
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )
    .map_err(refused)?;
    let dir_stat = fs::fstat(&dir).map_err(|_| PolicyError::Unreadable)?;
    if dir_stat.st_uid != owner || dir_stat.st_mode & 0o022 != 0 {
        return Err(PolicyError::Untrusted);
    }
    // No blocking on a FIFO that someone put in the file's place: the type is checked before
    // anything is read.
    let fd = fs::openat(
        &dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(refused)?;
    let stat = fs::fstat(&fd).map_err(|_| PolicyError::Unreadable)?;
    let regular = FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile;
    if !regular || stat.st_nlink != 1 || stat.st_uid != owner || stat.st_mode & 0o077 != 0 {
        return Err(PolicyError::Untrusted);
    }
    let mut text = Vec::new();
    File::from(fd)
        .take(MAX_POLICY_BYTES as u64 + 1)
        .read_to_end(&mut text)
        .map_err(|_| PolicyError::Unreadable)?;
    Ok(text)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;

    use super::*;

    fn me() -> u32 {
        rustix::process::getuid().as_raw()
    }

    /// A directory with mode `dir_mode` holding `policy.toml` with mode `file_mode`.
    fn setup(name: &str, dir_mode: u32, file_mode: u32, text: &str) -> (PathBuf, PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("chx-policy-file-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        let file = dir.join("policy.toml");
        fs::write(&file, text).expect("file");
        fs::set_permissions(&file, fs::Permissions::from_mode(file_mode)).expect("mode");
        fs::set_permissions(&dir, fs::Permissions::from_mode(dir_mode)).expect("mode");
        (dir, file)
    }

    fn cleanup(dir: &Path) {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).expect("mode");
        fs::remove_dir_all(dir).expect("cleanup");
    }

    const TEXT: &str = "version = 1\n[[rule]]\npath = \"a/**\"\nallow = [\"/usr/bin/ssh\"]\n";

    #[test]
    fn a_file_is_policy_only_if_the_log_names_its_hash() {
        let (dir, file) = setup("approved", 0o700, 0o600, TEXT);
        let hash = policy_hash(TEXT.as_bytes());
        let (policy, text, got) = load_approved_policy(&file, me(), Some(&hash)).expect("approved");
        assert_eq!(
            (policy.rule_count(), text, got),
            (1, TEXT.as_bytes().to_vec(), hash)
        );
        // Nothing in the log, or another hash: not policy, whatever the file says.
        assert_eq!(
            load_approved_policy(&file, me(), None).map(|_| ()),
            Err(PolicyError::NotApproved)
        );
        assert_eq!(
            load_approved_policy(&file, me(), Some(&[0; 32])).map(|_| ()),
            Err(PolicyError::NotApproved)
        );
        // One byte of difference is another hash.
        fs::write(&file, format!("{TEXT}\n")).expect("edit");
        assert_eq!(
            load_approved_policy(&file, me(), Some(&hash)).map(|_| ()),
            Err(PolicyError::NotApproved)
        );
        // The file's own checks come first: a file anyone could write is refused as untrusted.
        fs::set_permissions(&file, fs::Permissions::from_mode(0o666)).expect("mode");
        assert_eq!(
            load_approved_policy(&file, me(), Some(&hash)).map(|_| ()),
            Err(PolicyError::Untrusted)
        );
        cleanup(&dir);
    }

    #[test]
    fn a_file_the_daemon_owns_is_loaded() {
        let (dir, file) = setup("ok", 0o700, 0o600, TEXT);
        let policy = load_policy_file(&file, me()).expect("loads");
        assert_eq!(policy.rule_count(), 1);
        cleanup(&dir);
    }

    #[test]
    fn a_file_or_directory_anyone_else_could_write_is_refused() {
        for (name, dir_mode, file_mode) in [
            ("filegroup", 0o700, 0o660),
            ("fileother", 0o700, 0o606),
            ("fileread", 0o700, 0o644),
            ("dirgroup", 0o770, 0o600),
            ("dirother", 0o707, 0o600),
        ] {
            let (dir, file) = setup(name, dir_mode, file_mode, TEXT);
            assert_eq!(
                load_policy_file(&file, me()).map(|_| ()),
                Err(PolicyError::Untrusted),
                "{name}"
            );
            cleanup(&dir);
        }
        let (dir, file) = setup("owner", 0o700, 0o600, TEXT);
        assert_eq!(
            load_policy_file(&file, me() + 1).map(|_| ()),
            Err(PolicyError::Untrusted),
            "another owner"
        );
        cleanup(&dir);
    }

    #[test]
    fn links_and_non_regular_files_are_refused() {
        let (dir, file) = setup("symlink", 0o700, 0o600, TEXT);
        let link = dir.join("link.toml");
        symlink(&file, &link).expect("symlink");
        assert_eq!(
            load_policy_file(&link, me()).map(|_| ()),
            Err(PolicyError::Untrusted)
        );
        let hard = dir.join("hard.toml");
        fs::hard_link(&file, &hard).expect("hard link");
        assert_eq!(
            load_policy_file(&file, me()).map(|_| ()),
            Err(PolicyError::Untrusted),
            "two names"
        );
        fs::remove_file(&hard).expect("unlink");
        assert!(load_policy_file(&file, me()).is_ok(), "one name again");
        fs::create_dir(dir.join("sub.toml")).expect("subdir");
        assert_eq!(
            load_policy_file(&dir.join("sub.toml"), me()).map(|_| ()),
            Err(PolicyError::Untrusted)
        );
        cleanup(&dir);

        let (real, _) = setup("realdir", 0o700, 0o600, TEXT);
        let via = std::env::temp_dir().join(format!("chx-policy-file-via-{}", std::process::id()));
        let _ = fs::remove_file(&via);
        symlink(&real, &via).expect("symlink");
        assert_eq!(
            load_policy_file(&via.join("policy.toml"), me()).map(|_| ()),
            Err(PolicyError::Untrusted),
            "a directory that is a link"
        );
        fs::remove_file(&via).expect("unlink");
        cleanup(&real);

        // A link in an earlier component is refused too, not only one in the last.
        let (outer, _) = setup("outer", 0o700, 0o600, TEXT);
        let inner = outer.join("inner");
        fs::create_dir(&inner).expect("inner");
        fs::write(inner.join("policy.toml"), TEXT).expect("file");
        fs::set_permissions(inner.join("policy.toml"), fs::Permissions::from_mode(0o600))
            .expect("mode");
        fs::set_permissions(&inner, fs::Permissions::from_mode(0o700)).expect("mode");
        let hop = std::env::temp_dir().join(format!("chx-policy-file-hop-{}", std::process::id()));
        let _ = fs::remove_file(&hop);
        symlink(&outer, &hop).expect("symlink");
        assert!(load_policy_file(&inner.join("policy.toml"), me()).is_ok());
        assert_eq!(
            load_policy_file(&hop.join("inner").join("policy.toml"), me()).map(|_| ()),
            Err(PolicyError::Untrusted),
            "a link before the last directory"
        );
        fs::remove_file(&hop).expect("unlink");
        cleanup(&outer);
    }

    #[test]
    fn a_missing_oversized_or_broken_file_says_so() {
        let (dir, file) = setup("missing", 0o700, 0o600, TEXT);
        assert_eq!(
            load_policy_file(&dir.join("absent.toml"), me()).map(|_| ()),
            Err(PolicyError::Unreadable)
        );
        // Exactly the limit loads (a comment line of that length), one more is too large.
        let mut exact = b"version = 1\n".to_vec();
        exact.resize(crate::rules::MAX_POLICY_BYTES - 1, b'#');
        exact.push(b'\n');
        fs::write(&file, &exact).expect("write");
        assert_eq!(
            load_policy_file(&file, me()).map(|policy| policy.rule_count()),
            Ok(0)
        );
        exact.push(b'\n');
        fs::write(&file, &exact).expect("write");
        assert_eq!(
            load_policy_file(&file, me()).map(|_| ()),
            Err(PolicyError::TooLarge)
        );
        fs::write(&file, vec![b'#'; crate::rules::MAX_POLICY_BYTES + 1]).expect("write");
        assert_eq!(
            load_policy_file(&file, me()).map(|_| ()),
            Err(PolicyError::TooLarge)
        );
        fs::write(&file, "version = 7\n").expect("write");
        assert_eq!(
            load_policy_file(&file, me()).map(|_| ()),
            Err(PolicyError::Version)
        );
        fs::write(&file, "[[[").expect("write");
        assert_eq!(
            load_policy_file(&file, me()).map(|_| ()),
            Err(PolicyError::Syntax)
        );
        cleanup(&dir);
    }
}
