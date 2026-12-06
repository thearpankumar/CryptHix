//! The status file of the BPF guard (O4, M-13): the root helper writes what its heartbeat shows
//! and the daemon, which never calls `bpf()`, believes it only if it is fresh and root's own
//! (T-195).

use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use rustix::fs::{Mode, OFlags};

/// The name of the file, next to the helper's socket in a folder only root writes.
pub const STATUS_FILE: &str = "guard.status";

/// How old a status line may be before it is not believed: the helper writes each second, the
/// heartbeat itself allows 5 s.
pub const MAX_AGE_SECS: u64 = 10;

/// How far ahead of the daemon's clock a stamp may be.
pub const FUTURE_SKEW_SECS: u64 = 2;

/// The most the daemon reads of the file.
const MAX_BYTES: u64 = 1024;

const NOT_UNDERSTOOD: &str = "the helper's guard status is not understood";

/// The line the helper writes: `<unix seconds> full` or `<unix seconds> degraded <why>`.
#[must_use]
pub fn line(now_secs: u64, degraded: Option<&str>) -> String {
    match degraded {
        None => format!("{now_secs} full\n"),
        Some(why) => format!("{now_secs} degraded {why}\n"),
    }
}

/// Reads a status line: `Ok` when it is fresh and says `full`, else the reason it does not count.
///
/// # Errors
///
/// The sentence for `status`: not understood, stale, or the helper's own reason.
pub fn parse(text: &str, now_secs: u64) -> Result<(), String> {
    let Some((stamp, rest)) = text.trim_end().split_once(' ') else {
        return Err(NOT_UNDERSTOOD.to_owned());
    };
    let Ok(stamp) = stamp.parse::<u64>() else {
        return Err(NOT_UNDERSTOOD.to_owned());
    };
    if stamp > now_secs.saturating_add(FUTURE_SKEW_SECS)
        || now_secs.saturating_sub(stamp) > MAX_AGE_SECS
    {
        return Err("the helper's guard status is stale".to_owned());
    }
    if rest == "full" {
        Ok(())
    } else if let Some(why) = rest.strip_prefix("degraded ") {
        Err(format!("the BPF guard is degraded: {why}"))
    } else {
        Err(NOT_UNDERSTOOD.to_owned())
    }
}

/// Whether a file with this owner and mode is what the helper, and nothing else, wrote: a
/// regular file of root that neither group nor others can write.
#[must_use]
pub const fn is_roots_own(uid: u32, mode: u32, regular: bool) -> bool {
    regular && uid == 0 && mode & 0o022 == 0
}

/// Reads the helper's status file through one descriptor (no link followed, no second look at
/// the path): `Ok` when root's own file says `full` and is fresh.
///
/// # Errors
///
/// The sentence for `status`.
pub fn read(path: &Path) -> Result<(), String> {
    let file = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| "no root helper is attached with its BPF guard loaded".to_owned())?;
    let file = std::fs::File::from(file);
    let meta = file
        .metadata()
        .map_err(|_| "the helper's guard status cannot be read".to_owned())?;
    if !is_roots_own(meta.uid(), meta.mode(), meta.file_type().is_file()) {
        return Err("the helper's guard status file is not root's own".to_owned());
    }
    let mut text = String::new();
    file.take(MAX_BYTES)
        .read_to_string(&mut text)
        .map_err(|_| "the helper's guard status cannot be read".to_owned())?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    parse(&text, now)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(result: Result<(), String>) -> String {
        result.expect_err("does not count")
    }

    #[test]
    fn a_status_line_counts_only_when_fresh_and_well_formed() {
        assert_eq!(parse("1000 full\n", 1003), Ok(()));
        assert!(text(parse("1000 degraded a pin is gone", 1000)).contains("a pin is gone"));
        for bad in [
            "",
            "full",
            "x full",
            "1000 maybe",
            "1000 degraded",
            "1000 fullx",
        ] {
            assert_eq!(text(parse(bad, 1000)), NOT_UNDERSTOOD, "{bad:?}");
        }
    }

    #[test]
    fn the_age_and_the_clock_skew_are_tested_at_their_value_and_one_over() {
        let at = |stamp: u64, now: u64| parse(&format!("{stamp} full"), now);
        assert_eq!(at(1000, 1000 + MAX_AGE_SECS), Ok(()));
        assert!(text(at(1000, 1000 + MAX_AGE_SECS + 1)).contains("stale"));
        assert_eq!(at(1000 + FUTURE_SKEW_SECS, 1000), Ok(()));
        assert!(text(at(1000 + FUTURE_SKEW_SECS + 1, 1000)).contains("stale"));
        assert!(text(at(u64::MAX, u64::MAX - 5)).contains("stale"));
        assert_eq!(at(u64::MAX, u64::MAX), Ok(()));
    }

    #[test]
    fn the_line_the_helper_writes_is_the_line_the_daemon_reads() {
        assert_eq!(parse(&line(77, None), 77), Ok(()));
        assert!(text(parse(&line(77, Some("a pin is gone")), 77)).contains("a pin is gone"));
    }

    #[test]
    fn only_root_owns_the_file_and_no_one_else_can_write_it() {
        assert!(is_roots_own(0, 0o100_644, true));
        assert!(is_roots_own(0, 0o100_600, true));
        assert!(!is_roots_own(1000, 0o100_644, true), "another owner");
        assert!(!is_roots_own(0, 0o100_664, true), "group can write");
        assert!(!is_roots_own(0, 0o100_602, true), "others can write");
        assert!(!is_roots_own(0, 0o100_666, true));
        assert!(!is_roots_own(0, 0o120_644, false), "a link or another kind");
    }

    #[test]
    fn a_missing_link_or_foreign_file_is_not_a_status() {
        let dir = std::env::temp_dir().join(format!("crypthix-status-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("folder");
        let none = read(&dir.join("absent")).expect_err("missing");
        assert!(none.contains("no root helper"), "{none}");
        let file = dir.join("guard.status");
        std::fs::write(&file, "1 full\n").expect("file");
        // This test's user is not root (or, as root, a stale stamp): either way it never counts.
        assert!(read(&file).is_err());
        let link = dir.join("link");
        std::os::unix::fs::symlink(&file, &link).expect("link");
        let through = read(&link).expect_err("a link");
        assert!(through.contains("no root helper"), "{through}");
        std::fs::remove_dir_all(&dir).expect("clean");
    }
}
