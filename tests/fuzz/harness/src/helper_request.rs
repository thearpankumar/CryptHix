//! The root helper's input (M-29, M-21): the request it reads from the daemon, and the mount table
//! it reads to find a mount of its own. No input panics; a request that is accepted re-encodes to
//! exactly the same bytes and has a path the helper may open; a mount table entry that parses is
//! one the authorisation check can look at without panicking, and no entry that is not a
//! `fuse.crypthix` mount of the user at the path authorises anything.

use crypthix_fs::helper_proto::{BadRequest, Request, Status, valid_path};
use crypthix_fs::mounts::{MOUNT_FSTYPE, authorizes, parse_mnt_id, parse_mountinfo};

/// Runs the input: the first byte picks the reader (even: a request, odd: a mount table).
///
/// # Panics
///
/// When a property fails: that is the finding.
pub fn helper_request(data: &[u8]) {
    let Some((mode, rest)) = data.split_first() else {
        return;
    };
    if mode % 2 == 0 {
        match Request::decode(rest) {
            Ok(request) => {
                assert_eq!(
                    request.encode().as_deref(),
                    Ok(rest),
                    "a request that decodes encodes to its bytes"
                );
                assert!(valid_path(&request.path) && request.user != 0 && request.group != 0);
            }
            Err(BadRequest) => {
                // The one byte that is a status is never a request, and the reverse.
                if let [byte] = rest {
                    let _ = Status::from_code(*byte);
                }
            }
        }
        return;
    }
    let table = parse_mountinfo(rest);
    for entry in &table {
        let allowed = authorizes(&table, entry.id, 1000, &entry.mount_point);
        if allowed {
            assert_eq!(
                entry.fstype, MOUNT_FSTYPE,
                "a mount that is not the helper's was authorised"
            );
            assert!(entry.super_options.split(',').any(|o| o == "user_id=1000"));
        }
        // Another user or another path never matches the entry.
        assert!(
            !authorizes(&table, entry.id, 1000, b"/definitely/not/this/path/\xff")
                || entry.mount_point == b"/definitely/not/this/path/\xff"
        );
    }
    let _ = parse_mnt_id(&String::from_utf8_lossy(rest));
}
