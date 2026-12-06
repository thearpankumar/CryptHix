//! The two texts the BPF guard reads from outside its own code: the helper's status line, which
//! the daemon reads (T-195), and the kernel's mount table, whose `fuse.crypthix` devices the
//! guard protects from a foreign unmount (O4, M-28).

use crypthix_fs::mounts::{parse_mountinfo, vault_devices};
use crypthix_hardening::bpf::status::{FUTURE_SKEW_SECS, MAX_AGE_SECS, parse};

/// Runs the reader `data[0]` selects: odd, the status line (the next 8 bytes are the daemon's
/// clock, the rest the text); even, a mount table.
///
/// # Panics
///
/// If a status line counts that is not exactly `<stamp> full` with a stamp within the age and
/// skew limits, if one that is such a line does not count, or if a mount table yields a device
/// that no `fuse.crypthix` line of it names.
pub fn guard_text(data: &[u8]) {
    let Some((selector, body)) = data.split_first() else {
        return;
    };
    if selector % 2 == 1 {
        let (clock, text) = body.split_at(body.len().min(8));
        let mut now = [0_u8; 8];
        now[..clock.len()].copy_from_slice(clock);
        status_line(u64::from_le_bytes(now), &String::from_utf8_lossy(text));
    } else {
        mount_table(body);
    }
}

fn status_line(now: u64, text: &str) {
    // A second reading: a stamp, one space, then exactly `full`.
    let expected = text
        .trim_end()
        .split_once(' ')
        .is_some_and(|(stamp, rest)| {
            stamp.parse::<u64>().is_ok_and(|stamp| {
                rest == "full"
                    && stamp <= now.saturating_add(FUTURE_SKEW_SECS)
                    && now.saturating_sub(stamp) <= MAX_AGE_SECS
            })
        });
    assert_eq!(
        parse(text, now).is_ok(),
        expected,
        "{text:?} at {now} counted wrongly"
    );
}

fn mount_table(table: &[u8]) {
    let text = String::from_utf8_lossy(table);
    for device in vault_devices(&parse_mountinfo(table)) {
        let named = format!("{}:{}", device >> 20, device & 0xF_FFFF);
        assert!(
            text.lines().any(|line| {
                line.split(' ').nth(2) == Some(named.as_str()) && line.contains(" - fuse.crypthix ")
            }),
            "device {named} is not that of a fuse.crypthix line"
        );
    }
}
