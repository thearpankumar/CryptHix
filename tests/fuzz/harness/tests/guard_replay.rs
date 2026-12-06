//! Inputs for the `guard_text` fuzz target at the edges of the status line and the mount table
//! (O4): the age and the skew at their value and one over, and the devices at their limits.

use crypthix_fuzz_harness::guard_text;

fn status(now: u64, text: &str) -> Vec<u8> {
    let mut input = vec![1_u8];
    input.extend_from_slice(&now.to_le_bytes());
    input.extend_from_slice(text.as_bytes());
    input
}

#[test]
fn status_lines_at_the_age_and_the_skew_limits() {
    for line in [
        "1000 full\n",
        "1000 full",
        "1000  full",
        "1000 full ",
        "1000 degraded a pin is gone",
        "1000 degraded",
        "1000 fullx",
        "x full",
        "",
        " full",
        "18446744073709551615 full",
        "18446744073709551616 full",
        "+1000 full",
    ] {
        for now in [0, 1000, 1002, 1010, 1011, 998, 997, u64::MAX - 1, u64::MAX] {
            guard_text(&status(now, line));
        }
    }
    guard_text(&[1]);
    guard_text(&[1, 1, 2, 3]);
    guard_text(&[]);
}

#[test]
fn mount_tables_with_devices_at_their_limits() {
    for table in [
        "36 25 0:32 / /mnt/v rw - fuse.crypthix crypthix rw\n",
        "1 2 4095:1048575 / /x rw - fuse.crypthix c rw\n",
        "1 2 4096:1 / /x rw - fuse.crypthix c rw\n",
        "1 2 1:1048576 / /x rw - fuse.crypthix c rw\n",
        "1 2 -1:1 / /x rw - fuse.crypthix c rw\n",
        "1 2 1:1:1 / /x rw - fuse.crypthix c rw\n",
        "1 2 x / /x rw - fuse.crypthix c rw\n",
        "1 2 0:33 / /x rw - fuse.other c rw\n",
        "1 2 0:33 / /x rw shared:1 - fuse.crypthix c rw\n",
        "1 2 0:33 / /x rw - fuse.crypthix - fuse.crypthix\n",
        "",
        "\n\n",
    ] {
        let mut input = vec![0_u8];
        input.extend_from_slice(table.as_bytes());
        guard_text(&input);
    }
    guard_text(&[0]);
}
