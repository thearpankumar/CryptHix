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

use crypthix_fs::guard_proto::{MAX_REASON, Query, encode_record, encode_status};
use crypthix_fuzz_harness::guard_answer;
use crypthix_hardening::bpf::layout::ExecRecord;
use crypthix_hardening::bpf::telemetry::{
    Counts, MAX_PROGRAMS, ProgramRates, Snapshot, WIRE_ENTRY, WIRE_HEADER,
};

fn input(selector: u8, body: &[u8]) -> Vec<u8> {
    [&[selector][..], body].concat()
}

#[test]
fn questions_at_every_length_and_operation() {
    let ask = Query::ExecRecord {
        tgid: u32::MAX,
        start_ticks: u64::MAX,
    }
    .encode();
    for q in [
        Query::GuardStatus.encode(),
        Query::Telemetry.encode(),
        ask.clone(),
        vec![],
        vec![1],
        vec![1, 0],
        vec![1, 6],
        vec![2, 3],
        vec![1, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        [ask.clone(), vec![0]].concat(),
        ask[..ask.len() - 1].to_vec(),
    ] {
        guard_answer(&input(0, &q));
    }
    guard_answer(&[]);
    guard_answer(&[0]);
}

#[test]
fn state_answers_at_the_bound_and_one_over() {
    for body in [
        encode_status(true, ""),
        encode_status(false, "a pin is gone"),
        encode_status(false, &"é".repeat(MAX_REASON)),
        [vec![0], vec![b'a'; MAX_REASON]].concat(),
        [vec![0], vec![b'a'; MAX_REASON + 1]].concat(),
        vec![1, b'x'],
        vec![2],
        vec![0, 0xff],
        vec![],
    ] {
        guard_answer(&input(1, &body));
    }
}

#[test]
fn exec_record_answers_with_each_field_at_its_limit() {
    let record = ExecRecord {
        dev: u32::MAX,
        kind: u32::MAX,
        ino: u64::MAX,
        cgroup: u64::MAX,
        uid: u32::MAX,
        at_ns: u64::MAX,
    };
    let good = encode_record(Some(&record));
    guard_answer(&input(2, &good));
    guard_answer(&input(2, &encode_record(None)));
    guard_answer(&input(2, &good[..good.len() - 1]));
    guard_answer(&input(2, &[good.clone(), vec![0]].concat()));
    guard_answer(&input(2, &[2]));
    let mut zero_kind = good;
    zero_kind[5..9].fill(0);
    guard_answer(&input(2, &zero_kind));
}

#[test]
fn telemetry_snapshots_at_their_caps_and_one_over() {
    let rates = ProgramRates {
        exe: crypthix_hardening::bpf::layout::FileKey { dev: 1, ino: 2 },
        pid: 3,
        start_ns: 4,
        own: Counts {
            opens: u32::MAX,
            renames: 1,
            unlinks: 0,
        },
        tree: Counts {
            opens: u32::MAX,
            renames: u32::MAX,
            unlinks: u32::MAX,
        },
        spawns: u32::MAX,
    };
    for n in [0, 1, MAX_PROGRAMS] {
        let snapshot = Snapshot {
            programs: vec![rates; n],
            folded: u64::MAX,
            new_drops: u64::MAX,
            total_drops: u64::MAX,
            evicted: u64::MAX,
            deferred: u64::MAX,
        };
        let bytes = snapshot.to_bytes();
        assert_eq!(bytes.len(), WIRE_HEADER + WIRE_ENTRY * n);
        guard_answer(&input(3, &bytes));
        guard_answer(&input(3, &bytes[..bytes.len().saturating_sub(1)]));
        guard_answer(&input(3, &[bytes.clone(), vec![0]].concat()));
    }
    // A count over the cap, and a count that does not match the bytes.
    let mut over = vec![0_u8; WIRE_HEADER + WIRE_ENTRY * (MAX_PROGRAMS + 1)];
    over[32..36].copy_from_slice(&u32::try_from(MAX_PROGRAMS + 1).unwrap().to_be_bytes());
    guard_answer(&input(3, &over));
    guard_answer(&input(3, &[0; 8]));
    guard_answer(&input(3, &[]));
}

#[test]
fn kernel_records_of_every_length() {
    for n in [0, 1, 55, 56, 57, 47, 48, 49, 200] {
        guard_answer(&input(4, &vec![0xff; n]));
        guard_answer(&input(4, &vec![0; n]));
    }
}
