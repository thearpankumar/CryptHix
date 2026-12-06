//! The layout of the keys and values the BPF programs and the root helper share, and the names
//! of the maps, programs and pins. The constants must equal those in `bpf/guard.h`: a test
//! reads that file.

/// A key of the file maps: the device (the kernel's own number, `s_dev`) and the inode.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct FileKey {
    /// The kernel's device number (`MKDEV`: major in the high 12 bits).
    pub dev: u32,
    /// The inode number.
    pub ino: u64,
}

impl FileKey {
    /// The 16 bytes of `struct file_key` (native byte order).
    #[must_use]
    pub fn to_bytes(self) -> [u8; 16] {
        let mut out = [0_u8; 16];
        out[..4].copy_from_slice(&self.dev.to_ne_bytes());
        out[8..].copy_from_slice(&self.ino.to_ne_bytes());
        out
    }
}

/// One exec of a protected program, as the program wrote it (`struct exec_rec`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ExecRecord {
    /// The device of the executable (the kernel's number).
    pub dev: u32,
    /// What the program is (`KIND_*`).
    pub kind: u32,
    /// The inode of the executable.
    pub ino: u64,
    /// The control group the process was in.
    pub cgroup: u64,
    /// The real user.
    pub uid: u32,
    /// The monotonic time of the `exec`.
    pub at_ns: u64,
}

/// The size of `struct exec_rec`.
pub const EXEC_RECORD_SIZE: usize = 40;

impl ExecRecord {
    /// Reads the 40 bytes of `struct exec_rec`.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; EXEC_RECORD_SIZE]) -> Self {
        let u32_at = |at: usize| {
            u32::from_ne_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
        };
        let u64_at = |at: usize| {
            let mut eight = [0_u8; 8];
            eight.copy_from_slice(&bytes[at..at + 8]);
            u64::from_ne_bytes(eight)
        };
        Self {
            dev: u32_at(0),
            kind: u32_at(4),
            ino: u64_at(8),
            cgroup: u64_at(16),
            uid: u32_at(24),
            at_ns: u64_at(32),
        }
    }
}

/// The 16 bytes of `struct exec_key`: the process and its start time, so a reused process ID
/// never finds the record of another process.
#[must_use]
pub fn exec_key(tgid: u32, start_ns: u64) -> [u8; 16] {
    let mut out = [0_u8; 16];
    out[..4].copy_from_slice(&tgid.to_ne_bytes());
    out[8..].copy_from_slice(&start_ns.to_ne_bytes());
    out
}

/// Which kind of program a map entry or a mark names.
pub const KIND_NONE: u8 = 0;
/// A process of the daemon.
pub const KIND_DAEMON: u8 = 1;
/// A program the policy allows to read secrets.
pub const KIND_ALLOWED: u8 = 2;

/// `PTRACE_MODE_ATTACH`: the bit of the access mode that `ptrace`, `process_vm_*`,
/// `pidfd_getfd` and `/proc/<pid>/mem` ask for, and `/proc/<pid>/exe` and `environ` do not.
pub const PTRACE_MODE_ATTACH: u32 = 0x02;

/// Slots of the heartbeat map (the same numbers as `HB_*` in `guard.h`): when each probed hook
/// last ran for the helper's own call, and the helper's own stamp.
pub const HB_FILE_OPEN: u32 = 0;
/// See [`HB_FILE_OPEN`].
pub const HB_PTRACE: u32 = 1;
/// See [`HB_FILE_OPEN`].
pub const HB_TASK_ALLOC: u32 = 2;
/// See [`HB_FILE_OPEN`].
pub const HB_TASK_KILL: u32 = 3;
/// See [`HB_FILE_OPEN`].
pub const HB_HELPER: u32 = 4;

/// How many ancestors `task_kill` looks at: the program's loop is bounded for the verifier, and
/// an ancestor further up is a stranger to it (R-130).
pub const MAX_PARENTS: u32 = 16;

/// How many records of the daemon's own processes the map `daemon_records` keeps. The daemon has
/// four processes and the helper; a restart adds as many, and the oldest go first.
pub const DAEMON_RECORD_SLOTS: u32 = 256;

/// Bit `n` set: signal `n` makes the kernel write a core dump.
pub const CORE_SIGNALS: u32 = 0x8300_09f8;

/// The names of the maps, as the C file names them.
pub const MAP_NAMES: [&str; 10] = [
    "protected_exes",
    "daemon_cgroups",
    "shard_dirs",
    "vault_devs",
    "config",
    "heartbeat",
    "exec_records",
    "daemon_records",
    "learned",
    "marks",
];

/// The names of the programs (one for each hook), as the C file names them.
pub const PROGRAM_NAMES: [&str; 8] = [
    "guard_file_open",
    "guard_ptrace_access_check",
    "guard_ptrace_traceme",
    "guard_bprm_check_security",
    "guard_bprm_committed_creds",
    "guard_task_alloc",
    "guard_sb_umount",
    "guard_task_kill",
];

/// The telemetry's maps (O6), as the C file names them.
pub const TELE_MAP_NAMES: [&str; 3] = ["tele_ring", "tele_rates", "tele_drops"];

/// The telemetry's programs: the name, its kind and the hook or tracepoint it attaches to.
pub const TELE_PROGRAMS: [(&str, TeleKind, &str); 6] = [
    ("tele_file_open", TeleKind::Lsm, "file_open"),
    ("tele_path_rename", TeleKind::Lsm, "path_rename"),
    ("tele_path_unlink", TeleKind::Lsm, "path_unlink"),
    ("tele_exec", TeleKind::Tracepoint, "sched_process_exec"),
    ("tele_fork", TeleKind::Tracepoint, "sched_process_fork"),
    ("tele_exit", TeleKind::Tracepoint, "sched_process_exit"),
];

/// What a telemetry program attaches to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TeleKind {
    /// A BPF-LSM hook (it only counts and never refuses).
    Lsm,
    /// A BTF tracepoint.
    Tracepoint,
}

/// The size of the ring buffer in bytes: fixed, a power of two and a multiple of the page size.
pub const TELE_RING_BYTES: u32 = 262_144;
/// The most processes the kernel keeps counts for (least recently used out).
pub const TELE_RATE_SLOTS: u32 = 4096;

/// The kernel's number of a device from the `st_dev` of `stat` (glibc's encoding: the major's
/// low 12 bits at bit 8, the minor's low 8 bits at 0, the rest of each above bit 32 and bit 12).
/// `None` for a device the kernel's 12-bit major and 20-bit minor cannot hold.
#[must_use]
pub fn kernel_dev(st_dev: u64) -> Option<u32> {
    let major = ((st_dev >> 8) & 0xfff) | ((st_dev >> 32) & !0xfff);
    let minor = (st_dev & 0xff) | ((st_dev >> 12) & !0xff);
    if major >= 1 << 12 || minor >= 1 << 20 {
        return None;
    }
    u32::try_from((major << 20) | minor).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_key_is_sixteen_bytes_of_device_padding_and_inode() {
        let bytes = FileKey {
            dev: 0x0010_0001,
            ino: 0x0102_0304_0506_0708,
        }
        .to_bytes();
        assert_eq!(bytes[..4], 0x0010_0001_u32.to_ne_bytes());
        assert_eq!(
            bytes[4..8],
            [0; 4],
            "padding is zero so a hash key is exact"
        );
        assert_eq!(bytes[8..], 0x0102_0304_0506_0708_u64.to_ne_bytes());
    }

    #[test]
    fn an_exec_record_is_read_field_by_field_and_its_key_holds_the_start_time() {
        let mut bytes = [0_u8; EXEC_RECORD_SIZE];
        bytes[0..4].copy_from_slice(&7_u32.to_ne_bytes());
        bytes[4..8].copy_from_slice(&1_u32.to_ne_bytes());
        bytes[8..16].copy_from_slice(&0x1122_3344_5566_7788_u64.to_ne_bytes());
        bytes[16..24].copy_from_slice(&4242_u64.to_ne_bytes());
        bytes[24..28].copy_from_slice(&990_u32.to_ne_bytes());
        bytes[32..40].copy_from_slice(&99_u64.to_ne_bytes());
        assert_eq!(
            ExecRecord::from_bytes(&bytes),
            ExecRecord {
                dev: 7,
                kind: 1,
                ino: 0x1122_3344_5566_7788,
                cgroup: 4242,
                uid: 990,
                at_ns: 99
            }
        );
        let key = exec_key(31337, 5);
        assert_eq!(key[..4], 31337_u32.to_ne_bytes());
        assert_eq!(key[4..8], [0; 4]);
        assert_eq!(key[8..], 5_u64.to_ne_bytes());
    }

    #[test]
    fn the_glibc_device_number_becomes_the_kernels() {
        assert_eq!(kernel_dev(0x801), Some((8 << 20) | 1));
        assert_eq!(kernel_dev((259 << 8) | 3), Some((259 << 20) | 3));
        // A minor over 255 is split around the major: minor 0x10000, major 0.
        assert_eq!(kernel_dev(0x1000_0000), Some(0x10000));
        // Major 4095 and the largest minor, 2^20 - 1.
        let st_dev: u64 = (0xfff << 8) | 0xff | ((0xfff_u64 << 8) << 12);
        assert_eq!(kernel_dev(st_dev), Some((0xfff << 20) | 0x000f_ffff));
        // A major of 4096 or more does not fit the kernel's number.
        assert_eq!(kernel_dev(0x1000_u64 << 32), None);
        assert_eq!(kernel_dev(0), Some(0));
    }

    #[test]
    fn the_constants_are_the_ones_of_the_c_header() {
        let header = include_str!("../../bpf/guard.h");
        for (name, value) in [
            ("KIND_DAEMON", KIND_DAEMON.into()),
            ("KIND_ALLOWED", KIND_ALLOWED.into()),
            ("PTRACE_MODE_ATTACH", PTRACE_MODE_ATTACH),
            ("CORE_SIGNALS", CORE_SIGNALS),
            ("HB_FILE_OPEN", HB_FILE_OPEN),
            ("HB_PTRACE", HB_PTRACE),
            ("HB_TASK_ALLOC", HB_TASK_ALLOC),
            ("HB_TASK_KILL", HB_TASK_KILL),
            ("HB_HELPER", HB_HELPER),
            ("MAX_PARENTS", MAX_PARENTS),
            ("DAEMON_RECORD_SLOTS", DAEMON_RECORD_SLOTS),
        ] {
            let line = header
                .lines()
                .find(|l| l.starts_with(&format!("#define {name} ")))
                .unwrap_or_else(|| panic!("{name} is not in guard.h"));
            let text = line.split_whitespace().nth(2).expect("a value");
            let parsed = u32::from_str_radix(
                text.trim_start_matches("0x"),
                if text.starts_with("0x") { 16 } else { 10 },
            )
            .expect("a number");
            assert_eq!(parsed, value, "{name}");
        }
    }

    /// The daemon's own records go to a map of their own that other users cannot fill (M-20,
    /// B-1): only an exec of the daemon's executable by the daemon's user or in its control
    /// group is written there, and every other exec to the map any user can fill. The kernel's
    /// behaviour is shown in the virtual machine; this keeps the lines from going unseen.
    #[test]
    fn the_daemons_records_are_in_a_map_that_other_users_cannot_fill() {
        let source = include_str!("../../bpf/guard.bpf.c");
        let start = source
            .find("int guard_bprm_committed_creds(")
            .expect("the program is in the C file");
        let body = &source[start..];
        let body = &body[..body.find("\n}\n").expect("the program ends")];
        let daemon = body
            .find("bpf_map_update_elem(&daemon_records")
            .expect("writes the daemon's map");
        let other = body
            .find("bpf_map_update_elem(&exec_records")
            .expect("writes the other map");
        let rule = body.find("now == KIND_DAEMON").expect("the rule");
        assert!(rule < daemon && daemon < other, "the rule comes first");
        let condition = &body[rule..daemon];
        assert!(
            condition.contains("cfg->daemon_uid") && condition.contains("in_daemon_cgroup"),
            "the daemon's user or its control group: {condition}"
        );
        assert!(source.contains("daemon_records SEC(\".maps\")"));
    }

    #[test]
    fn the_telemetry_constants_names_and_hooks_are_the_ones_of_the_c_files() {
        let header = include_str!("../../bpf/guard.h");
        for (name, value) in [
            ("TELE_EXEC", super::super::telemetry::EVENT_EXEC),
            ("TELE_FORK", super::super::telemetry::EVENT_FORK),
            ("TELE_EXIT", super::super::telemetry::EVENT_EXIT),
            ("TELE_RING_BYTES", TELE_RING_BYTES),
            ("TELE_RATE_SLOTS", TELE_RATE_SLOTS),
        ] {
            let line = header
                .lines()
                .find(|l| l.starts_with(&format!("#define {name} ")))
                .unwrap_or_else(|| panic!("{name} is not in guard.h"));
            assert_eq!(
                line.split_whitespace()
                    .nth(2)
                    .and_then(|t| t.parse::<u32>().ok()),
                Some(value),
                "{name}"
            );
        }
        assert!(TELE_RING_BYTES.is_power_of_two() && TELE_RING_BYTES.is_multiple_of(4096));
        let source = include_str!("../../bpf/guard.bpf.c");
        for map in TELE_MAP_NAMES {
            assert!(
                source.contains(&format!("{map} SEC(\".maps\")")),
                "map {map}"
            );
        }
        for (program, kind, hook) in TELE_PROGRAMS {
            let section = match kind {
                TeleKind::Lsm => format!("SEC(\"lsm/{hook}\")\nint {program}("),
                TeleKind::Tracepoint => format!("SEC(\"tp_btf/{hook}\")\nint {program}("),
            };
            assert!(source.contains(&section), "program {program} on {hook}");
        }
    }

    /// A record the ring buffer cannot take is counted, never lost in silence (M-155): the
    /// program that fails to reserve adds one to the drop counter before it gives up, and the
    /// telemetry programs never refuse anything. The kernel's behaviour is shown in the virtual
    /// machine; this keeps the lines that do it from going away unseen.
    #[test]
    fn a_record_the_ring_cannot_take_is_counted_and_no_telemetry_program_refuses() {
        let source = include_str!("../../bpf/guard.bpf.c");
        let start = source
            .find("static __attribute__((always_inline)) void tele_event(")
            .expect("tele_event is in the C file");
        let body = &source[start..];
        let body = &body[..body.find("\n}\n").expect("the function ends")];
        let reserve = body
            .find("bpf_ringbuf_reserve(&tele_ring")
            .expect("reserves");
        let failed = body[reserve..]
            .find("if (!ev)")
            .expect("handles a full ring")
            + reserve;
        let lookup = body[failed..]
            .find("bpf_map_lookup_elem(&tele_drops")
            .expect("looks the counter up")
            + failed;
        let add = body[lookup..]
            .find("__sync_fetch_and_add(drops, 1)")
            .expect("adds one")
            + lookup;
        let give_up = body[add..].find("return;").expect("gives up") + add;
        assert!(reserve < failed && failed < lookup && lookup < add && add < give_up);
        // Every telemetry program returns 0 and nothing else: they count, they never refuse.
        for (program, _, _) in TELE_PROGRAMS {
            let at = source
                .find(&format!("int {program}("))
                .expect("the program is in the C file");
            let text = &source[at..];
            let text = &text[..text.find("\n}\n").expect("the program ends")];
            assert!(text.contains("return 0;"), "{program}");
            assert!(
                !text.contains("-EPERM") && !text.contains("-EACCES"),
                "{program}"
            );
        }
    }

    /// The structs of the C header are the sizes the reader parses (the offsets are tied by the
    /// virtual-machine test, which reads the real bytes).
    #[test]
    fn the_telemetry_structs_have_the_sizes_the_parsers_take() {
        let header = include_str!("../../bpf/guard.h");
        let size = |name: &str| -> usize {
            let start = header.find(&format!("struct {name} {{")).expect("struct");
            let body = &header[start..header[start..].find("};").expect("end") + start];
            body.lines()
                .filter(|l| l.trim_start().starts_with("__u"))
                .map(|l| {
                    if l.trim_start().starts_with("__u64") {
                        8
                    } else {
                        4
                    }
                })
                .sum()
        };
        assert_eq!(size("tele_event"), super::super::telemetry::EVENT_SIZE);
        assert_eq!(size("tele_rates"), super::super::telemetry::RATES_SIZE);
    }

    #[test]
    fn every_map_and_program_name_is_in_the_c_source() {
        let source = include_str!("../../bpf/guard.bpf.c");
        for map in MAP_NAMES {
            assert!(
                source.contains(&format!("{map} SEC(\".maps\")")),
                "map {map}"
            );
        }
        for program in PROGRAM_NAMES {
            assert!(
                source.contains(&format!("int {program}(")),
                "program {program}"
            );
        }
    }
}
