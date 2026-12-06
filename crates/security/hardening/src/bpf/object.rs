//! The compiled BPF programs, built by `build.rs` from `bpf/guard.bpf.c`.

/// The ELF object: eight LSM programs, nine maps, BTF with CO-RE relocations.
pub static GUARD: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/guard.bpf.o"));

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bpf::layout::{MAP_NAMES, PROGRAM_NAMES};

    fn contains(haystack: &[u8], needle: &str) -> bool {
        haystack
            .windows(needle.len())
            .any(|w| w == needle.as_bytes())
    }

    #[test]
    fn the_object_is_a_bpf_elf_with_every_program_section_and_map() {
        assert_eq!(&GUARD[..4], b"\x7fELF");
        // e_machine of eBPF is 247.
        assert_eq!(u16::from_le_bytes([GUARD[18], GUARD[19]]), 247);
        for hook in [
            "lsm/file_open",
            "lsm/ptrace_access_check",
            "lsm/ptrace_traceme",
            "lsm/bprm_check_security",
            "lsm/bprm_committed_creds",
            "lsm/task_alloc",
            "lsm/sb_umount",
            "lsm/task_kill",
        ] {
            assert!(contains(GUARD, hook), "{hook}");
        }
        for hook in [
            "lsm/path_rename",
            "lsm/path_unlink",
            "tp_btf/sched_process_exec",
            "tp_btf/sched_process_fork",
            "tp_btf/sched_process_exit",
        ] {
            assert!(contains(GUARD, hook), "{hook}");
        }
        for name in MAP_NAMES
            .iter()
            .chain(PROGRAM_NAMES.iter())
            .chain(crate::bpf::layout::TELE_MAP_NAMES.iter())
        {
            assert!(contains(GUARD, name), "{name}");
        }
        assert!(contains(GUARD, ".BTF.ext"), "CO-RE needs the relocations");
    }
}
