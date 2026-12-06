//! A seccomp filter that takes away the system calls that read or write another process's
//! memory (M-29, M-56, TB-13).
//!
//! The mount process and the decider call [`deny_process_access`] before they start a thread:
//! a filter set with `prctl` holds for the thread that sets it and every thread and process it
//! starts after. With it, `ptrace`, `process_vm_readv`, `process_vm_writev` and `pidfd_getfd`
//! fail with `EPERM` whatever the process's capabilities, and a system call of another
//! architecture (the x32 numbers included) ends the process.

#![expect(unsafe_code, reason = "two prctl calls that rustix does not wrap")]

/// `AUDIT_ARCH_*` of the architecture this is built for, which libc does not export.
#[cfg(target_arch = "x86_64")]
const ARCH: u32 = 0xC000_003E;
#[cfg(target_arch = "aarch64")]
const ARCH: u32 = 0xC000_00B7;

/// The first x32 system call number: on x86-64 the x32 ABI shares the architecture's audit
/// value, so its numbers are refused by range.
const X32_BIT: u32 = 0x4000_0000;

// Classic BPF opcodes: load a word at an absolute offset, jump if equal or greater, return.
const LD_W_ABS: u16 = 0x20;
const JEQ_K: u16 = 0x15;
const JGE_K: u16 = 0x35;
const RET_K: u16 = 0x06;
/// Offsets in `struct seccomp_data`.
const NR: u32 = 0;
const ARCH_AT: u32 = 4;

const fn op(code: u16, jt: u8, jf: u8, k: u32) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

/// A system call number as the filter sees it.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "system call numbers are small and positive"
)]
const fn nr(call: libc::c_long) -> u32 {
    call as u32
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn program() -> [libc::sock_filter; 11] {
    let deny = libc::SECCOMP_RET_ERRNO | (libc::EPERM as u32 & libc::SECCOMP_RET_DATA);
    [
        op(LD_W_ABS, 0, 0, ARCH_AT),
        op(JEQ_K, 1, 0, ARCH),
        op(RET_K, 0, 0, libc::SECCOMP_RET_KILL_PROCESS),
        op(LD_W_ABS, 0, 0, NR),
        op(JGE_K, 5, 0, X32_BIT),
        op(JEQ_K, 4, 0, nr(libc::SYS_ptrace)),
        op(JEQ_K, 3, 0, nr(libc::SYS_process_vm_readv)),
        op(JEQ_K, 2, 0, nr(libc::SYS_process_vm_writev)),
        op(JEQ_K, 1, 0, nr(libc::SYS_pidfd_getfd)),
        op(RET_K, 0, 0, libc::SECCOMP_RET_ALLOW),
        op(RET_K, 0, 0, deny),
    ]
}

/// Sets the filter on the calling thread, for it and everything it starts after.
///
/// # Errors
///
/// The system's error text, or an architecture the filter is not written for: the caller does
/// not run without it.
pub fn deny_process_access() -> Result<(), String> {
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    return Err("no process-access filter is written for this architecture".to_owned());
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let filter = program();
        let prog = libc::sock_fprog {
            len: u16::try_from(filter.len()).map_err(|_| "the filter is too long".to_owned())?,
            filter: filter.as_ptr().cast_mut(),
        };
        // SAFETY: PR_SET_NO_NEW_PRIVS takes integer arguments only.
        let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        if rc != 0 {
            return Err(format!(
                "cannot set no_new_privs: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: `prog` points at `filter`, which outlives the call; the kernel copies the
        // program and keeps no pointer to it.
        let rc = unsafe {
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER,
                &raw const prog,
            )
        };
        if rc != 0 {
            return Err(format!(
                "cannot set the seccomp filter: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `process_vm_readv` of this process's own memory.
    fn read_own() -> std::io::Result<usize> {
        let source = [7_u8; 8];
        let mut target = [0_u8; 8];
        let local = libc::iovec {
            iov_base: target.as_mut_ptr().cast(),
            iov_len: target.len(),
        };
        let remote = libc::iovec {
            iov_base: source.as_ptr().cast_mut().cast(),
            iov_len: source.len(),
        };
        // SAFETY: both vectors name live buffers of the stated length in this process.
        let n = unsafe {
            libc::process_vm_readv(libc::getpid(), &raw const local, 1, &raw const remote, 1, 0)
        };
        usize::try_from(n).map_err(|_| std::io::Error::last_os_error())
    }

    #[test]
    fn with_the_filter_another_process_memory_calls_fail_with_eperm() {
        // A thread of its own: the filter holds for it alone, not for the other tests.
        std::thread::spawn(|| {
            assert_eq!(read_own().expect("allowed before"), 8);
            deny_process_access().expect("set");
            let refused = read_own().expect_err("refused after");
            assert_eq!(refused.raw_os_error(), Some(libc::EPERM));
            // SAFETY: PTRACE_TRACEME takes no pointer; the call is refused before it acts.
            let rc = unsafe { libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) };
            assert_eq!(rc, -1);
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EPERM)
            );
            // Setting it twice stacks a second filter, which is allowed.
            deny_process_access().expect("set again");
        })
        .join()
        .expect("the filtered thread");
        // This thread was never filtered.
        assert_eq!(read_own().expect("still allowed here"), 8);
    }
}
