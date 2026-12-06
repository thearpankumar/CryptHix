//! A seccomp filter that takes away the system calls that read or write another process's
//! memory (M-29, M-56, TB-13).
//!
//! The mount process and the decider call [`deny_process_access`] before they start a thread:
//! a filter set with `prctl` holds for the thread that sets it and every thread and process it
//! starts after. With it, `ptrace`, `process_vm_readv`, `process_vm_writev` and `pidfd_getfd`
//! fail with `EPERM` whatever the process's capabilities, and a system call of another
//! architecture (the x32 numbers included) ends the process.

#![expect(
    unsafe_code,
    reason = "the seccomp prctl call that rustix does not wrap"
)]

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
        install(&program())
    }
}

/// Sets a filter that answers `ENOSYS` to `calls` and allows the rest, on the calling thread, for
/// it and everything it starts after. It takes system calls away and gives nothing: a test uses
/// it to start a program on what behaves as a kernel without a feature (no Landlock), and a
/// program cannot undo it.
///
/// # Errors
///
/// The system's error text, or an architecture the filter is not written for.
pub fn refuse_calls(calls: &[libc::c_long]) -> Result<(), String> {
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    return Err(format!(
        "no filter is written for this architecture ({calls:?})"
    ));
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        install(&refusal_program(calls)?)
    }
}

/// The classic BPF program [`refuse_calls`] sets.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn refusal_program(calls: &[libc::c_long]) -> Result<Vec<libc::sock_filter>, String> {
    let nosys = libc::SECCOMP_RET_ERRNO | (libc::ENOSYS as u32 & libc::SECCOMP_RET_DATA);
    let mut program = vec![
        op(LD_W_ABS, 0, 0, ARCH_AT),
        op(JEQ_K, 1, 0, ARCH),
        op(RET_K, 0, 0, libc::SECCOMP_RET_KILL_PROCESS),
        op(LD_W_ABS, 0, 0, NR),
    ];
    for (index, call) in calls.iter().enumerate() {
        // A match jumps over the rest of the list and the allow to the refusal.
        let to_refusal =
            u8::try_from(calls.len() - index).map_err(|_| "too many calls to refuse".to_owned())?;
        program.push(op(JEQ_K, to_refusal, 0, nr(*call)));
    }
    program.push(op(RET_K, 0, 0, libc::SECCOMP_RET_ALLOW));
    program.push(op(RET_K, 0, 0, nosys));
    Ok(program)
}

/// `memfd_secret` is 447 on every architecture; libc does not name it yet.
const SYS_MEMFD_SECRET: libc::c_long = 447;

/// The system calls every sandboxed process of the daemon may make: memory, threads and
/// futexes, time, signals of its own threads, descriptors it already holds (read, write, `poll`,
/// `epoll`, `dup`, `fcntl`, messages and descriptor passing on sockets it has), and opening,
/// making and removing files, which the Landlock rules bound by path. Not here: `execve`, `fork`,
/// `ptrace`, `mount`, `bpf`, `keyctl`, `io_uring`, `perf_event_open`, `unshare`, `setns`,
/// `kill` and the calls that make a socket (a profile adds `socket` for Unix sockets only).
/// `tgkill` is allowed for the process's own thread group only: the filter compares the group
/// with the process ID it was built in, so no process can signal a thread of another. `ioctl` is allowed whole: the calls the daemon makes are
/// `FIONREAD`, `FIOCLEX` and the FUSE device's, and an argument filter on them would break with
/// a library's next release; Landlock's `IOCTL_DEV` right bounds it on devices.
pub const BASE: &[libc::c_long] = &[
    libc::SYS_read,
    libc::SYS_write,
    libc::SYS_readv,
    libc::SYS_writev,
    libc::SYS_pread64,
    libc::SYS_pwrite64,
    libc::SYS_preadv,
    libc::SYS_pwritev,
    libc::SYS_close,
    libc::SYS_close_range,
    libc::SYS_lseek,
    libc::SYS_fstat,
    libc::SYS_newfstatat,
    libc::SYS_statx,
    libc::SYS_fstatfs,
    libc::SYS_statfs,
    libc::SYS_openat,
    libc::SYS_readlinkat,
    libc::SYS_faccessat,
    libc::SYS_faccessat2,
    libc::SYS_getdents64,
    libc::SYS_mkdirat,
    libc::SYS_unlinkat,
    libc::SYS_renameat,
    libc::SYS_renameat2,
    libc::SYS_linkat,
    libc::SYS_ftruncate,
    libc::SYS_fsync,
    libc::SYS_fdatasync,
    libc::SYS_fallocate,
    libc::SYS_fadvise64,
    libc::SYS_flock,
    libc::SYS_fchmod,
    libc::SYS_fchmodat,
    libc::SYS_fcntl,
    libc::SYS_ioctl,
    libc::SYS_dup,
    libc::SYS_dup3,
    libc::SYS_pipe2,
    libc::SYS_ppoll,
    libc::SYS_pselect6,
    libc::SYS_epoll_create1,
    libc::SYS_epoll_ctl,
    libc::SYS_epoll_pwait,
    libc::SYS_epoll_pwait2,
    libc::SYS_eventfd2,
    libc::SYS_memfd_create,
    SYS_MEMFD_SECRET,
    libc::SYS_mmap,
    libc::SYS_mprotect,
    libc::SYS_munmap,
    libc::SYS_mremap,
    libc::SYS_madvise,
    libc::SYS_mlock,
    libc::SYS_mlock2,
    libc::SYS_munlock,
    libc::SYS_mincore,
    libc::SYS_brk,
    libc::SYS_futex,
    libc::SYS_set_robust_list,
    libc::SYS_get_robust_list,
    libc::SYS_rseq,
    libc::SYS_set_tid_address,
    libc::SYS_sched_yield,
    libc::SYS_sched_getaffinity,
    libc::SYS_nanosleep,
    libc::SYS_clock_nanosleep,
    libc::SYS_clock_gettime,
    libc::SYS_clock_getres,
    libc::SYS_gettimeofday,
    libc::SYS_rt_sigaction,
    libc::SYS_rt_sigprocmask,
    libc::SYS_rt_sigreturn,
    libc::SYS_sigaltstack,
    libc::SYS_getpid,
    libc::SYS_gettid,
    libc::SYS_getppid,
    libc::SYS_getuid,
    libc::SYS_geteuid,
    libc::SYS_getgid,
    libc::SYS_getegid,
    libc::SYS_getrandom,
    libc::SYS_prlimit64,
    libc::SYS_prctl,
    libc::SYS_capget,
    libc::SYS_uname,
    libc::SYS_sysinfo,
    libc::SYS_getcwd,
    libc::SYS_umask,
    libc::SYS_socketpair,
    libc::SYS_accept4,
    libc::SYS_bind,
    libc::SYS_listen,
    libc::SYS_connect,
    libc::SYS_getsockname,
    libc::SYS_getpeername,
    libc::SYS_getsockopt,
    libc::SYS_setsockopt,
    libc::SYS_sendto,
    libc::SYS_recvfrom,
    libc::SYS_sendmsg,
    libc::SYS_recvmsg,
    libc::SYS_shutdown,
    libc::SYS_pidfd_open,
    libc::SYS_exit,
    libc::SYS_exit_group,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_poll,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_arch_prctl,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_open,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_stat,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_lstat,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_access,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_readlink,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_unlink,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_rename,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_mkdir,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_rmdir,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_getdents,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_pipe,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_dup2,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_epoll_wait,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_eventfd,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_getrlimit,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_select,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_time,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_chmod,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_link,
];

const JSET_K: u16 = 0x45;
/// Offset of the first argument's low word in `struct seccomp_data`.
const ARG0_LOW: u32 = 16;
/// The `clone` flags that make a namespace.
const NEW_NAMESPACES: u32 = (libc::CLONE_NEWNS
    | libc::CLONE_NEWCGROUP
    | libc::CLONE_NEWUTS
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWUSER
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWNET) as u32;

/// The classic BPF program [`allow_only`] sets.
///
/// # Errors
///
/// A jump that does not fit (too many calls).
pub fn allowlist_program(
    extra: &[libc::c_long],
    unix_sockets: bool,
) -> Result<Vec<libc::sock_filter>, String> {
    allowlist_program_with(extra, unix_sockets, false)
}

/// [`allowlist_program`] that may also let `socket` make an `AF_INET` or `AF_INET6` socket
/// (`internet_sockets`: the webhook sender, the one process with the network, M-164). The
/// filter reads the family only; a raw or packet socket needs `CAP_NET_RAW`, which no process
/// of the daemon holds.
///
/// # Errors
///
/// A jump that does not fit (too many calls).
pub fn allowlist_program_with(
    extra: &[libc::c_long],
    unix_sockets: bool,
    internet_sockets: bool,
) -> Result<Vec<libc::sock_filter>, String> {
    // Layout: arch check, x32 check, one `JEQ` for each plain call, the argument-checked calls,
    // then four exits. A jump to an exit is relative and a byte wide: too many calls fail here.
    let plain: Vec<u32> = BASE.iter().chain(extra).map(|call| nr(*call)).collect();
    let mut code: Vec<(u16, u32, Target)> = vec![
        (LD_W_ABS, ARCH_AT, Target::Next),
        (JEQ_K, ARCH, Target::Skip(1, 0)),
        (RET_K, libc::SECCOMP_RET_KILL_PROCESS, Target::Next),
        (LD_W_ABS, NR, Target::Next),
        (JGE_K, X32_BIT, Target::To(Exit::Kill, 0)),
    ];
    for call in plain {
        code.push((JEQ_K, call, Target::To(Exit::Allow, 0)));
    }
    // `tgkill` only to a thread of this process (its group is the first argument): a signal to
    // any other process goes through a pidfd, and only a profile that has `pidfd_send_signal`
    // may send one.
    code.push((JEQ_K, nr(libc::SYS_tgkill), Target::Skip(0, 2)));
    code.push((LD_W_ABS, ARG0_LOW, Target::Next));
    code.push((JEQ_K, std::process::id(), Target::To(Exit::Allow, 1)));
    // `clone` for a thread only: a new process (`fork`, `vfork`, a `clone` with no
    // `CLONE_THREAD`) is refused. `clone3` cannot be checked (its flags are in memory), so it is
    // refused with `ENOSYS`, which makes the C library use `clone`. A profile that may `execve`
    // (only the decider's, for `pkcheck`) may also `clone` a process, but never into a new
    // namespace.
    if extra.contains(&libc::SYS_execve) {
        code.push((JEQ_K, nr(libc::SYS_clone), Target::Skip(0, 4)));
        code.push((LD_W_ABS, ARG0_LOW, Target::Next));
        code.push((
            JSET_K,
            libc::CLONE_THREAD as u32,
            Target::To(Exit::Allow, 0),
        ));
        code.push((JSET_K, NEW_NAMESPACES, Target::To(Exit::Deny, 0)));
        // Always true: the flags name no namespace.
        code.push((JGE_K, 0, Target::To(Exit::Allow, 0)));
    } else {
        code.push((JEQ_K, nr(libc::SYS_clone), Target::Skip(0, 2)));
        code.push((LD_W_ABS, ARG0_LOW, Target::Next));
        code.push((
            JSET_K,
            libc::CLONE_THREAD as u32,
            Target::To(Exit::Allow, 1),
        ));
    }
    code.push((JEQ_K, nr(libc::SYS_clone3), Target::To(Exit::NoSys, 0)));
    if unix_sockets || internet_sockets {
        let domains: Vec<i32> = [
            (unix_sockets, libc::AF_UNIX),
            (internet_sockets, libc::AF_INET),
            (internet_sockets, libc::AF_INET6),
        ]
        .into_iter()
        .filter_map(|(wanted, domain)| wanted.then_some(domain))
        .collect();
        let after = u8::try_from(domains.len() + 1).map_err(|_| "too many domains".to_owned())?;
        code.push((JEQ_K, nr(libc::SYS_socket), Target::Skip(0, after)));
        code.push((LD_W_ABS, ARG0_LOW, Target::Next));
        for domain in domains {
            code.push((JEQ_K, domain.cast_unsigned(), Target::To(Exit::Allow, 0)));
        }
    }
    // Falling off the end, and a failed argument check, land on the refusal.
    let deny_at = code.len();
    let exits = [Exit::Deny, Exit::Allow, Exit::NoSys, Exit::Kill];
    let at = |exit: Exit| deny_at + exits.iter().position(|e| *e == exit).unwrap_or(0);
    let mut program = Vec::with_capacity(code.len() + exits.len());
    for (index, (opcode, k, target)) in code.iter().enumerate() {
        let relative = |to: usize| {
            u8::try_from(to - index - 1).map_err(|_| "the filter is too long to jump".to_owned())
        };
        let (jt, jf) = match *target {
            Target::Next => (0, 0),
            Target::Skip(jt, jf) => (jt, jf),
            // The true branch goes to an exit; the false branch falls through (`Skip` only
            // means "no jump") except after a `JSET`/`JEQ` that guards an argument check,
            // where a false answer is a refusal.
            Target::To(exit, 0) => (relative(at(exit))?, 0),
            Target::To(exit, _) => (relative(at(exit))?, relative(deny_at)?),
        };
        program.push(op(*opcode, jt, jf, *k));
    }
    let deny = libc::SECCOMP_RET_ERRNO | (libc::EPERM as u32 & libc::SECCOMP_RET_DATA);
    let nosys = libc::SECCOMP_RET_ERRNO | (libc::ENOSYS as u32 & libc::SECCOMP_RET_DATA);
    program.push(op(RET_K, 0, 0, deny));
    program.push(op(RET_K, 0, 0, libc::SECCOMP_RET_ALLOW));
    program.push(op(RET_K, 0, 0, nosys));
    program.push(op(RET_K, 0, 0, libc::SECCOMP_RET_KILL_PROCESS));
    Ok(program)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Exit {
    Deny,
    Allow,
    NoSys,
    Kill,
}

#[derive(Clone, Copy)]
enum Target {
    Next,
    /// Literal skip counts for the true and false branches.
    Skip(u8, u8),
    /// True goes to the exit; the second number is 0 when false falls through, else false goes
    /// to the refusal.
    To(Exit, u8),
}

/// The only calls the inspector (a process that opens `/proc` files of other processes and
/// passes the descriptors on) makes once its filter is on: a request in and a reply out on its
/// channel, `close`, the allocator's memory calls and leaving. It reads and writes no file,
/// makes no socket, starts no program and signals nobody.
const INSPECTOR_CALLS: &[libc::c_long] = &[
    libc::SYS_recvmsg,
    libc::SYS_sendmsg,
    libc::SYS_close,
    libc::SYS_munmap,
    libc::SYS_mremap,
    libc::SYS_mprotect,
    libc::SYS_madvise,
    libc::SYS_brk,
    libc::SYS_futex,
    libc::SYS_rt_sigreturn,
    libc::SYS_exit,
    libc::SYS_exit_group,
];

/// Offset of the third argument's low word in `struct seccomp_data`: the flags of `openat`.
const ARG2_LOW: u32 = 32;
/// Offset of the fourth argument's low word: the flags of `mmap`.
const ARG3_LOW: u32 = 40;

/// The classic BPF program of the inspector's filter: the calls of `INSPECTOR_CALLS`, `openat` only with
/// exactly `O_RDONLY | O_CLOEXEC` or `O_PATH | O_CLOEXEC`, so no open can write, create, truncate
/// or follow a link it was not asked to, and `mmap` only for anonymous memory, so no file it
/// opens can be mapped and read. Another call fails with `EPERM`; another architecture or an x32
/// number ends the process.
///
/// # Errors
///
/// A jump that does not fit.
pub fn inspector_program() -> Result<Vec<libc::sock_filter>, String> {
    let read_only = (libc::O_RDONLY | libc::O_CLOEXEC).cast_unsigned();
    let path_only = (libc::O_PATH | libc::O_CLOEXEC).cast_unsigned();
    let mut code: Vec<(u16, u32, Target)> = vec![
        (LD_W_ABS, ARCH_AT, Target::Next),
        (JEQ_K, ARCH, Target::Skip(1, 0)),
        (RET_K, libc::SECCOMP_RET_KILL_PROCESS, Target::Next),
        (LD_W_ABS, NR, Target::Next),
        (JGE_K, X32_BIT, Target::To(Exit::Kill, 0)),
    ];
    for call in INSPECTOR_CALLS {
        code.push((JEQ_K, nr(*call), Target::To(Exit::Allow, 0)));
    }
    code.push((JEQ_K, nr(libc::SYS_mmap), Target::Skip(0, 2)));
    code.push((LD_W_ABS, ARG3_LOW, Target::Next));
    code.push((
        JSET_K,
        libc::MAP_ANONYMOUS.cast_unsigned(),
        Target::To(Exit::Allow, 1),
    ));
    code.push((JEQ_K, nr(libc::SYS_openat), Target::Skip(0, 3)));
    code.push((LD_W_ABS, ARG2_LOW, Target::Next));
    code.push((JEQ_K, read_only, Target::To(Exit::Allow, 0)));
    code.push((JEQ_K, path_only, Target::To(Exit::Allow, 1)));
    let deny_at = code.len();
    let exits = [Exit::Deny, Exit::Allow, Exit::Kill];
    let at = |exit: Exit| deny_at + exits.iter().position(|e| *e == exit).unwrap_or(0);
    let mut program = Vec::with_capacity(code.len() + exits.len());
    for (index, (opcode, k, target)) in code.iter().enumerate() {
        let relative = |to: usize| {
            u8::try_from(to - index - 1).map_err(|_| "the filter is too long to jump".to_owned())
        };
        let (jt, jf) = match *target {
            Target::Next => (0, 0),
            Target::Skip(jt, jf) => (jt, jf),
            Target::To(exit, 0) => (relative(at(exit))?, 0),
            Target::To(exit, _) => (relative(at(exit))?, relative(deny_at)?),
        };
        program.push(op(*opcode, jt, jf, *k));
    }
    let deny = libc::SECCOMP_RET_ERRNO | (libc::EPERM as u32 & libc::SECCOMP_RET_DATA);
    program.push(op(RET_K, 0, 0, deny));
    program.push(op(RET_K, 0, 0, libc::SECCOMP_RET_ALLOW));
    program.push(op(RET_K, 0, 0, libc::SECCOMP_RET_KILL_PROCESS));
    Ok(program)
}

/// Sets [`inspector_program`] on the calling thread, for it and everything it starts after, and
/// `no_new_privs` with it.
///
/// # Errors
///
/// The system's error text, or an architecture the filter is not written for.
pub fn allow_inspector_only() -> Result<(), String> {
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    return Err("no allowlist is written for this architecture".to_owned());
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        install(&inspector_program()?)
    }
}

/// Sets the allowlist on the calling thread, for it and everything it starts after: [`BASE`],
/// `extra`, and, if `unix_sockets`, `socket` for `AF_UNIX` only. Everything else fails with
/// `EPERM`; `clone` is allowed for threads only (and for a process in no new namespace where
/// `extra` has `execve`) and `clone3` answers `ENOSYS`; another architecture or an x32 number
/// ends the process.
///
/// # Errors
///
/// The system's error text, or an architecture the filter is not written for.
pub fn allow_only(extra: &[libc::c_long], unix_sockets: bool) -> Result<(), String> {
    allow_only_with(extra, unix_sockets, false)
}

/// [`allow_only`] with the choice of [`allowlist_program_with`].
///
/// # Errors
///
/// The system's error text, or an architecture the filter is not written for.
pub fn allow_only_with(
    extra: &[libc::c_long],
    unix_sockets: bool,
    internet_sockets: bool,
) -> Result<(), String> {
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    return Err("no allowlist is written for this architecture".to_owned());
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let filter = allowlist_program_with(extra, unix_sockets, internet_sockets)?;
        install(&filter)
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn install(filter: &[libc::sock_filter]) -> Result<(), String> {
    let prog = libc::sock_fprog {
        len: u16::try_from(filter.len()).map_err(|_| "the filter is too long".to_owned())?,
        filter: filter.as_ptr().cast_mut(),
    };
    rustix::thread::set_no_new_privs(true)
        .map_err(|error| format!("cannot set no_new_privs: {error}"))?;
    // SAFETY: `prog` points at `filter`, which outlives the call; the kernel copies the program.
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs a classic BPF program over a `seccomp_data` the way the kernel does.
    fn run(program: &[libc::sock_filter], nr: u32, arch: u32, arg0: u64) -> u32 {
        run_args(program, nr, arch, [arg0, 0, 0])
    }

    /// As [`run`], with the first three arguments.
    fn run_args(program: &[libc::sock_filter], nr: u32, arch: u32, args: [u64; 3]) -> u32 {
        run_args4(program, nr, arch, [args[0], args[1], args[2], 0])
    }

    /// As [`run`], with the first four arguments.
    fn run_args4(program: &[libc::sock_filter], nr: u32, arch: u32, args: [u64; 4]) -> u32 {
        let load = |offset: u32| -> u32 {
            match offset {
                0 => nr,
                4 => arch,
                16 | 24 | 32 | 40 => (args[(offset as usize - 16) / 8] & 0xffff_ffff) as u32,
                20 | 28 | 36 | 44 => (args[(offset as usize - 20) / 8] >> 32) as u32,
                _ => 0,
            }
        };
        let (mut acc, mut pc) = (0_u32, 0_usize);
        loop {
            let i = program[pc];
            pc += 1;
            match i.code {
                LD_W_ABS => acc = load(i.k),
                JEQ_K => pc += usize::from(if acc == i.k { i.jt } else { i.jf }),
                JGE_K => pc += usize::from(if acc >= i.k { i.jt } else { i.jf }),
                0x45 => pc += usize::from(if acc & i.k != 0 { i.jt } else { i.jf }),
                RET_K => return i.k,
                other => panic!("opcode {other:#x} is not one the filter may use"),
            }
        }
    }

    const EPERM_RET: u32 = libc::SECCOMP_RET_ERRNO | (libc::EPERM as u32);

    /// The flags the inspector's `openat` is run with, in the filter's own terms.
    const READ_ONLY: u64 = (libc::O_RDONLY | libc::O_CLOEXEC) as u64;

    #[test]
    fn the_inspector_filter_opens_only_read_only_and_path_only() {
        let program = inspector_program().expect("builds");
        let open = |flags: u64| {
            run_args(
                &program,
                nr(libc::SYS_openat),
                ARCH,
                [u64::from(libc::AT_FDCWD.cast_unsigned()), 0, flags],
            )
        };
        assert_eq!(open(READ_ONLY), libc::SECCOMP_RET_ALLOW);
        assert_eq!(
            open((libc::O_PATH | libc::O_CLOEXEC) as u64),
            libc::SECCOMP_RET_ALLOW
        );
        for flags in [
            libc::O_WRONLY,
            libc::O_RDWR,
            libc::O_RDONLY | libc::O_CREAT,
            libc::O_RDONLY | libc::O_TRUNC,
            libc::O_RDONLY | libc::O_TMPFILE,
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_CREAT,
            libc::O_WRONLY | libc::O_CLOEXEC,
            libc::O_RDWR | libc::O_CLOEXEC,
            libc::O_CLOEXEC | libc::O_APPEND,
            libc::O_PATH | libc::O_CLOEXEC | libc::O_CREAT,
            // Without the close-on-exec flag, and with a flag the inspector never sets.
            libc::O_RDONLY,
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK,
        ] {
            assert_eq!(
                open(u64::from(flags.cast_unsigned())),
                EPERM_RET,
                "flags {flags:#x}"
            );
        }
        // The flags are an `int`: what is above the low word is not read as a flag, and the file
        // is still opened read-only, so a stray high half neither opens nor refuses anything else.
        assert_eq!(open(READ_ONLY | (1 << 32)), libc::SECCOMP_RET_ALLOW);
    }

    #[test]
    fn the_inspector_filter_maps_anonymous_memory_only() {
        let program = inspector_program().expect("builds");
        let map = |flags: i32| {
            let mut args = [0_u64; 4];
            args[3] = u64::from(flags.cast_unsigned());
            run_args4(&program, nr(libc::SYS_mmap), ARCH, args)
        };
        assert_eq!(
            map(libc::MAP_PRIVATE | libc::MAP_ANONYMOUS),
            libc::SECCOMP_RET_ALLOW
        );
        assert_eq!(
            map(libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE),
            libc::SECCOMP_RET_ALLOW
        );
        assert_eq!(map(libc::MAP_PRIVATE), EPERM_RET, "a file mapping");
        assert_eq!(map(libc::MAP_SHARED), EPERM_RET, "a shared file mapping");
    }

    #[test]
    fn the_inspector_filter_refuses_every_call_that_writes_starts_or_signals() {
        let program = inspector_program().expect("builds");
        for call in [
            libc::SYS_execve,
            libc::SYS_execveat,
            libc::SYS_socket,
            libc::SYS_connect,
            libc::SYS_write,
            libc::SYS_writev,
            libc::SYS_pwrite64,
            libc::SYS_read,
            libc::SYS_unlinkat,
            libc::SYS_mkdirat,
            libc::SYS_renameat2,
            libc::SYS_ftruncate,
            libc::SYS_fchmod,
            libc::SYS_openat2,
            libc::SYS_kill,
            libc::SYS_tgkill,
            libc::SYS_tkill,
            libc::SYS_pidfd_send_signal,
            libc::SYS_pidfd_open,
            libc::SYS_clone,
            libc::SYS_clone3,
            libc::SYS_fork,
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_mount,
            libc::SYS_prctl,
            libc::SYS_setuid,
            libc::SYS_capset,
        ] {
            assert_eq!(run(&program, nr(call), ARCH, 0), EPERM_RET, "call {call}");
        }
        #[cfg(target_arch = "x86_64")]
        for call in [libc::SYS_open, libc::SYS_creat] {
            assert_eq!(run(&program, nr(call), ARCH, 0), EPERM_RET, "call {call}");
        }
        for call in [libc::SYS_recvmsg, libc::SYS_sendmsg, libc::SYS_close] {
            assert_eq!(
                run(&program, nr(call), ARCH, 0),
                libc::SECCOMP_RET_ALLOW,
                "call {call}"
            );
        }
        assert_eq!(
            run(&program, X32_BIT | nr(libc::SYS_close), ARCH, 0),
            libc::SECCOMP_RET_KILL_PROCESS,
            "an x32 number"
        );
        assert_eq!(
            run(&program, nr(libc::SYS_close), 0x4000_0003, 0),
            libc::SECCOMP_RET_KILL_PROCESS,
            "another architecture"
        );
    }

    #[test]
    fn the_allowlist_allows_listed_calls_and_refuses_the_rest() {
        let program = allowlist_program(&[libc::SYS_getpid], false).expect("builds");
        assert_eq!(
            run(&program, nr(libc::SYS_getpid), ARCH, 0),
            libc::SECCOMP_RET_ALLOW
        );
        assert_eq!(
            run(&program, nr(libc::SYS_read), ARCH, 0),
            libc::SECCOMP_RET_ALLOW,
            "a base call"
        );
        for refused in [
            libc::SYS_ptrace,
            libc::SYS_execve,
            libc::SYS_mount,
            libc::SYS_bpf,
            libc::SYS_process_vm_readv,
            libc::SYS_pidfd_getfd,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_io_uring_setup,
            libc::SYS_perf_event_open,
            libc::SYS_keyctl,
        ] {
            assert_eq!(
                run(&program, nr(refused), ARCH, 0),
                EPERM_RET,
                "call {refused}"
            );
        }
        assert_eq!(
            run(&program, nr(libc::SYS_getpid) | 0x0100_0000, ARCH, 0),
            EPERM_RET,
            "no wrap-around match"
        );
    }

    #[test]
    fn another_architecture_and_every_x32_number_kill_the_process() {
        let program = allowlist_program(&[], false).expect("builds");
        for arch in [
            0x4000_0003_u32,
            0xC000_00B7 ^ ARCH ^ 0xC000_003E,
            0,
            0x4000_0028,
        ] {
            if arch == ARCH {
                continue;
            }
            assert_eq!(
                run(&program, nr(libc::SYS_read), arch, 0),
                libc::SECCOMP_RET_KILL_PROCESS,
                "arch {arch:#x}"
            );
        }
        for number in [
            X32_BIT | nr(libc::SYS_read),
            X32_BIT | nr(libc::SYS_ptrace),
            X32_BIT,
            u32::MAX,
        ] {
            assert_eq!(
                run(&program, number, ARCH, 0),
                libc::SECCOMP_RET_KILL_PROCESS,
                "number {number:#x}"
            );
        }
    }

    #[test]
    fn clone_is_for_threads_only_and_clone3_falls_back() {
        let program = allowlist_program(&[], false).expect("builds");
        let thread = (libc::CLONE_THREAD | libc::CLONE_VM | libc::CLONE_SIGHAND) as u64;
        assert_eq!(
            run(&program, nr(libc::SYS_clone), ARCH, thread),
            libc::SECCOMP_RET_ALLOW
        );
        assert_eq!(
            run(&program, nr(libc::SYS_clone), ARCH, libc::SIGCHLD as u64),
            EPERM_RET,
            "a fork"
        );
        assert_eq!(
            run(&program, nr(libc::SYS_clone), ARCH, libc::CLONE_VM as u64),
            EPERM_RET,
            "a vfork-like clone"
        );
        assert_eq!(
            run(&program, nr(libc::SYS_clone3), ARCH, 0),
            libc::SECCOMP_RET_ERRNO | (libc::ENOSYS as u32)
        );
        assert_eq!(run(&program, nr(libc::SYS_fork), ARCH, 0), EPERM_RET);
        assert_eq!(run(&program, nr(libc::SYS_vfork), ARCH, 0), EPERM_RET);
    }

    #[test]
    fn only_a_profile_with_execve_may_clone_a_process_and_never_into_a_namespace() {
        let spawn = (libc::CLONE_VM | libc::CLONE_VFORK | libc::SIGCHLD) as u64;
        let thread = (libc::CLONE_THREAD | libc::CLONE_VM | libc::CLONE_SIGHAND) as u64;
        let without = allowlist_program(&[], true).expect("builds");
        assert_eq!(run(&without, nr(libc::SYS_clone), ARCH, spawn), EPERM_RET);
        assert_eq!(run(&without, nr(libc::SYS_execve), ARCH, 0), EPERM_RET);
        let with = allowlist_program(&[libc::SYS_execve], false).expect("builds");
        assert_eq!(
            run(&with, nr(libc::SYS_clone), ARCH, spawn),
            libc::SECCOMP_RET_ALLOW
        );
        assert_eq!(
            run(&with, nr(libc::SYS_clone), ARCH, libc::SIGCHLD as u64),
            libc::SECCOMP_RET_ALLOW,
            "a fork"
        );
        assert_eq!(
            run(&with, nr(libc::SYS_clone), ARCH, thread),
            libc::SECCOMP_RET_ALLOW
        );
        for namespace in [
            libc::CLONE_NEWUSER,
            libc::CLONE_NEWNS,
            libc::CLONE_NEWPID,
            libc::CLONE_NEWNET,
            libc::CLONE_NEWIPC,
            libc::CLONE_NEWUTS,
            libc::CLONE_NEWCGROUP,
        ] {
            assert_eq!(
                run(
                    &with,
                    nr(libc::SYS_clone),
                    ARCH,
                    spawn | u64::try_from(namespace).expect("a positive flag")
                ),
                EPERM_RET,
                "{namespace:#x}"
            );
        }
        assert_eq!(
            run(&with, nr(libc::SYS_execve), ARCH, 0),
            libc::SECCOMP_RET_ALLOW
        );
        assert_eq!(
            run(&with, nr(libc::SYS_clone3), ARCH, 0),
            libc::SECCOMP_RET_ERRNO | (libc::ENOSYS as u32)
        );
        assert_eq!(run(&with, nr(libc::SYS_fork), ARCH, 0), EPERM_RET);
        assert_eq!(run(&with, nr(libc::SYS_vfork), ARCH, 0), EPERM_RET);
        assert_eq!(
            run(&with, nr(libc::SYS_getpid), ARCH, 0),
            libc::SECCOMP_RET_ALLOW
        );
        assert_eq!(run(&with, nr(libc::SYS_ptrace), ARCH, 0), EPERM_RET);
    }

    #[test]
    fn sockets_are_unix_only_and_only_where_the_profile_says() {
        let with = allowlist_program(&[], true).expect("builds");
        assert_eq!(
            run(&with, nr(libc::SYS_socket), ARCH, libc::AF_UNIX as u64),
            libc::SECCOMP_RET_ALLOW
        );
        assert_eq!(
            run(&with, nr(libc::SYS_socket), ARCH, libc::AF_INET as u64),
            EPERM_RET
        );
        assert_eq!(
            run(
                &with,
                nr(libc::SYS_socket),
                ARCH,
                (1_u64 << 32) | libc::AF_INET as u64
            ),
            EPERM_RET,
            "high bits do not hide the family"
        );
        let without = allowlist_program(&[], false).expect("builds");
        assert_eq!(
            run(&without, nr(libc::SYS_socket), ARCH, libc::AF_UNIX as u64),
            EPERM_RET
        );
    }

    #[test]
    fn internet_sockets_are_only_for_the_profile_that_says_so_and_never_other_families() {
        let net = allowlist_program_with(&[], false, true).expect("builds");
        for family in [libc::AF_INET, libc::AF_INET6] {
            assert_eq!(
                run(
                    &net,
                    nr(libc::SYS_socket),
                    ARCH,
                    u64::from(family.cast_unsigned())
                ),
                libc::SECCOMP_RET_ALLOW,
                "{family}"
            );
        }
        for family in [
            libc::AF_UNIX,
            libc::AF_NETLINK,
            libc::AF_PACKET,
            libc::AF_VSOCK,
        ] {
            assert_eq!(
                run(
                    &net,
                    nr(libc::SYS_socket),
                    ARCH,
                    u64::from(family.cast_unsigned())
                ),
                EPERM_RET,
                "{family}"
            );
        }
        let plain = allowlist_program(&[], false).expect("builds");
        assert_eq!(
            run(&plain, nr(libc::SYS_socket), ARCH, libc::AF_INET as u64),
            EPERM_RET
        );
        let both = allowlist_program_with(&[], true, true).expect("builds");
        for family in [libc::AF_UNIX, libc::AF_INET, libc::AF_INET6] {
            assert_eq!(
                run(
                    &both,
                    nr(libc::SYS_socket),
                    ARCH,
                    u64::from(family.cast_unsigned())
                ),
                libc::SECCOMP_RET_ALLOW
            );
        }
        assert_eq!(
            run(&both, nr(libc::SYS_socket), ARCH, libc::AF_NETLINK as u64),
            EPERM_RET
        );
    }

    /// The largest number of extra calls that still builds, with sockets: each jump is one byte
    /// wide, so the farthest call's jump to the allow exit decides it.
    fn most_extra_calls() -> usize {
        let extra = |n: usize| -> Vec<libc::c_long> {
            (0..n)
                .map(|k| 1000 + libc::c_long::try_from(k).expect("small"))
                .collect()
        };
        (0..400)
            .take_while(|n| allowlist_program(&extra(*n), true).is_ok())
            .last()
            .expect("the empty list builds")
    }

    #[test]
    fn the_jump_limit_is_exact_and_leaves_room_for_the_base_to_grow() {
        let extra = |n: usize| -> Vec<libc::c_long> {
            (0..n)
                .map(|k| 1000 + libc::c_long::try_from(k).expect("small"))
                .collect()
        };
        let most = most_extra_calls();
        assert!(
            allowlist_program(&extra(most), true).is_ok(),
            "exactly the limit"
        );
        assert!(
            allowlist_program(&extra(most + 1), true).is_err(),
            "one above it"
        );
        // The program with the most extra calls still allows its farthest call and refuses what
        // it does not list: a jump that wrapped would send it elsewhere.
        let program = allowlist_program(&extra(most), true).expect("builds");
        assert_eq!(
            run(
                &program,
                nr(1000 + libc::c_long::try_from(most - 1).expect("small")),
                ARCH,
                0
            ),
            libc::SECCOMP_RET_ALLOW
        );
        assert_eq!(run(&program, nr(libc::SYS_ptrace), ARCH, 0), EPERM_RET);
        // The profiles ask for a handful of calls: the base may grow by 100 before the build
        // breaks, so a later growth is seen here before a daemon fails to start at run time.
        assert!(
            most >= 100,
            "only {most} extra calls fit beside the base list"
        );
    }

    #[test]
    fn refused_calls_answer_enosys_and_the_rest_pass() {
        let calls = [
            libc::SYS_landlock_create_ruleset,
            libc::SYS_getpid,
            libc::SYS_mount,
        ];
        let program = refusal_program(&calls).expect("builds");
        let nosys = libc::SECCOMP_RET_ERRNO | (libc::ENOSYS as u32);
        for call in calls {
            assert_eq!(run(&program, nr(call), ARCH, 0), nosys, "call {call}");
        }
        assert_eq!(
            run(&program, nr(libc::SYS_read), ARCH, 0),
            libc::SECCOMP_RET_ALLOW
        );
        assert_eq!(
            run(&program, nr(libc::SYS_read), ARCH ^ 1, 0),
            libc::SECCOMP_RET_KILL_PROCESS,
            "another architecture ends the process"
        );
        let many: Vec<libc::c_long> = (0..300).collect();
        assert!(
            refusal_program(&many).is_err(),
            "a jump past a byte is an error"
        );
    }

    #[test]
    fn refuse_calls_takes_a_call_away_from_the_thread_that_sets_it_and_only_from_it() {
        let code = std::thread::spawn(|| {
            // SAFETY: the call takes integers only; with a null attribute it reads the version.
            let before = unsafe {
                libc::syscall(
                    libc::SYS_landlock_create_ruleset,
                    std::ptr::null::<u8>(),
                    0_usize,
                    1_u32,
                )
            };
            refuse_calls(&[libc::SYS_landlock_create_ruleset]).expect("set");
            // SAFETY: as above.
            let after = unsafe {
                libc::syscall(
                    libc::SYS_landlock_create_ruleset,
                    std::ptr::null::<u8>(),
                    0_usize,
                    1_u32,
                )
            };
            assert_eq!(after, -1);
            (before, std::io::Error::last_os_error().raw_os_error())
        })
        .join()
        .expect("thread");
        assert_eq!(
            code.1,
            Some(libc::ENOSYS),
            "the refused call answers ENOSYS"
        );
        // Not here, and not for a kernel that has no Landlock: this test only checks the thread.
        let _ = code.0;
    }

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

    /// `mount` of a path that does not exist: the kernel answers `ENOENT` when the call gets
    /// through the filter and `EPERM` when the filter stops it.
    fn mount_nowhere() -> i32 {
        let none = c"none";
        let target = c"/crypthix-no-such-folder";
        // SAFETY: valid C strings; the target does not exist, so nothing is mounted.
        let rc = unsafe {
            libc::mount(
                none.as_ptr(),
                target.as_ptr(),
                none.as_ptr(),
                0,
                std::ptr::null(),
            )
        };
        assert_eq!(rc, -1);
        std::io::Error::last_os_error()
            .raw_os_error()
            .expect("an errno")
    }

    #[test]
    fn a_call_a_profile_adds_gets_through_and_the_same_call_without_it_does_not() {
        let with = std::thread::spawn(|| {
            assert_eq!(
                mount_nowhere(),
                libc::ENOENT,
                "the kernel's own answer before"
            );
            allow_only(&[libc::SYS_mount], false).expect("set");
            mount_nowhere()
        })
        .join()
        .expect("thread");
        assert_eq!(with, libc::ENOENT, "the added call reached the kernel");
        let without = std::thread::spawn(|| {
            allow_only(&[], false).expect("set");
            mount_nowhere()
        })
        .join()
        .expect("thread");
        assert_eq!(without, libc::EPERM, "the filter stopped it");
    }
}
