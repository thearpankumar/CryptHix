//! One call that sets a process's whole sandbox: no new privileges, Landlock, then a seccomp
//! allowlist (O2, M-13, M-29, M-56).

use crate::landlock::{self, Enforcement, Rules};

/// A group of system calls a process may add to the base list. A closed list, so no profile can
/// name a call such as `ptrace`, and `execve` comes only with [`Extra::StartProgram`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Extra {
    /// `wait4` and `waitid`: a process that waits for the children it started before its
    /// sandbox.
    WaitForChildren,
    /// `fgetxattr`: the extended attributes (the IMA signature) of a descriptor it holds.
    DescriptorAttributes,
    /// `mount`, `umount2` and `openat2`: the root helper, which mounts a user's vault and
    /// opens its mount point through no link.
    Mounting,
    /// `openat2`: a process that opens a file through no link (`RESOLVE_NO_SYMLINKS`), the
    /// decider reading a vault's policy file.
    OpenWithoutLinks,
    /// `bpf`: the root helper, which keeps the BPF-LSM guard's maps and reads its heartbeat
    /// after the sandbox is on (O4). The guard is loaded before the filter; this is only for
    /// the map calls that follow.
    Bpf,
    /// `execve`, `wait4`, `waitid` and `setitimer`, and `clone` of a process in no new
    /// namespace: the decider, which runs `pkcheck` with a timer of its own that ends it when it
    /// hangs. No call that signals another process is allowed (not `kill`, not
    /// `pidfd_send_signal`, which a `pidfd_open` of any process of the user would make a `kill`).
    /// Landlock still decides which file may be run.
    StartProgram,
    /// `sendmmsg` and `recvmmsg`: the resolver's parallel queries. With
    /// [`Profile::internet_sockets`], the one process that has the network (the webhook sender).
    Network,
}

impl Extra {
    fn calls(self) -> &'static [libc::c_long] {
        match self {
            Extra::WaitForChildren => &[libc::SYS_wait4, libc::SYS_waitid],
            Extra::DescriptorAttributes => &[libc::SYS_fgetxattr],
            Extra::Mounting => &[libc::SYS_mount, libc::SYS_umount2, libc::SYS_openat2],
            Extra::OpenWithoutLinks => &[libc::SYS_openat2],
            Extra::Bpf => &[libc::SYS_bpf],
            Extra::Network => &[libc::SYS_sendmmsg, libc::SYS_recvmmsg],
            Extra::StartProgram => &[
                libc::SYS_execve,
                libc::SYS_wait4,
                libc::SYS_waitid,
                libc::SYS_setitimer,
            ],
        }
    }
}

/// What a process needs: the disk it may reach and the system calls it may make.
#[derive(Clone, Debug)]
pub struct Profile {
    /// Names the process in error texts.
    pub name: &'static str,
    /// The disk rules, or `None` for a process that cannot have any (the helper: Landlock
    /// refuses mounting).
    pub disk: Option<Rules>,
    /// The system calls beyond [`crate::seccomp::BASE`] this process may make.
    pub extra: &'static [Extra],
    /// Whether the process may make a socket of its own (a Unix socket only).
    pub unix_sockets: bool,
    /// Whether the process may make `AF_INET` and `AF_INET6` sockets: only the webhook sender
    /// (M-164).
    pub internet_sockets: bool,
    /// Refuse to start where Landlock is not fully available (the unit or config says so).
    pub require_landlock: bool,
}

/// What a process is now bound by.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Applied {
    /// How much of the disk rules the kernel enforces.
    pub landlock: Enforcement,
    /// Whether `PR_SET_NO_NEW_PRIVS` is set.
    pub no_new_privs: bool,
    /// Whether the seccomp allowlist is set.
    pub seccomp: bool,
}

/// What `/proc` says about a thread's sandbox.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Observed {
    /// The `NoNewPrivs` line.
    pub no_new_privs: bool,
    /// The `Seccomp` line: 2 is a filter.
    pub seccomp_mode: u32,
}

/// Whether a kernel with Landlock ABI `abi` (`None`: no Landlock) meets a requirement for the
/// newest ABI this code uses.
///
/// # Errors
///
/// A sentence naming `name` and what is missing.
pub fn landlock_requirement(name: &str, abi: Option<u32>) -> Result<(), String> {
    match abi {
        Some(abi) if abi >= landlock::NEWEST_USED => Ok(()),
        Some(abi) => Err(format!(
            "{name}: Landlock is required and the kernel's ABI is {abi}, below {}",
            landlock::NEWEST_USED
        )),
        None => Err(format!("{name}: Landlock is required and not available")),
    }
}

/// Sets the sandbox on the calling thread, for it and everything it starts after: no new
/// privileges, then the Landlock rules, then the seccomp allowlist. Call it after the setup that
/// needs more (opening, binding, starting other processes) and before the first byte of
/// untrusted input. Nothing is applied if Landlock is required and not fully there.
///
/// # Errors
///
/// The system's error text, or Landlock missing where `require_landlock` says it is needed.
pub fn apply(profile: &Profile) -> Result<Applied, String> {
    if profile.require_landlock && profile.disk.is_some() {
        landlock_requirement(profile.name, landlock::abi_version())?;
    }
    let landlock = match &profile.disk {
        Some(rules) => landlock::apply(rules).map_err(|e| format!("{}: {e}", profile.name))?,
        None => Enforcement::NotUsed,
    };
    let calls: Vec<libc::c_long> = profile
        .extra
        .iter()
        .flat_map(|e| e.calls())
        .copied()
        .collect();
    crate::seccomp::allow_only_with(&calls, profile.unix_sockets, profile.internet_sockets)
        .map_err(|e| format!("{}: {e}", profile.name))?;
    Ok(Applied {
        landlock,
        no_new_privs: true,
        seccomp: true,
    })
}

/// Sets the inspector's sandbox on the calling thread, for it and everything it starts after: no
/// new privileges and its own seccomp allowlist ([`crate::seccomp::inspector_program`]), with no
/// Landlock. Landlock refuses the ptrace check from a process in a domain to any process outside
/// it, whatever its capabilities, and that check is the inspector's whole purpose.
///
/// # Errors
///
/// The system's error text.
pub fn apply_inspector() -> Result<Applied, String> {
    crate::seccomp::allow_inspector_only().map_err(|e| format!("the inspector: {e}"))?;
    Ok(Applied {
        landlock: Enforcement::NotUsed,
        no_new_privs: true,
        seccomp: true,
    })
}

/// Reads the sandbox state of the calling thread from `/proc/thread-self/status`.
///
/// # Errors
///
/// The text that could not be read or understood.
pub fn observe() -> Result<Observed, String> {
    let status = std::fs::read_to_string("/proc/thread-self/status")
        .map_err(|e| format!("cannot read the thread's status: {}", e.kind()))?;
    parse_status(&status)
}

/// Parses the `NoNewPrivs` and `Seccomp` lines of a `status` file.
///
/// # Errors
///
/// The line that is missing or not a number.
pub fn parse_status(status: &str) -> Result<Observed, String> {
    let field = |name: &str| -> Result<u32, String> {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
            .ok_or_else(|| format!("no {name} line"))?
            .trim()
            .parse::<u32>()
            .map_err(|_| format!("{name} is not a number"))
    };
    Ok(Observed {
        no_new_privs: field("NoNewPrivs")? == 1,
        seccomp_mode: field("Seccomp")?,
    })
}

#[cfg(test)]
mod tests {
    use rustix::io::Errno;
    use rustix::net::{AddressFamily, SocketType, socket};

    use super::*;

    #[test]
    fn parse_status_reads_the_two_lines_and_refuses_anything_else() {
        let ok = parse_status("Name:\tx\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t1\n")
            .expect("parses");
        assert_eq!(
            ok,
            Observed {
                no_new_privs: true,
                seccomp_mode: 2
            }
        );
        let off = parse_status("NoNewPrivs:\t0\nSeccomp:\t0\n").expect("parses");
        assert_eq!(
            off,
            Observed {
                no_new_privs: false,
                seccomp_mode: 0
            }
        );
        assert!(parse_status("Seccomp:\t2\n").is_err());
        assert!(parse_status("NoNewPrivs:\t1\n").is_err());
        assert!(parse_status("NoNewPrivs:\tx\nSeccomp:\t2\n").is_err());
        assert!(parse_status("").is_err());
    }

    fn profile(unix_sockets: bool, require_landlock: bool) -> Profile {
        Profile {
            name: "test",
            // The tests read their own status from /proc afterwards.
            disk: Some(Rules {
                read: vec!["/proc".into()],
                ..Rules::default()
            }),
            extra: &[],
            unix_sockets,
            internet_sockets: false,
            require_landlock,
        }
    }

    #[test]
    fn the_sandbox_sets_no_new_privs_and_a_filter_and_refuses_what_it_should() {
        std::thread::spawn(|| {
            let before = observe().expect("observes");
            assert_eq!(before.seccomp_mode, 0);
            let applied = apply(&profile(
                /* unix_sockets */ false, /* require_landlock */ false,
            ))
            .expect("applies");
            assert!(applied.no_new_privs && applied.seccomp);
            assert_eq!(
                observe().expect("observes"),
                Observed {
                    no_new_privs: true,
                    seccomp_mode: 2
                }
            );
            // A network socket is refused, a Unix one too without `unix_sockets`.
            let tcp = socket(AddressFamily::INET, SocketType::STREAM, None);
            assert_eq!(tcp.expect_err("refused"), Errno::PERM);
            let unix = socket(AddressFamily::UNIX, SocketType::STREAM, None);
            assert_eq!(unix.expect_err("refused"), Errno::PERM);
            // A new process is refused: `fork` and `execve` both.
            let refused = std::process::Command::new("/bin/true")
                .spawn()
                .expect_err("no exec");
            assert!(refused.raw_os_error().is_some());
            // A thread is still allowed, and the filter holds in it.
            let inner = std::thread::spawn(|| observe().expect("observes"))
                .join()
                .expect("thread");
            assert_eq!(inner.seccomp_mode, 2);
        })
        .join()
        .expect("the sandboxed thread");
    }

    #[test]
    fn a_process_that_may_use_unix_sockets_gets_unix_and_nothing_else() {
        std::thread::spawn(|| {
            apply(&profile(
                /* unix_sockets */ true, /* require_landlock */ false,
            ))
            .expect("applies");
            socket(AddressFamily::UNIX, SocketType::STREAM, None).expect("unix socket refused");
            let tcp = socket(AddressFamily::INET, SocketType::STREAM, None);
            assert_eq!(tcp.expect_err("refused"), Errno::PERM);
            let raw = socket(AddressFamily::NETLINK, SocketType::RAW, None);
            assert_eq!(raw.expect_err("refused"), Errno::PERM);
        })
        .join()
        .expect("the sandboxed thread");
    }

    #[test]
    fn a_process_with_the_network_reaches_loopback_over_tcp_and_still_no_other_family_or_program() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let address = listener.local_addr().expect("address");
        std::thread::spawn(move || {
            let mut given = profile(
                /* unix_sockets */ false, /* require_landlock */ false,
            );
            given.internet_sockets = true;
            given.disk.as_mut().expect("disk").connect_tcp = true;
            given.extra = &[Extra::Network];
            apply(&given).expect("applies");
            std::net::TcpStream::connect(address).expect("TCP to loopback is allowed");
            std::net::UdpSocket::bind("127.0.0.1:0").expect("UDP, which a resolver uses");
            let unix = socket(AddressFamily::UNIX, SocketType::STREAM, None);
            assert_eq!(unix.expect_err("refused"), Errno::PERM);
            let raw = socket(AddressFamily::NETLINK, SocketType::RAW, None);
            assert_eq!(raw.expect_err("refused"), Errno::PERM);
            let packet = socket(AddressFamily::PACKET, SocketType::RAW, None);
            assert_eq!(packet.expect_err("refused"), Errno::PERM);
            assert!(std::process::Command::new("/bin/true").spawn().is_err());
        })
        .join()
        .expect("the sandboxed thread");
    }

    #[test]
    fn a_profile_that_requires_landlock_refuses_where_it_is_missing_and_never_runs_weaker() {
        std::thread::spawn(|| {
            let abi = landlock::abi_version();
            let result = apply(&profile(
                /* unix_sockets */ false, /* require_landlock */ true,
            ));
            match abi {
                Some(abi) if abi >= landlock::NEWEST_USED => {
                    assert_eq!(result.expect("applies").landlock, Enforcement::Full);
                }
                _ => {
                    assert!(
                        result.is_err(),
                        "ran with weaker Landlock though it was required"
                    );
                    // Nothing was applied: no filter either.
                    assert_eq!(observe().expect("observes").seccomp_mode, 0);
                }
            }
        })
        .join()
        .expect("the thread");
    }

    #[test]
    fn a_profile_with_no_disk_rules_uses_no_landlock_and_still_sets_the_filter() {
        std::thread::spawn(|| {
            let mut given = profile(
                /* unix_sockets */ false, /* require_landlock */ true,
            );
            given.disk = None;
            let applied = apply(&given).expect("applies");
            assert_eq!(applied.landlock, Enforcement::NotUsed);
            assert!(applied.seccomp);
            assert!(
                std::fs::read("/etc/hostname").is_ok()
                    || !std::path::Path::new("/etc/hostname").exists()
            );
        })
        .join()
        .expect("thread");
    }

    /// Every group of extra calls, listed by a match that stops compiling when one is added.
    fn every_extra() -> Vec<Extra> {
        let all = [
            Extra::WaitForChildren,
            Extra::DescriptorAttributes,
            Extra::Mounting,
            Extra::OpenWithoutLinks,
            Extra::Bpf,
            Extra::StartProgram,
            Extra::Network,
        ];
        for each in all {
            match each {
                Extra::WaitForChildren
                | Extra::DescriptorAttributes
                | Extra::Mounting
                | Extra::OpenWithoutLinks
                | Extra::Bpf
                | Extra::StartProgram
                | Extra::Network => {}
            }
        }
        all.to_vec()
    }

    /// The largest profile there can be (every extra group and Unix sockets) builds with room
    /// to spare, so no profile of a daemon process can fail to start for the filter's size.
    #[test]
    fn the_largest_real_profile_builds_and_keeps_its_farthest_call() {
        let calls: Vec<libc::c_long> = every_extra()
            .iter()
            .flat_map(|e| e.calls())
            .copied()
            .collect();
        let program = crate::seccomp::allowlist_program_with(&calls, true, true).expect("builds");
        // BASE, the extras, the architecture and x32 checks, the clone and socket checks, and
        // four exits: under 255 instructions would not be the limit (the jump is relative to
        // each call's own place), so the farthest call is what is checked.
        assert!(program.len() > crate::seccomp::BASE.len() + calls.len());
        let farthest = program
            .iter()
            .enumerate()
            .filter(|(_, instruction)| instruction.code == 0x15 && instruction.jt != 0)
            .map(|(index, instruction)| index + usize::from(instruction.jt) + 1)
            .max()
            .expect("jumps");
        assert!(farthest < program.len(), "a jump leaves the program");
    }

    #[test]
    fn the_requirement_passes_only_for_the_newest_abi_this_code_uses_or_later() {
        assert!(landlock_requirement("the key holder", Some(6)).is_ok());
        assert!(landlock_requirement("the key holder", Some(10)).is_ok());
        let partial = landlock_requirement("the key holder", Some(5)).expect_err("partial");
        assert!(
            partial.contains("key holder") && partial.contains("ABI is 5"),
            "{partial}"
        );
        assert!(landlock_requirement("the key holder", Some(1)).is_err());
        let none = landlock_requirement("the decider", None).expect_err("missing");
        assert!(
            none.contains("decider") && none.contains("not available"),
            "{none}"
        );
    }
}
