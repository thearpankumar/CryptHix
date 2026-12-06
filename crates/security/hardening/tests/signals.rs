//! What a process that may start programs (the decider, which runs `pkcheck`) can signal: its
//! own threads and nobody else, through no call at all. Run as an ordinary user, no mount, no root.
#![cfg(target_os = "linux")]
#![expect(unsafe_code, reason = "the calls under test have no safe wrapper")]

use crypthix_hardening::sandbox::{Extra, Profile, apply};

fn errno(rc: libc::c_long) -> Option<i32> {
    (rc == -1).then(|| std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
}

#[test]
fn a_process_that_starts_programs_can_signal_no_other_process_by_any_call() {
    let mut other = std::process::Command::new("/bin/sleep")
        .arg("30")
        .spawn()
        .expect("a process to protect");
    let pid = libc::c_long::from(other.id());
    std::thread::spawn(move || {
        apply(&Profile {
            name: "test",
            disk: None,
            extra: &[Extra::StartProgram],
            unix_sockets: false,
            internet_sockets: false,
            require_landlock: false,
        })
        .expect("applies");
        let null = std::ptr::null::<libc::siginfo_t>();
        // SAFETY: plain integer arguments; signal 0 sends nothing, and a signal that is sent
        // goes to a process this test made to be killed.
        unsafe {
            let refused = |rc| assert_eq!(errno(rc), Some(libc::EPERM));
            refused(libc::syscall(libc::SYS_kill, pid, 0));
            refused(libc::syscall(libc::SYS_tgkill, pid, pid, 0));
            refused(libc::syscall(libc::SYS_tkill, pid, 0));
            refused(libc::syscall(libc::SYS_rt_sigqueueinfo, pid, 0, null));
            refused(libc::syscall(
                libc::SYS_rt_tgsigqueueinfo,
                pid,
                pid,
                0,
                null,
            ));
            // A pidfd of any process can be had (the identity checks need it), and with it no
            // signal can be sent: that call is not in the list.
            let pidfd = libc::syscall(libc::SYS_pidfd_open, pid, 0);
            assert!(pidfd >= 0, "pidfd_open is what the identity checks use");
            refused(libc::syscall(
                libc::SYS_pidfd_send_signal,
                pidfd,
                libc::SIGKILL,
                null,
                0,
            ));
            libc::close(i32::try_from(pidfd).expect("a descriptor"));
            // Its own threads and its own timer are allowed.
            let own = libc::syscall(libc::SYS_getpid);
            let thread = libc::syscall(libc::SYS_gettid);
            assert_eq!(libc::syscall(libc::SYS_tgkill, own, thread, 0), 0);
            let off = libc::itimerval {
                it_interval: libc::timeval {
                    tv_sec: 0,
                    tv_usec: 0,
                },
                it_value: libc::timeval {
                    tv_sec: 0,
                    tv_usec: 0,
                },
            };
            assert_eq!(
                libc::syscall(libc::SYS_setitimer, libc::ITIMER_REAL, &raw const off, 0),
                0
            );
        }
    })
    .join()
    .expect("the sandboxed thread");
    assert!(other.try_wait().expect("polls").is_none(), "still alive");
    other.kill().expect("cleans up");
    other.wait().expect("reaps");
}
