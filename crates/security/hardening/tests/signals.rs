//! What a process that may start programs (the decider, which runs `pkcheck`) can signal: its
//! own child through a pidfd, and no other process. Run as an ordinary user, no mount, no root.
#![cfg(target_os = "linux")]
#![expect(unsafe_code, reason = "the calls under test have no safe wrapper")]

use crypthix_hardening::sandbox::{Extra, Profile, apply};

fn errno(rc: libc::c_long) -> Option<i32> {
    (rc == -1).then(|| std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
}

#[test]
fn a_process_that_starts_programs_signals_its_own_child_by_pidfd_and_no_other_process() {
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
        // SAFETY: plain integer arguments; signal 0 sends nothing.
        unsafe {
            assert_eq!(
                errno(libc::syscall(libc::SYS_kill, pid, 0)),
                Some(libc::EPERM),
                "kill is not in the list"
            );
            assert_eq!(
                errno(libc::syscall(libc::SYS_tgkill, pid, pid, 0)),
                Some(libc::EPERM),
                "tgkill of another process"
            );
            let own = libc::syscall(libc::SYS_getpid);
            let thread = libc::syscall(libc::SYS_gettid);
            assert_eq!(libc::syscall(libc::SYS_tgkill, own, thread, 0), 0);
            let pidfd = libc::syscall(libc::SYS_pidfd_open, pid, 0);
            assert!(pidfd >= 0, "pidfd_open is allowed");
            let sent = libc::syscall(
                libc::SYS_pidfd_send_signal,
                pidfd,
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            );
            assert_eq!(sent, 0, "a signal through the pidfd of the child");
            libc::close(i32::try_from(pidfd).expect("a descriptor"));
        }
    })
    .join()
    .expect("the sandboxed thread");
    let status = other.wait().expect("waits");
    assert!(!status.success(), "it was killed through the pidfd");
}
