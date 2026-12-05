//! What each daemon process may reach: its disk paths and system calls (O2, M-13, M-29, M-56).
//!
//! Every process calls [`crypthix_hardening::sandbox::apply`] with its own profile after the
//! setup that needs more (the key holder's secret memory, the front's socket and children) and
//! before it reads a byte of
//! untrusted input or starts a thread, since Landlock and seccomp hold for the calling thread and
//! what it starts afterwards. No profile lets a process start another: `execve`, `fork` and
//! `vfork` are refused by the allowlist, so a compromised process cannot run a program.

use std::path::{Path, PathBuf};

use crypthix_api::request::Field;
use crypthix_hardening::landlock::{Enforcement, Rules};
use crypthix_hardening::sandbox::{self, Applied, Extra, Profile};

/// The setting the unit or the command line gives: refuse to start where Landlock is not fully
/// there, instead of running in Degraded mode with a note (decided 2026-12-05).
pub const REQUIRE_LANDLOCK_ARGUMENT: &str = "--require-landlock";

/// What the unit or the command line requires: a process refuses to start where it is not met.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Require {
    /// Landlock at the newest ABI in use (`--require-landlock`).
    pub landlock: bool,
    /// A root-owned executable that nobody else can write, with fs-verity
    /// (`--require-binary-integrity`).
    pub binary: bool,
}

/// The processes of the daemon.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    /// Parses callers' bytes; holds no key.
    Front,
    /// Holds every key and the store.
    KeyHolder,
    /// Parses the kernel's file-system protocol; holds no key.
    MountProcess,
    /// Reads callers' identities from `/proc` for the mount's policy.
    Decider,
}

/// The calls the decider adds: the extended attributes of the executable it holds open (the IMA
/// signature, O5).
const DECIDER_CALLS: &[Extra] = &[Extra::DescriptorAttributes];

/// The calls the front adds: it waits for the processes it started.
const FRONT_CALLS: &[Extra] = &[Extra::WaitForChildren];

impl Role {
    /// The name a process is called in sentences.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Role::Front => "the front",
            Role::KeyHolder => "the key holder",
            Role::MountProcess => "the mount process",
            Role::Decider => "the decider",
        }
    }
}

/// What a child process does once its other setup is done and before it reads a byte: checks its
/// own executable (O5), then sets its sandbox (O2). Returns the fields of its start reply.
///
/// # Errors
///
/// What is required and not met, or the system's error text.
pub fn settle(
    role: Role,
    store_root: &Path,
    require: Require,
) -> Result<Vec<(String, Field)>, String> {
    let finding = crate::binary::own(role.name(), require.binary)?;
    let applied = sandbox::apply(&profile(role, store_root, None, require))?;
    let mut fields = ready_fields(role.name(), &applied);
    fields.extend(crate::binary::ready_fields(&finding));
    Ok(fields)
}

/// The profile of `role`. `store_root` is the daemon's store; `socket` is the API socket (the
/// front only); `require` says whether Landlock may be missing.
#[must_use]
pub fn profile(role: Role, store_root: &Path, socket: Option<&Path>, require: Require) -> Profile {
    let mut disk = Rules::default();
    let (name, extra, unix_sockets): (&'static str, &'static [Extra], bool) = match role {
        Role::Front => {
            // It has bound its socket and started its children. It finds a caller's folder with
            // `lstat`, which Landlock does not govern, so it is given no right to read the store:
            // the front is the process that parses callers' bytes, and the key files, device
            // files and policy below the store are not its to read (M-75). It reads the LSM list
            // for `status` and removes the socket when the daemon stops.
            disk.read.push(PathBuf::from("/sys/kernel/security/lsm"));
            // The pidfd of a caller is read back through `/proc/self/fdinfo`.
            disk.read.extend(std::fs::canonicalize("/proc/self").ok());
            if let Some(folder) = socket.and_then(Path::parent) {
                disk.read_write.push(folder.to_owned());
            }
            ("the front", FRONT_CALLS, false)
        }
        Role::KeyHolder => {
            // The store and nothing else: the credential, the source and the target arrive as
            // descriptors. It makes a Unix socket to ask the root helper for a mount.
            disk.read_write.push(store_root.to_owned());
            disk.read.extend(std::fs::canonicalize("/proc/self").ok());
            ("the key holder", &[], true)
        }
        // The kernel's device arrives open and every answer comes over a channel: no disk.
        Role::MountProcess => ("the mount process", &[], false),
        Role::Decider => {
            // The executable of any caller can be anywhere, and it is opened through
            // `/proc/<pid>/exe`, which Landlock judges by the file it names: so the whole
            // tree is readable and nothing is writable or executable.
            disk.read.push(PathBuf::from("/"));
            ("the decider", DECIDER_CALLS, false)
        }
    };
    Profile {
        name,
        disk: Some(disk),
        extra,
        unix_sockets,
        require_landlock: require.landlock,
    }
}

/// A sentence for `status`.
#[must_use]
pub fn describe(applied: &Applied) -> String {
    format!(
        "{}, {}, {}",
        if applied.no_new_privs {
            "no_new_privs"
        } else {
            "NO no_new_privs"
        },
        applied.landlock.describe(),
        if applied.seccomp {
            "seccomp allowlist"
        } else {
            "NO seccomp"
        },
    )
}

/// The two fields a process puts in its start reply: what its sandbox is, and what it lacks (an
/// empty text for nothing).
#[must_use]
pub fn ready_fields(process: &str, applied: &Applied) -> Vec<(String, Field)> {
    vec![
        ("sandbox".to_owned(), Field::Str(describe(applied))),
        (
            "sandbox_gap".to_owned(),
            Field::Str(gap(process, applied).unwrap_or_default()),
        ),
    ]
}

/// What is missing from the sandbox, for the hardening mode (M-13): nothing when Landlock is
/// fully enforced.
#[must_use]
pub fn gap(process: &str, applied: &Applied) -> Option<String> {
    match applied.landlock {
        Enforcement::Full | Enforcement::NotUsed => None,
        Enforcement::Partial(abi) => Some(format!(
            "{process} runs with partial Landlock (kernel ABI {abi} of {})",
            crypthix_hardening::landlock::NEWEST_USED
        )),
        Enforcement::Unavailable => Some(format!("Landlock is unavailable for {process}")),
        _ => Some(format!("Landlock state of {process} is not known")),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write;

    use super::*;

    struct Scratch {
        root: PathBuf,
        socket_dir: PathBuf,
        outside: PathBuf,
    }

    fn scratch(name: &str) -> Scratch {
        let base =
            std::env::temp_dir().join(format!("crypthixd-sandbox-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let s = Scratch {
            root: base.join("store"),
            socket_dir: base.join("run"),
            outside: base.join("outside"),
        };
        for dir in [&s.root, &s.socket_dir, &s.outside] {
            fs::create_dir_all(dir).expect("dir");
        }
        fs::write(s.root.join("file"), b"s").expect("file");
        fs::write(s.outside.join("file"), b"o").expect("file");
        s
    }

    /// Whether the kernel's Landlock suits a test of the profiles; the newest ABI is the one the
    /// profiles are written for.
    fn landlock_here(test: &str) -> bool {
        crypthix_hardening::landlock::available_to_test(
            test,
            crypthix_hardening::landlock::NEWEST_USED,
        )
    }

    /// Runs `body` on a thread that has `role`'s sandbox.
    fn sandboxed(role: Role, s: &Scratch, body: impl FnOnce() + Send + 'static) {
        let profile = profile(
            role,
            &s.root,
            Some(&s.socket_dir.join("api.sock")),
            Require::default(),
        );
        std::thread::spawn(move || {
            sandbox::apply(&profile).expect("applies");
            body();
        })
        .join()
        .expect("the sandboxed thread");
    }

    fn refused(error: &std::io::Error) -> bool {
        error.raw_os_error() == Some(rustix::io::Errno::ACCESS.raw_os_error())
    }

    #[test]
    fn the_key_holder_reaches_the_store_and_nothing_else() {
        if !landlock_here("the_key_holder_reaches_the_store_and_nothing_else") {
            return;
        }
        let s = scratch("holder");
        let (root, outside, run) = (s.root.clone(), s.outside.clone(), s.socket_dir.clone());
        sandboxed(Role::KeyHolder, &s, move || {
            fs::write(root.join("new"), b"n").expect("writes the store");
            fs::rename(root.join("new"), root.join("renamed")).expect("renames in the store");
            fs::remove_file(root.join("renamed")).expect("removes");
            fs::create_dir(root.join("sub")).expect("makes a folder");
            assert!(refused(
                &fs::read(outside.join("file")).expect_err("read outside")
            ));
            assert!(refused(
                &fs::write(outside.join("x"), b"x").expect_err("write outside")
            ));
            assert!(refused(
                &fs::write(run.join("x"), b"x").expect_err("the run folder")
            ));
            assert!(refused(
                &fs::read("/etc/hostname").expect_err("system files")
            ));
        });
    }

    #[test]
    fn the_mount_process_reaches_no_disk_at_all() {
        if !landlock_here("the_mount_process_reaches_no_disk_at_all") {
            return;
        }
        let s = scratch("mount");
        let (root, outside) = (s.root.clone(), s.outside.clone());
        sandboxed(Role::MountProcess, &s, move || {
            assert!(refused(
                &fs::read(root.join("file")).expect_err("the store")
            ));
            assert!(refused(
                &fs::read(outside.join("file")).expect_err("anywhere")
            ));
            assert!(refused(
                &fs::read("/dev/fuse").expect_err("the device is handed over open")
            ));
            assert!(refused(
                &fs::write(root.join("x"), b"x").expect_err("write")
            ));
            assert!(fs::read_dir("/proc").is_err());
        });
    }

    #[test]
    fn the_decider_reads_but_writes_nothing() {
        if !landlock_here("the_decider_reads_but_writes_nothing") {
            return;
        }
        let s = scratch("decider");
        let (root, outside) = (s.root.clone(), s.outside.clone());
        sandboxed(Role::Decider, &s, move || {
            assert_eq!(fs::read(root.join("file")).expect("policy files"), b"s");
            assert_eq!(
                fs::read(outside.join("file")).expect("executables anywhere"),
                b"o"
            );
            assert!(fs::read_dir("/proc/self").is_ok());
            assert!(refused(
                &fs::write(root.join("x"), b"x").expect_err("write")
            ));
            assert!(refused(
                &fs::write(outside.join("x"), b"x").expect_err("write")
            ));
            assert!(refused(
                &fs::remove_file(outside.join("file")).expect_err("remove")
            ));
            assert!(fs::File::open("/bin/true").is_ok());
            assert!(
                std::process::Command::new("/bin/true").spawn().is_err(),
                "exec"
            );
        });
    }

    #[test]
    fn the_front_reaches_its_socket_folder_and_cannot_read_the_store_but_can_look_at_it() {
        if !landlock_here(
            "the_front_reaches_its_socket_folder_and_cannot_read_the_store_but_can_look_at_it",
        ) {
            return;
        }
        let s = scratch("front");
        let (root, outside, run) = (s.root.clone(), s.outside.clone(), s.socket_dir.clone());
        sandboxed(Role::Front, &s, move || {
            fs::write(run.join("api.sock"), b"").expect("the socket folder");
            fs::remove_file(run.join("api.sock")).expect("removes the socket");
            assert!(refused(
                &fs::read_dir(&root).expect_err("the store is not listed")
            ));
            assert!(refused(
                &fs::read(root.join("file")).expect_err("the store's files are not read")
            ));
            // The front's one use of the store: whether a user's folder is there and of what
            // kind and owner, by `lstat`, which Landlock does not govern.
            assert!(
                fs::symlink_metadata(&root)
                    .expect("lstat of the store")
                    .is_dir()
            );
            assert!(fs::symlink_metadata(root.join("file")).is_ok());
            assert!(refused(
                &fs::write(root.join("x"), b"x").expect_err("the store is not written")
            ));
            assert!(refused(
                &fs::read(outside.join("file")).expect_err("elsewhere")
            ));
            assert!(
                fs::read_to_string("/sys/kernel/security/lsm").is_ok()
                    || !Path::new("/sys/kernel/security/lsm").exists()
            );
        });
    }

    #[test]
    fn every_role_refuses_a_program_and_a_network_socket() {
        use rustix::net::{AddressFamily, SocketType, socket};
        for role in [
            Role::Front,
            Role::KeyHolder,
            Role::MountProcess,
            Role::Decider,
        ] {
            let s = scratch("calls");
            sandboxed(role, &s, move || {
                let tcp = socket(AddressFamily::INET, SocketType::STREAM, None);
                assert!(tcp.is_err(), "{role:?} made a network socket");
                let program = std::process::Command::new("/bin/true").spawn();
                assert!(program.is_err(), "{role:?} started a program");
            });
        }
    }

    #[test]
    fn only_the_key_holder_may_make_a_socket_of_its_own() {
        use rustix::net::{AddressFamily, SocketType, socket};
        for (role, may) in [
            (Role::KeyHolder, true),
            (Role::Front, false),
            (Role::MountProcess, false),
            (Role::Decider, false),
        ] {
            let s = scratch("sockets");
            sandboxed(role, &s, move || {
                let made = socket(AddressFamily::UNIX, SocketType::STREAM, None);
                assert_eq!(made.is_ok(), may, "{role:?}");
            });
        }
    }

    #[test]
    fn a_process_can_still_start_threads_and_use_socket_pairs_and_memory() {
        for role in [
            Role::Front,
            Role::KeyHolder,
            Role::MountProcess,
            Role::Decider,
        ] {
            let s = scratch("work");
            sandboxed(role, &s, move || {
                let worker = std::thread::spawn(|| {
                    let (a, b) = std::os::unix::net::UnixStream::pair().expect("a socket pair");
                    let mut a = a;
                    let mut b = b;
                    a.write_all(b"hi").expect("writes");
                    let mut got = [0_u8; 2];
                    std::io::Read::read_exact(&mut b, &mut got).expect("reads");
                    assert_eq!(&got, b"hi");
                    vec![1_u8; 1 << 20].len()
                });
                assert_eq!(worker.join().expect("thread"), 1 << 20, "{role:?}");
            });
        }
    }

    #[test]
    fn a_missing_landlock_is_named_in_the_mode_and_a_full_one_is_not() {
        let applied = |landlock| Applied {
            landlock,
            no_new_privs: true,
            seccomp: true,
        };
        assert_eq!(gap("the decider", &applied(Enforcement::Full)), None);
        let partial = gap("the decider", &applied(Enforcement::Partial(3))).expect("a gap");
        assert!(
            partial.contains("decider") && partial.contains("ABI 3"),
            "{partial}"
        );
        let none = gap("the front", &applied(Enforcement::Unavailable)).expect("a gap");
        assert!(
            none.contains("front") && none.contains("unavailable"),
            "{none}"
        );
        let text = describe(&applied(Enforcement::Partial(2)));
        assert!(
            text.contains("seccomp") && text.contains("no_new_privs") && text.contains("partial"),
            "{text}"
        );
    }
}
