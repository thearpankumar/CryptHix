//! What each daemon process may reach: its disk paths and system calls (O2, M-13, M-29, M-56).
//!
//! Every process calls [`crypthix_hardening::sandbox::apply`] with its own profile after the
//! setup that needs more (the key holder's secret memory, the front's socket and children) and
//! before it reads a byte of
//! untrusted input or starts a thread, since Landlock and seccomp hold for the calling thread and
//! what it starts afterwards. Only the decider may start a process, and Landlock lets it run only
//! `pkcheck` (A14); for the front, the key holder and the mount process `execve`, `fork`, `vfork`
//! and a `clone` of a process are refused by the allowlist, so a compromised one cannot run a
//! program.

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
    /// Reads callers' identities from `/proc` for the mount's policy, with no capability.
    Decider,
    /// Opens the `/proc` files of a caller that the ptrace check guards, for the decider, and
    /// holds the two capabilities that takes: no Landlock (it refuses that check), an allowlist
    /// of its own and one channel (R-160).
    Inspector,
    /// Sends the notices of webhooks and the SIEM bridge (M4): the one process with the
    /// network, and with no key but the destinations' own, no store and no vault (M-164).
    Notifier,
}

/// The calls the decider adds: the extended attributes of the executable it holds open (the IMA
/// signature, O5), and starting and waiting for `pkcheck` (A14), the one program its Landlock
/// rules let it run.
const DECIDER_CALLS: &[Extra] = &[
    Extra::DescriptorAttributes,
    Extra::StartProgram,
    Extra::OpenWithoutLinks,
];

/// The most of an executable read to find its program headers.
const ELF_HEAD: u64 = 1 << 20;

/// The `PT_INTERP` of a 64-bit little-endian ELF image: the dynamic loader the kernel opens for
/// execution with the program. `None` for anything else, a name that is not an absolute path
/// ending in a NUL, or a header that points outside `image`: no loader is then granted, and a
/// program that needs one cannot be run (the check is `Unavailable`).
fn elf_interpreter(image: &[u8]) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let number = |at: usize, size: usize| -> Option<u64> {
        let bytes = image.get(at..at.checked_add(size)?)?;
        Some(
            bytes
                .iter()
                .rev()
                .fold(0_u64, |value, byte| (value << 8) | u64::from(*byte)),
        )
    };
    if image.get(..6)? != b"\x7fELF\x02\x01" {
        return None;
    }
    let table = usize::try_from(number(0x20, 8)?).ok()?;
    let size = usize::try_from(number(0x36, 2)?).ok()?;
    for index in 0..usize::try_from(number(0x38, 2)?).ok()? {
        let header = table.checked_add(index.checked_mul(size)?)?;
        if number(header, 4)? != 3 {
            continue;
        }
        let from = usize::try_from(number(header.checked_add(8)?, 8)?).ok()?;
        let length = usize::try_from(number(header.checked_add(32)?, 8)?).ok()?;
        let name = image
            .get(from..from.checked_add(length)?)?
            .strip_suffix(&[0])?;
        return (name.first() == Some(&b'/') && !name.contains(&0))
            .then(|| PathBuf::from(std::ffi::OsStr::from_bytes(name)));
    }
    None
}

/// The dynamic loader that `program` names, which Landlock asks the execute right on as well.
fn program_loader(program: &Path) -> Option<PathBuf> {
    use std::io::Read;
    let mut head = Vec::new();
    std::fs::File::open(program)
        .ok()?
        .take(ELF_HEAD)
        .read_to_end(&mut head)
        .ok()?;
    elf_interpreter(&head)
}

/// The calls the notifier adds: the resolver's parallel queries.
const NOTIFIER_CALLS: &[Extra] = &[Extra::Network];

/// What the notifier may read besides its outbox: the resolver's configuration and the
/// libraries a name lookup loads (`/etc/resolv.conf`, `hosts`, `nsswitch.conf`, the NSS
/// modules). shortcut: whole `/etc` and the library folders, since a distribution picks the
/// modules; narrow them if a system's lookup is shown to need less.
const NOTIFIER_READS: &[&str] = &["/etc", "/usr/lib", "/usr/lib64", "/lib", "/lib64"];

/// The folder of the notifier's queues, one folder for each user and destination below it
/// (`<store>/outbox`). The front makes it; it is the only part of the store the notifier reaches.
#[must_use]
pub fn outbox_dir(store_root: &Path) -> PathBuf {
    store_root.join("outbox")
}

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
            Role::Inspector => "the inspector",
            Role::Notifier => "the notifier",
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
    // The inspector's filter is not a profile's: Landlock refuses the ptrace check it exists
    // to pass, and its allowlist is far narrower than the base one.
    let applied = if role == Role::Inspector {
        sandbox::apply_inspector()?
    } else {
        sandbox::apply(&profile(role, store_root, None, require))?
    };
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
            // The helper's status file, which it writes each second and root owns: the front has
            // no socket (it cannot make one), so this is how `status` learns the guard (M-13).
            // Only the daemon's status check believes it, and only as `status::read` does.
            disk.read.extend(
                Path::new(crate::holder::HELPER_SOCKET)
                    .parent()
                    .map(Path::to_owned),
            );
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
            // tree is readable. The one file it may run is polkit's checker; it may write only
            // the `config` folder of each vault, where an `always` answer's policy goes.
            disk.read.push(PathBuf::from("/"));
            disk.read_execute
                .push(PathBuf::from(crate::polkit::PKCHECK));
            // Landlock asks for the execute right on the ELF interpreter too, the one the
            // program names (`PT_INTERP`). Through it any file the decider can read can be run
            // as `loader <file>`, under the same filter and rules and with no capability
            // (R-55 (4)); none is granted when the program names none.
            disk.read_execute
                .extend(program_loader(Path::new(crate::polkit::PKCHECK)));
            disk.read_write.extend(vault_configs(store_root));
            ("the decider", DECIDER_CALLS, true)
        }
        // No disk rules: Landlock is not used for it (see `settle`), so this profile is the
        // record of that and is never applied.
        Role::Inspector => ("the inspector", &[], false),
        Role::Notifier => {
            // Its own folder of queues and what a name lookup reads: the resolver's files and
            // the libraries it loads. Not the store, not a vault, not `/proc`, and no program.
            disk.read_write.push(outbox_dir(store_root));
            disk.read.extend(NOTIFIER_READS.iter().map(PathBuf::from));
            disk.connect_tcp = true;
            ("the notifier", NOTIFIER_CALLS, false)
        }
    };
    Profile {
        name,
        disk: (role != Role::Inspector).then_some(disk),
        extra,
        unix_sockets,
        internet_sockets: role == Role::Notifier,
        require_landlock: require.landlock,
    }
}

/// The `config` folder of every vault in the store (`<store>/<uid>/<vault ID>/config`), real
/// folders only, never a link. A vault made after the decider started is not among them.
fn vault_configs(store_root: &Path) -> Vec<PathBuf> {
    let folders = |dir: &Path| -> Vec<PathBuf> {
        std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|entry| entry.file_type().is_ok_and(|t| t.is_dir()))
            .map(|entry| entry.path())
            .collect()
    };
    folders(store_root)
        .iter()
        .flat_map(|user| folders(user))
        .map(|vault| vault.join("config"))
        .filter(|config| std::fs::symlink_metadata(config).is_ok_and(|m| m.is_dir()))
        .collect()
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
    use std::os::unix::fs::PermissionsExt;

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

    /// The front cannot make a socket, so the helper's status file is how it learns the guard:
    /// its folder is a read rule and not a write one (M-13, backlog O4).
    #[test]
    fn the_front_may_read_the_helpers_status_folder_and_not_write_it() {
        let helper = Path::new(crate::holder::HELPER_SOCKET)
            .parent()
            .expect("folder");
        let front = profile(
            Role::Front,
            Path::new("/nonexistent/store"),
            Some(Path::new("/run/crypthix/api.sock")),
            Require::default(),
        );
        let disk = front.disk.expect("a disk profile");
        assert!(disk.read.iter().any(|p| p == helper), "{:?}", disk.read);
        assert!(!disk.read_write.iter().any(|p| p == helper));
        assert!(!front.unix_sockets, "and still no socket of its own");
    }

    /// A 64-bit little-endian ELF header with one program header of `kind` that holds `text`.
    fn elf_with(kind: u32, text: &[u8]) -> Vec<u8> {
        let mut file = vec![0_u8; 64 + 56];
        file[..4].copy_from_slice(b"\x7fELF");
        file[4] = 2; // 64-bit
        file[5] = 1; // little-endian
        file[0x20..0x28].copy_from_slice(&64_u64.to_le_bytes()); // e_phoff
        file[0x36..0x38].copy_from_slice(&56_u16.to_le_bytes()); // e_phentsize
        file[0x38..0x3a].copy_from_slice(&1_u16.to_le_bytes()); // e_phnum
        file[64..68].copy_from_slice(&kind.to_le_bytes());
        file[64 + 8..64 + 16].copy_from_slice(&120_u64.to_le_bytes()); // p_offset
        file[64 + 32..64 + 40].copy_from_slice(&(text.len() as u64).to_le_bytes()); // p_filesz
        file.extend_from_slice(text);
        file
    }

    #[test]
    fn the_loader_is_the_one_the_program_names_and_anything_unreadable_names_none() {
        let named = elf_with(3, b"/opt/lib/ld-x.so.1\0");
        assert_eq!(
            elf_interpreter(&named),
            Some(PathBuf::from("/opt/lib/ld-x.so.1"))
        );
        // Another kind of header, no terminating NUL, a relative name, an empty name, a
        // header past the end, and bytes that are no ELF at all.
        assert_eq!(elf_interpreter(&elf_with(1, b"/opt/ld.so\0")), None);
        assert_eq!(elf_interpreter(&elf_with(3, b"/opt/ld.so")), None);
        assert_eq!(elf_interpreter(&elf_with(3, b"ld.so\0")), None);
        assert_eq!(elf_interpreter(&elf_with(3, b"\0")), None);
        assert_eq!(elf_interpreter(&named[..100]), None);
        assert_eq!(elf_interpreter(b"#!/bin/sh\n"), None);
        assert_eq!(elf_interpreter(&[]), None);
        // A real dynamic program: this test's own executable.
        let own = std::fs::read(std::env::current_exe().expect("exe")).expect("read");
        if let Some(loader) = elf_interpreter(&own) {
            assert!(loader.is_absolute() && loader.exists(), "{loader:?}");
        }
    }

    #[test]
    fn the_decider_may_execute_the_loader_of_pkcheck_and_no_loader_it_does_not_name() {
        let disk = profile(
            Role::Decider,
            Path::new("/nonexistent/store"),
            None,
            Require::default(),
        )
        .disk
        .expect("a disk profile");
        let pkcheck = Path::new(crate::polkit::PKCHECK);
        assert!(disk.read_execute.iter().any(|p| p == pkcheck));
        let named = program_loader(pkcheck);
        let others = disk.read_execute.iter().filter(|p| *p != pkcheck);
        assert_eq!(
            others.cloned().collect::<Vec<_>>(),
            named.into_iter().collect::<Vec<_>>()
        );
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
            // A snapshot record is put the way every store file is: a temporary file, a
            // no-replace link to its name in `snapshots/`, a read back (E11, FS-87). The
            // profile needs nothing beyond the store for it.
            fs::create_dir(root.join("sub").join("snapshots")).expect("makes snapshots/");
            let record = root.join("sub/snapshots/00000000000000000001.chx");
            fs::write(root.join("sub/tmp"), b"record").expect("temporary file");
            fs::hard_link(root.join("sub/tmp"), &record).expect("no-replace link");
            assert!(
                fs::hard_link(root.join("sub/tmp"), &record).is_err(),
                "never replaced"
            );
            assert_eq!(fs::read(&record).expect("reads back"), b"record");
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

    /// The sender's grants, stated exactly (M-164): it reads `/etc` and the libraries a name
    /// lookup loads, writes the outbox folder and nothing else, and has the network: TCP to any
    /// port, UDP for a resolver, no other family, no program and no listening socket.
    #[test]
    fn the_notifier_writes_only_its_outbox_and_has_the_network_and_nothing_else() {
        use rustix::net::{AddressFamily, SocketType, socket};
        if !landlock_here(
            "the_notifier_writes_only_its_outbox_and_has_the_network_and_nothing_else",
        ) {
            return;
        }
        let s = scratch("notifier");
        fs::create_dir_all(outbox_dir(&s.root)).expect("outbox");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let address = listener.local_addr().expect("address");
        let (root, outside) = (s.root.clone(), s.outside.clone());
        sandboxed(Role::Notifier, &s, move || {
            let outbox = outbox_dir(&root);
            fs::create_dir(outbox.join("1000")).expect("makes a folder in the outbox");
            fs::write(outbox.join("1000/job"), b"j").expect("writes the outbox");
            fs::rename(outbox.join("1000/job"), outbox.join("1000/done")).expect("renames");
            fs::remove_file(outbox.join("1000/done")).expect("removes");
            // The store, the vaults and every other place are not its to read or write.
            assert!(refused(
                &fs::read(root.join("file")).expect_err("the store")
            ));
            assert!(refused(
                &fs::write(root.join("x"), b"x").expect_err("the store")
            ));
            assert!(refused(
                &fs::write(outside.join("x"), b"x").expect_err("elsewhere")
            ));
            assert!(refused(
                &fs::read(outside.join("file")).expect_err("elsewhere")
            ));
            assert!(refused(&fs::read_dir("/proc/self").expect_err("no /proc")));
            // A name lookup: `/etc/hosts` and the resolver's files are readable.
            assert!(fs::read("/etc/hosts").is_ok() || !Path::new("/etc/hosts").exists());
            std::net::TcpStream::connect(address).expect("TCP to any port");
            std::net::UdpSocket::bind("127.0.0.1:0").expect("UDP for the resolver");
            let unix = socket(AddressFamily::UNIX, SocketType::STREAM, None);
            assert!(unix.is_err(), "a Unix socket of its own");
            let listening = std::net::TcpListener::bind("127.0.0.1:0");
            assert!(listening.is_err(), "it may not listen");
            assert!(std::process::Command::new("/bin/true").spawn().is_err());
        });
    }

    #[test]
    fn the_notifier_is_the_only_role_with_the_network() {
        use rustix::net::{AddressFamily, SocketType, socket};
        for (role, may) in [
            (Role::Notifier, true),
            (Role::Front, false),
            (Role::KeyHolder, false),
            (Role::MountProcess, false),
            (Role::Decider, false),
        ] {
            let s = scratch("network");
            sandboxed(role, &s, move || {
                let made = socket(AddressFamily::INET, SocketType::STREAM, None);
                assert_eq!(made.is_ok(), may, "{role:?}");
            });
        }
    }

    #[test]
    fn the_notifier_holds_no_key_slot_and_no_store_path_in_its_profile() {
        let given = profile(
            Role::Notifier,
            Path::new("/var/lib/crypthix"),
            None,
            Require::default(),
        );
        let disk = given.disk.expect("a disk profile");
        assert_eq!(
            disk.read_write,
            vec![PathBuf::from("/var/lib/crypthix/outbox")]
        );
        assert!(
            disk.read
                .iter()
                .chain(&disk.read_execute)
                .all(|path| !path.starts_with("/var/lib/crypthix")),
            "{:?}",
            disk.read
        );
        assert_eq!(disk.read_execute, Vec::<PathBuf>::new());
        assert!(given.internet_sockets && disk.connect_tcp && !given.unix_sockets);
        for other in [
            Role::Front,
            Role::KeyHolder,
            Role::MountProcess,
            Role::Decider,
        ] {
            let other = profile(
                other,
                Path::new("/var/lib/crypthix"),
                None,
                Require::default(),
            );
            assert!(!other.internet_sockets, "{}", other.name);
            assert!(
                !other.disk.is_some_and(|disk| disk.connect_tcp),
                "{}",
                other.name
            );
        }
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

    /// Landlock refuses the ptrace check from a process in a domain to any process outside it,
    /// whatever its capabilities: the decider's own resolver cannot read a caller, and the same
    /// resolver reads it with the descriptors an inspector outside the domain opens (R-160).
    #[test]
    fn a_landlocked_decider_resolves_a_caller_through_the_inspector_where_opening_its_files_fails()
    {
        use crypthix_hardening::proc_inspect;
        use crypthix_policy::identity::{DirectOpener, Resolver, own_namespaces};
        use std::os::unix::net::UnixStream;

        if !landlock_here("a_landlocked_decider_resolves_a_caller_through_the_inspector") {
            return;
        }
        let s = scratch("inspected");
        let mut caller = std::process::Command::new("sleep")
            .arg("30")
            .stdin(std::process::Stdio::null())
            .spawn()
            .expect("a caller");
        let pid = caller.id();
        // `spawn` returns while the child is still inside `exec`: the kernel names the new program
        // before it lays out the command line and the environment, which the resolver reads again
        // at its end and would find changed. Wait until all of them are the new program's, and
        // the process is in its sleep; it yields and does not sleep, with a bound.
        let settled = || {
            let read = |name: &str| std::fs::read(format!("/proc/{pid}/{name}")).ok();
            let stat = crypthix_policy::identity::ProcStat::parse(&read("stat")?).ok()?;
            let [_, _, _, arg_start, arg_end, env_start, env_end] = stat.exec_layout;
            let environ = read("environ")?;
            let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
            Some(
                stat.state == b'S'
                    && exe.ends_with("sleep")
                    && read("cmdline")? == b"sleep\x0030\x00"
                    && arg_end - arg_start == 9
                    && env_end - env_start == environ.len() as u64,
            )
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while settled() != Some(true) {
            assert!(
                std::time::Instant::now() < deadline,
                "the caller never settled"
            );
            std::thread::yield_now();
        }
        let (ours, theirs) = UnixStream::pair().expect("pair");
        // The inspector: this thread's sibling, in no Landlock domain.
        let inspector = std::thread::spawn(move || proc_inspect::serve(&theirs));
        let own = own_namespaces().expect("the namespaces");
        sandboxed(Role::Decider, &s, move || {
            let direct = Resolver::with_opener(std::sync::Arc::new(DirectOpener), own).resolve(pid);
            assert!(
                direct.is_err(),
                "a confined process read a caller's files itself: {direct:?}"
            );
            let opener = crate::inspector::InspectorOpener::new(ours).expect("the channel");
            let mut resolver = Resolver::with_opener(std::sync::Arc::new(opener), own);
            let identity = resolver
                .resolve(pid)
                .expect("resolved through the inspector");
            assert_eq!(identity.pid, pid);
            assert!(
                identity.exe_path.ends_with(b"sleep"),
                "{:?}",
                String::from_utf8_lossy(&identity.exe_path)
            );
            // The channel closes with the thread: the inspector leaves.
        });
        let _ = caller.kill();
        let _ = caller.wait();
        assert!(inspector.join().expect("the inspector").is_ok());
    }

    #[test]
    fn the_inspector_has_no_landlock_and_no_other_process_has_its_filter() {
        let given = profile(
            Role::Inspector,
            Path::new("/var/lib/crypthix"),
            None,
            Require::default(),
        );
        assert!(given.disk.is_none(), "Landlock refuses the check it makes");
        assert!(!given.unix_sockets && !given.internet_sockets && given.extra.is_empty());
        for other in [
            Role::Front,
            Role::KeyHolder,
            Role::MountProcess,
            Role::Decider,
            Role::Notifier,
        ] {
            let other = profile(
                other,
                Path::new("/var/lib/crypthix"),
                None,
                Require::default(),
            );
            assert!(other.disk.is_some(), "{} has no Landlock rules", other.name);
        }
    }

    #[test]
    fn the_decider_reads_but_writes_nothing() {
        if !landlock_here("the_decider_reads_but_writes_nothing") {
            return;
        }
        let s = scratch("decider");
        let (root, outside) = (s.root.clone(), s.outside.clone());
        // A policy file is read through no link (`openat2`), as the decider loads it.
        let policy = root.join("policy");
        fs::write(&policy, b"p").expect("policy");
        fs::set_permissions(&policy, fs::Permissions::from_mode(0o600)).expect("mode");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).expect("mode");
        let owner = rustix::process::geteuid().as_raw();
        sandboxed(Role::Decider, &s, move || {
            assert_eq!(
                crypthix_policy::rules::read_policy_file(&policy, owner).expect("the policy file"),
                b"p"
            );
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
    fn the_decider_writes_the_config_folder_of_each_vault_and_nothing_else_of_the_store() {
        if !landlock_here(
            "the_decider_writes_the_config_folder_of_each_vault_and_nothing_else_of_the_store",
        ) {
            return;
        }
        let s = scratch("decider-config");
        let vault = s.root.join("1000").join("0123456789abcdef0123456789abcdef");
        for folder in ["config", "store"] {
            fs::create_dir_all(vault.join(folder)).expect("folder");
        }
        // A link named `config` is not followed: it gives no right where it points.
        let linked = s.root.join("1001").join("fedcba9876543210fedcba9876543210");
        fs::create_dir_all(&linked).expect("folder");
        std::os::unix::fs::symlink(&s.outside, linked.join("config")).expect("link");
        let (outside, root) = (s.outside.clone(), s.root.clone());
        sandboxed(Role::Decider, &s, move || {
            // What an `always` answer does: a new file beside the policy, renamed over it.
            let config = vault.join("config");
            fs::write(config.join("policy.toml.new"), b"version = 1\n").expect("writes");
            fs::rename(config.join("policy.toml.new"), config.join("policy.toml"))
                .expect("renames");
            assert!(refused(
                &fs::write(vault.join("store").join("x"), b"x").expect_err("the store")
            ));
            assert!(refused(
                &fs::write(root.join("1000").join("x"), b"x").expect_err("the user folder")
            ));
            assert!(refused(
                &fs::write(outside.join("x"), b"x").expect_err("through the link")
            ));
        });
    }

    /// `pkcheck` asked about this process for an action that needs no agent, started as the
    /// polkit runner starts it: its exit code, or the error of the start.
    fn ask_pkcheck() -> Result<Option<i32>, std::io::ErrorKind> {
        crate::polkit::command(Path::new(crate::polkit::PKCHECK))
            .and_then(|mut command| {
                command
                    .args([
                        "--action-id",
                        "org.freedesktop.policykit.exec",
                        "--process",
                        &std::process::id().to_string(),
                    ])
                    .status()
            })
            .map(|status| status.code())
            .map_err(|e| e.kind())
    }

    #[test]
    fn the_decider_runs_pkcheck_and_no_other_program() {
        if !landlock_here("the_decider_runs_pkcheck_and_no_other_program") {
            return;
        }
        if !Path::new(crate::polkit::PKCHECK).exists() {
            let _ = writeln!(
                std::io::stderr(),
                "skipped the_decider_runs_pkcheck_and_no_other_program: no {}",
                crate::polkit::PKCHECK
            );
            return;
        }
        let outside = ask_pkcheck().expect("pkcheck runs outside the sandbox");
        let s = scratch("pkcheck");
        sandboxed(Role::Decider, &s, move || {
            // The same answer as outside: polkit was reached, not a sandbox refusal (127).
            assert_eq!(
                ask_pkcheck(),
                Ok(outside),
                "pkcheck under the decider's sandbox"
            );
            for other in ["/bin/true", "/usr/bin/env", "/bin/sh"] {
                let started = std::process::Command::new(other).env_clear().status();
                assert!(started.is_err(), "the decider started {other}");
            }
        });
    }

    /// The key holder listens to logind on the system bus (M-11): it connects to a socket by path
    /// outside the store, authenticates and receives the sleep lock as a passed descriptor, all
    /// under its real filter and Landlock ruleset, so the wipe needs no grant of its own (T-206).
    /// The bus is a fake one in a thread that has no sandbox.
    #[test]
    fn the_key_holder_s_sandbox_lets_the_bus_client_connect_and_receive_the_sleep_lock() {
        use std::io::Read;
        use std::mem::MaybeUninit;
        use std::os::fd::{AsFd, OwnedFd};
        use std::os::unix::net::{UnixListener, UnixStream};

        use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};

        fn line(stream: &mut UnixStream) -> String {
            let mut text = Vec::new();
            let mut byte = [0_u8; 1];
            while !text.ends_with(b"\r\n") {
                stream.read_exact(&mut byte).expect("a byte");
                text.push(byte[0]);
            }
            String::from_utf8(text).expect("text")
        }
        /// The serial of the next call the client sends.
        fn call_serial(stream: &mut UnixStream) -> u32 {
            let mut head = [0_u8; 16];
            stream.read_exact(&mut head).expect("head");
            let total = crypthix_hardening::logind::message_len(&head).expect("length");
            let mut rest = vec![0_u8; total - 16];
            stream.read_exact(&mut rest).expect("rest");
            u32::from_le_bytes(head[8..12].try_into().expect("four bytes"))
        }
        /// A method return to `to` that carries the descriptor `fd`, when there is one.
        fn answer(stream: &UnixStream, to: u32, fd: Option<&OwnedFd>) {
            let mut fields = vec![5, 1, b'u', 0];
            fields.extend_from_slice(&to.to_le_bytes());
            let body: &[u8] = if fd.is_some() { &[0, 0, 0, 0] } else { &[] };
            if fd.is_some() {
                fields.extend_from_slice(&[9, 1, b'u', 0, 1, 0, 0, 0]);
                fields.extend_from_slice(&[8, 1, b'g', 0, 1, b'h', 0]);
            }
            let mut m = vec![b'l', 2, 0, 1];
            m.extend_from_slice(&u32::try_from(body.len()).expect("small").to_le_bytes());
            m.extend_from_slice(&99_u32.to_le_bytes());
            m.extend_from_slice(&u32::try_from(fields.len()).expect("small").to_le_bytes());
            m.extend_from_slice(&fields);
            while m.len() % 8 != 0 {
                m.push(0);
            }
            m.extend_from_slice(body);
            let borrowed: Vec<_> = fd.iter().map(|fd| fd.as_fd()).collect();
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
            let mut control = SendAncillaryBuffer::new(&mut space);
            if !borrowed.is_empty() {
                assert!(control.push(SendAncillaryMessage::ScmRights(&borrowed)));
            }
            sendmsg(
                stream,
                &[std::io::IoSlice::new(&m)],
                &mut control,
                SendFlags::empty(),
            )
            .expect("sends");
        }

        if !landlock_here(
            "the_key_holder_s_sandbox_lets_the_bus_client_connect_and_receive_the_sleep_lock",
        ) {
            return;
        }
        let s = scratch("bus");
        let socket = s.outside.join("bus.sock");
        let listener = UnixListener::bind(&socket).expect("binds");
        let bus = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("a client");
            let mut nul = [0_u8; 1];
            stream.read_exact(&mut nul).expect("the first byte");
            assert!(line(&mut stream).starts_with("AUTH EXTERNAL "));
            stream.write_all(b"OK 00112233\r\n").expect("ok");
            assert_eq!(line(&mut stream), "NEGOTIATE_UNIX_FD\r\n");
            stream.write_all(b"AGREE_UNIX_FD\r\n").expect("agree");
            assert_eq!(line(&mut stream), "BEGIN\r\n");
            let hello = call_serial(&mut stream);
            answer(&stream, hello, None);
            let inhibit = call_serial(&mut stream);
            let (_read, write) = UnixStream::pair().expect("pair");
            answer(&stream, inhibit, Some(&OwnedFd::from(write)));
        });
        let uid = rustix::process::geteuid().as_raw();
        sandboxed(Role::KeyHolder, &s, move || {
            let mut client = crypthix_hardening::logind::Bus::connect(&socket, uid)
                .expect("the key holder connects to the bus under its filter and ruleset");
            client
                .take_sleep_lock()
                .expect("the lock arrives as a passed descriptor under the filter");
        });
        bus.join().expect("the fake bus");
    }

    #[test]
    fn every_role_refuses_a_program_and_a_network_socket() {
        use rustix::net::{AddressFamily, SocketType, socket};
        let landlock = crypthix_hardening::landlock::abi_version().is_some();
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
                if role == Role::Decider {
                    // Its filter lets it start `pkcheck`; Landlock refuses any other program.
                    assert!(program.is_err() || !landlock, "{role:?} started a program");
                } else {
                    // The filter refuses (`EPERM`), whatever Landlock does (`EACCES`): these
                    // processes, the key holder above all (M-56), can start no process at all.
                    let error = program.expect_err("a process started");
                    assert_eq!(
                        error.raw_os_error(),
                        Some(rustix::io::Errno::PERM.raw_os_error()),
                        "{role:?}: {error}"
                    );
                }
            });
        }
    }

    #[test]
    fn only_the_key_holder_and_the_decider_may_make_a_socket_of_their_own() {
        use rustix::net::{AddressFamily, SocketType, socket};
        for (role, may) in [
            (Role::KeyHolder, true),
            // `pkcheck`, which runs under the decider's filter, reaches polkit on the system bus.
            (Role::Decider, true),
            (Role::Front, false),
            (Role::MountProcess, false),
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
