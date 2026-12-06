//! Landlock: the file-system rules a process sets on itself (O2, M-29, M-56).
//!
//! The raw system calls are used, with no crate: the three calls and two structures are small,
//! and a new dependency would sit in every daemon process. The newest ABI the kernel offers is
//! used up to [`NEWEST_USED`]; rights a kernel does not know are left out of the ruleset, and
//! [`Enforcement`] says so, so the caller can show it (M-13) or refuse to start.

#![expect(
    unsafe_code,
    reason = "the three Landlock system calls take pointers to structures"
)]

use std::path::{Path, PathBuf};

/// The newest ABI whose rights this code handles: ABI 6 adds the scope of abstract Unix
/// sockets. Later ABIs add UDP rules, a right to connect to Unix sockets by path and logging
/// flags, none of which the daemon's processes need.
pub const NEWEST_USED: u32 = 6;

/// How much of the ruleset the kernel enforces.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Enforcement {
    /// The kernel knows every right this code uses (ABI [`NEWEST_USED`] or later).
    Full,
    /// The kernel's ABI is older: some rights (named by the ABI number) are not enforced.
    Partial(u32),
    /// Landlock is not available: nothing is enforced.
    Unavailable,
    /// The profile asks for no Landlock rules: a process that mounts cannot have any, since
    /// Landlock refuses the mount calls of a sandboxed process.
    NotUsed,
}

impl Enforcement {
    /// The text `status` shows.
    #[must_use]
    pub fn describe(self) -> String {
        match self {
            Enforcement::Full => "landlock full".to_owned(),
            Enforcement::Partial(abi) => {
                format!("landlock partial (kernel ABI {abi} of {NEWEST_USED})")
            }
            Enforcement::Unavailable => "landlock unavailable".to_owned(),
            Enforcement::NotUsed => "landlock not used".to_owned(),
        }
    }
}

/// What a process may reach on disk; everything else is refused.
#[derive(Clone, Debug, Default)]
pub struct Rules {
    /// Files and folders that may be read (and listed).
    pub read: Vec<PathBuf>,
    /// Files and folders that may be read, listed and executed.
    pub read_execute: Vec<PathBuf>,
    /// Folders (or files) below which anything may be read, made, written and removed.
    pub read_write: Vec<PathBuf>,
    /// Whether the process may connect over TCP to any port. Every other process of the daemon
    /// is refused TCP connect and bind; the webhook sender's destinations name their own ports,
    /// so it is the one that may connect, and it still may not bind or listen (M-164).
    pub connect_tcp: bool,
}

const CREATE_RULESET_VERSION: libc::c_ulong = 1;
const RULE_PATH_BENEATH: libc::c_int = 1;

// File-system rights by the ABI that added them.
const EXECUTE: u64 = 1 << 0;
const WRITE_FILE: u64 = 1 << 1;
const READ_FILE: u64 = 1 << 2;
const READ_DIR: u64 = 1 << 3;
const REMOVE_DIR: u64 = 1 << 4;
const REMOVE_FILE: u64 = 1 << 5;
const MAKE_CHAR: u64 = 1 << 6;
const MAKE_DIR: u64 = 1 << 7;
const MAKE_REG: u64 = 1 << 8;
const MAKE_SOCK: u64 = 1 << 9;
const MAKE_FIFO: u64 = 1 << 10;
const MAKE_BLOCK: u64 = 1 << 11;
const MAKE_SYM: u64 = 1 << 12;
const REFER: u64 = 1 << 13;
const TRUNCATE: u64 = 1 << 14;
const IOCTL_DEV: u64 = 1 << 15;
const NET_BIND_TCP: u64 = 1 << 0;
const NET_CONNECT_TCP: u64 = 1 << 1;
const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;

const ABI1_FS: u64 = EXECUTE
    | WRITE_FILE
    | READ_FILE
    | READ_DIR
    | REMOVE_DIR
    | REMOVE_FILE
    | MAKE_CHAR
    | MAKE_DIR
    | MAKE_REG
    | MAKE_SOCK
    | MAKE_FIFO
    | MAKE_BLOCK
    | MAKE_SYM;
/// Rights that make sense on a file, not only on a folder.
const FILE_RIGHTS: u64 = EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE | IOCTL_DEV;
const WRITE_RIGHTS: u64 = ABI1_FS & !(EXECUTE | READ_FILE | READ_DIR) | REFER | TRUNCATE;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct PathBeneath {
    allowed_access: u64,
    parent_fd: i32,
}

/// The rights, network rights and scopes that kernel ABI `abi` knows, among those this code uses.
const fn handled(abi: u32) -> (u64, u64, u64) {
    let mut fs = ABI1_FS;
    if abi >= 2 {
        fs |= REFER;
    }
    if abi >= 3 {
        fs |= TRUNCATE;
    }
    let net = if abi >= 4 {
        NET_BIND_TCP | NET_CONNECT_TCP
    } else {
        0
    };
    if abi >= 5 {
        fs |= IOCTL_DEV;
    }
    let scoped = if abi >= 6 {
        SCOPE_ABSTRACT_UNIX_SOCKET
    } else {
        0
    };
    (fs, net, scoped)
}

/// The ABI version the kernel offers, or `None` where Landlock is off or missing.
#[must_use]
pub fn abi_version() -> Option<u32> {
    // SAFETY: with the version flag the attribute pointer must be null and its size 0.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<RulesetAttr>(),
            0_usize,
            CREATE_RULESET_VERSION,
        )
    };
    u32::try_from(rc).ok().filter(|v| *v >= 1)
}

/// For a test that needs Landlock of at least ABI `needed`: whether the kernel has it. Where it
/// does not the test says so on standard error and skips, and it fails instead where the
/// variable `CRYPTHIX_REQUIRE_LANDLOCK` names an ABI the system is said to have (a number: the
/// kernel's ABI, or a lower one), so a runner that lost Landlock cannot pass with every sandbox
/// test skipped (style guide, Testing).
///
/// # Panics
///
/// Where the variable names an ABI of at least `needed` and the kernel's is lower: the test
/// fails by design.
#[must_use]
pub fn available_to_test(test: &str, needed: u32) -> bool {
    let has = abi_version().is_some_and(|abi| abi >= needed);
    if has {
        return true;
    }
    let promised = std::env::var("CRYPTHIX_REQUIRE_LANDLOCK")
        .ok()
        .and_then(|value| value.parse::<u32>().ok())
        .is_some_and(|abi| abi >= needed);
    assert!(
        !promised,
        "{test}: CRYPTHIX_REQUIRE_LANDLOCK says this system has Landlock ABI {needed}, the kernel's is {:?}",
        abi_version()
    );
    let _ = std::io::Write::write_all(
        &mut std::io::stderr(),
        format!("skipped {test}: this kernel has no Landlock of ABI {needed}\n").as_bytes(),
    );
    false
}

/// Adds one rule; a path that does not exist adds none (`false`).
fn add(ruleset: libc::c_int, path: &Path, allowed: u64) -> Result<bool, String> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| "a path with a NUL byte".to_owned())?;
    // SAFETY: `c_path` is a valid C string; the descriptor is closed below.
    let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if fd < 0 {
        let error = std::io::Error::last_os_error();
        return if error.kind() == std::io::ErrorKind::NotFound {
            Ok(false)
        } else {
            Err(format!("cannot open a path for a rule: {error}"))
        };
    }
    let mut stat = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: `fd` is open and `stat` is a valid buffer.
    let is_dir = unsafe { libc::fstat(fd, stat.as_mut_ptr()) } == 0
        // SAFETY: fstat succeeded, so the buffer is filled.
        && unsafe { stat.assume_init() }.st_mode & libc::S_IFMT == libc::S_IFDIR;
    let allowed = if is_dir {
        allowed
    } else {
        allowed & FILE_RIGHTS
    };
    let attr = PathBeneath {
        allowed_access: allowed,
        parent_fd: fd,
    };
    // SAFETY: `attr` has the layout the kernel reads and outlives the call.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset,
            RULE_PATH_BENEATH,
            &raw const attr,
            0_u32,
        )
    };
    let error = std::io::Error::last_os_error();
    // SAFETY: closing the descriptor opened above.
    unsafe { libc::close(fd) };
    if rc != 0 {
        return Err(format!("cannot add a Landlock rule: {error}"));
    }
    Ok(true)
}

/// Sets the rules on the calling thread, for it and everything it starts after.
///
/// # Errors
///
/// The system's error text. A kernel without Landlock is not an error: it is
/// [`Enforcement::Unavailable`]. A path in `rules` that does not exist is left out: a rule for
/// nothing allows nothing.
pub fn apply(rules: &Rules) -> Result<Enforcement, String> {
    let Some(abi) = abi_version() else {
        return Ok(Enforcement::Unavailable);
    };
    let (fs, net, scoped) = handled(abi.min(NEWEST_USED));
    let attr = RulesetAttr {
        handled_access_fs: fs,
        handled_access_net: if rules.connect_tcp {
            net & !NET_CONNECT_TCP
        } else {
            net
        },
        scoped,
    };
    // SAFETY: `attr` has the layout of the first three fields of the kernel's structure.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &raw const attr,
            size_of::<RulesetAttr>(),
            0_u32,
        )
    };
    let ruleset = libc::c_int::try_from(fd)
        .ok()
        .filter(|fd| *fd >= 0)
        .ok_or_else(|| {
            format!(
                "cannot create a Landlock ruleset: {}",
                std::io::Error::last_os_error()
            )
        })?;
    let result = (|| {
        let sets: [(&Vec<PathBuf>, u64); 3] = [
            (&rules.read, READ_FILE | READ_DIR),
            (&rules.read_execute, READ_FILE | READ_DIR | EXECUTE),
            (
                &rules.read_write,
                READ_FILE | READ_DIR | WRITE_RIGHTS | WRITE_FILE,
            ),
        ];
        for (paths, rights) in sets {
            for path in paths {
                add(ruleset, path, rights & fs)?;
            }
        }
        rustix::thread::set_no_new_privs(true)
            .map_err(|error| format!("cannot set no_new_privs: {error}"))?;
        // SAFETY: the call takes integers only.
        let rc = unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset, 0_u32) };
        if rc != 0 {
            return Err(format!(
                "cannot restrict the process: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    })();
    // SAFETY: closing the ruleset descriptor made above.
    unsafe { libc::close(ruleset) };
    result?;
    Ok(if abi >= NEWEST_USED {
        Enforcement::Full
    } else {
        Enforcement::Partial(abi)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crypthix-landlock-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("allowed")).expect("dir");
        fs::create_dir_all(dir.join("readonly")).expect("dir");
        fs::create_dir_all(dir.join("other")).expect("dir");
        fs::write(dir.join("allowed/f"), b"a").expect("file");
        fs::write(dir.join("readonly/f"), b"r").expect("file");
        fs::write(dir.join("other/f"), b"o").expect("file");
        dir
    }

    #[test]
    fn rules_allow_what_they_name_and_refuse_everything_else() {
        if !available_to_test("rules_allow_what_they_name_and_refuse_everything_else", 1) {
            return;
        }
        let dir = scratch("rules");
        let work = dir.clone();
        std::thread::spawn(move || {
            // A rule for a path that does not exist is left out and allows nothing.
            let enforcement = apply(&Rules {
                read: vec![work.join("readonly"), work.join("missing")],
                read_execute: vec![],
                read_write: vec![work.join("allowed")],
                connect_tcp: false,
            })
            .expect("applies");
            assert_ne!(enforcement, Enforcement::Unavailable);
            assert_eq!(fs::read(work.join("allowed/f")).expect("reads"), b"a");
            fs::write(work.join("allowed/new"), b"n").expect("writes in the allowed folder");
            fs::remove_file(work.join("allowed/new")).expect("removes there");
            assert_eq!(fs::read(work.join("readonly/f")).expect("reads"), b"r");
            let denied = fs::write(work.join("readonly/f"), b"x").expect_err("write refused");
            assert_eq!(denied.raw_os_error(), Some(libc::EACCES));
            let denied = fs::read(work.join("other/f")).expect_err("read refused");
            assert_eq!(denied.raw_os_error(), Some(libc::EACCES));
            let denied = fs::read_dir(work.join("other")).expect_err("listing refused");
            assert_eq!(denied.raw_os_error(), Some(libc::EACCES));
            let denied = fs::File::create(work.join("other/new")).expect_err("create refused");
            assert_eq!(denied.raw_os_error(), Some(libc::EACCES));
        })
        .join()
        .expect("the restricted thread");
        // This thread was never restricted.
        assert_eq!(fs::read(dir.join("other/f")).expect("reads"), b"o");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_rule_allows_that_file_only() {
        if !available_to_test("a_file_rule_allows_that_file_only", 1) {
            return;
        }
        let dir = scratch("file");
        let work = dir.clone();
        std::thread::spawn(move || {
            apply(&Rules {
                read: vec![work.join("allowed/f")],
                ..Rules::default()
            })
            .expect("applies");
            assert_eq!(fs::read(work.join("allowed/f")).expect("reads"), b"a");
            assert!(fs::read(work.join("readonly/f")).is_err());
        })
        .join()
        .expect("the restricted thread");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_ruleset_with_no_rules_refuses_all_disk_access() {
        if !available_to_test("a_ruleset_with_no_rules_refuses_all_disk_access", 1) {
            return;
        }
        let dir = scratch("empty");
        let work = dir.clone();
        std::thread::spawn(move || {
            apply(&Rules::default()).expect("applies");
            assert!(fs::read(work.join("allowed/f")).is_err());
            assert!(fs::File::open("/etc/hostname").is_err());
        })
        .join()
        .expect("the restricted thread");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_abstract_socket_scope_refuses_a_connection_to_a_socket_outside() {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
        if !available_to_test(
            "the_abstract_socket_scope_refuses_a_connection_to_a_socket_outside",
            6,
        ) {
            return;
        }
        let name = format!("crypthix-scope-{}", std::process::id());
        let addr = SocketAddr::from_abstract_name(name.as_bytes()).expect("addr");
        let _listener = UnixListener::bind_addr(&addr).expect("binds outside");
        std::thread::spawn(move || {
            apply(&Rules::default()).expect("applies");
            let refused = UnixStream::connect_addr(&addr).expect_err("refused");
            assert_eq!(refused.raw_os_error(), Some(libc::EPERM));
        })
        .join()
        .expect("the restricted thread");
    }
}
