//! How a rule names a program (M-3).

use crate::identity::{ExeHash, LaunchFlag, Placement, ProcessIdentity};

/// What a program is, for the rules that depend on it.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum ProgramKind {
    /// An ordinary tool.
    Tool,
    /// A program that runs code it is given: a shell, `python3`, `node`, a package manager
    /// (M-25).
    Interpreter,
    /// An editor or an Electron application: never given secrets by default (M-26).
    Editor,
    /// A browser: never given secrets by default (M-26).
    Browser,
}

impl ProgramKind {
    /// Reads the `kind` key of a program entry.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "tool" => Some(ProgramKind::Tool),
            "interpreter" => Some(ProgramKind::Interpreter),
            "editor" => Some(ProgramKind::Editor),
            "browser" => Some(ProgramKind::Browser),
            _ => None,
        }
    }

    /// The kind of the program at `path`, from its file name. Only a default for a rule that
    /// names a path: an entry that declares a kind overrides it.
    #[must_use]
    pub fn of_path(path: &[u8]) -> Self {
        let name = path.rsplit(|byte| *byte == b'/').next().unwrap_or_default();
        let versioned = |stem: &[u8]| {
            name.strip_prefix(stem).is_some_and(|rest| {
                rest.iter()
                    .all(|byte| byte.is_ascii_digit() || *byte == b'.')
            })
        };
        if versioned(b"python") || versioned(b"ruby") || versioned(b"perl") || versioned(b"php") {
            return ProgramKind::Interpreter;
        }
        match name {
            b"node" | b"nodejs" | b"deno" | b"bun" | b"lua" | b"java" | b"bash" | b"sh"
            | b"zsh" | b"fish" | b"dash" | b"ksh" | b"npm" | b"npx" | b"yarn" | b"pnpm"
            | b"pip" | b"pip3" | b"uv" | b"cargo" | b"make" => ProgramKind::Interpreter,
            b"code" | b"code-oss" | b"codium" | b"cursor" | b"windsurf" | b"electron"
            | b"vscodium" | b"zed" => ProgramKind::Editor,
            b"firefox" | b"chromium" | b"chrome" | b"google-chrome" | b"brave" | b"vivaldi"
            | b"librewolf" | b"epiphany" | b"msedge" => ProgramKind::Browser,
            _ => ProgramKind::Tool,
        }
    }
}

/// A program as a rule names it: a path in a place only root writes, or a hash of the content.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum ProgramRef {
    /// An absolute path. It matches a caller whose executable is at that path and is owned by
    /// root and writable by no one else, which is checked on the file the caller runs. It never
    /// matches a binary that a user can replace (T-04).
    Path(Vec<u8>),
    /// The hash of the executable's content, whatever its path: the way to name a program that
    /// lives where a user can write (`hash:` and 64 lower-case hex digits).
    Hash(ExeHash),
}

/// Places a rule may not name a program in, since a user can write there: a rule on such a path
/// needs a pinned hash instead (M-3).
/// The longest program path.
const MAX_PROGRAM_PATH: usize = 4096;

const WRITABLE_PREFIXES: [&str; 8] = [
    "/home/",
    "/tmp/",
    "/var/tmp/",
    "/dev/shm/",
    "/run/user/",
    "/mnt/",
    "/media/",
    "/var/lib/",
];

impl ProgramRef {
    /// Reads a reference. `None` when it is not a canonical absolute path outside the places a
    /// user can write, or not `hash:` and 64 lower-case hex digits.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        if let Some(digits) = text.strip_prefix("hash:") {
            return ExeHash::from_hex(digits).map(ProgramRef::Hash);
        }
        let bytes = text.as_bytes();
        let canonical = bytes.len() <= MAX_PROGRAM_PATH
            && bytes.first() == Some(&b'/')
            && bytes.iter().all(|byte| *byte >= 0x20 && *byte != 0x7f)
            && bytes.get(1..).is_some_and(|rest| {
                rest.split(|byte| *byte == b'/')
                    .all(|part| !part.is_empty() && part != b"." && part != b"..")
            });
        let writable = WRITABLE_PREFIXES
            .iter()
            .any(|prefix| text.starts_with(prefix));
        (canonical && !writable).then(|| ProgramRef::Path(bytes.to_vec()))
    }

    /// Whether the caller is this program and may be trusted as it: in the daemon's namespaces,
    /// not launched in a way that makes it untrusted (M-17), and, for a path, protected.
    #[must_use]
    pub fn matches_trusted(&self, caller: &ProcessIdentity) -> bool {
        if caller.placement != Placement::Host || launch_is_untrusted(caller) {
            return false;
        }
        match self {
            ProgramRef::Path(path) => caller.exe_protected && caller.exe_path == *path,
            ProgramRef::Hash(hash) => caller.program.hash == *hash,
        }
    }

    /// Whether the caller is this program as far as a rule that denies cares: the path or the
    /// hash, with nothing else asked.
    #[must_use]
    pub fn matches_named(&self, caller: &ProcessIdentity) -> bool {
        match self {
            ProgramRef::Path(path) => caller.exe_path == *path,
            ProgramRef::Hash(hash) => caller.program.hash == *hash,
        }
    }
}

/// Whether the launch of `caller` makes it untrusted for any rule (M-17): the flags that mean
/// what runs is not what the hash says.
#[must_use]
pub fn launch_is_untrusted(caller: &ProcessIdentity) -> bool {
    [
        LaunchFlag::LoaderEnvironment,
        LaunchFlag::GconvPath,
        LaunchFlag::Traced,
        LaunchFlag::Loader,
        LaunchFlag::MemfdExe,
        LaunchFlag::DeletedExe,
        LaunchFlag::EnvironmentUnreadable,
    ]
    .into_iter()
    .any(|flag| caller.launch.contains(flag))
}

#[cfg(test)]
pub(crate) mod test_support {
    use crate::identity::{
        Ancestry, ExeHash, FileId, HardeningMode, LaunchFlags, Placement, ProcessIdentity,
        ProgramId,
    };

    /// An identity for tests: program `/usr/bin/<name>` owned by root, interactive, in the
    /// daemon's namespaces.
    pub(crate) fn identity(path: &str, hash_byte: u8) -> ProcessIdentity {
        ProcessIdentity {
            pid: 4242,
            start_ticks: 1,
            program: ProgramId {
                file: FileId {
                    dev: 1,
                    ino: u64::from(hash_byte),
                },
                hash: hash(hash_byte),
            },
            exe_path: path.as_bytes().to_vec(),
            exe_protected: true,
            uids: [1000; 4],
            cgroup: None,
            ancestors: Vec::new(),
            ancestry: Ancestry::Complete,
            launch: LaunchFlags::none(),
            has_tty: true,
            placement: Placement::Host,
            mode: HardeningMode::Degraded,
        }
    }

    pub(crate) fn hash(byte: u8) -> ExeHash {
        ExeHash::from_hex(&format!("{byte:02x}").repeat(32)).expect("hex")
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{hash, identity};
    use super::*;
    use crate::identity::LaunchFlags;

    #[test]
    fn kinds_come_from_names_and_file_names() {
        for (name, kind) in [
            ("tool", ProgramKind::Tool),
            ("interpreter", ProgramKind::Interpreter),
            ("editor", ProgramKind::Editor),
            ("browser", ProgramKind::Browser),
        ] {
            assert_eq!(ProgramKind::from_name(name), Some(kind));
        }
        assert_eq!(ProgramKind::from_name("Tool"), None);
        for (path, kind) in [
            ("/usr/bin/python3", ProgramKind::Interpreter),
            ("/usr/bin/python3.12", ProgramKind::Interpreter),
            ("/usr/bin/node", ProgramKind::Interpreter),
            ("/usr/bin/bash", ProgramKind::Interpreter),
            ("/usr/bin/npm", ProgramKind::Interpreter),
            ("/usr/bin/code", ProgramKind::Editor),
            ("/usr/bin/cursor", ProgramKind::Editor),
            ("/usr/bin/codium", ProgramKind::Editor),
            ("/usr/bin/firefox", ProgramKind::Browser),
            ("/usr/bin/chromium", ProgramKind::Browser),
            ("/usr/bin/ssh", ProgramKind::Tool),
            ("/usr/bin/git", ProgramKind::Tool),
            ("/usr/bin/pythonista", ProgramKind::Tool),
        ] {
            assert_eq!(ProgramKind::of_path(path.as_bytes()), kind, "{path}");
        }
    }

    #[test]
    fn a_reference_is_a_canonical_protected_path_or_a_hash() {
        assert_eq!(
            ProgramRef::parse("/usr/bin/ssh"),
            Some(ProgramRef::Path(b"/usr/bin/ssh".to_vec()))
        );
        assert_eq!(
            ProgramRef::parse(&format!("hash:{}", "ab".repeat(32))),
            Some(ProgramRef::Hash(hash(0xab)))
        );
        for bad in [
            "",
            "ssh",
            "usr/bin/ssh",
            "/usr/bin/../bin/ssh",
            "/usr/./bin/ssh",
            "/usr//bin/ssh",
            "/usr/bin/ssh/",
            "/home/me/bin/tool",
            "/tmp/x",
            "/var/tmp/x",
            "/dev/shm/x",
            "/run/user/1000/x",
            "/mnt/disk/x",
            "/usr/bin/a\0b",
            "/usr/bin/a\nb",
            "hash:",
            "hash:AB",
            &format!("hash:{}", "AB".repeat(32)),
            &format!("hash:{}", "ab".repeat(31)),
            "sha256:abcd",
        ] {
            assert_eq!(ProgramRef::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_path_matches_only_a_protected_executable_at_that_path() {
        let rule = ProgramRef::parse("/usr/bin/ssh").expect("valid");
        let ssh = identity("/usr/bin/ssh", 1);
        assert!(rule.matches_trusted(&ssh));
        assert!(rule.matches_named(&ssh));
        let other_path = identity("/usr/bin/scp", 1);
        assert!(
            !rule.matches_trusted(&other_path),
            "the same hash at another path"
        );
        assert!(!rule.matches_named(&other_path));
        let mut replaceable = identity("/usr/bin/ssh", 1);
        replaceable.exe_protected = false;
        assert!(
            !rule.matches_trusted(&replaceable),
            "a binary a user can replace"
        );
        assert!(rule.matches_named(&replaceable), "a deny still names it");
    }

    #[test]
    fn a_hash_matches_the_content_at_any_path() {
        let rule = ProgramRef::parse(&format!("hash:{}", "07".repeat(32))).expect("valid");
        let mut pinned = identity("/home/me/.local/bin/tool", 7);
        pinned.exe_protected = false;
        assert!(rule.matches_trusted(&pinned));
        assert!(!rule.matches_trusted(&identity("/home/me/.local/bin/tool", 8)));
    }

    #[test]
    fn nothing_foreign_or_launched_untrusted_matches_as_trusted() {
        let rule = ProgramRef::parse("/usr/bin/ssh").expect("valid");
        let mut foreign = identity("/usr/bin/ssh", 1);
        foreign.placement = Placement::Foreign;
        assert!(!rule.matches_trusted(&foreign));
        assert!(rule.matches_named(&foreign));
        for flag in [
            LaunchFlag::LoaderEnvironment,
            LaunchFlag::GconvPath,
            LaunchFlag::Traced,
            LaunchFlag::Loader,
            LaunchFlag::MemfdExe,
            LaunchFlag::DeletedExe,
            LaunchFlag::EnvironmentUnreadable,
        ] {
            let mut caller = identity("/usr/bin/ssh", 1);
            let mut flags = LaunchFlags::none();
            flags.insert(flag);
            caller.launch = flags;
            assert!(launch_is_untrusted(&caller), "{flag:?}");
            assert!(!rule.matches_trusted(&caller), "{flag:?}");
        }
        assert!(!launch_is_untrusted(&identity("/usr/bin/ssh", 1)));
    }
}
