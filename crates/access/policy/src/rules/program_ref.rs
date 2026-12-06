//! How a rule names a program (M-3).

use std::error::Error;
use std::fmt;
use std::str::FromStr;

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

/// The `kind` of a program entry is not `tool`, `interpreter`, `editor` or `browser`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct UnknownKind;

impl fmt::Display for UnknownKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unknown program kind")
    }
}

impl Error for UnknownKind {}

impl FromStr for ProgramKind {
    type Err = UnknownKind;

    /// Reads the `kind` key of a program entry.
    fn from_str(name: &str) -> Result<Self, UnknownKind> {
        match name {
            "tool" => Ok(ProgramKind::Tool),
            "interpreter" => Ok(ProgramKind::Interpreter),
            "editor" => Ok(ProgramKind::Editor),
            "browser" => Ok(ProgramKind::Browser),
            _ => Err(UnknownKind),
        }
    }
}

/// Names of editors, IDEs and Electron applications (M-26): no secrets by default.
const EDITORS: [&[u8]; 56] = [
    b"code",
    b"code-oss",
    b"code-insiders",
    b"codium",
    b"cursor",
    b"windsurf",
    b"electron",
    b"vscodium",
    b"zed",
    b"zeditor",
    b"sublime_text",
    b"subl",
    b"atom",
    b"emacs",
    b"nvim",
    b"vim",
    b"gvim",
    b"hx",
    b"idea",
    b"pycharm",
    b"webstorm",
    b"clion",
    b"goland",
    b"rustrover",
    b"phpstorm",
    b"rider",
    b"rubymine",
    b"datagrip",
    b"slack",
    b"discord",
    b"obsidian",
    b"signal-desktop",
    b"teams",
    b"notion",
    b"postman",
    b"insomnia",
    b"kate",
    b"kwrite",
    b"gedit",
    b"gnome-text-editor",
    b"geany",
    b"mousepad",
    b"helix",
    b"micro",
    b"nano",
    b"kakoune",
    b"theia",
    b"code-tunnel",
    b"vscode",
    b"element-desktop",
    b"spotify",
    b"mattermost-desktop",
    b"logseq",
    b"joplin",
    b"bitwarden",
    b"1password",
];
/// Names of browsers (M-26): no secrets by default.
const BROWSERS: [&[u8]; 32] = [
    b"firefox",
    b"firefox-bin",
    b"firefox-esr",
    b"chromium",
    b"chromium-browser",
    b"chrome",
    b"google-chrome",
    b"google-chrome-stable",
    b"google-chrome-beta",
    b"brave",
    b"brave-browser",
    b"vivaldi",
    b"vivaldi-stable",
    b"librewolf",
    b"epiphany",
    b"msedge",
    b"microsoft-edge",
    b"microsoft-edge-stable",
    b"opera",
    b"falkon",
    b"qutebrowser",
    b"tor-browser",
    b"waterfox",
    b"floorp",
    b"thorium-browser",
    b"ungoogled-chromium",
    b"zen",
    b"zen-browser",
    b"mullvad-browser",
    b"iceweasel",
    b"palemoon",
    b"midori",
];

impl ProgramKind {
    /// The kind of the program at `path`, from its file name with any version suffix taken off
    /// (`program_stem`: `python3.13t`, `gawk-5.3.1`, `lua5.4`). Only a default for a rule
    /// that names a path: an entry that declares a kind overrides it. A name this does not
    /// know is a [`ProgramKind::Tool`]; [`ProgramKind::needs_declared_kind`] tells that apart.
    #[must_use]
    pub fn of_path(path: &[u8]) -> Self {
        let name = path.rsplit(|byte| *byte == b'/').next().unwrap_or_default();
        // Capitalised names (`Code`, `Cursor`, `Firefox`) are the same programs.
        let lower = program_stem(name).to_ascii_lowercase();
        match lower.as_slice() {
            b"python" | b"pypy" | b"ruby" | b"perl" | b"php" | b"lua" | b"luajit" | b"tclsh"
            | b"wish" | b"node" | b"nodejs" | b"pip" | b"julia" | b"guile" | b"deno" | b"bun"
            | b"java" | b"jshell" | b"groovy" | b"kotlin" | b"scala" | b"dotnet" | b"go" | b"r"
            | b"rscript" | b"bash" | b"sh" | b"zsh" | b"fish" | b"dash" | b"ksh" | b"mksh"
            | b"csh" | b"tcsh" | b"busybox" | b"npm" | b"npx" | b"yarn" | b"pnpm" | b"uv"
            | b"uvx" | b"pipx" | b"poetry" | b"cargo" | b"make" | b"gmake" | b"just" | b"rake"
            | b"bundle" | b"gem" | b"composer" | b"gradle" | b"mvn" | b"awk" | b"gawk"
            | b"mawk" | b"nawk" | b"expect" | b"env" | b"xargs" => ProgramKind::Interpreter,
            name if EDITORS.contains(&name) => ProgramKind::Editor,
            name if BROWSERS.contains(&name) => ProgramKind::Browser,
            _ => ProgramKind::Tool,
        }
    }

    /// Whether a program of this kind and at `path` may be left without a declared kind: its
    /// name is one [`ProgramKind::of_path`] knows as something other than a tool, or it lives
    /// in a directory of the system's own tools (`/usr/bin`, `/usr/sbin`, `/bin`, `/sbin`,
    /// `/usr/local/bin`, `/usr/local/sbin`). Anything else could be an editor, a browser or an
    /// interpreter under a name this table has never seen, and a rule that grants a secret to
    /// it must say what it is (M-25, M-26).
    #[must_use]
    pub fn needs_declared_kind(path: &[u8]) -> bool {
        const SYSTEM: [&[u8]; 6] = [
            b"/usr/bin/",
            b"/usr/sbin/",
            b"/bin/",
            b"/sbin/",
            b"/usr/local/bin/",
            b"/usr/local/sbin/",
        ];
        Self::of_path(path) == ProgramKind::Tool
            && !SYSTEM.iter().any(|dir| {
                path.strip_prefix(*dir)
                    .is_some_and(|name| !name.contains(&b'/'))
            })
    }
}

/// A program's file name without a version suffix: trailing digits, `.`, `-` and `_`, and one
/// letter after a digit (`python3.13t` and `python3.13d` are `python`, `gawk-5.3.1` is `gawk`,
/// `lua5.4` is `lua`). The launch check and the kind table read names through this one function,
/// so they cannot drift apart.
#[must_use]
pub(crate) fn program_stem(name: &[u8]) -> &[u8] {
    let name = match name {
        [.., digit, letter] if digit.is_ascii_digit() && letter.is_ascii_lowercase() => {
            name.get(..name.len() - 1).unwrap_or_default()
        }
        _ => name,
    };
    let end = name
        .iter()
        .rposition(|byte| !(byte.is_ascii_digit() || matches!(byte, b'.' | b'-' | b'_')))
        .map_or(0, |last| last + 1);
    name.get(..end).unwrap_or_default()
}

/// A program as a rule names it: a path in a place only root writes, or a hash of the content.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum ProgramRef {
    /// An absolute path under one of the [`SYSTEM_PREFIXES`]. It matches a caller whose
    /// executable is at that path, is owned by root and writable by no one else, and whose
    /// every parent directory is owned by root and writable by no one else, which is checked
    /// when the rule is matched. It never matches a binary that a user can replace (T-04).
    Path(Vec<u8>),
    /// The hash of the executable's content, whatever its path: the way to name a program that
    /// lives anywhere else (`hash:` and 64 lower-case hex digits).
    Hash(ExeHash),
}

/// The longest program path.
pub const MAX_PROGRAM_PATH: usize = 4096;

/// The only places a rule may name a program by path: the system's own directories. A program
/// anywhere else (`/opt`, `/usr/local`, `/srv`, a home, another mount) needs a pinned hash (M-3).
pub const SYSTEM_PREFIXES: [&str; 6] = [
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/lib/",
    "/usr/libexec/",
    "/bin/",
    "/sbin/",
];

impl ProgramRef {
    /// Reads a reference. `None` when it is not a canonical absolute path under one of the
    /// [`SYSTEM_PREFIXES`], or not `hash:` and 64 lower-case hex digits.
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
        let system = SYSTEM_PREFIXES
            .iter()
            .any(|prefix| text.starts_with(prefix));
        (canonical && system).then(|| ProgramRef::Path(bytes.to_vec()))
    }

    /// Whether the caller is this program and may be trusted as it: in the daemon's namespaces,
    /// not launched in a way that makes it untrusted (M-17), and, for a path, protected, its
    /// parent directories included.
    #[must_use]
    pub fn matches_trusted(&self, caller: &ProcessIdentity) -> bool {
        if caller.placement != Placement::Host || self.launch_refused(caller) {
            return false;
        }
        match self {
            ProgramRef::Path(path) => {
                caller.exe_protected && caller.exe_path == *path && parents_protected(path)
            }
            ProgramRef::Hash(hash) => caller.program.hash == *hash,
        }
    }

    /// Whether the launch of `caller` makes it untrusted for this reference: any flag but the
    /// `HARMLESS_FLAGS`, and for a hash also [`LaunchFlag::UnparsedArguments`]. A hash
    /// matches the same bytes under any name, so the name the check read the command line by
    /// says nothing about what the program is (a renamed copy of an interpreter).
    #[must_use]
    pub fn launch_refused(&self, caller: &ProcessIdentity) -> bool {
        launch_is_untrusted(caller)
            || matches!(self, ProgramRef::Hash(_))
                && caller.launch.contains(LaunchFlag::UnparsedArguments)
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

/// Whether every directory above `path` (up to `/`) is a directory, not a link, owned by root
/// and writable by no one else, so no user can put another file at `path`.
fn parents_protected(path: &[u8]) -> bool {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    let mut end = path.len();
    while let Some(slash) = path
        .get(..end)
        .and_then(|head| head.iter().rposition(|byte| *byte == b'/'))
    {
        let dir = if slash == 0 {
            &b"/"[..]
        } else {
            path.get(..slash).unwrap_or_default()
        };
        let protected = std::fs::symlink_metadata(std::ffi::OsStr::from_bytes(dir))
            .is_ok_and(|meta| meta.is_dir() && meta.uid() == 0 && meta.mode() & 0o022 == 0);
        if !protected {
            return false;
        }
        if slash == 0 {
            return true;
        }
        end = slash;
    }
    false
}

/// Whether `dir`, a folder of a search path, can hold only what root put there: every folder
/// above it is a root-owned folder, not a link, that only root can write, and the folder it
/// names (through a link that lies in such a folder, as `/bin` does) is root-owned and closed to
/// group and others too (the same rule as for an executable).
pub(crate) fn search_dir_is_protected(dir: &[u8]) -> bool {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    let named = std::ffi::OsStr::from_bytes(dir);
    if !parents_protected(dir) {
        return false;
    }
    let Ok(real) = std::fs::canonicalize(named) else {
        return false;
    };
    let real_bytes = real.as_os_str().as_bytes();
    std::fs::metadata(&real)
        .is_ok_and(|meta| meta.is_dir() && meta.uid() == 0 && meta.mode() & 0o022 == 0)
        && parents_protected(real_bytes)
}

/// The launch flags that do not make a caller untrusted by themselves: a lifecycle script, a
/// search path folder anyone can write and a variable of no family known to steer a program
/// only withdraw a secret grant, a secret ask and a steering write (M-25, M-17, M-6; see
/// `launch_is_untrusted_for_secrets`), and the operands of a program the check has no parser
/// for refuse a hash match and an interpreter grant only.
const HARMLESS_FLAGS: [LaunchFlag; 5] = [
    LaunchFlag::LifecycleScript,
    LaunchFlag::UnlistedVariable,
    LaunchFlag::UnsafeSearchPath,
    LaunchFlag::UnparsedArguments,
    LaunchFlag::FileOperands,
];

/// Whether the launch of `caller` makes it untrusted for any rule (M-17): every flag but the
/// `HARMLESS_FLAGS`, so a flag added later is untrusted until it is judged harmless.
#[must_use]
pub fn launch_is_untrusted(caller: &ProcessIdentity) -> bool {
    caller.launch.any_except(&HARMLESS_FLAGS)
}

/// Whether the launch of `caller` makes it untrusted for a secret-class path or a steering
/// write (M-17, M-25, M-6): every flag but the operands of a program the check has no parser
/// for, so a lifecycle script and a variable of no known family are refused too.
#[must_use]
pub fn launch_is_untrusted_for_secrets(caller: &ProcessIdentity) -> bool {
    caller.launch.any_except(&[LaunchFlag::UnparsedArguments])
}

/// Whether the launch of `caller` makes it untrusted for a steering write (M-6, M-17): as for a
/// secret, but a command line that names a file for git, scp or sftp to read
/// ([`LaunchFlag::FileOperands`]) does not matter, since a write is not a read: `git checkout`
/// writes the files of the user's own project.
#[must_use]
pub fn launch_is_untrusted_for_steering(caller: &ProcessIdentity) -> bool {
    caller
        .launch
        .any_except(&[LaunchFlag::UnparsedArguments, LaunchFlag::FileOperands])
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
            integrity: crate::identity::BinaryIntegrity::NONE,
            uids: [1000; 4],
            cgroup: None,
            ancestors: Vec::new(),
            ancestry: Ancestry::Complete,
            launch: LaunchFlags::none(),
            has_tty: true,
            placement: Placement::Host,
            mode: HardeningMode::Degraded,
            exec_record: crypthix_hardening::bpf::exec_check::RecordVerdict::Missing,
            evidence: crate::identity::AgentEvidence::default(),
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
            assert_eq!(name.parse::<ProgramKind>(), Ok(kind));
        }
        assert_eq!("Tool".parse::<ProgramKind>(), Err(UnknownKind));
        assert_eq!("".parse::<ProgramKind>(), Err(UnknownKind));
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
            ("/usr/bin/firefox-bin", ProgramKind::Browser),
            (
                "/opt/google/chrome/google-chrome-stable",
                ProgramKind::Browser,
            ),
            ("/usr/bin/brave-browser", ProgramKind::Browser),
            ("/usr/bin/chromium-browser", ProgramKind::Browser),
            ("/usr/bin/opera", ProgramKind::Browser),
            ("/usr/bin/code-insiders", ProgramKind::Editor),
            ("/usr/bin/sublime_text", ProgramKind::Editor),
            ("/usr/bin/emacs", ProgramKind::Editor),
            ("/usr/bin/nvim", ProgramKind::Editor),
            ("/opt/slack/slack", ProgramKind::Editor),
            ("/usr/bin/discord", ProgramKind::Editor),
            ("/usr/bin/obsidian", ProgramKind::Editor),
            ("/usr/bin/lua5.4", ProgramKind::Interpreter),
            ("/usr/bin/luajit", ProgramKind::Interpreter),
            ("/usr/bin/tclsh8.6", ProgramKind::Interpreter),
            ("/usr/bin/awk", ProgramKind::Interpreter),
            ("/usr/bin/gawk", ProgramKind::Interpreter),
            ("/usr/bin/Rscript", ProgramKind::Interpreter),
            ("/usr/bin/julia", ProgramKind::Interpreter),
            ("/usr/bin/node20", ProgramKind::Interpreter),
            ("/usr/bin/env", ProgramKind::Interpreter),
            // Version suffixes and variants are read through one stem.
            ("/usr/bin/gawk-5.3.1", ProgramKind::Interpreter),
            ("/usr/bin/python3.13t", ProgramKind::Interpreter),
            ("/usr/bin/mksh", ProgramKind::Interpreter),
            ("/usr/bin/deno", ProgramKind::Interpreter),
            ("/usr/bin/python3-config", ProgramKind::Tool),
        ] {
            assert_eq!(ProgramKind::of_path(path.as_bytes()), kind, "{path}");
        }
    }

    #[test]
    fn a_stem_drops_only_a_version_suffix() {
        for (name, stem) in [
            ("python3", "python"),
            ("python3.13t", "python"),
            ("python3.12d", "python"),
            ("gawk-5.3.1", "gawk"),
            ("lua5.4", "lua"),
            ("node_22", "node"),
            ("sh", "sh"),
            ("pythonista", "pythonista"),
            ("python3-config", "python3-config"),
            ("7", ""),
            ("", ""),
        ] {
            assert_eq!(program_stem(name.as_bytes()), stem.as_bytes(), "{name}");
        }
    }

    #[test]
    fn a_hash_match_refuses_arguments_the_check_cannot_read() {
        let mut copy = identity("/tmp/x", 7);
        copy.exe_protected = false;
        copy.launch.insert(LaunchFlag::UnparsedArguments);
        let pinned = ProgramRef::Hash(hash(7));
        assert!(!launch_is_untrusted(&copy));
        assert!(pinned.launch_refused(&copy));
        assert!(
            !pinned.matches_trusted(&copy),
            "a renamed copy is any program"
        );
        assert!(pinned.matches_named(&copy), "a deny still names it");
        let mut cat = identity("/usr/bin/ssh", 1);
        cat.launch.insert(LaunchFlag::UnparsedArguments);
        let rule = ProgramRef::parse("/usr/bin/ssh").expect("valid");
        assert!(
            rule.matches_trusted(&cat),
            "a system path names the program"
        );
    }

    #[test]
    fn a_program_of_an_unknown_name_outside_the_system_tools_needs_a_kind() {
        for (path, needs) in [
            ("/usr/bin/ssh", false),
            ("/usr/sbin/sshd", false),
            ("/bin/cat", false),
            ("/usr/local/bin/tool", false),
            ("/opt/slack/slack", false),
            ("/opt/tool/bin/tool", true),
            ("/opt/tool", true),
            ("/usr/bin/sub/tool", true),
            ("/usr/lib/tool", true),
            ("/snap/bin/tool", true),
        ] {
            assert_eq!(
                ProgramKind::needs_declared_kind(path.as_bytes()),
                needs,
                "{path}"
            );
        }
    }

    #[test]
    fn the_longest_program_path_is_exact() {
        let path = |len: usize| format!("/usr/bin/{}", "a".repeat(len - "/usr/bin/".len()));
        assert!(ProgramRef::parse(&path(MAX_PROGRAM_PATH)).is_some());
        assert_eq!(ProgramRef::parse(&path(MAX_PROGRAM_PATH + 1)), None);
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
        for good in [
            "/usr/sbin/sshd",
            "/usr/lib/git-core/git-remote-http",
            "/usr/libexec/x",
            "/bin/sh",
            "/sbin/x",
        ] {
            assert!(ProgramRef::parse(good).is_some(), "{good}");
        }
        for bad in [
            // Only the system's own directories: anywhere else needs a hash.
            "/opt/tool/bin/tool",
            "/usr/local/bin/tool",
            "/srv/tool",
            "/var/lib/x",
            "/usr/lib64/x",
            "/usr/binx/tool",
            "/nix/store/x/bin/tool",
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
            LaunchFlag::InlineCode,
            LaunchFlag::InterpreterHook,
            LaunchFlag::ToolOverride,
            LaunchFlag::UnparsedOptions,
            LaunchFlag::UntrustedFileSystem,
            LaunchFlag::ForeignLocation,
        ] {
            let mut caller = identity("/usr/bin/ssh", 1);
            let mut flags = LaunchFlags::none();
            flags.insert(flag);
            caller.launch = flags;
            assert!(launch_is_untrusted(&caller), "{flag:?}");
            assert!(!rule.matches_trusted(&caller), "{flag:?}");
        }
        // The harmless ones only withdraw secret or interpreter grants, which the policy does.
        for flag in HARMLESS_FLAGS {
            let mut caller = identity("/usr/bin/ssh", 1);
            caller.launch.insert(flag);
            assert!(!launch_is_untrusted(&caller), "{flag:?}");
            caller.launch.insert(LaunchFlag::Traced);
            assert!(launch_is_untrusted(&caller), "{flag:?} with another");
        }
        assert!(!launch_is_untrusted(&identity("/usr/bin/ssh", 1)));
    }

    #[test]
    fn a_path_is_trusted_only_below_directories_root_keeps() {
        assert!(parents_protected(b"/usr/bin/ssh"));
        assert!(parents_protected(b"/usr/bin/a-name-that-need-not-exist"));
        assert!(
            !parents_protected(b"/usr/bin/no-such-dir/tool"),
            "a missing directory"
        );
        // The crate's own directory belongs to the user who builds it, not root.
        let own = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
        assert!(!parents_protected(own.as_bytes()));
        assert!(!parents_protected(b"relative/tool"));
        let rule = ProgramRef::Path(own.as_bytes().to_vec());
        let caller = identity(own, 1);
        assert!(
            !rule.matches_trusted(&caller),
            "a protected file in a user's directory"
        );
        assert!(rule.matches_named(&caller));
    }

    #[test]
    fn editors_electron_apps_and_browsers_of_any_case_are_never_tools() {
        // M-26: the table must not miss the usual ones, in any capitalisation.
        for name in [
            "Code",
            "CURSOR",
            "Cursor",
            "windsurf",
            "kate",
            "kwrite",
            "gedit",
            "gnome-text-editor",
            "geany",
            "mousepad",
            "helix",
            "micro",
            "nano",
            "kakoune",
            "theia",
            "code-tunnel",
            "vscode",
            "electron33",
            "element-desktop",
            "spotify",
            "mattermost-desktop",
            "logseq",
            "joplin",
            "bitwarden",
            "1password",
        ] {
            let path = format!("/opt/app/{name}");
            assert_eq!(
                ProgramKind::of_path(path.as_bytes()),
                ProgramKind::Editor,
                "{name}"
            );
        }
        for name in [
            "Firefox",
            "Google-Chrome",
            "thorium-browser",
            "ungoogled-chromium",
            "zen",
            "zen-browser",
            "mullvad-browser",
            "iceweasel",
            "palemoon",
            "midori",
        ] {
            let path = format!("/opt/app/{name}");
            assert_eq!(
                ProgramKind::of_path(path.as_bytes()),
                ProgramKind::Browser,
                "{name}"
            );
        }
        for name in ["cat", "git", "ssh", "rustc", "nanoc", "microsoft-thing"] {
            let path = format!("/usr/bin/{name}");
            assert_eq!(
                ProgramKind::of_path(path.as_bytes()),
                ProgramKind::Tool,
                "{name}"
            );
        }
    }
}
