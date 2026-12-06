//! Files a tool writes next to a file and that hold what it holds (A9, M-27, T-70).
//!
//! An editor's swap, backup and undo files, a build tool's cache beside its source: they are
//! made through the mount, so they are encrypted like everything else in the vault, but they
//! would get the ordinary class, which compresses and caches them and lets a program that may
//! not read the secret read its copy. A [`ShadowSet`] names, from a path, the files it may be
//! a copy of, so that the policy gives it their class and judges it by theirs.
//!
//! A pattern is a file name with one `{}` for the name of the shadowed file, for example
//! `.{}.swp`, or `folder/prefix{}suffix` for a file in a folder beside the shadowed one
//! (`.history/{}.old`). Matching ignores ASCII case, as every path rule does.

use std::fmt;
use std::mem;

use crate::rules::NormalPath;

/// The version of the shipped list. A change to the list raises it.
pub const SHADOW_LIST_VERSION: u32 = 1;
/// The most patterns a policy may add.
pub const MAX_SHADOW_EXTRAS: usize = 64;
/// The longest pattern a policy may add.
pub const MAX_SHADOW_PATTERN: usize = 128;
/// How many steps a shadow of a shadow is followed.
const MAX_STEPS: usize = 3;
/// The most originals one path names.
const MAX_ORIGINALS: usize = 8;

/// The shipped patterns: Vim and Neovim (swap files `.sw?`, backups, undo), Emacs (auto-save,
/// lock), the `JetBrains` IDEs' safe write, `LibreOffice` and Kate locks and swaps, nano's emergency
/// save, and the `.bak`, `.orig` and `.rej` files of patch and merge tools.
pub const SHADOW_PATTERNS: [&str; 29] = [
    ".{}.swp",
    ".{}.swo",
    ".{}.swn",
    ".{}.swm",
    ".{}.swl",
    ".{}.swk",
    ".{}.swj",
    ".{}.swi",
    ".{}.swh",
    ".{}.swg",
    ".{}.swf",
    ".{}.swe",
    ".{}.swd",
    ".{}.swc",
    ".{}.swb",
    ".{}.swa",
    ".{}.un~",
    "{}~",
    "#{}#",
    ".#{}",
    "{}___jb_tmp___",
    "{}___jb_old___",
    "{}___jb_bak___",
    ".~lock.{}#",
    ".{}.kate-swp",
    "{}.bak",
    "{}.orig",
    "{}.rej",
    "{}.save",
];

/// The folder Python puts bytecode in, next to the source.
const PYCACHE: &[u8] = b"__pycache__";

/// A pattern the user wrote that is not valid.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BadShadow;

impl fmt::Display for BadShadow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a shadow pattern is not one `{}` in a file name of at most 128 bytes")
    }
}

impl std::error::Error for BadShadow {}

#[derive(Debug)]
enum Rule {
    /// `prefix{}suffix`, in the same folder as the original or in `folder` beside it.
    Affix {
        folder: Option<Vec<u8>>,
        prefix: Vec<u8>,
        suffix: Vec<u8>,
    },
    /// `__pycache__/<stem>.<tag>[.opt-N].pyc` for `<stem>.py`.
    Bytecode,
}

impl Rule {
    fn parse(text: &str) -> Result<Self, BadShadow> {
        if text.len() > MAX_SHADOW_PATTERN
            || text.chars().any(char::is_control)
            || text.matches("{}").count() != 1
            || text.matches('/').count() > 1
        {
            return Err(BadShadow);
        }
        let (folder, name) = match text.split_once('/') {
            Some((folder, name)) => (Some(folder), name),
            None => (None, text),
        };
        if folder.is_some_and(|f| f.is_empty() || f == "." || f == ".." || f.contains('{')) {
            return Err(BadShadow);
        }
        let (prefix, suffix) = name.split_once("{}").ok_or(BadShadow)?;
        if prefix.is_empty() && suffix.is_empty() || prefix.contains('{') || suffix.contains('}') {
            return Err(BadShadow);
        }
        Ok(Self::Affix {
            folder: folder.map(|f| f.to_ascii_lowercase().into_bytes()),
            prefix: prefix.to_ascii_lowercase().into_bytes(),
            suffix: suffix.to_ascii_lowercase().into_bytes(),
        })
    }

    /// The files this rule says `path` is a copy of: one, or two for a pattern that starts with a
    /// dot, since Vim adds no second dot to the swap file of a dot-named file (`.netrc.swp`).
    fn originals(&self, path: &NormalPath) -> Vec<NormalPath> {
        let Some((core, base)) = self.split(path) else {
            return Vec::new();
        };
        let mut cores = vec![core.clone()];
        if matches!(self, Rule::Affix { prefix, .. } if prefix.first() == Some(&b'.')) {
            let mut dotted = vec![b'.'];
            dotted.extend_from_slice(&core);
            cores.push(dotted);
        }
        let mut found = Vec::new();
        for core in cores {
            let mut original = base.clone();
            original.extend_from_slice(&core);
            if let Ok(original) = NormalPath::parse(&original) {
                found.push(original);
            }
        }
        found
    }

    /// The name inside the affixes, and the folder in front of the original.
    fn split(&self, path: &NormalPath) -> Option<(Vec<u8>, Vec<u8>)> {
        let count = path.segment_count();
        let name = path.segment(count.checked_sub(1)?);
        let bytes = path.as_bytes();
        let name_at = bytes.len() - name.len();
        let (core, base): (Vec<u8>, &[u8]) = match self {
            Rule::Affix {
                folder,
                prefix,
                suffix,
            } => {
                let inner = name
                    .strip_prefix(prefix.as_slice())?
                    .strip_suffix(suffix.as_slice())?;
                if inner.is_empty() || name.len() < prefix.len() + suffix.len() + 1 {
                    return None;
                }
                let start = prefix.len() + name_at;
                let core = bytes.get(start..start + inner.len())?.to_vec();
                match folder {
                    None => (core, bytes.get(..name_at)?),
                    Some(folder) => {
                        let up = count.checked_sub(2)?;
                        if path.segment(up) != folder.as_slice() {
                            return None;
                        }
                        (core, bytes.get(..name_at - folder.len() - 1)?)
                    }
                }
            }
            Rule::Bytecode => {
                let up = count.checked_sub(2)?;
                if path.segment(up) != PYCACHE {
                    return None;
                }
                let stem = name.strip_suffix(b".pyc")?;
                let stem = match stem.iter().rposition(|b| *b == b'.') {
                    Some(at) if stem.get(at + 1..)?.starts_with(b"opt-") => stem.get(..at)?,
                    _ => stem,
                };
                let at = stem.iter().rposition(|b| *b == b'.')?;
                let tag = stem.get(at + 1..)?;
                if at == 0
                    || tag.is_empty()
                    || !tag.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
                {
                    return None;
                }
                let mut core = bytes.get(name_at..name_at + at)?.to_vec();
                core.extend_from_slice(b".py");
                (core, bytes.get(..name_at - PYCACHE.len() - 1)?)
            }
        };
        Some((core, base.to_vec()))
    }
}

/// The patterns in force: the shipped ones and the policy's own.
#[derive(Debug)]
pub struct ShadowSet {
    rules: Vec<Rule>,
}

impl Default for ShadowSet {
    /// The shipped patterns alone.
    fn default() -> Self {
        // Setup code: the shipped list parses (a test pins it), and an empty set would be a
        // fail-open policy, so a list that did not parse stops the process instead.
        Self::new(&[]).expect("the shipped shadow patterns parse")
    }
}

impl ShadowSet {
    /// The shipped patterns and `extra`.
    ///
    /// # Errors
    ///
    /// [`BadShadow`] for a pattern that is not valid or too many of them.
    pub fn new(extra: &[String]) -> Result<Self, BadShadow> {
        if extra.len() > MAX_SHADOW_EXTRAS {
            return Err(BadShadow);
        }
        let mut rules = Vec::with_capacity(SHADOW_PATTERNS.len() + 1 + extra.len());
        for text in SHADOW_PATTERNS {
            rules.push(Rule::parse(text)?);
        }
        rules.push(Rule::Bytecode);
        for text in extra {
            rules.push(Rule::parse(text)?);
        }
        Ok(Self { rules })
    }

    /// The files `path` may be a copy of, nearest first, at most a few steps deep.
    #[must_use]
    pub fn originals(&self, path: &NormalPath) -> Vec<NormalPath> {
        let mut found: Vec<NormalPath> = Vec::new();
        let mut frontier: Vec<NormalPath> = Vec::new();
        self.step(path, path, &mut found, &mut frontier);
        for _ in 1..MAX_STEPS {
            if frontier.is_empty() {
                break;
            }
            for from in mem::take(&mut frontier) {
                self.step(&from, path, &mut found, &mut frontier);
            }
        }
        found
    }

    /// One step: the files `from` copies, added to `found` and to the next `frontier`.
    fn step(
        &self,
        from: &NormalPath,
        path: &NormalPath,
        found: &mut Vec<NormalPath>,
        frontier: &mut Vec<NormalPath>,
    ) {
        for rule in &self.rules {
            for original in rule.originals(from) {
                if original != *path && !found.contains(&original) && found.len() < MAX_ORIGINALS {
                    found.push(original.clone());
                    frontier.push(original);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(text: &str) -> NormalPath {
        NormalPath::parse(text.as_bytes()).expect("path")
    }

    fn originals(set: &ShadowSet, text: &str) -> Vec<String> {
        set.originals(&path(text))
            .iter()
            .map(|p| String::from_utf8_lossy(p.as_bytes()).into_owned())
            .collect()
    }

    fn shipped() -> ShadowSet {
        ShadowSet::new(&[]).expect("shipped")
    }

    #[test]
    fn what_each_known_tool_writes_names_the_file_it_copies() {
        let set = shipped();
        for (shadow, original) in [
            ("p/.a.txt.swp", "p/a.txt"),
            ("p/.a.txt.swo", "p/a.txt"),
            ("p/.a.txt.swn", "p/a.txt"),
            ("p/a.txt~", "p/a.txt"),
            ("p/.a.txt.un~", "p/a.txt"),
            ("p/#a.txt#", "p/a.txt"),
            ("p/.#a.txt", "p/a.txt"),
            ("p/a.txt___jb_tmp___", "p/a.txt"),
            ("p/a.txt___jb_old___", "p/a.txt"),
            ("p/a.txt___jb_bak___", "p/a.txt"),
            ("p/.~lock.a.odt#", "p/a.odt"),
            ("p/.a.txt.kate-swp", "p/a.txt"),
            ("p/a.txt.bak", "p/a.txt"),
            ("p/a.txt.orig", "p/a.txt"),
            ("p/a.txt.rej", "p/a.txt"),
            ("p/a.txt.save", "p/a.txt"),
            ("p/__pycache__/mod.cpython-312.pyc", "p/mod.py"),
            ("p/__pycache__/a.b.cpython-313.opt-1.pyc", "p/a.b.py"),
            ("__pycache__/top.cpython-312.pyc", "top.py"),
            ("P/.A.TXT.SWP", "P/A.TXT"),
        ] {
            assert_eq!(
                originals(&set, shadow).first().map(String::as_str),
                Some(original),
                "{shadow}"
            );
        }
    }

    #[test]
    fn ordinary_names_and_names_with_nothing_between_are_not_shadows() {
        let set = shipped();
        for plain in [
            "p/a.txt",
            "p/.swp",
            "p/~",
            "p/##",
            "p/.#",
            "p/.env",
            "p/a.pyc",
            "p/__pycache__/x.txt",
            "p/__pycache__/x.pyc",
            "p/.bak",
            "p/x.cpython-312.pyc",
            "readme",
        ] {
            assert!(originals(&set, plain).is_empty(), "{plain}");
        }
    }

    #[test]
    fn a_shadow_of_a_shadow_is_followed_a_few_steps_and_no_further() {
        let set = shipped();
        let chain = originals(&set, "p/.a.txt~.swp");
        assert_eq!(chain.first().map(String::as_str), Some("p/a.txt~"));
        assert!(chain.contains(&"p/a.txt".to_owned()), "{chain:?}");
        let deep = originals(&set, "p/a~~~~~~~~");
        assert!(deep.len() <= 3, "{deep:?}");
    }

    #[test]
    fn a_policy_adds_patterns_with_a_folder_and_never_a_bad_one() {
        let extra = vec![".{}.mine".to_owned(), ".history/{}.old".to_owned()];
        let set = ShadowSet::new(&extra).expect("valid");
        assert_eq!(
            originals(&set, "p/.a.mine").first().map(String::as_str),
            Some("p/a")
        );
        assert_eq!(originals(&set, "p/.history/a.old"), vec!["p/a".to_owned()]);
        for bad in [
            "",
            "{}",
            "no placeholder",
            "{}{}",
            "a/b/{}",
            "../{}x",
            "./{}x",
            "a{}/b",
            "{}\u{7}",
            "x/{}",
        ] {
            assert_eq!(
                ShadowSet::new(&[bad.to_owned()]).err(),
                Some(BadShadow),
                "{bad:?}"
            );
        }
        // The longest pattern is exactly MAX_SHADOW_PATTERN bytes; one more is refused.
        let exact = format!("{}{{}}", "a".repeat(MAX_SHADOW_PATTERN - 2));
        assert_eq!(exact.len(), MAX_SHADOW_PATTERN);
        assert!(ShadowSet::new(&[exact]).is_ok());
        let long = format!("{}{{}}", "a".repeat(MAX_SHADOW_PATTERN - 1));
        assert_eq!(long.len(), MAX_SHADOW_PATTERN + 1);
        assert!(ShadowSet::new(&[long]).is_err());
        let many: Vec<String> = (0..=MAX_SHADOW_EXTRAS)
            .map(|n| format!("{{}}.x{n}"))
            .collect();
        assert!(ShadowSet::new(&many).is_err());
        assert!(ShadowSet::new(&many[..MAX_SHADOW_EXTRAS]).is_ok());
    }

    #[test]
    fn the_swap_and_undo_files_of_a_dot_named_secret_name_it_with_its_dot() {
        // Vim adds no second dot when the name starts with one: `.netrc` is edited through
        // `.netrc.swp` (T-187, M-137).
        let set = shipped();
        for (shadow, original) in [
            ("home/u/.netrc.swp", "home/u/.netrc"),
            (".pgpass.swp", ".pgpass"),
            (".npmrc.un~", ".npmrc"),
            (".git-credentials.swo", ".git-credentials"),
            (".pypirc.kate-swp", ".pypirc"),
        ] {
            assert!(
                originals(&set, shadow).contains(&original.to_owned()),
                "{shadow}"
            );
        }
        let policy = Policy::default();
        for shadow in [
            ".netrc.swp",
            "home/u/.netrc.swp",
            ".pgpass.swp",
            ".npmrc.swp",
            ".git-credentials.swp",
            ".pypirc.swp",
            ".netrc.un~",
            ".netrc~",
        ] {
            assert_eq!(
                policy.class_of(&path(shadow)),
                PathClass::Secret,
                "{shadow}"
            );
            let python = identity("/usr/bin/python3", 1);
            assert_eq!(
                policy
                    .decide(&python, &path(shadow), Operation::Read)
                    .verdict,
                Verdict::Deny,
                "{shadow}"
            );
        }
    }

    #[test]
    fn the_shipped_list_is_pinned() {
        assert_eq!(SHADOW_LIST_VERSION, 1);
        assert_eq!(SHADOW_PATTERNS.len(), 29);
        for text in SHADOW_PATTERNS {
            assert!(ShadowSet::new(&[text.to_owned()]).is_ok(), "{text}");
        }
    }

    use crate::rules::program_ref::test_support::identity;
    use crate::rules::{
        ChangeKind, Operation, PathClass, Policy, Reason, Verdict, classify_change,
    };

    fn policy(text: &str) -> Policy {
        Policy::parse(text.as_bytes()).expect("valid policy")
    }

    const VIM_ON_KEYS: &str = "version = 1\n[[rule]]\npath = \"**/*.pem\"\nallow = [\"/usr/bin/vim\"]\neditor_secrets = true\n[[rule]]\npath = \"p/**\"\nallow = [\"/usr/bin/vim\"]\n";

    #[test]
    fn a_shadow_gets_the_class_of_the_file_it_copies_and_never_a_lower_one() {
        let policy = Policy::default();
        for (shadow, class) in [
            ("keys/.a.pem.swp", PathClass::Secret),
            ("keys/a.pem~", PathClass::Secret),
            ("app/__pycache__/conf.cpython-312.pyc", PathClass::Ordinary),
            ("w/.env~", PathClass::Secret),
            ("w/.#.env", PathClass::Secret),
            ("mail/.inbox.mbox.swp", PathClass::Uncompressed),
            ("notes/.a.txt.swp", PathClass::Ordinary),
            ("secrets/__pycache__/k.cpython-312.pyc", PathClass::Secret),
            ("keys/#a.pem#", PathClass::Secret),
        ] {
            assert_eq!(policy.class_of(&path(shadow)), class, "{shadow}");
        }
        // A rule that makes a source secret reaches its bytecode.
        let raised =
            policy_with("version = 1\n[[rule]]\npath = \"private/**/*.py\"\nclass = \"secret\"\n");
        assert_eq!(
            raised.class_of(&path("private/x/__pycache__/m.cpython-312.pyc")),
            PathClass::Secret
        );
    }

    fn policy_with(text: &str) -> Policy {
        policy(text)
    }

    #[test]
    fn a_program_that_may_not_read_a_secret_may_not_read_its_swap_file() {
        let policy = Policy::default();
        let python = identity("/usr/bin/python3", 1);
        for op in [Operation::Read, Operation::Lookup, Operation::GetAttr] {
            let seen = policy.decide(&python, &path("keys/.a.pem.swp"), op);
            assert_eq!(seen.verdict, Verdict::Deny, "{op:?}");
            assert_eq!(seen.reason, Reason::DefaultSecret, "{op:?}");
            assert_eq!(seen.class, PathClass::Secret);
        }
        let plain = policy.decide(&python, &path("notes/.a.txt.swp"), Operation::Read);
        assert_eq!(
            (plain.verdict, plain.reason),
            (Verdict::Ask, Reason::UnknownProgram)
        );
        assert!(
            policy
                .decide(&python, &path("keys/.a.pem.swp"), Operation::Lookup)
                .hides_existence()
        );
    }

    #[test]
    fn an_editor_that_may_open_the_secret_can_still_make_its_swap_and_backup() {
        let policy = policy(VIM_ON_KEYS);
        let vim = identity("/usr/bin/vim", 2);
        for shadow in ["p/.a.pem.swp", "p/a.pem~", "p/.a.pem.un~", "p/#a.pem#"] {
            for op in [Operation::Write, Operation::Read] {
                let seen = policy.decide(&vim, &path(shadow), op);
                assert_eq!(seen.verdict, Verdict::Allow, "{shadow} {op:?}");
                assert_eq!(seen.class, PathClass::Secret, "{shadow}");
            }
        }
        // The same editor on a secret it has no rule for gets neither the file nor its swap.
        let other = policy.decide(&vim, &path("p/.b.key.swp"), Operation::Write);
        assert_eq!(other.verdict, Verdict::Deny);
        // Another program is refused the swap of the file it may not read.
        let python = identity("/usr/bin/python3", 3);
        assert_eq!(
            policy
                .decide(&python, &path("p/.a.pem.swp"), Operation::Read)
                .verdict,
            Verdict::Deny
        );
    }

    #[test]
    fn a_read_only_secret_still_lets_its_editor_make_the_swap_and_backup_it_needs() {
        let policy = policy(
            "version = 1\n[[rule]]\npath = \"**/*.pem\"\nallow = [\"/usr/bin/vim\"]\neditor_secrets = true\nread_only = true\n[[rule]]\npath = \"p/**\"\nallow = [\"/usr/bin/vim\"]\n",
        );
        let vim = identity("/usr/bin/vim", 2);
        let original = policy.decide(&vim, &path("p/a.pem"), Operation::Write);
        assert_eq!(
            original.verdict,
            Verdict::Deny,
            "the file itself is read-only"
        );
        for copy in ["p/.a.pem.swp", "p/a.pem~"] {
            for op in [Operation::Write, Operation::Read] {
                let seen = policy.decide(&vim, &path(copy), op);
                assert_eq!(seen.verdict, Verdict::Allow, "{copy} {op:?}");
            }
        }
        let python = identity("/usr/bin/python3", 3);
        assert_eq!(
            policy
                .decide(&python, &path("p/.a.pem.swp"), Operation::Write)
                .verdict,
            Verdict::Deny
        );
    }

    #[test]
    fn a_policy_extends_the_list_and_only_tightens_by_it() {
        let text = "version = 1\nshadow = [\".{}.mine\"]\n";
        let policy = policy(text);
        assert_eq!(policy.class_of(&path("k/.a.pem.mine")), PathClass::Secret);
        assert_eq!(
            Policy::default().class_of(&path("k/.a.pem.mine")),
            PathClass::Ordinary
        );
        let base = "version = 1\n";
        assert_eq!(
            classify_change(base.as_bytes(), text.as_bytes()).expect("parses"),
            ChangeKind::Tightening
        );
        assert_eq!(
            classify_change(text.as_bytes(), base.as_bytes()).expect("parses"),
            ChangeKind::Loosening
        );
        assert_eq!(
            classify_change(text.as_bytes(), text.as_bytes()).expect("parses"),
            ChangeKind::Unchanged
        );
        for bad in [
            "shadow = [\"x\"]",
            "shadow = [\"{}\"]",
            "shadow = \"{}~\"",
            "shadow = [1]",
        ] {
            assert!(
                Policy::parse(format!("version = 1\n{bad}\n").as_bytes()).is_err(),
                "{bad}"
            );
        }
        let many: Vec<String> = (0..=MAX_SHADOW_EXTRAS)
            .map(|n| format!("\"{{}}.x{n}\""))
            .collect();
        let too = format!("version = 1\nshadow = [{}]\n", many.join(","));
        assert!(Policy::parse(too.as_bytes()).is_err());
    }

    proptest::proptest! {
        #[test]
        fn no_path_makes_the_set_panic_or_lower_a_class(name in "[ -~]{1,40}", dir in "[a-z_.#~]{1,12}") {
            let policy = Policy::default();
            if let Ok(p) = NormalPath::parse(format!("{dir}/{name}").as_bytes()) {
                let found = policy.shadow_originals(&p);
                proptest::prop_assert!(found.len() <= 8);
                let own = policy.class_of(&p);
                for original in found {
                    proptest::prop_assert!(own >= policy.class_of(&original));
                }
            }
        }
    }
}
