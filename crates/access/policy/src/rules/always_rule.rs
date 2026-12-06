//! The rule an "allow always" answer writes (A3, A14).

use crate::identity::ExeHash;
use crate::rules::{NormalPath, Policy, PolicyError, ProgramKind};

/// Why a rule could not be made.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum AlwaysError {
    /// The path is empty, not UTF-8, not normal or holds a character a pattern would read as
    /// more than itself (`*`, `?`, `[`, `]`, `{`, `}`, `\`).
    Path,
    /// The policy that would result does not compile.
    Policy(PolicyError),
}

/// The text of `old` with a rule that lets the program with hash `program` use exactly `path`,
/// for reads only when `read_only` (the answer was to a prompt that showed a read), so that what
/// the user saw is all that is granted. The program is named by its content hash and declared
/// with `kind`; an empty `old` is the defaults.
///
/// # Errors
///
/// [`AlwaysError::Path`] for a path that is not one literal path, [`AlwaysError::Policy`] when
/// `old` or the result does not compile.
pub fn add_always_rule(
    old: &str,
    program: &ExeHash,
    kind: ProgramKind,
    path: &[u8],
    read_only: bool,
) -> Result<String, AlwaysError> {
    use std::fmt::Write;
    let literal = std::str::from_utf8(path).ok().filter(|text| {
        !text.is_empty()
            && text.chars().all(|c| {
                !c.is_control() && !matches!(c, '*' | '?' | '[' | ']' | '{' | '}' | '\\' | '"')
            })
    });
    let (Some(path), Ok(_)) = (literal, NormalPath::parse(path)) else {
        return Err(AlwaysError::Path);
    };
    let reference = format!(
        "hash:{}",
        program.as_bytes().iter().fold(String::new(), |mut hex, b| {
            let _ = write!(hex, "{b:02x}");
            hex
        })
    );
    let kind_name = match kind {
        ProgramKind::Interpreter => "interpreter",
        ProgramKind::Editor => "editor",
        ProgramKind::Browser => "browser",
        _ => "tool",
    };
    let mut text = if old.is_empty() {
        "version = 1\n".to_owned()
    } else {
        old.to_owned()
    };
    Policy::parse(text.as_bytes()).map_err(AlwaysError::Policy)?;
    if !text.ends_with('\n') {
        text.push('\n');
    }
    if !text.contains(&format!("\"{reference}\"")) {
        let _ = write!(
            text,
            "\n[[program]]\nref = \"{reference}\"\nkind = \"{kind_name}\"\n"
        );
    }
    let _ = write!(
        text,
        "\n[[rule]]\npath = \"{path}\"\nallow = [\"{reference}\"]\n{}",
        if read_only { "read_only = true\n" } else { "" }
    );
    Policy::parse(text.as_bytes()).map_err(AlwaysError::Policy)?;
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{FileId, HardeningMode, ProcessIdentity, ProgramId};
    use crate::rules::{NormalPath, Operation, Policy, Verdict};

    fn hash(byte: u8) -> ExeHash {
        ExeHash::from_hex(&format!("{byte:02x}").repeat(32)).expect("hex")
    }

    fn identity(byte: u8) -> ProcessIdentity {
        let mut id = ProcessIdentity::new(
            ProgramId::new(FileId::new(1, 2), hash(byte)),
            b"/home/u/bin/tool".to_vec(),
        );
        id.mode = HardeningMode::Degraded;
        id
    }

    fn verdict(text: &str, who: u8, path: &str) -> Verdict {
        let policy = Policy::parse(text.as_bytes()).expect("compiles");
        let path = NormalPath::parse(path.as_bytes()).expect("path");
        policy
            .decide(&identity(who), &path, Operation::Read)
            .verdict
    }

    #[test]
    fn the_rule_lets_that_program_use_that_path_and_nothing_else() {
        let text =
            add_always_rule("", &hash(1), ProgramKind::Tool, b"src/a.rs", false).expect("made");
        assert_eq!(verdict(&text, 1, "src/a.rs"), Verdict::Allow);
        assert_eq!(verdict(&text, 1, "src/b.rs"), Verdict::Ask);
        assert_eq!(verdict(&text, 2, "src/a.rs"), Verdict::Ask);
        assert_eq!(verdict(&text, 1, "src/a.rs/x"), Verdict::Ask);
        assert!(text.contains("kind = \"tool\""));
    }

    #[test]
    fn a_read_only_rule_lets_the_program_read_and_asks_again_for_a_write() {
        // The prompt showed a read, so a write is another grant (M-72).
        let text =
            add_always_rule("", &hash(1), ProgramKind::Tool, b"src/a.rs", true).expect("made");
        assert!(text.contains("read_only = true"));
        let policy = Policy::parse(text.as_bytes()).expect("compiles");
        let path = NormalPath::parse(b"src/a.rs").expect("path");
        let on = |op| policy.decide(&identity(1), &path, op).verdict;
        assert_eq!(on(Operation::Read), Verdict::Allow);
        assert_eq!(on(Operation::Write), Verdict::Ask);
        let wide =
            add_always_rule("", &hash(1), ProgramKind::Tool, b"src/a.rs", false).expect("made");
        let policy = Policy::parse(wide.as_bytes()).expect("compiles");
        assert_eq!(
            policy.decide(&identity(1), &path, Operation::Write).verdict,
            Verdict::Allow
        );
    }

    #[test]
    fn a_second_rule_for_the_same_program_declares_it_once() {
        let first = add_always_rule("", &hash(1), ProgramKind::Tool, b"a", false).expect("first");
        let second =
            add_always_rule(&first, &hash(1), ProgramKind::Tool, b"b", false).expect("second");
        assert_eq!(second.matches("[[program]]").count(), 1);
        assert_eq!(second.matches("[[rule]]").count(), 2);
        assert_eq!(verdict(&second, 1, "a"), Verdict::Allow);
        assert_eq!(verdict(&second, 1, "b"), Verdict::Allow);
        let third =
            add_always_rule(&second, &hash(2), ProgramKind::Tool, b"a", false).expect("third");
        assert_eq!(third.matches("[[program]]").count(), 2);
    }

    #[test]
    fn a_path_a_pattern_could_widen_or_that_is_not_normal_is_refused() {
        for path in [
            &b""[..],
            b"src/*.rs",
            b"src/**",
            b"a?b",
            b"a[b]",
            b"a{b}",
            b"a\\b",
            b"a/../b",
            b"a//b",
            b"/abs",
            b"bad\xff",
            b"line\nbreak",
            b"quo\"te",
        ] {
            assert_eq!(
                add_always_rule("", &hash(1), ProgramKind::Tool, path, false),
                Err(AlwaysError::Path),
                "{path:?}"
            );
        }
    }

    #[test]
    fn a_policy_that_does_not_compile_is_an_error_and_the_old_text_is_kept_as_written() {
        assert!(matches!(
            add_always_rule("version = 9\n", &hash(1), ProgramKind::Tool, b"a", false),
            Err(AlwaysError::Policy(_))
        ));
        let old = "# kept\nversion = 1\n";
        let text = add_always_rule(old, &hash(1), ProgramKind::Editor, b"a", false).expect("made");
        assert!(text.starts_with(old));
        assert!(text.contains("kind = \"editor\""));
    }
}
