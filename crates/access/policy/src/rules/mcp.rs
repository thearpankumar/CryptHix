//! MCP server profiles (T-72, U2): a program that is given named secrets and nothing else.
//!
//! A profile is `[[mcp]]` with a `name`, a `program` (written as in an `allow` list) and the
//! `secrets` it may read, each one path named in full. It compiles to one rule for each secret:
//! the exact path, the secret class (so an editor or a browser is refused and a stranger is
//! denied, M-26), and the program as the only grant. A secret with a wildcard in it (`*`, `?`,
//! a class, a brace or an escape) is refused when the policy is loaded, so an `.env*` can never
//! be given to a server that a malicious package may replace. The server's own launch is held
//! to the checks of every grant on a secret (M-17, M-25), and an interpreter is refused, since it
//! runs whatever it is given: a server written in Node or Python is named by the hash of its
//! interpreter's launcher in a `[[program]]` entry only if the user declares it a tool.
//! No process tree is matched here: matching an agent's tree is U1's (M-4).

use std::collections::HashMap;

use crate::rules::policy::{Grant, Rule, grant_of, rank};
use crate::rules::{NormalPath, PathClass, Pattern, PolicyError, ProgramKind, ProgramRef};

/// The longest profile name, in bytes.
const MAX_NAME_LEN: usize = 64;

/// Compiles one profile.
pub(super) fn compile_profile(
    at: u32,
    (name, program, secrets): (&str, &str, &[String]),
    declared: &HashMap<&str, ProgramKind>,
) -> Result<Vec<Rule>, PolicyError> {
    let plain = !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
    if !plain || secrets.is_empty() {
        return Err(PolicyError::Mcp { rule: at });
    }
    let reference = ProgramRef::parse(program).ok_or(PolicyError::Program { rule: at })?;
    let mut patterns = Vec::with_capacity(secrets.len());
    for secret in secrets {
        if secret
            .bytes()
            .any(|byte| matches!(byte, b'*' | b'?' | b'[' | b']' | b'{' | b'}' | b'\\'))
        {
            return Err(PolicyError::McpGlob { rule: at });
        }
        NormalPath::parse(secret.as_bytes()).map_err(|_| PolicyError::Mcp { rule: at })?;
        patterns.push(Pattern::parse(secret).map_err(|_| PolicyError::Mcp { rule: at })?);
    }
    // The program is the same for every secret: a pinned one must be declared, as everywhere.
    let grant: Grant = grant_of(at, program, reference, declared)?;
    Ok(patterns
        .into_iter()
        .map(|pattern| Rule {
            rank: rank(&pattern),
            pattern,
            allow: vec![Grant {
                program: grant.program.clone(),
                kind: grant.kind,
            }],
            deny: Vec::new(),
            ask: Vec::new(),
            steering_write: Vec::new(),
            read_only: false,
            class: Some(PathClass::Secret),
            project: None,
            editor_secrets: false,
            integrity: None,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use std::fmt::Write;

    use crate::identity::{LaunchFlag, LaunchFlags};
    use crate::rules::program_ref::test_support::identity;
    use crate::rules::{
        MAX_MCP_PROFILES, MAX_PROGRAMS_PER_LIST, MAX_RULES, NormalPath, Operation, PathClass,
        Policy, PolicyError, Reason, Verdict,
    };

    const TOKEN: &str = "home/u/.config/github-mcp/token";

    fn profile(secrets: &[&str]) -> String {
        let list: Vec<String> = secrets.iter().map(|s| format!("\"{s}\"")).collect();
        format!(
            "version = 1\n[[mcp]]\nname = \"github\"\nprogram = \"/usr/bin/github-mcp-server\"\nsecrets = [{}]\n",
            list.join(", ")
        )
    }

    fn parse(text: &str) -> Result<Policy, PolicyError> {
        Policy::parse(text.as_bytes())
    }

    fn read(
        policy: &Policy,
        who: &crate::identity::ProcessIdentity,
        text: &str,
    ) -> (Verdict, Reason) {
        let path = NormalPath::parse(text.as_bytes()).expect("valid path");
        let decision = policy.decide(who, &path, Operation::Read);
        (decision.verdict, decision.reason)
    }

    #[test]
    fn a_profile_reads_the_secrets_it_names_and_no_other() {
        let policy = parse(&profile(&[TOKEN, "home/u/proj/.env"])).expect("valid");
        let server = identity("/usr/bin/github-mcp-server", 1);
        assert_eq!(
            read(&policy, &server, TOKEN),
            (Verdict::Allow, Reason::RuleAllow)
        );
        assert_eq!(
            read(&policy, &server, "home/u/proj/.env"),
            (Verdict::Allow, Reason::RuleAllow),
            "a file named in full is named, whatever it is called"
        );
        // Not a sibling, not a file below a name, not another secret of the project: a path
        // that is no secret is asked about (and so a prompt for an open, a refusal for the rest), a secret is
        // denied.
        for other in [
            "home/u/.config/github-mcp/token2",
            "home/u/.config/github-mcp/token/x",
            "home/u/.config/github-mcp",
            "other/notes.txt",
        ] {
            assert_eq!(read(&policy, &server, other).0, Verdict::Ask, "{other}");
        }
        for other in [
            "home/u/proj/.env.local",
            "home/u/proj/.env.production",
            "home/u/.ssh/id_ed25519",
            "home/u/.aws/credentials",
            "other/.env",
        ] {
            assert_eq!(read(&policy, &server, other).0, Verdict::Deny, "{other}");
        }
        // The named paths are of the secret class, whatever their names.
        for secret in [TOKEN, "home/u/proj/.env"] {
            let path = NormalPath::parse(secret.as_bytes()).expect("path");
            assert_eq!(policy.class_of(&path), PathClass::Secret, "{secret}");
        }
        // Another program gets nothing from the profile.
        let other = identity("/usr/bin/python3", 2);
        assert_ne!(read(&policy, &other, TOKEN).0, Verdict::Allow);
    }

    // T-72: a glob in a profile is refused when the policy is loaded, whatever it would match.
    #[test]
    fn a_glob_in_a_profile_is_refused_at_load() {
        for glob in [
            "**/.env*",
            ".env*",
            "home/u/.env*",
            "home/u/proj/.env.*",
            "home/u/proj/*",
            "home/u/**",
            "secrets/**",
            "home/u/proj/.en?",
            "home/u/proj/.env[0-9]",
            "home/u/proj/.{env,npmrc}",
            "home/u/proj/.env\\\\*",
            "*",
            "**",
            "?",
        ] {
            assert_eq!(
                parse(&profile(&[TOKEN, glob])).expect_err("refused"),
                PolicyError::McpGlob { rule: 0 },
                "{glob}"
            );
        }
        // The entry that is at fault is named.
        let second = format!(
            "{}[[mcp]]\nname = \"b\"\nprogram = \"/usr/bin/b\"\nsecrets = [\"a/*\"]\n",
            profile(&[TOKEN])
        );
        assert_eq!(
            parse(&second).expect_err("refused"),
            PolicyError::McpGlob { rule: 1 }
        );
    }

    #[test]
    fn a_name_a_program_and_a_path_must_be_valid() {
        let with = |body: &str| format!("version = 1\n[[mcp]]\n{body}\n");
        let good_program = "program = \"/usr/bin/x\"\n";
        // A secret that is not a plain relative path.
        for path in ["/etc/token", "~/token", "a/../b", "a//b", "a/./b", "", "a/"] {
            let text = with(&format!(
                "name = \"n\"\n{good_program}secrets = [\"{path}\"]"
            ));
            let error = parse(&text).expect_err("refused");
            assert!(
                matches!(
                    error,
                    PolicyError::Mcp { rule: 0 } | PolicyError::McpGlob { .. }
                ),
                "{path:?}: {error:?}"
            );
        }
        // A name that is empty, long or not plain text.
        let long = "n".repeat(65);
        for name in ["", "a b", "a/b", "a.b/c", long.as_str()] {
            let text = with(&format!(
                "name = \"{name}\"\n{good_program}secrets = [\"a\"]"
            ));
            assert_eq!(
                parse(&text).expect_err("refused"),
                PolicyError::Mcp { rule: 0 },
                "{name:?}"
            );
        }
        // No secrets at all is no profile.
        assert_eq!(
            parse(&with(&format!("name = \"n\"\n{good_program}secrets = []")))
                .expect_err("refused"),
            PolicyError::Mcp { rule: 0 }
        );
        // Missing keys, unknown keys, a program that is no reference.
        for body in [
            format!("{good_program}secrets = [\"a\"]"),
            "name = \"n\"\nsecrets = [\"a\"]".to_owned(),
            "name = \"n\"\nprogram = \"/usr/bin/x\"".to_owned(),
            format!("name = \"n\"\n{good_program}secrets = [\"a\"]\npaths = [\"b\"]"),
            format!("name = \"n\"\n{good_program}secrets = \"a\""),
        ] {
            assert_eq!(
                parse(&with(&body)).expect_err("refused"),
                PolicyError::Schema,
                "{body}"
            );
        }
        assert_eq!(
            parse(&with(
                "name = \"n\"\nprogram = \"relative\"\nsecrets = [\"a\"]"
            ))
            .expect_err("refused"),
            PolicyError::Program { rule: 0 }
        );
        let hash = format!("hash:{}", "ab".repeat(32));
        assert_eq!(
            parse(&with(&format!(
                "name = \"n\"\nprogram = \"{hash}\"\nsecrets = [\"a\"]"
            )))
            .expect_err("refused"),
            PolicyError::Undeclared { rule: 0 },
            "a pinned program needs its kind declared, as everywhere"
        );
    }

    // The rules a profile compiles to share the bound of `[[rule]]`: 4,096 in all.
    #[test]
    fn user_rules_and_profile_rules_share_one_bound() {
        let body = |rules: usize, secrets: usize| {
            let mut text = String::from("version = 1\n");
            for _ in 0..rules {
                text.push_str("[[rule]]\npath = \"a\"\n");
            }
            let list: Vec<String> = (0..secrets).map(|n| format!("\"s/{n}\"")).collect();
            if secrets > 0 {
                let _ = write!(
                    text,
                    "[[mcp]]\nname = \"m\"\nprogram = \"/usr/bin/m\"\nsecrets = [{}]\n",
                    list.join(", ")
                );
            }
            text
        };
        let policy = parse(&body(MAX_RULES - 3, 3)).expect("exactly the bound");
        assert_eq!(
            policy.rule_count(),
            MAX_RULES - 3,
            "profiles are not user rules"
        );
        assert_eq!(
            parse(&body(MAX_RULES - 3, 4)).expect_err("one above the bound"),
            PolicyError::TooMany
        );
        assert_eq!(
            parse(&body(MAX_RULES, 1)).expect_err("a full file and a profile"),
            PolicyError::TooMany
        );
    }

    #[test]
    fn the_limits_are_exact() {
        let many = |count: usize| {
            let mut text = String::from("version = 1\n");
            for number in 0..count {
                let _ = write!(
                    text,
                    "[[mcp]]\nname = \"m{number}\"\nprogram = \"/usr/bin/m{number}\"\nsecrets = [\"s/{number}\"]\n"
                );
            }
            text
        };
        assert!(parse(&many(MAX_MCP_PROFILES)).is_ok());
        assert_eq!(
            parse(&many(MAX_MCP_PROFILES + 1)).expect_err("refused"),
            PolicyError::TooMany
        );
        let secrets = |count: usize| {
            let list: Vec<String> = (0..count).map(|n| format!("s/{n}")).collect();
            profile(&list.iter().map(String::as_str).collect::<Vec<_>>())
        };
        assert!(parse(&secrets(MAX_PROGRAMS_PER_LIST)).is_ok());
        assert_eq!(
            parse(&secrets(MAX_PROGRAMS_PER_LIST + 1)).expect_err("refused"),
            PolicyError::TooMany
        );
    }

    // M-25, M-26: the grant is held to the rules of every grant on a secret.
    #[test]
    fn a_profile_gets_no_more_than_any_secret_grant_gets() {
        let editor = parse(
            "version = 1\n[[mcp]]\nname = \"e\"\nprogram = \"/usr/bin/code\"\nsecrets = [\"home/u/token\"]\n",
        )
        .expect("valid");
        assert_ne!(
            read(&editor, &identity("/usr/bin/code", 1), "home/u/token").0,
            Verdict::Allow,
            "an editor is given no secret by a profile (M-26)"
        );
        // An interpreter runs whatever it is given: a profile cannot name it, with a terminal
        // or without one.
        let node = parse(
            "version = 1\n[[mcp]]\nname = \"n\"\nprogram = \"/usr/bin/node\"\nsecrets = [\"home/u/.env\"]\n",
        )
        .expect("valid");
        let caller = identity("/usr/bin/node", 2);
        assert_eq!(
            read(&node, &caller, "home/u/.env"),
            (Verdict::Deny, Reason::InterpreterGrant)
        );
        // A launch that is not clean withdraws it.
        let policy = parse(&profile(&[TOKEN])).expect("valid");
        for flag in [
            LaunchFlag::LifecycleScript,
            LaunchFlag::UnlistedVariable,
            LaunchFlag::UnsafeSearchPath,
            LaunchFlag::ToolOverride,
            LaunchFlag::Traced,
        ] {
            let mut caller = identity("/usr/bin/github-mcp-server", 1);
            let mut flags = LaunchFlags::none();
            flags.insert(flag);
            caller.launch = flags;
            assert_ne!(read(&policy, &caller, TOKEN).0, Verdict::Allow, "{flag:?}");
        }
        // A file that is not the system's own, or a replaceable one, is not the program.
        let mut moved = identity("/usr/bin/github-mcp-server", 1);
        moved.exe_protected = false;
        assert_ne!(read(&policy, &moved, TOKEN).0, Verdict::Allow);
        assert_ne!(
            read(
                &policy,
                &identity("/home/u/bin/github-mcp-server", 3),
                TOKEN
            )
            .0,
            Verdict::Allow
        );
    }

    #[test]
    fn a_rule_of_the_user_can_still_take_a_named_secret_away() {
        let text = format!(
            "{}[[rule]]\npath = \"{TOKEN}\"\ndeny = [\"/usr/bin/github-mcp-server\"]\n",
            profile(&[TOKEN])
        );
        let policy = parse(&text).expect("valid");
        assert_eq!(
            read(&policy, &identity("/usr/bin/github-mcp-server", 1), TOKEN),
            (Verdict::Deny, Reason::RuleDeny)
        );
    }

    #[test]
    fn the_profiles_are_not_counted_with_the_rules_and_error_texts_never_quote_the_path() {
        let policy = parse(&profile(&[TOKEN])).expect("valid");
        assert_eq!(policy.rule_count(), 0);
        let shown = parse(&profile(&["SUPER-SECRET-NAME/*"]))
            .expect_err("refused")
            .to_string();
        assert!(!shown.contains("SUPER-SECRET"), "{shown}");
    }

    #[test]
    fn an_agent_table_is_accepted_only_with_something_to_match() {
        // U1 added the table; a profile that matches nothing is refused by number.
        let text = "version = 1\n[[agent]]\nname = \"a\"\nmatch_ancestor = [\"claude\"]\n";
        assert!(parse(text).is_ok());
        let empty = "version = 1\n[[agent]]\nname = \"a\"\n";
        assert_eq!(
            parse(empty).expect_err("refused"),
            PolicyError::Agent { rule: 0 }
        );
    }
}
