//! Deciding what a caller may do with a path (A2, M-3, M-6, M-23, M-25, M-26).

use crate::identity::{LaunchFlag, Placement, ProcessIdentity};
use crate::rules::policy::{Grant, Rule};
use crate::rules::{
    Decision, NormalPath, Operation, PathClass, Policy, ProgramKind, Reason, Verdict,
    launch_is_untrusted,
};

impl Policy {
    /// The class of `path`: the greater of the built-in class and the class of the most
    /// specific rule of the policy that has one. A rule can raise a path (`secret` for
    /// `private/**`) and cannot lower what a built-in pattern says.
    #[must_use]
    pub fn class_of(&self, path: &NormalPath) -> PathClass {
        let mut builtin = PathClass::Ordinary;
        self.builtin_class_index.candidates(path, |number| {
            if let Some((pattern, class)) = self.builtin_classes.get(number as usize)
                && *class > builtin
                && pattern.matches(path)
            {
                builtin = *class;
            }
        });
        let mut best: Option<(u64, PathClass)> = None;
        self.rule_index.candidates(path, |number| {
            let Some(rule) = self.rules.get(number as usize) else {
                return;
            };
            let Some(class) = rule.class else { return };
            if best.is_none_or(|(rank, _)| rule.rank > rank) && rule.pattern.matches(path) {
                best = Some((rule.rank, class));
            }
        });
        builtin.max(best.map_or(PathClass::Ordinary, |(_, class)| class))
    }

    /// Whether `path` is a steering file (A-9, M-6).
    #[must_use]
    pub fn is_steering(&self, path: &NormalPath) -> bool {
        let mut found = false;
        self.steering_index.candidates(path, |number| {
            found |= self
                .steering
                .get(number as usize)
                .is_some_and(|pattern| pattern.matches(path));
        });
        found
    }

    /// Decides whether `caller` may do `operation` on `path`.
    ///
    /// Rules are tried most specific first (more literal bytes, then more components, then no
    /// `**`); at the same rank a deny beats an ask and an ask beats an allow, whatever order
    /// the rules are in. A path no rule decides is denied if it is secret and asked about
    /// otherwise. A caller that is in another namespace or was launched in a way M-17 distrusts
    /// matches no allow or ask (a deny still names it).
    #[must_use]
    pub fn decide(
        &self,
        caller: &ProcessIdentity,
        path: &NormalPath,
        operation: Operation,
    ) -> Decision {
        let class = self.class_of(path);
        let decision = |verdict, reason| Decision {
            verdict,
            reason,
            class,
            operation,
        };
        let trusted = caller.placement == Placement::Host && !launch_is_untrusted(caller);

        if operation == Operation::Write && self.is_steering(path) {
            let mut approved = false;
            self.rule_index.candidates(path, |number| {
                let Some(rule) = self.rules.get(number as usize) else {
                    return;
                };
                approved |= trusted
                    && rule
                        .steering_write
                        .iter()
                        .any(|program| program.matches_trusted(caller))
                    && rule.pattern.matches(path);
            });
            return if approved {
                decision(Verdict::Allow, Reason::SteeringApproved)
            } else {
                decision(Verdict::Deny, Reason::SteeringFile)
            };
        }

        // The best rule so far: its rank, then how strict its verdict is (a deny 2, an ask 1, an
        // allow 0), so equal ranks resolve the same way in any order.
        let mut best: Option<(u64, u8, Verdict, Reason)> = None;
        let mut withdrawn: Option<Reason> = None;
        self.rule_index.candidates(path, |number| {
            let Some(rule) = self.rules.get(number as usize) else {
                return;
            };
            if !rule.pattern.matches(path) {
                return;
            }
            let outcome = if rule
                .deny
                .iter()
                .any(|program| program.matches_named(caller))
            {
                Some((2, Verdict::Deny, Reason::RuleDeny))
            } else if let Some(grant) = rule
                .allow
                .iter()
                .find(|grant| grant.program.matches_named(caller))
            {
                match Self::grant_applies(rule, grant, caller, path, class) {
                    Ok(()) => Some((0, Verdict::Allow, Reason::RuleAllow)),
                    Err(reason) => {
                        withdrawn.get_or_insert(reason);
                        None
                    }
                }
            } else if trusted
                && rule
                    .ask
                    .iter()
                    .any(|program| program.matches_trusted(caller))
            {
                Some((1, Verdict::Ask, Reason::RuleAsk))
            } else {
                None
            };
            if let Some((strictness, verdict, reason)) = outcome {
                let better =
                    best.is_none_or(|(rank, held, ..)| (rule.rank, strictness) > (rank, held));
                if better {
                    best = Some((rule.rank, strictness, verdict, reason));
                }
            }
        });
        if let Some((_, _, verdict, reason)) = best {
            return decision(verdict, reason);
        }
        let reason = withdrawn.unwrap_or(if caller.placement == Placement::Foreign {
            Reason::ForeignNamespace
        } else {
            Reason::UnknownProgram
        });
        match class {
            PathClass::Secret => decision(
                Verdict::Deny,
                if reason == Reason::UnknownProgram {
                    Reason::DefaultSecret
                } else {
                    reason
                },
            ),
            _ => decision(Verdict::Ask, reason),
        }
    }

    /// Whether an allow of `grant` in `rule` holds for this caller and path: a caller that is
    /// not trusted never matches, and a secret has more conditions (M-25, M-26).
    fn grant_applies(
        rule: &Rule,
        grant: &Grant,
        caller: &ProcessIdentity,
        path: &NormalPath,
        class: PathClass,
    ) -> Result<(), Reason> {
        if !grant.program.matches_trusted(caller) {
            return Err(if caller.placement == Placement::Foreign {
                Reason::ForeignNamespace
            } else if grant.program.launch_refused(caller) {
                Reason::UntrustedLaunch
            } else {
                Reason::UnprotectedProgram
            });
        }
        let launch = caller.launch;
        // An interpreter the check cannot read the arguments of may run code it was given.
        if grant.kind == ProgramKind::Interpreter && launch.contains(LaunchFlag::UnparsedArguments)
        {
            return Err(Reason::InterpreterGrant);
        }
        if class != PathClass::Secret {
            return Ok(());
        }
        let hooked = launch.contains(LaunchFlag::InterpreterHook)
            || launch.contains(LaunchFlag::ToolOverride)
            || launch.contains(LaunchFlag::LifecycleScript);
        match grant.kind {
            ProgramKind::Editor | ProgramKind::Browser if !rule.editor_secrets => {
                Err(Reason::EditorSecret)
            }
            ProgramKind::Interpreter => {
                let in_project = rule.project.as_deref().is_some_and(|root| {
                    let folded = path.folded();
                    folded.starts_with(root)
                        && (folded.len() == root.len() || folded.get(root.len()) == Some(&b'/'))
                });
                if in_project
                    && caller.has_tty
                    && !hooked
                    && !launch.contains(LaunchFlag::InlineCode)
                    && !launch.contains(LaunchFlag::UnparsedOptions)
                {
                    Ok(())
                } else {
                    Err(Reason::InterpreterGrant)
                }
            }
            _ if hooked => Err(Reason::UntrustedLaunch),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write;

    use super::*;
    use crate::identity::{LaunchFlag, LaunchFlags, Placement};
    use crate::rules::program_ref::test_support::{hash, identity};

    fn policy(text: &str) -> Policy {
        Policy::parse(text.as_bytes()).expect("valid policy")
    }

    fn path(text: &str) -> NormalPath {
        NormalPath::parse(text.as_bytes()).expect("valid path")
    }

    fn decide(
        policy: &Policy,
        caller: &ProcessIdentity,
        text: &str,
        op: Operation,
    ) -> (Verdict, Reason) {
        let decision = policy.decide(caller, &path(text), op);
        (decision.verdict, decision.reason)
    }

    fn read(policy: &Policy, caller: &ProcessIdentity, text: &str) -> (Verdict, Reason) {
        decide(policy, caller, text, Operation::Read)
    }

    fn flagged(mut caller: ProcessIdentity, flag: LaunchFlag) -> ProcessIdentity {
        let mut flags = LaunchFlags::none();
        flags.insert(flag);
        caller.launch = flags;
        caller
    }

    const SSH_RULE: &str =
        "version = 1\n[[rule]]\npath = \".ssh/**\"\nallow = [\"/usr/bin/ssh\", \"/usr/bin/git\"]\n";

    #[test]
    fn the_defaults_deny_secrets_and_ask_about_the_rest() {
        let policy = Policy::default();
        let python = identity("/usr/bin/python3", 1);
        assert_eq!(
            read(&policy, &python, "src/main.rs"),
            (Verdict::Ask, Reason::UnknownProgram)
        );
        for secret in [
            ".env",
            "app/.env.local",
            "A/.ENV",
            ".ssh/id_rsa",
            "k/server.PEM",
            "x/.aws/credentials",
        ] {
            assert_eq!(
                read(&policy, &python, secret),
                (Verdict::Deny, Reason::DefaultSecret),
                "{secret}"
            );
        }
    }

    #[test]
    fn a_named_program_reads_the_secret_and_others_do_not() {
        let policy = policy(SSH_RULE);
        assert_eq!(
            read(&policy, &identity("/usr/bin/ssh", 1), ".ssh/id_rsa"),
            (Verdict::Allow, Reason::RuleAllow)
        );
        assert_eq!(
            read(&policy, &identity("/usr/bin/git", 2), ".ssh/known_hosts"),
            (Verdict::Allow, Reason::RuleAllow)
        );
        assert_eq!(
            read(&policy, &identity("/usr/bin/python3", 3), ".ssh/id_rsa"),
            (Verdict::Deny, Reason::DefaultSecret)
        );
        let mut replaceable = identity("/usr/bin/ssh", 1);
        replaceable.exe_protected = false;
        assert_eq!(
            read(&policy, &replaceable, ".ssh/id_rsa"),
            (Verdict::Deny, Reason::UnprotectedProgram),
            "a path in a place a user can write"
        );
        assert_eq!(
            read(&policy, &identity("/usr/bin/ssh", 1), "src/main.rs"),
            (Verdict::Ask, Reason::UnknownProgram),
            "the rule is for .ssh"
        );
    }

    #[test]
    fn a_program_pinned_by_hash_is_matched_by_content_not_path() {
        let policy = policy(&format!(
            "version = 1\n[[program]]\nref = \"hash:{h}\"\nkind = \"tool\"\n[[rule]]\npath = \"keys/**\"\nallow = [\"hash:{h}\"]\n",
            h = "05".repeat(32)
        ));
        let mut pinned = identity("/home/me/bin/tool", 5);
        pinned.exe_protected = false;
        assert_eq!(
            read(&policy, &pinned, "keys/a"),
            (Verdict::Allow, Reason::RuleAllow)
        );
        let swapped = identity("/home/me/bin/tool", 6);
        assert_eq!(
            read(&policy, &swapped, "keys/a").0,
            Verdict::Ask,
            "same path, other content"
        );
        assert_eq!(hash(5), pinned.program.hash);
    }

    #[test]
    fn a_caller_in_another_namespace_matches_no_host_rule() {
        let policy = policy(SSH_RULE);
        let mut foreign = identity("/usr/bin/ssh", 1);
        foreign.placement = Placement::Foreign;
        assert_eq!(
            read(&policy, &foreign, ".ssh/id_rsa"),
            (Verdict::Deny, Reason::ForeignNamespace)
        );
        assert_eq!(
            read(&policy, &foreign, "src/a.rs"),
            (Verdict::Ask, Reason::ForeignNamespace)
        );
    }

    #[test]
    fn a_launch_that_replaces_what_runs_is_untrusted() {
        let policy = policy(SSH_RULE);
        for flag in [
            LaunchFlag::LoaderEnvironment,
            LaunchFlag::GconvPath,
            LaunchFlag::Traced,
            LaunchFlag::Loader,
            LaunchFlag::MemfdExe,
            LaunchFlag::DeletedExe,
            LaunchFlag::EnvironmentUnreadable,
        ] {
            let caller = flagged(identity("/usr/bin/ssh", 1), flag);
            assert_eq!(
                read(&policy, &caller, ".ssh/id_rsa"),
                (Verdict::Deny, Reason::UntrustedLaunch),
                "{flag:?}"
            );
        }
    }

    #[test]
    fn a_hook_variable_withdraws_a_secret_grant_but_not_an_ordinary_one() {
        let policy = policy(
            "version = 1\n[[rule]]\npath = \"**\"\nallow = [\"/usr/bin/ssh\"]\n[[rule]]\npath = \".ssh/**\"\nallow = [\"/usr/bin/ssh\"]\n",
        );
        // A lifecycle script withdraws a secret grant only.
        {
            let flag = LaunchFlag::LifecycleScript;
            let caller = flagged(identity("/usr/bin/ssh", 1), flag);
            assert_eq!(
                read(&policy, &caller, ".ssh/id_rsa"),
                (Verdict::Deny, Reason::UntrustedLaunch),
                "{flag:?}"
            );
            assert_eq!(
                read(&policy, &caller, "src/a.rs").0,
                Verdict::Allow,
                "{flag:?}"
            );
        }
        // A hook or an override of this program, or inline code, makes it untrusted for every
        // rule (M-17).
        for flag in [
            LaunchFlag::ToolOverride,
            LaunchFlag::InterpreterHook,
            LaunchFlag::InlineCode,
            LaunchFlag::UnparsedOptions,
            LaunchFlag::UnlistedVariable,
        ] {
            let caller = flagged(identity("/usr/bin/ssh", 1), flag);
            assert_eq!(
                read(&policy, &caller, ".ssh/id_rsa"),
                (Verdict::Deny, Reason::UntrustedLaunch),
                "{flag:?}"
            );
            assert_eq!(
                read(&policy, &caller, "src/a.rs"),
                (Verdict::Ask, Reason::UntrustedLaunch),
                "{flag:?}"
            );
        }
        // Operands the check cannot read refuse only a hash match and an interpreter grant.
        let operands = flagged(identity("/usr/bin/ssh", 1), LaunchFlag::UnparsedArguments);
        assert_eq!(read(&policy, &operands, ".ssh/id_rsa").0, Verdict::Allow);
    }

    #[test]
    fn a_git_started_with_a_config_override_gets_no_secret() {
        // The vision's own rule: `.ssh/**` for ssh and git (M-17, T-06, T-71).
        let policy = policy(
            "version = 1\n[[rule]]\npath = \".ssh/**\"\nallow = [\"/usr/bin/ssh\", \"/usr/bin/git\"]\n",
        );
        let launched = |exe: &str, hash: u8, cmdline: &[u8]| {
            let mut caller = identity(exe, hash);
            caller.launch.add_cmdline(exe.as_bytes(), cmdline, || true);
            caller
        };
        for (exe, cmdline) in [
            ("/usr/bin/git", &b"git\0-c\0core.sshCommand=x\0status\0"[..]),
            (
                "/usr/bin/git",
                b"git\0--config-env=core.sshCommand=X\0pull\0",
            ),
            ("/usr/bin/ssh", b"ssh\0-o\0ProxyCommand=x\0host\0"),
            ("/usr/bin/ssh", b"ssh\0-F\0/tmp/c\0host\0"),
        ] {
            let caller = launched(exe, 1, cmdline);
            assert_eq!(
                read(&policy, &caller, ".ssh/id_rsa"),
                (Verdict::Deny, Reason::UntrustedLaunch),
                "{exe} {cmdline:?}"
            );
        }
        for (exe, cmdline) in [
            ("/usr/bin/git", &b"git\0status\0"[..]),
            ("/usr/bin/git", b"git\0commit\0-c\0abc\0"),
            ("/usr/bin/ssh", b"ssh\0-p\x0022\0host\0"),
        ] {
            let caller = launched(exe, 1, cmdline);
            assert_eq!(
                read(&policy, &caller, ".ssh/id_rsa").0,
                Verdict::Allow,
                "{exe} {cmdline:?}"
            );
        }
    }

    #[test]
    fn an_interpreter_started_with_inline_code_in_any_form_gets_no_secret() {
        let policy = policy(
            "version = 1\n[[rule]]\npath = \"**/.env*\"\nallow = [\"/usr/bin/python3\", \"/usr/bin/bash\"]\nproject = \"p\"\n",
        );
        for (exe, cmdline) in [
            ("/usr/bin/python3", &b"python3\0-Bc\0open('.env')\0"[..]),
            ("/usr/bin/bash", b"bash\0-lc\0cat .env\0"),
            ("/usr/bin/python3", b"python3\0-\0"),
            ("/usr/bin/python3", b"python3\0-m\0http.server\0"),
        ] {
            let mut caller = identity(exe, 1);
            caller.launch.add_cmdline(exe.as_bytes(), cmdline, || true);
            assert_eq!(
                read(&policy, &caller, "p/.env"),
                (Verdict::Deny, Reason::UntrustedLaunch),
                "{cmdline:?}"
            );
        }
        let script = {
            let mut caller = identity("/usr/bin/python3", 1);
            caller
                .launch
                .add_cmdline(b"/usr/bin/python3", b"python3\0app.py\0", || true);
            caller
        };
        assert_eq!(read(&policy, &script, "p/.env").0, Verdict::Allow);
    }

    #[test]
    fn a_program_of_an_unknown_name_outside_the_system_tools_must_declare_its_kind() {
        let undeclared =
            "version = 1\n[[rule]]\npath = \"**/.env*\"\nallow = [\"/usr/lib/tool\"]\n";
        assert_eq!(
            Policy::parse(undeclared.as_bytes()).map(|_| ()),
            Err(crate::rules::PolicyError::Undeclared { rule: 0 })
        );
        let declared = format!(
            "version = 1\n[[program]]\nref = \"/usr/lib/tool\"\nkind = \"editor\"\n{}",
            &undeclared["version = 1\n".len()..]
        );
        let policy = policy(&declared);
        let caller = identity("/usr/lib/tool", 1);
        assert_eq!(read(&policy, &caller, "a/.env").1, Reason::EditorSecret);
        // A name the table knows needs no entry.
        let known = policy_of("/usr/lib/slack");
        assert_eq!(
            read(&known, &identity("/usr/lib/slack", 1), "a/.env").1,
            Reason::EditorSecret
        );
    }

    #[test]
    fn a_renamed_interpreter_or_one_the_check_cannot_read_gets_no_grant() {
        let pin = format!("hash:{}", "07".repeat(32));
        let policy = policy(&format!(
            "version = 1\n[[program]]\nref = \"{pin}\"\nkind = \"tool\"\n\
             [[program]]\nref = \"/usr/bin/racket\"\nkind = \"interpreter\"\n\
             [[rule]]\npath = \"src/**\"\nallow = [\"{pin}\", \"/usr/bin/racket\"]\n"
        ));
        let launched = |exe: &str, hash: u8, cmdline: &[u8]| {
            let mut caller = identity(exe, hash);
            caller.launch.add_cmdline(exe.as_bytes(), cmdline, || true);
            caller
        };
        // A copy of the pinned bytes under a name the check cannot read: whatever it is given.
        for cmdline in [&b"x\0-c\0code\0"[..], b"x\0eval\0code\0"] {
            assert_eq!(
                read(&policy, &launched("/tmp/x", 7, cmdline), "src/a.rs"),
                (Verdict::Ask, Reason::UntrustedLaunch),
                "{cmdline:?}"
            );
        }
        assert_eq!(
            read(&policy, &launched("/tmp/x", 7, b"x\0"), "src/a.rs").0,
            Verdict::Allow,
            "no argument, from a terminal"
        );
        // A declared interpreter the check has no parser for: any argument refuses its grant.
        assert_eq!(
            read(
                &policy,
                &launched("/usr/bin/racket", 1, b"racket\0-e\0x\0"),
                "src/a.rs"
            ),
            (Verdict::Ask, Reason::UntrustedLaunch)
        );
        assert_eq!(
            read(
                &policy,
                &launched("/usr/bin/racket", 1, b"racket\0s.rkt\0"),
                "src/a.rs"
            ),
            (Verdict::Ask, Reason::InterpreterGrant)
        );
    }

    fn policy_of(program: &str) -> Policy {
        policy(&format!(
            "version = 1\n[[rule]]\npath = \"**/.env*\"\nallow = [\"{program}\"]\n"
        ))
    }

    #[test]
    fn the_most_specific_rule_decides() {
        let policy = policy(
            "version = 1\n[[rule]]\npath = \"projects/**\"\nallow = [\"/usr/bin/runner\"]\n\
             [[rule]]\npath = \"projects/web/.env*\"\ndeny = [\"/usr/bin/runner\"]\n\
             [[rule]]\npath = \"projects/web/.env.example\"\nallow = [\"/usr/bin/runner\"]\n",
        );
        let python = identity("/usr/bin/runner", 1);
        assert_eq!(
            read(&policy, &python, "projects/web/app.py").0,
            Verdict::Allow
        );
        assert_eq!(
            read(&policy, &python, "projects/web/.env"),
            (Verdict::Deny, Reason::RuleDeny)
        );
        assert_eq!(
            read(&policy, &python, "projects/web/.env.example"),
            (Verdict::Allow, Reason::RuleAllow)
        );
    }

    #[test]
    fn more_literal_bytes_then_more_components_then_no_double_star_rank_higher() {
        // ab/* has 2 literal bytes and 2 components; a/b/* has 2 and 3.
        let policy = policy(
            "version = 1\n[[rule]]\npath = \"ab/*\"\nallow = [\"/usr/bin/a\"]\n[[rule]]\npath = \"a/b/*\"\ndeny = [\"/usr/bin/a\"]\n",
        );
        let caller = identity("/usr/bin/a", 1);
        assert_eq!(read(&policy, &caller, "a/b/x").0, Verdict::Deny);
        assert_eq!(read(&policy, &caller, "ab/x").0, Verdict::Allow);
        let policy = self::policy(
            "version = 1\n[[rule]]\npath = \"a/**\"\ndeny = [\"/usr/bin/a\"]\n[[rule]]\npath = \"a/*\"\nallow = [\"/usr/bin/a\"]\n",
        );
        assert_eq!(
            read(&policy, &caller, "a/x").0,
            Verdict::Allow,
            "no ** is more specific"
        );
        assert_eq!(read(&policy, &caller, "a/x/y").0, Verdict::Deny);
    }

    #[test]
    fn a_tie_goes_to_the_stricter_verdict_in_any_order() {
        let rules = [
            ("allow", "/usr/bin/a"),
            ("deny", "/usr/bin/a"),
            ("ask", "/usr/bin/a"),
        ];
        let caller = identity("/usr/bin/a", 1);
        for (first, second) in [(0, 1), (1, 0), (0, 2), (2, 0), (1, 2), (2, 1)] {
            let text = format!(
                "version = 1\n[[rule]]\npath = \"x/**\"\n{} = [\"{}\"]\n[[rule]]\npath = \"x/**\"\n{} = [\"{}\"]\n",
                rules[first].0, rules[first].1, rules[second].0, rules[second].1
            );
            let policy = self::policy(&text);
            let expected = if first == 1 || second == 1 {
                Verdict::Deny
            } else {
                Verdict::Ask
            };
            assert_eq!(read(&policy, &caller, "x/y").0, expected, "{text}");
        }
    }

    #[test]
    fn lookups_listings_and_attributes_are_decided_like_reads() {
        let policy = policy(SSH_RULE);
        let python = identity("/usr/bin/python3", 1);
        let ssh = identity("/usr/bin/ssh", 2);
        for op in [
            Operation::Lookup,
            Operation::ListDir,
            Operation::GetAttr,
            Operation::GetXattr,
        ] {
            let denied = policy.decide(&python, &path(".ssh/id_rsa"), op);
            assert_eq!(denied.verdict, Verdict::Deny, "{op:?}");
            assert!(denied.hides_existence(), "{op:?}");
            assert_eq!(
                policy.decide(&ssh, &path(".ssh/id_rsa"), op).verdict,
                Verdict::Allow,
                "{op:?}"
            );
            let ordinary = policy.decide(&python, &path("src/a.rs"), op);
            assert!(!ordinary.hides_existence(), "{op:?}");
        }
        let denied_read = policy.decide(&python, &path(".ssh/id_rsa"), Operation::Read);
        assert!(
            !denied_read.hides_existence(),
            "a refused read says it is refused"
        );
        assert_eq!(denied_read.class, PathClass::Secret);
    }

    #[test]
    fn editors_and_browsers_get_no_secrets_unless_the_rule_says_so() {
        for program in ["/usr/bin/code", "/usr/bin/cursor", "/usr/bin/firefox"] {
            let text = format!("version = 1\n[[rule]]\npath = \"**\"\nallow = [\"{program}\"]\n");
            let policy = policy(&text);
            let caller = identity(program, 1);
            assert_eq!(
                read(&policy, &caller, ".env"),
                (Verdict::Deny, Reason::EditorSecret),
                "{program}"
            );
            assert_eq!(
                read(&policy, &caller, "src/a.rs").0,
                Verdict::Allow,
                "{program}"
            );
            let opt_in = self::policy(&format!(
                "version = 1\n[[rule]]\npath = \"**\"\nallow = [\"{program}\"]\neditor_secrets = true\n"
            ));
            assert_eq!(
                read(&opt_in, &caller, ".env").0,
                Verdict::Allow,
                "{program}"
            );
        }
        // A kind declared for a program that does not look like an editor.
        let declared = policy(
            "version = 1\n[[program]]\nref = \"/usr/bin/odd\"\nkind = \"editor\"\n[[rule]]\npath = \"**\"\nallow = [\"/usr/bin/odd\"]\n",
        );
        assert_eq!(
            read(&declared, &identity("/usr/bin/odd", 1), ".env").1,
            Reason::EditorSecret
        );
    }

    #[test]
    fn an_interpreter_reads_a_secret_only_in_its_project_from_an_interactive_launch() {
        let rule = "version = 1\n[[rule]]\npath = \"**/.env*\"\nallow = [\"/usr/bin/python3\"]\nproject = \"projects/web\"\n";
        let policy = policy(rule);
        let python = identity("/usr/bin/python3", 1);
        assert_eq!(
            read(&policy, &python, "projects/web/.env"),
            (Verdict::Allow, Reason::RuleAllow)
        );
        assert_eq!(
            read(&policy, &python, "projects/web/sub/.env.local").0,
            Verdict::Allow
        );
        assert_eq!(
            read(&policy, &python, "projects/other/.env"),
            (Verdict::Deny, Reason::InterpreterGrant),
            "another project"
        );
        assert_eq!(
            read(&policy, &python, "projects/webby/.env").0,
            Verdict::Deny,
            "a prefix of the name is not the folder"
        );
        let mut no_tty = identity("/usr/bin/python3", 1);
        no_tty.has_tty = false;
        assert_eq!(
            read(&policy, &no_tty, "projects/web/.env"),
            (Verdict::Deny, Reason::InterpreterGrant),
            "not interactive"
        );
        for (flag, reason) in [
            (LaunchFlag::LifecycleScript, Reason::InterpreterGrant),
            (LaunchFlag::UnparsedArguments, Reason::InterpreterGrant),
            (LaunchFlag::UnparsedOptions, Reason::UntrustedLaunch),
            (LaunchFlag::UnlistedVariable, Reason::UntrustedLaunch),
            (LaunchFlag::InlineCode, Reason::UntrustedLaunch),
            (LaunchFlag::InterpreterHook, Reason::UntrustedLaunch),
            (LaunchFlag::ToolOverride, Reason::UntrustedLaunch),
        ] {
            let caller = flagged(identity("/usr/bin/python3", 1), flag);
            assert_eq!(
                read(&policy, &caller, "projects/web/.env"),
                (Verdict::Deny, reason),
                "{flag:?}"
            );
        }
        let unbound = self::policy(
            "version = 1\n[[rule]]\npath = \"**/.env*\"\nallow = [\"/usr/bin/python3\"]\n",
        );
        assert_eq!(
            read(&unbound, &python, "projects/web/.env"),
            (Verdict::Deny, Reason::InterpreterGrant),
            "no project"
        );
        assert_eq!(
            read(&unbound, &python, "projects/web/main.py").0,
            Verdict::Ask,
            "ordinary code needs no project"
        );
    }

    #[test]
    fn steering_files_are_written_only_by_programs_approved_for_them() {
        let policy = policy(
            "version = 1\n[[rule]]\npath = \"**\"\nallow = [\"/usr/bin/python3\", \"/usr/bin/git\"]\n\
             [[rule]]\npath = \".git/**\"\nsteering_write = [\"/usr/bin/git\"]\n",
        );
        let (python, git) = (identity("/usr/bin/python3", 1), identity("/usr/bin/git", 2));
        for steering in [
            ".git/hooks/pre-commit",
            ".git/config",
            ".vscode/tasks.json",
            "CLAUDE.md",
            ".bashrc",
            "a/build.rs",
            "a/Makefile",
            "a/package.json",
            ".mcp.json",
            ".cursor/mcp.json",
            "x/.devcontainer/devcontainer.json",
        ] {
            assert!(policy.is_steering(&path(steering)), "{steering}");
            assert_eq!(
                decide(&policy, &python, steering, Operation::Write),
                (Verdict::Deny, Reason::SteeringFile),
                "{steering}"
            );
            assert_eq!(
                read(&policy, &python, steering).0,
                Verdict::Allow,
                "reading is an ordinary decision: {steering}"
            );
        }
        assert_eq!(
            decide(&policy, &git, ".git/hooks/pre-commit", Operation::Write),
            (Verdict::Allow, Reason::SteeringApproved)
        );
        assert_eq!(
            decide(&policy, &git, ".bashrc", Operation::Write).1,
            Reason::SteeringFile,
            "approved only where the rule matches"
        );
        assert!(!policy.is_steering(&path("src/main.rs")));
        let flagged_git = flagged(identity("/usr/bin/git", 2), LaunchFlag::Traced);
        assert_eq!(
            decide(&policy, &flagged_git, ".git/config", Operation::Write).1,
            Reason::SteeringFile
        );
        assert_eq!(
            decide(&Policy::default(), &git, ".git/config", Operation::Write),
            (Verdict::Deny, Reason::SteeringFile)
        );
    }

    #[test]
    fn classes_come_from_built_in_patterns_and_rules_that_only_raise() {
        let base = Policy::default();
        for (text, class) in [
            ("src/main.rs", PathClass::Ordinary),
            (".env", PathClass::Secret),
            ("a/B/.ENV.prod", PathClass::Secret),
            ("mail/inbox.mbox", PathClass::Uncompressed),
            (".thunderbird/x.default/Mail/Inbox", PathClass::Uncompressed),
            (".mozilla/firefox/p/places.sqlite", PathClass::Uncompressed),
            (".mozilla/firefox/p/logins.json", PathClass::Secret),
            ("app/data.SQLITE-wal", PathClass::Uncompressed),
            ("var/app.log", PathClass::Uncompressed),
            ("var/app.log.1", PathClass::Uncompressed),
            (".config/Signal/db.sqlite", PathClass::Uncompressed),
        ] {
            assert_eq!(base.class_of(&path(text)), class, "{text}");
        }
        let raised = policy(
            "version = 1\n[[rule]]\npath = \"private/**\"\nclass = \"secret\"\n\
             [[rule]]\npath = \"private/cache/**\"\nclass = \"uncompressed\"\n\
             [[rule]]\npath = \".env\"\nclass = \"ordinary\"\n\
             [[rule]]\npath = \"notes/**\"\nclass = \"uncompressed\"\n",
        );
        assert_eq!(raised.class_of(&path("private/a")), PathClass::Secret);
        assert_eq!(
            raised.class_of(&path("private/cache/a")),
            PathClass::Uncompressed,
            "the most specific rule of the policy"
        );
        assert_eq!(
            raised.class_of(&path(".env")),
            PathClass::Secret,
            "a rule cannot lower a built-in secret"
        );
        assert_eq!(
            raised.class_of(&path("notes/a.md")),
            PathClass::Uncompressed
        );
        assert_eq!(raised.class_of(&path("src/a.rs")), PathClass::Ordinary);
    }

    #[test]
    fn a_rule_among_a_thousand_decides_the_same_as_alone() {
        let mut text = String::from("version = 1\n");
        for number in 0..1000 {
            let _ = writeln!(
                text,
                "[[rule]]
path = \"projects/p{number}/**\"
allow = [\"/usr/bin/tool{}\"]",
                number % 7
            );
        }
        let policy = policy(&text);
        assert_eq!(policy.rule_count(), 1000);
        let tool = identity("/usr/bin/tool3", 1);
        assert_eq!(read(&policy, &tool, "projects/p3/a").0, Verdict::Allow);
        assert_eq!(read(&policy, &tool, "projects/p4/a").0, Verdict::Ask);
        assert_eq!(
            read(&policy, &tool, "projects/p999/a").0,
            Verdict::Ask,
            "p999 is tool4"
        );
        assert_eq!(read(&policy, &tool, "projects/p997/a").0, Verdict::Allow);
    }
}
