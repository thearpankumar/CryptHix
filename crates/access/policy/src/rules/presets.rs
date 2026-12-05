//! The secret-path presets (U2): which programs may read each kind of built-in secret path.

use crate::rules::policy::{Grant, Rule, rank};
use crate::rules::{Pattern, ProgramKind, ProgramRef};

/// One kind of secret and the programs a preset names for it.
#[derive(Debug)]
pub(super) struct Preset {
    /// Built-in secret patterns (they are in `defaults::SECRET_PATTERNS`, so the class is
    /// secret whatever a rule says).
    pub(super) patterns: &'static [&'static str],
    /// Programs the preset allows, by path under a system folder (never by name): empty where
    /// the program that needs the secret is whatever the project uses, so a rule must name it.
    pub(super) programs: &'static [&'static str],
}

/// Every preset. A preset gives its programs the paths of its own patterns only, and the
/// patterns are built-in secret patterns, which no rule can lower (R-35 (2)). No preset names a
/// program for `.env*` files, keys, `.npmrc`, `.pypirc`, `secrets` folders, cloud credentials
/// (`.aws`, `gcloud`, `.azure`), `.netrc`, `.git-credentials` or the GitHub CLI's `hosts.yml`.
/// What reads the first group is the project's own program, often an interpreter, which only a
/// rule bound to a project may name (M-25); the cloud tools that are scripts run as their
/// interpreter, which no path names; and a program that prints or forwards a file it is given
/// as an operand (`curl`, `wget`, `gh`, `ssh-add`, `git-credential-store`) would hand the secret
/// to any program of the user that starts it with the right operands, since the launch check
/// judges operands of a program with no parser as harmless (R-34 (9), R-45). A rule can still
/// name any of them.
pub(super) const PRESETS: [Preset; 5] = [
    Preset {
        patterns: &["**/.ssh/**"],
        programs: &["/usr/bin/ssh", "/usr/bin/ssh-agent", "/usr/bin/ssh-keygen"],
    },
    Preset {
        patterns: &["**/.gnupg/**"],
        programs: &[
            "/usr/bin/gpg",
            "/usr/bin/gpg-agent",
            "/usr/bin/gpgconf",
            "/usr/bin/gpg-connect-agent",
            "/usr/bin/dirmngr",
        ],
    },
    Preset {
        patterns: &["**/.kube/**"],
        programs: &["/usr/bin/kubectl", "/usr/bin/helm"],
    },
    Preset {
        patterns: &["**/.docker/config.json"],
        programs: &["/usr/bin/docker"],
    },
    Preset {
        patterns: &["**/.pgpass"],
        programs: &[
            "/usr/bin/psql",
            "/usr/bin/pg_dump",
            "/usr/bin/pg_dumpall",
            "/usr/bin/pg_restore",
        ],
    },
];

/// The rules the presets stand for: allow rules, with no class, project or deny of their own.
pub(super) fn rules() -> Vec<Rule> {
    let mut rules = Vec::new();
    for preset in &PRESETS {
        let allow: Vec<Grant> = preset
            .programs
            .iter()
            .filter_map(|text| {
                let program = ProgramRef::parse(text)?;
                let kind = match &program {
                    ProgramRef::Path(path) => ProgramKind::of_path(path),
                    ProgramRef::Hash(_) => return None,
                };
                Some(Grant { program, kind })
            })
            .collect();
        for text in preset.patterns {
            let Ok(pattern) = Pattern::parse(text) else {
                continue;
            };
            // Ranked as the user would write the path without its leading `**/` (`.ssh/**`):
            // a rule of that text or a finer one decides over the preset, the stricter verdict
            // at a tie, and a blanket rule (`**`) does not (M-7).
            let rank_of = Pattern::parse(text.strip_prefix("**/").unwrap_or(text))
                .map_or_else(|_| rank(&pattern), |plain| rank(&plain));
            rules.push(Rule {
                rank: rank_of,
                pattern,
                allow: allow
                    .iter()
                    .map(|grant| Grant {
                        program: grant.program.clone(),
                        kind: grant.kind,
                    })
                    .collect(),
                deny: Vec::new(),
                ask: Vec::new(),
                steering_write: Vec::new(),
                read_only: false,
                class: None,
                project: None,
                editor_secrets: false,
                integrity: None,
            });
        }
    }
    rules
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{LaunchFlag, LaunchFlags, Placement, ProcessIdentity};
    use crate::rules::program_ref::test_support::identity;
    use crate::rules::{
        NormalPath, Operation, PathClass, Policy, ProgramKind, ProgramRef, Reason, Verdict,
        defaults,
    };

    fn path(text: &str) -> NormalPath {
        NormalPath::parse(text.as_bytes()).expect("valid path")
    }

    fn read(policy: &Policy, caller: &ProcessIdentity, text: &str) -> (Verdict, Reason) {
        let decision = policy.decide(caller, &path(text), Operation::Read);
        (decision.verdict, decision.reason)
    }

    /// Every secret path a preset covers, with the programs it names and a sample path.
    const SAMPLES: [(&str, &str, &[&str]); 5] = [
        (
            "ssh",
            "home/u/.ssh/id_ed25519",
            &["/usr/bin/ssh", "/usr/bin/ssh-agent", "/usr/bin/ssh-keygen"],
        ),
        (
            "gnupg",
            "home/u/.gnupg/private-keys-v1.d/a.key",
            &[
                "/usr/bin/gpg",
                "/usr/bin/gpg-agent",
                "/usr/bin/gpgconf",
                "/usr/bin/gpg-connect-agent",
                "/usr/bin/dirmngr",
            ],
        ),
        (
            "kube",
            "home/u/.kube/config",
            &["/usr/bin/kubectl", "/usr/bin/helm"],
        ),
        ("docker", "home/u/.docker/config.json", &["/usr/bin/docker"]),
        (
            "pgpass",
            "home/u/.pgpass",
            &[
                "/usr/bin/psql",
                "/usr/bin/pg_dump",
                "/usr/bin/pg_dumpall",
                "/usr/bin/pg_restore",
            ],
        ),
    ];

    /// Secret paths whose readers could print or forward them given only operands, and the
    /// programs that would then pass a preset's check with a clean launch (R-45): no preset
    /// names them.
    const PRINTERS: [(&str, &str); 8] = [
        ("home/u/.netrc", "/usr/bin/curl"),
        ("home/u/.netrc", "/usr/bin/wget"),
        ("home/u/.config/gh/hosts.yml", "/usr/bin/gh"),
        ("home/u/.ssh/id_ed25519", "/usr/bin/ssh-add"),
        (
            "home/u/.git-credentials",
            "/usr/lib/git-core/git-credential-store",
        ),
        ("home/u/.aws/credentials", "/usr/bin/aws"),
        ("home/u/.config/gcloud/credentials.db", "/usr/bin/gcloud"),
        ("home/u/.azure/accessTokens.json", "/usr/bin/az"),
    ];

    /// Secret paths for which no preset names a program: the program is the project's own,
    /// often an interpreter, which only a rule bound to a project may allow (M-25).
    const UNNAMED: [&str; 13] = [
        "app/.env",
        "app/.env.local",
        "app/.env.example",
        "home/u/.ssh_no/x.pem",
        "k/server.pem",
        "k/server.key",
        "k/store.p12",
        "p/.npmrc",
        "home/u/.pypirc",
        "p/secrets/token",
        "p/terraform.tfvars",
        "p/state.tfstate",
        "home/u/.mozilla/firefox/a/key4.db",
    ];

    #[test]
    fn every_preset_pattern_is_a_built_in_secret_pattern() {
        for preset in &PRESETS {
            assert!(!preset.patterns.is_empty(), "a preset with no pattern");
            for pattern in preset.patterns {
                assert!(defaults::SECRET_PATTERNS.contains(pattern), "{pattern}");
            }
        }
        // The samples list exactly the programs of the presets.
        assert_eq!(PRESETS.len(), SAMPLES.len());
        for (name, _, programs) in SAMPLES {
            assert!(
                PRESETS.iter().any(|preset| preset.programs == programs),
                "{name}"
            );
        }
    }

    // A pattern or program that fails to parse is skipped by `rules`, so count what comes out.
    #[test]
    fn every_pattern_and_program_of_a_preset_becomes_part_of_a_rule() {
        let rules = rules();
        let patterns: usize = PRESETS.iter().map(|preset| preset.patterns.len()).sum();
        assert_eq!(rules.len(), patterns);
        let mut next = 0;
        for preset in &PRESETS {
            for _ in preset.patterns {
                assert_eq!(rules[next].allow.len(), preset.programs.len());
                next += 1;
            }
        }
    }

    // R-45, M-65: a program that prints or forwards a file named as an operand is no preset's.
    #[test]
    fn a_program_that_can_print_what_it_reads_is_in_no_preset() {
        let policy = Policy::default();
        for (sample, program) in PRINTERS {
            for preset in &PRESETS {
                assert!(!preset.programs.contains(&program), "{program}");
            }
            let caller = identity(program, 6);
            assert_eq!(
                read(&policy, &caller, sample),
                (Verdict::Deny, Reason::DefaultSecret),
                "{program} {sample}"
            );
            assert_eq!(
                policy.class_of(&path(sample)),
                PathClass::Secret,
                "{sample}"
            );
        }
    }

    #[test]
    fn every_preset_program_is_a_system_tool_named_by_path() {
        for preset in &PRESETS {
            for program in preset.programs {
                let reference = ProgramRef::parse(program);
                assert!(matches!(reference, Some(ProgramRef::Path(_))), "{program}");
                // Never an interpreter, editor or browser: a path names the interpreter, not
                // the script it runs, and M-26 keeps editors and browsers away.
                assert_eq!(
                    ProgramKind::of_path(program.as_bytes()),
                    ProgramKind::Tool,
                    "{program}"
                );
                // A rule must declare the kind of a program outside the system's tool folders;
                // the preset's own names are known tools, so only `/usr/lib` helpers are exempt.
                assert!(
                    program.starts_with("/usr/lib/")
                        || !ProgramKind::needs_declared_kind(program.as_bytes()),
                    "{program}"
                );
            }
        }
    }

    #[test]
    fn the_secret_paths_of_every_preset_and_of_the_rest_are_secret_class() {
        let policy = Policy::default();
        for (name, sample, _) in SAMPLES {
            assert_eq!(policy.class_of(&path(sample)), PathClass::Secret, "{name}");
        }
        for sample in UNNAMED {
            assert_eq!(
                policy.class_of(&path(sample)),
                PathClass::Secret,
                "{sample}"
            );
        }
        // Public keys and known hosts stay secret: the safer reading, since a path in `.ssh`
        // shows which hosts and accounts the user has (T-65).
        for sample in [
            "home/u/.ssh/id_ed25519.pub",
            "home/u/.ssh/known_hosts",
            "home/u/.ssh/config",
        ] {
            assert_eq!(
                policy.class_of(&path(sample)),
                PathClass::Secret,
                "{sample}"
            );
        }
    }

    #[test]
    fn a_preset_reads_for_its_programs_only() {
        let policy = Policy::default();
        for (name, sample, programs) in SAMPLES {
            for (number, program) in programs.iter().enumerate() {
                let caller = identity(program, u8::try_from(number + 1).expect("small"));
                assert_eq!(
                    read(&policy, &caller, sample),
                    (Verdict::Allow, Reason::RuleAllow),
                    "{name}: {program}"
                );
            }
            // Another preset's program, a shell, an interpreter, an editor: no.
            for stranger in [
                "/usr/bin/python3",
                "/usr/bin/node",
                "/usr/bin/bash",
                "/usr/bin/cat",
                "/usr/bin/code",
                "/usr/bin/firefox",
                "/usr/bin/npm",
            ] {
                let caller = identity(stranger, 77);
                assert_eq!(
                    read(&policy, &caller, sample),
                    (Verdict::Deny, Reason::DefaultSecret),
                    "{name}: {stranger}"
                );
            }
        }
        // A program of one preset reads nothing of another.
        let ssh = identity("/usr/bin/ssh", 1);
        let kubectl = identity("/usr/bin/kubectl", 2);
        assert_eq!(
            read(&policy, &ssh, "home/u/.kube/config"),
            (Verdict::Deny, Reason::DefaultSecret)
        );
        assert_eq!(
            read(&policy, &kubectl, "home/u/.ssh/id_ed25519"),
            (Verdict::Deny, Reason::DefaultSecret)
        );
        assert_eq!(
            read(&policy, &ssh, "home/u/.ssh"),
            (Verdict::Allow, Reason::RuleAllow),
            "the folder itself, for a listing"
        );
        // Other paths are still asked about.
        assert_eq!(
            read(&policy, &ssh, "home/u/src/main.rs"),
            (Verdict::Ask, Reason::UnknownProgram)
        );
    }

    #[test]
    fn no_preset_names_a_program_for_env_files_keys_and_package_tokens() {
        let policy = Policy::default();
        for sample in UNNAMED {
            for program in [
                "/usr/bin/ssh",
                "/usr/bin/aws",
                "/usr/bin/curl",
                "/usr/bin/python3",
                "/usr/bin/node",
                "/usr/bin/npm",
                "/usr/bin/cargo",
            ] {
                let caller = identity(program, 5);
                assert_eq!(
                    read(&policy, &caller, sample),
                    (Verdict::Deny, Reason::DefaultSecret),
                    "{program} {sample}"
                );
            }
        }
    }

    // M-3: a program is its file, never its name.
    #[test]
    fn a_preset_names_a_file_and_not_a_name() {
        let policy = Policy::default();
        let sample = "home/u/.ssh/id_ed25519";
        // The same name in a place a user can write or that is not the system's.
        for place in [
            "/home/u/bin/ssh",
            "/tmp/ssh",
            "/usr/local/bin/ssh",
            "/opt/ssh/ssh",
        ] {
            let caller = identity(place, 9);
            assert_eq!(
                read(&policy, &caller, sample),
                (Verdict::Deny, Reason::DefaultSecret),
                "{place}"
            );
        }
        let mut replaceable = identity("/usr/bin/ssh", 1);
        replaceable.exe_protected = false;
        assert_eq!(
            read(&policy, &replaceable, sample),
            (Verdict::Deny, Reason::UnprotectedProgram)
        );
        let mut foreign = identity("/usr/bin/ssh", 1);
        foreign.placement = Placement::Foreign;
        assert_eq!(
            read(&policy, &foreign, sample),
            (Verdict::Deny, Reason::ForeignNamespace)
        );
    }

    #[test]
    fn a_launch_that_is_not_clean_withdraws_a_preset_grant() {
        let policy = Policy::default();
        let sample = "home/u/.ssh/id_ed25519";
        for flag in [
            LaunchFlag::LifecycleScript,
            LaunchFlag::UnlistedVariable,
            LaunchFlag::UnsafeSearchPath,
            LaunchFlag::ToolOverride,
            LaunchFlag::InterpreterHook,
            LaunchFlag::LoaderEnvironment,
            LaunchFlag::Traced,
        ] {
            let mut caller = identity("/usr/bin/ssh", 1);
            let mut flags = LaunchFlags::none();
            flags.insert(flag);
            caller.launch = flags;
            assert_eq!(
                read(&policy, &caller, sample),
                (Verdict::Deny, Reason::UntrustedLaunch),
                "{flag:?}"
            );
        }
    }

    // M-25, T-68: the environment each package manager really gives what it runs.
    #[test]
    fn no_preset_program_reads_under_a_package_manager_or_a_build_backend() {
        let policy = Policy::default();
        let environments: [(&str, &[&str]); 9] = [
            (
                "npm",
                &[
                    "npm_lifecycle_event=postinstall",
                    "npm_package_json=/p/package.json",
                ],
            ),
            (
                "pnpm",
                &["npm_lifecycle_event=install", "PNPM_SCRIPT_SRC_DIR=/p"],
            ),
            ("yarn", &["npm_lifecycle_event=postinstall", "INIT_CWD=/p"]),
            (
                "pip",
                &[
                    "PIP_BUILD_TRACKER=/t",
                    "_PYPROJECT_HOOKS_BUILD_BACKEND=setuptools.build_meta",
                ],
            ),
            ("poetry", &["_PYPROJECT_HOOKS_BACKEND_PATH_JSON=[]"]),
            ("uv", &["UV_INTERNAL__PARENT_INTERPRETER=/usr/bin/python3"]),
            (
                "cargo",
                &[
                    "CARGO_MANIFEST_DIR=/p",
                    "OUT_DIR=/o",
                    "CARGO_CFG_TARGET_OS=linux",
                ],
            ),
            (
                "make under npm",
                &["MAKELEVEL=1", "MAKEFLAGS=w", "npm_lifecycle_event=build"],
            ),
            ("make of its own", &["MAKELEVEL=1", "MAKEFLAGS=w"]),
        ];
        for (tool, entries) in environments {
            let mut text = Vec::new();
            for entry in entries {
                text.extend_from_slice(entry.as_bytes());
                text.push(0);
            }
            for (_, sample, programs) in SAMPLES {
                for program in programs.iter().take(1) {
                    let mut caller = identity(program, 3);
                    let mut flags = LaunchFlags::none();
                    flags.add_environ(&text, 1000, || Some(b"/home/u".to_vec()));
                    caller.launch = flags;
                    assert_eq!(
                        read(&policy, &caller, sample),
                        (Verdict::Deny, Reason::UntrustedLaunch),
                        "{tool}: {program}"
                    );
                }
            }
        }
    }

    // M-7: the user's rules add to a preset and cannot lower it.
    #[test]
    fn a_rule_adds_a_program_and_never_lowers_a_preset() {
        let sample = "home/u/.ssh/id_ed25519";
        let rules = |body: &str| {
            Policy::parse(format!("version = 1\n[[rule]]\n{body}\n").as_bytes()).expect("valid")
        };
        let ssh = identity("/usr/bin/ssh", 1);
        let socat = identity("/usr/bin/socat", 2);

        // Adding a program: it reads, and the preset's programs still do.
        let added = rules("path = \"**/.ssh/**\"\nallow = [\"/usr/bin/socat\"]");
        assert_eq!(
            read(&added, &socat, sample),
            (Verdict::Allow, Reason::RuleAllow)
        );
        assert_eq!(
            read(&added, &ssh, sample),
            (Verdict::Allow, Reason::RuleAllow)
        );

        // Lowering the class: the class stays secret.
        for class in ["ordinary", "uncompressed"] {
            let lowered = rules(&format!("path = \"**/.ssh/**\"\nclass = \"{class}\""));
            assert_eq!(
                lowered.class_of(&path(sample)),
                PathClass::Secret,
                "{class}"
            );
            assert_eq!(
                read(&lowered, &identity("/usr/bin/python3", 3), sample),
                (Verdict::Deny, Reason::DefaultSecret),
                "{class}"
            );
        }

        // Taking a program away or asking about it: a rule of the same text or a more
        // specific one decides, and at one rank the stricter verdict wins.
        let denied = rules("path = \"**/.ssh/**\"\ndeny = [\"/usr/bin/ssh\"]");
        assert_eq!(
            read(&denied, &ssh, sample),
            (Verdict::Deny, Reason::RuleDeny)
        );
        let specific = rules("path = \"home/u/.ssh/**\"\ndeny = [\"/usr/bin/ssh\"]");
        assert_eq!(
            read(&specific, &ssh, sample),
            (Verdict::Deny, Reason::RuleDeny)
        );
        let asked = rules("path = \"**/.ssh/**\"\nask = [\"/usr/bin/ssh\"]");
        assert_eq!(read(&asked, &ssh, sample), (Verdict::Ask, Reason::RuleAsk));
    }

    // A preset is ranked as the path the user would write (`.ssh/**`): the same text or a finer
    // one decides over it, the stricter verdict at a tie, and a blanket rule does not.
    #[test]
    fn a_preset_ranks_as_its_path_without_the_leading_wildcard() {
        let sample = "home/u/.ssh/id_ed25519";
        let ssh = identity("/usr/bin/ssh", 1);
        let with = |body: &str| {
            Policy::parse(format!("version = 1\n[[rule]]\n{body}\n").as_bytes()).expect("valid")
        };
        let same = with("path = \"**/.ssh/**\"\nask = [\"/usr/bin/ssh\"]");
        assert_eq!(read(&same, &ssh, sample), (Verdict::Ask, Reason::RuleAsk));
        let finer = with("path = \"home/u/.ssh/id_*\"\ndeny = [\"/usr/bin/ssh\"]");
        assert_eq!(
            read(&finer, &ssh, sample),
            (Verdict::Deny, Reason::RuleDeny)
        );
        // A rule written without the leading wildcard has the preset's rank, so its stricter
        // verdict decides at the tie.
        let plain = with("path = \".ssh/**\"\nask = [\"/usr/bin/ssh\"]");
        assert_eq!(
            read(&plain, &ssh, ".ssh/id_ed25519"),
            (Verdict::Ask, Reason::RuleAsk)
        );
        let blanket = with("path = \"**\"\ndeny = [\"/usr/bin/ssh\"]");
        assert_eq!(
            read(&blanket, &ssh, sample),
            (Verdict::Allow, Reason::RuleAllow),
            "a rule for every path does not take ssh away from the ssh folder"
        );
    }

    #[test]
    fn the_presets_are_in_every_policy_and_no_file_or_key_removes_them() {
        let ssh = identity("/usr/bin/ssh", 1);
        let sample = "home/u/.ssh/id_ed25519";
        // The presets are not user rules: `rule_count` counts only what the file wrote.
        let policies = [
            (Policy::default(), 0),
            (Policy::parse(b"version = 1\n").expect("empty"), 0),
            (
                Policy::parse(b"version = 1\n[[rule]]\npath = \"nothing/**\"\n")
                    .expect("one rule"),
                1,
            ),
            (
                Policy::parse(
                    b"version = 1\n[[rule]]\npath = \"a/**\"\n[[mcp]]\nname = \"m\"\nprogram = \"/usr/bin/m\"\nsecrets = [\"a/token\"]\n",
                )
                .expect("a rule and a profile"),
                1,
            ),
        ];
        for (policy, user_rules) in &policies {
            assert_eq!(
                read(policy, &ssh, sample),
                (Verdict::Allow, Reason::RuleAllow)
            );
            assert_eq!(policy.rule_count(), *user_rules);
        }
        // A key that would switch them off is no key of the schema.
        for key in ["presets = false", "builtin = false", "no_presets = true"] {
            let text = format!("version = 1\n{key}\n");
            assert!(Policy::parse(text.as_bytes()).is_err(), "{key}");
            let text = format!("version = 1\n[[rule]]\npath = \"a\"\n{key}\n");
            assert!(Policy::parse(text.as_bytes()).is_err(), "{key}");
        }
    }

    #[test]
    fn a_denied_listing_and_a_write_follow_the_same_rules() {
        let policy = Policy::default();
        let ssh = identity("/usr/bin/ssh", 1);
        let python = identity("/usr/bin/python3", 2);
        for operation in [Operation::Lookup, Operation::ListDir, Operation::GetAttr] {
            let allowed = policy.decide(&ssh, &path("home/u/.ssh/id_ed25519"), operation);
            assert_eq!(allowed.verdict, Verdict::Allow, "{operation:?}");
            let denied = policy.decide(&python, &path("home/u/.ssh/id_ed25519"), operation);
            assert_eq!(denied.verdict, Verdict::Deny, "{operation:?}");
        }
        // `.ssh/authorized_keys` and `.ssh/config` steer ssh: a write needs an approval even
        // from ssh (M-6).
        let write = policy.decide(&ssh, &path("home/u/.ssh/config"), Operation::Write);
        assert_eq!(write.verdict, Verdict::Deny);
        let write = policy.decide(&ssh, &path("home/u/.ssh/id_ed25519"), Operation::Write);
        assert_eq!(write.verdict, Verdict::Allow, "a new key is not steering");
    }
}
