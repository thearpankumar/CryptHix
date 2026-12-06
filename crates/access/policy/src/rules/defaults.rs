//! The patterns every policy starts with. A user's rules add to them and cannot lower them.

use crate::rules::PathClass;

/// Paths that hold secrets (A-2): never readable by a program no rule names, never compressed.
/// The patterns match without regard to ASCII case.
pub(super) const SECRET_PATTERNS: [&str; 33] = [
    "**/.env*",
    "**/.ssh/**",
    "**/*.pem",
    "**/*.key",
    "**/*.p12",
    "**/*.pfx",
    "**/*.jks",
    "**/*.keystore",
    "**/id_rsa*",
    "**/id_ed25519*",
    "**/id_ecdsa*",
    "**/.aws/**",
    "**/.gnupg/**",
    "**/.azure/**",
    "**/.kube/**",
    "**/.config/gcloud/**",
    "**/.config/gh/hosts.yml",
    "**/.docker/config.json",
    "**/.netrc",
    "**/.git-credentials",
    "**/.pgpass",
    "**/.npmrc",
    "**/.pypirc",
    "**/secrets/**",
    "**/.secrets/**",
    "**/*.tfstate",
    "**/terraform.tfvars",
    "**/credentials.json",
    "**/service-account*.json",
    "**/logins.json",
    "**/key4.db",
    "**/cookies.sqlite",
    "**/login data*",
];

/// Paths of mixed trust (T-40, T-85): mail stores, chat and application SQLite databases,
/// browser profiles and logs, which can hold data an attacker injects next to a secret. They are
/// stored uncompressed.
pub(super) const MIXED_TRUST_PATTERNS: [&str; 24] = [
    "**/*.sqlite*",
    "**/*.sqlite3*",
    "**/*.db",
    "**/*.db-*",
    "**/*.mbox",
    "**/mbox",
    "**/maildir/**",
    "**/.thunderbird/**",
    "**/*.pst",
    "**/*.ost",
    "**/.config/signal/**",
    "**/.config/discord/**",
    "**/.config/slack/**",
    "**/.local/share/telegramdesktop/**",
    "**/.mozilla/**",
    "**/.librewolf/**",
    "**/.config/google-chrome/**",
    "**/.config/chromium/**",
    "**/.config/bravesoftware/**",
    "**/.config/vivaldi/**",
    "**/.config/microsoft-edge/**",
    "**/*.log",
    "**/*.log.*",
    "**/logs/**",
];

/// Files that steer allowed programs and agents (A-9, M-6): what they hold is run later by a
/// program with access, so a write to one is a way to borrow that access, and so is an
/// executable on the user's `PATH`. A git folder is steering as a whole (config, hooks, refs,
/// `modules`, `worktrees`, `objects/info`) but for its object files, which
/// [`STEERING_EXCEPTIONS`] takes out.
pub(super) const STEERING_PATTERNS: [&str; 74] = [
    "**/.git/**",
    "**/.gitmodules",
    "**/.ssh/config",
    "**/package.json",
    "**/.npmrc",
    "**/build.rs",
    "**/.cargo/config.toml",
    "**/.cargo/config",
    "**/makefile",
    "**/.envrc",
    "**/.pre-commit-config.yaml",
    "**/.vscode/tasks.json",
    "**/.vscode/settings.json",
    "**/.vscode/launch.json",
    "**/.devcontainer/**",
    "**/.claude/settings.json",
    "**/.claude/settings.local.json",
    "**/.mcp.json",
    "**/.cursor/mcp.json",
    "**/.codex/config.toml",
    "**/claude.md",
    "**/agents.md",
    "**/.cursorrules",
    "**/conftest.py",
    "**/.bashrc",
    "**/.bash_profile",
    "**/.bash_login",
    "**/.profile",
    "**/.zshrc",
    "**/.zshenv",
    "**/.zprofile",
    "**/.config/fish/**",
    "**/.bash_logout",
    "**/.zlogin",
    "**/.zlogout",
    "**/.ssh/rc",
    "**/.ssh/authorized_keys*",
    "**/.ssh/environment",
    "**/.gitconfig",
    "**/.gitattributes",
    "**/.config/git/**",
    "**/.pam_environment",
    "**/.xprofile",
    "**/.xinitrc",
    "**/.xsession",
    "**/.xsessionrc",
    "**/.config/autostart/**",
    "**/.config/environment.d/**",
    "**/.config/systemd/user/**",
    "**/.vimrc",
    "**/.config/nvim/**",
    "**/.vim/**",
    "**/.bash_aliases",
    "**/.devcontainer.json",
    "**/.ssh/config.d/**",
    "**/.local/bin/**",
    "**/.cargo/bin/**",
    "**/.husky/**",
    "**/.yarnrc*",
    "**/.pnpmfile.cjs",
    "**/gnumakefile",
    "**/justfile",
    "**/setup.py",
    "**/pyproject.toml",
    "**/.claude/**",
    "**/.cursor/**",
    "**/.codex/**",
    "**/.gemini/**",
    "**/.windsurf/**",
    "**/.continue/**",
    "**/.roo/**",
    "**/gemini.md",
    "**/.clinerules",
    "**/.aider.conf.yml",
];

/// Paths that one steering pattern, the first of each pair, does not cover: git's loose and
/// packed object files, which are content addressed and run nothing. An exception takes a path
/// out of its own pattern only, and a write to it is still a steering write
/// (`Policy::steers_on_write`), since a write may make a folder there.
pub(super) const STEERING_EXCEPTIONS: [(&str, &str); 2] = [
    ("**/.git/**", "**/.git/objects/??/*"),
    ("**/.git/**", "**/.git/objects/pack/*"),
];

/// The built-in class patterns with their classes.
pub(super) fn class_patterns() -> impl Iterator<Item = (&'static str, PathClass)> {
    let secret = SECRET_PATTERNS
        .iter()
        .map(|text| (*text, PathClass::Secret));
    let mixed = MIXED_TRUST_PATTERNS
        .iter()
        .map(|text| (*text, PathClass::Uncompressed));
    secret.chain(mixed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{NormalPath, Pattern, Policy};

    #[test]
    fn every_built_in_pattern_parses_and_none_is_dropped() {
        for text in SECRET_PATTERNS
            .iter()
            .chain(&MIXED_TRUST_PATTERNS)
            .chain(&STEERING_PATTERNS)
        {
            assert!(Pattern::parse(text).is_ok(), "{text}");
        }
        let policy = Policy::default();
        assert_eq!(
            policy.builtin_classes.len(),
            SECRET_PATTERNS.len() + MIXED_TRUST_PATTERNS.len()
        );
        assert_eq!(policy.steering.len(), STEERING_PATTERNS.len());
    }

    #[test]
    fn the_steering_files_that_run_code_are_steering() {
        let policy = Policy::default();
        for path in [
            "p/.gitconfig",
            "home/.config/git/config",
            "p/.husky/pre-commit",
            "p/.yarnrc.yml",
            "p/.pnpmfile.cjs",
            "p/GNUmakefile",
            "p/justfile",
            "p/setup.py",
            "p/pyproject.toml",
            "home/.bash_logout",
            "home/.zlogin",
            "home/.ssh/rc",
            "p/.git",
            "home/.bash_aliases",
            "home/.config/nvim/lua/plugins.lua",
            "home/.config/nvim/plugin/a.vim",
            "home/.vim/plugin/a.vim",
            "p/.devcontainer.json",
            "home/.ssh/config.d/work",
            "home/.local/bin/ls",
            "home/.cargo/bin/cargo",
        ] {
            let normal = NormalPath::parse(path.as_bytes()).expect("path");
            assert!(policy.is_steering(&normal), "{path}");
        }
        let plain = NormalPath::parse(b"p/src/main.rs").expect("path");
        assert!(!policy.is_steering(&plain));
    }

    #[test]
    fn all_of_a_git_folder_but_its_objects_and_the_user_level_configs_are_steering() {
        let policy = Policy::default();
        let steering =
            |text: &str| policy.is_steering(&NormalPath::parse(text.as_bytes()).expect("path"));
        for path in [
            "p/.git/HEAD",
            "p/.git/index",
            "p/.git/info/attributes",
            "p/.git/refs/heads/main",
            "p/.git/modules/sub/config",
            "p/.git/modules/sub/hooks/post-checkout",
            "p/.git/modules/objects/config",
            "p/.git/worktrees/w/config.worktree",
            "home/.config/git/attributes",
            "home/.config/git/ignore",
            "home/.config/fish/conf.d/a.fish",
            "home/.ssh/authorized_keys",
            "home/.ssh/authorized_keys2",
            "home/.ssh/environment",
            "home/.gitattributes",
            "p/.gitattributes",
        ] {
            assert!(steering(path), "{path}");
        }
        for path in ["p/.git/objects/ab/cdef", "p/.git/objects/pack/pack-1.pack"] {
            assert!(!steering(path), "object storage: {path}");
        }
        for (owner, _) in STEERING_EXCEPTIONS {
            assert!(STEERING_PATTERNS.contains(&owner), "{owner}");
        }
        assert_eq!(policy.steering_exceptions.len(), STEERING_EXCEPTIONS.len());
    }
}
