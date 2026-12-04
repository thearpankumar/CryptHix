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
/// program with access, so a write to one is a way to borrow that access.
pub(super) const STEERING_PATTERNS: [&str; 47] = [
    "**/.git/config",
    "**/.git/hooks/**",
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
    "**/.config/fish/config.fish",
    "**/.bash_logout",
    "**/.zlogin",
    "**/.zlogout",
    "**/.ssh/rc",
    "**/.gitconfig",
    "**/.config/git/config",
    "**/.git",
    "**/.husky/**",
    "**/.yarnrc*",
    "**/.pnpmfile.cjs",
    "**/gnumakefile",
    "**/justfile",
    "**/setup.py",
    "**/pyproject.toml",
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
        ] {
            let normal = NormalPath::parse(path.as_bytes()).expect("path");
            assert!(policy.is_steering(&normal), "{path}");
        }
        let plain = NormalPath::parse(b"p/src/main.rs").expect("path");
        assert!(!policy.is_steering(&plain));
    }
}
