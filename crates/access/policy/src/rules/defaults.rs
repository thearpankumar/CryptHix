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
pub(super) const STEERING_PATTERNS: [&str; 33] = [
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
