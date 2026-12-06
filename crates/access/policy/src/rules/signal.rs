//! Writes that an agent's tree makes to the files that decide which code a build pulls in (M-6).

/// What a dependency file is.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Signal {
    /// A lockfile: it pins what an install fetches.
    Lockfile,
    /// A dependency manifest: it names what an install fetches.
    Manifest,
}

/// Whether `path` names a lockfile or a dependency manifest, by its file name without regard to
/// case. The manifests that run code (`package.json`, `pyproject.toml`, `setup.py`) are steering
/// files and refused to an agent tree, so they are not listed here.
#[must_use]
pub fn dependency_file(path: &[u8]) -> Option<Signal> {
    const LOCKFILES: [&str; 18] = [
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "bun.lock",
        "bun.lockb",
        "cargo.lock",
        "poetry.lock",
        "uv.lock",
        "pipfile.lock",
        "pdm.lock",
        "gemfile.lock",
        "composer.lock",
        "go.sum",
        "flake.lock",
        "mix.lock",
        "pubspec.lock",
        "packages.lock.json",
    ];
    const MANIFESTS: [&str; 10] = [
        "cargo.toml",
        "go.mod",
        "gemfile",
        "composer.json",
        "pipfile",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "pubspec.yaml",
        "mix.exs",
    ];
    let name = path
        .rsplit(|byte| *byte == b'/')
        .next()?
        .to_ascii_lowercase();
    let is = |list: &[&str]| list.iter().any(|known| known.as_bytes() == name.as_slice());
    if is(&LOCKFILES) {
        Some(Signal::Lockfile)
    } else if is(&MANIFESTS)
        || (name.starts_with(b"requirements") && name.ends_with(b".txt") && {
            let middle = &name[b"requirements".len()..name.len() - b".txt".len()];
            middle.is_empty()
                || middle
                    .first()
                    .is_some_and(|b| matches!(b, b'-' | b'_' | b'.'))
        })
    {
        Some(Signal::Manifest)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lockfiles_and_manifests_are_told_by_file_name() {
        for path in [
            "p/package-lock.json",
            "p/Cargo.lock",
            "yarn.lock",
            "a/b/pnpm-lock.yaml",
            "p/uv.lock",
            "p/poetry.lock",
            "p/Gemfile.lock",
            "p/composer.lock",
            "p/go.sum",
            "p/bun.lockb",
            "p/CARGO.LOCK",
            "p/npm-shrinkwrap.json",
            "p/Pipfile.lock",
        ] {
            assert_eq!(
                dependency_file(path.as_bytes()),
                Some(Signal::Lockfile),
                "{path}"
            );
        }
        for path in [
            "p/Cargo.toml",
            "p/requirements.txt",
            "p/requirements-dev.txt",
            "p/go.mod",
            "p/Gemfile",
            "p/composer.json",
            "p/Pipfile",
            "p/pom.xml",
            "p/build.gradle",
            "p/build.gradle.kts",
        ] {
            assert_eq!(
                dependency_file(path.as_bytes()),
                Some(Signal::Manifest),
                "{path}"
            );
        }
        for path in [
            "p/src/main.rs",
            "p/Cargo.lock.bak",
            "p/cargo.lock/x",
            "p/my-requirements.txt",
            "p/notes.md",
            "",
            "p/",
            "p/package.json",
        ] {
            assert_eq!(dependency_file(path.as_bytes()), None, "{path}");
        }
    }
}
