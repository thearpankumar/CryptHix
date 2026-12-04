//! The store folders and who owns them (FS-92, M-15, OQ-7).
//!
//! One shared system user owns everything, and each human's vaults live in a folder named for
//! the human's user ID. A folder is used only if it is a real directory (not a link) owned by
//! the daemon's user with mode `0700`; anything else is refused with the reason, never repaired
//! and never used anyway.

use std::path::{Path, PathBuf};

/// Why a folder is not used.
#[derive(Debug, PartialEq, Eq)]
pub enum LayoutError {
    /// There is no such folder.
    Missing,
    /// It is a link, a file or something else than a directory.
    NotADirectory,
    /// Another user owns it.
    WrongOwner,
    /// The mode is not exactly `0700`.
    WrongMode,
    /// More than one vault, or none, where one is needed.
    VaultCount(usize),
    /// Any other failure, with the error kind.
    Io(std::io::ErrorKind),
}

/// The store root and the user that must own what is below it.
#[derive(Clone, Debug)]
pub struct StoreRoot {
    root: PathBuf,
    daemon_uid: u32,
}

impl StoreRoot {
    /// A store root owned by `daemon_uid`.
    #[must_use]
    pub const fn new(root: PathBuf, daemon_uid: u32) -> Self {
        Self { root, daemon_uid }
    }

    fn check_dir(&self, path: &Path) -> Result<(), LayoutError> {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::symlink_metadata(path).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => LayoutError::Missing,
            kind => LayoutError::Io(kind),
        })?;
        if !meta.file_type().is_dir() {
            return Err(LayoutError::NotADirectory);
        }
        if meta.uid() != self.daemon_uid {
            return Err(LayoutError::WrongOwner);
        }
        if meta.mode() & 0o7777 != 0o700 {
            return Err(LayoutError::WrongMode);
        }
        Ok(())
    }

    /// Checks the root itself.
    ///
    /// # Errors
    ///
    /// [`LayoutError`].
    pub fn check_root(&self) -> Result<(), LayoutError> {
        self.check_dir(&self.root)
    }

    /// The folder of the human with user ID `uid`, checked.
    ///
    /// # Errors
    ///
    /// [`LayoutError`].
    pub fn user_dir(&self, uid: u32) -> Result<PathBuf, LayoutError> {
        self.check_root()?;
        let dir = self.root.join(uid.to_string());
        self.check_dir(&dir)?;
        Ok(dir)
    }

    /// The one vault in `user_dir`, checked: its ID in hex and its folder.
    ///
    /// # Errors
    ///
    /// [`LayoutError`].
    pub fn the_vault(&self, user_dir: &Path) -> Result<(String, PathBuf), LayoutError> {
        let mut found = Vec::new();
        for entry in std::fs::read_dir(user_dir).map_err(|e| LayoutError::Io(e.kind()))? {
            let entry = entry.map_err(|e| LayoutError::Io(e.kind()))?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            // A vault folder is named by its ID in 32 lowercase hex digits; other names are not
            // looked at (FS-92).
            let is_id =
                name.len() == 32 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
            if !is_id {
                continue;
            }
            // A name of a vault is checked before anything is looked for inside it, so a vault
            // folder with the wrong owner or mode is refused and not taken for absent.
            if entry.file_type().is_ok_and(|t| t.is_file()) {
                continue;
            }
            self.check_dir(&entry.path())?;
            if entry.path().join("store").is_dir() {
                found.push(name);
            }
        }
        let [name] = found.as_slice() else {
            return Err(LayoutError::VaultCount(found.len()));
        };
        let path = user_dir.join(name);
        self.check_dir(&path)?;
        Ok((name.clone(), path))
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};

    use super::*;

    fn me() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    fn base(name: &str) -> PathBuf {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("root")
            .join(format!("target/tmp-tests/l-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .expect("dir");
        dir
    }

    fn mkdir(path: &Path, mode: u32) {
        fs::DirBuilder::new()
            .mode(mode)
            .create(path)
            .expect("mkdir");
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
    }

    const ID: &str = "000102030405060708090a0b0c0d0e0f";

    fn store(name: &str) -> (StoreRoot, PathBuf) {
        let root = base(name);
        mkdir(&root.join(me().to_string()), 0o700);
        mkdir(&root.join(me().to_string()).join(ID), 0o700);
        mkdir(&root.join(me().to_string()).join(ID).join("store"), 0o700);
        (StoreRoot::new(root.clone(), me()), root)
    }

    #[test]
    fn a_daemon_owned_0700_folder_for_the_user_is_used() {
        let (s, root) = store("ok");
        s.check_root().expect("root");
        let dir = s.user_dir(me()).expect("user dir");
        assert_eq!(dir, root.join(me().to_string()));
        let (id, path) = s.the_vault(&dir).expect("vault");
        assert_eq!(id, ID);
        assert_eq!(path, dir.join(ID));
    }

    #[test]
    fn a_user_without_a_folder_is_refused() {
        let (s, _) = store("none");
        assert_eq!(s.user_dir(me() + 1), Err(LayoutError::Missing));
        assert_eq!(s.user_dir(0), Err(LayoutError::Missing));
    }

    #[test]
    fn a_folder_of_another_owner_is_refused() {
        let (_, root) = store("owner");
        let other = StoreRoot::new(root, me() + 1);
        assert_eq!(other.check_root(), Err(LayoutError::WrongOwner));
        assert_eq!(other.user_dir(me()), Err(LayoutError::WrongOwner));
    }

    #[test]
    fn a_mode_other_than_0700_is_refused_at_every_level() {
        for mode in [0o755, 0o750, 0o770, 0o701, 0o777, 0o500, 0o600] {
            let (s, root) = store("mode");
            fs::set_permissions(&root, fs::Permissions::from_mode(mode)).expect("chmod");
            assert_eq!(s.check_root(), Err(LayoutError::WrongMode), "root {mode:o}");
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).expect("chmod");
            let user = root.join(me().to_string());
            fs::set_permissions(&user, fs::Permissions::from_mode(mode)).expect("chmod");
            assert_eq!(
                s.user_dir(me()),
                Err(LayoutError::WrongMode),
                "user {mode:o}"
            );
            fs::set_permissions(&user, fs::Permissions::from_mode(0o700)).expect("chmod");
            let vault = user.join(ID);
            fs::set_permissions(&vault, fs::Permissions::from_mode(mode)).expect("chmod");
            assert_eq!(
                s.the_vault(&user),
                Err(LayoutError::WrongMode),
                "vault {mode:o}"
            );
            fs::set_permissions(&vault, fs::Permissions::from_mode(0o700)).expect("chmod");
        }
    }

    #[test]
    fn a_link_in_place_of_a_folder_is_refused() {
        let (s, root) = store("link");
        let real = root.join("elsewhere");
        mkdir(&real, 0o700);
        fs::remove_dir_all(root.join(me().to_string())).expect("rm");
        symlink(&real, root.join(me().to_string())).expect("link");
        assert_eq!(s.user_dir(me()), Err(LayoutError::NotADirectory));
        let link_root = base("linkroot");
        let target = link_root.join("t");
        mkdir(&target, 0o700);
        symlink(&target, link_root.join("r")).expect("link");
        assert_eq!(
            StoreRoot::new(link_root.join("r"), me()).check_root(),
            Err(LayoutError::NotADirectory)
        );
    }

    #[test]
    fn a_missing_root_is_missing_and_a_file_is_not_a_directory() {
        let b = base("file");
        assert_eq!(
            StoreRoot::new(b.join("nope"), me()).check_root(),
            Err(LayoutError::Missing)
        );
        fs::write(b.join("f"), b"x").expect("file");
        assert_eq!(
            StoreRoot::new(b.join("f"), me()).check_root(),
            Err(LayoutError::NotADirectory)
        );
    }

    #[test]
    fn exactly_one_vault_is_taken_and_other_names_are_ignored() {
        let (s, root) = store("count");
        let user = root.join(me().to_string());
        mkdir(&user.join("not-a-vault"), 0o755);
        fs::write(user.join("000102030405060708090a0b0c0d0e0e"), b"file").expect("file");
        assert!(s.the_vault(&user).is_ok());
        mkdir(&user.join("ffffffffffffffffffffffffffffffff"), 0o700);
        mkdir(
            &user.join("ffffffffffffffffffffffffffffffff").join("store"),
            0o700,
        );
        assert_eq!(s.the_vault(&user), Err(LayoutError::VaultCount(2)));
        fs::remove_dir_all(user.join(ID)).expect("rm");
        fs::remove_dir_all(user.join("ffffffffffffffffffffffffffffffff")).expect("rm");
        assert_eq!(s.the_vault(&user), Err(LayoutError::VaultCount(0)));
    }
}
