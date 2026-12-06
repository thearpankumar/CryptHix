//! A small fake file tree for the tests of the scan, deleted when it is dropped.

use std::fs;
use std::path::{Path, PathBuf};

use super::{Finding, Scan, scan};

pub(super) struct Tree(pub(super) PathBuf);

impl Tree {
    pub(super) fn new(name: &str) -> Self {
        let base =
            std::env::var_os("CARGO_TARGET_TMPDIR").map_or_else(std::env::temp_dir, PathBuf::from);
        let dir = base.join(format!("leak-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        Self(dir)
    }

    pub(super) fn file(&self, relative: &str, bytes: usize) {
        let path = self.0.join(relative);
        fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
        fs::write(path, vec![b'x'; bytes]).expect("file");
    }

    pub(super) fn text(&self, relative: &str, text: &str) {
        let path = self.0.join(relative);
        fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
        fs::write(path, text).expect("file");
    }

    /// A device-mapper device with an optional uuid and the devices under it.
    pub(super) fn dm(&self, name: &str, uuid: Option<&str>, slaves: &[&str]) {
        let dm = self.0.join("sys/block").join(name);
        fs::create_dir_all(dm.join("dm")).expect("dm");
        fs::create_dir_all(dm.join("slaves")).expect("slaves");
        if let Some(uuid) = uuid {
            fs::write(dm.join("dm/uuid"), format!("{uuid}\n")).expect("uuid");
        }
        for slave in slaves {
            fs::create_dir_all(dm.join("slaves").join(slave)).expect("slave");
        }
    }

    /// The whole scan of this tree, with `.sw`, `~` and `.bak` names as copies.
    pub(super) fn scan(&self, vaults: &[PathBuf], prefix: Option<&Path>) -> Vec<Finding> {
        let home = self.0.join("home");
        let tmp = vec![self.0.join("tmp")];
        scan(&Scan {
            root: &self.0,
            home: &home,
            vaults,
            tmp_dirs: &tmp,
            pycache_prefix: prefix,
            build_dirs: &[],
            is_shadow_name: &|name| {
                name.contains(".sw") || name.contains('~') || name.contains(".bak")
            },
        })
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
