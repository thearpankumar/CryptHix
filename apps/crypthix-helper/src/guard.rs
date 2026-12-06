//! The BPF-LSM guard in the root helper (O4): loads it, keeps its maps true to the disk and the
//! mount table, and writes what the heartbeat shows to a file the daemon reads (so the daemon
//! never needs `bpf()`).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crypthix_hardening::bpf::heartbeat::{Change, Monitor};
use crypthix_hardening::bpf::layout::{FileKey, KIND_ALLOWED, KIND_DAEMON};
use crypthix_hardening::bpf::loader::{Guard, LoadConfig, PIN_DIR, check_program};

/// The file the status goes in, next to the socket (a folder only root writes).
pub(crate) const STATUS_FILE: &str = "guard.status";

pub(crate) struct Running {
    guard: Guard,
    monitor: Monitor,
    store_root: PathBuf,
    status: PathBuf,
}

/// Loads the guard and tells it which programs to protect.
pub(crate) fn start(
    store_root: &Path,
    socket: &Path,
    daemon_uid: u32,
    daemon_exe: Option<&Path>,
    protect: &[PathBuf],
) -> Result<Running, String> {
    let mut guard = Guard::load(&LoadConfig {
        pin_dir: PIN_DIR.into(),
        daemon_uid,
        helper_tgid: std::process::id(),
    })?;
    let mut wanted: HashMap<FileKey, u8> = HashMap::new();
    for program in protect {
        check_program(program)?;
        wanted.insert(guard.learn(program)?, KIND_ALLOWED);
    }
    if let Some(exe) = daemon_exe {
        check_program(exe)?;
        wanted.insert(guard.learn(exe)?, KIND_DAEMON);
    }
    guard.set_protected(&wanted)?;
    let status = socket
        .parent()
        .ok_or("the socket has no folder")?
        .join(STATUS_FILE);
    Ok(Running {
        guard,
        monitor: Monitor::new(),
        store_root: store_root.to_path_buf(),
        status,
    })
}

/// The kernel numbers of the `fuse.crypthix` mounts in a mount table.
fn vault_devs(mountinfo: &str) -> HashSet<u32> {
    mountinfo
        .lines()
        .filter(|line| line.contains(" - fuse.crypthix "))
        .filter_map(|line| {
            let (major, minor) = line.split(' ').nth(2)?.split_once(':')?;
            let (major, minor): (u32, u32) = (major.parse().ok()?, minor.parse().ok()?);
            (major < 1 << 12 && minor < 1 << 20).then_some(major << 20 | minor)
        })
        .collect()
}

impl Running {
    /// One round: the maps follow the disk and the mount table, the heartbeat is read and its
    /// verdict written. Run each second and after each request.
    pub(crate) fn tick(&mut self) -> Result<Option<Change>, String> {
        let table = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
        self.guard.set_vault_devs(&vault_devs(&table))?;
        let mut shards = HashSet::new();
        for user in std::fs::read_dir(&self.store_root)
            .into_iter()
            .flatten()
            .flatten()
        {
            for vault in std::fs::read_dir(user.path())
                .into_iter()
                .flatten()
                .flatten()
            {
                let dir = vault.path().join("store/shards");
                if let Ok(key) = self.guard.learn(&dir) {
                    shards.insert(key);
                }
            }
        }
        self.guard.set_shard_dirs(&shards)?;
        let seen = self.guard.tick();
        let change = self.monitor.observe(seen.as_ref().ok());
        self.write_status();
        Ok(Some(change).filter(|c| *c != Change::Same))
    }

    /// `<unix seconds> full` or `<unix seconds> degraded <why>`, through a rename.
    fn write_status(&self) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let line = match self.monitor.reason() {
            None if self.monitor.is_full() => format!("{now} full\n"),
            None => format!("{now} degraded the guard has not been seen whole yet\n"),
            Some(reason) => format!("{now} degraded {}\n", reason.text()),
        };
        let temp = self.status.with_extension("tmp");
        if std::fs::write(&temp, line).is_ok() {
            use std::os::unix::fs::PermissionsExt;
            drop(std::fs::set_permissions(
                &temp,
                std::fs::Permissions::from_mode(0o644),
            ));
            drop(std::fs::rename(&temp, &self.status));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_crypthix_mounts_are_vault_devices() {
        let table = "36 25 0:32 / /mnt/v rw,nosuid - fuse.crypthix crypthix rw\n\
                     40 25 259:2 / / rw - ext4 /dev/nvme0n1p2 rw\n\
                     41 25 0:33 / /mnt/f rw - fuse.other other rw\n";
        assert_eq!(vault_devs(table), HashSet::from([32]));
    }

    #[test]
    fn a_device_the_kernel_cannot_number_is_left_out() {
        let table = "1 2 4096:1 / /x rw - fuse.crypthix c rw\n";
        assert!(vault_devs(table).is_empty());
    }
}
