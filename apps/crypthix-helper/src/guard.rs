//! The BPF-LSM guard in the root helper (O4): loads it, keeps its maps true to the disk and the
//! mount table, and writes what the heartbeat shows to a file the daemon reads (so the daemon
//! never needs `bpf()`).

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crypthix_fs::guard_proto::GuardQueries;
use crypthix_fs::mounts::{parse_mountinfo, vault_devices};
use crypthix_hardening::bpf::heartbeat::{Change, Monitor};
use crypthix_hardening::bpf::layout::ExecRecord;
use crypthix_hardening::bpf::layout::{FileKey, KIND_ALLOWED, KIND_DAEMON};
use crypthix_hardening::bpf::loader::{Guard, LoadConfig, PIN_DIR};
use crypthix_hardening::bpf::status::{self, STATUS_FILE};
use crypthix_hardening::bpf::telemetry::{Snapshot, Tracker};

pub(crate) struct Running {
    guard: Guard,
    monitor: Monitor,
    /// The store, opened once at start; every shards folder is found beneath it.
    store: std::fs::File,
    daemon_uid: u32,
    status: PathBuf,
    /// The telemetry's model, once its programs are running (O6). The guard works without it.
    telemetry: Option<Tracker>,
}

/// What a guard needs to be worth loading: the daemon's executable, since no one else may then
/// open a shard (T-197: without it the guard would refuse the daemon too), and a program to
/// protect, since a guard with an empty list shows Full and shields nothing.
pub(crate) fn check_inputs(daemon_exe: Option<&Path>, protect: &[PathBuf]) -> Result<(), String> {
    if daemon_exe.is_none() {
        return Err("--bpf-guard needs --daemon-exe: without it the guard would refuse the daemon its own shards".to_owned());
    }
    if protect.is_empty() {
        return Err("--bpf-guard needs at least one --protect program: with none it shows Full and shields nothing".to_owned());
    }
    Ok(())
}

/// Loads the guard and tells it which programs to protect.
pub(crate) fn start(
    store_root: &Path,
    socket: &Path,
    daemon_uid: u32,
    daemon_exe: Option<&Path>,
    protect: &[PathBuf],
) -> Result<Running, String> {
    check_inputs(daemon_exe, protect)?;
    let mut guard = Guard::load(&LoadConfig {
        pin_dir: PIN_DIR.into(),
        daemon_uid,
        helper_tgid: std::process::id(),
    })?;
    let mut wanted: HashMap<FileKey, u8> = HashMap::new();
    for program in protect {
        wanted.insert(guard.learn_program(program)?, KIND_ALLOWED);
    }
    if let Some(exe) = daemon_exe {
        wanted.insert(guard.learn_program(exe)?, KIND_DAEMON);
    }
    guard.set_protected(&wanted)?;
    // The telemetry is context for the guard's signals and never part of its protection: a
    // kernel that cannot run it leaves the guard whole, and says so.
    let telemetry = match guard.start_telemetry() {
        Ok(()) => Some(Tracker::new()),
        Err(error) => {
            let _ = writeln!(
                std::io::stderr(),
                "crypthix-helper: the telemetry is not running: {error}"
            );
            None
        }
    };
    let status = socket
        .parent()
        .ok_or("the socket has no folder")?
        .join(STATUS_FILE);
    Ok(Running {
        guard,
        monitor: Monitor::new(),
        store: std::fs::File::open(store_root)
            .map_err(|e| format!("cannot open the store folder: {e}"))?,
        daemon_uid,
        status,
        telemetry,
    })
}

/// The names in the store folder.
fn list(store: &std::fs::File) -> Vec<std::ffi::OsString> {
    list_beneath(store, Path::new("."))
}

/// The names in `relative` beneath the store; a link or a file there lists nothing.
fn list_beneath(store: &std::fs::File, relative: &Path) -> Vec<std::ffi::OsString> {
    use rustix::fs::{Mode, OFlags, ResolveFlags};
    let Ok(fd) = rustix::fs::openat2(
        store,
        relative,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    ) else {
        return Vec::new();
    };
    let Ok(dir) = rustix::fs::Dir::new(fd) else {
        return Vec::new();
    };
    dir.flatten()
        .map(|entry| {
            use std::os::unix::ffi::OsStrExt;
            std::ffi::OsStr::from_bytes(entry.file_name().to_bytes()).to_owned()
        })
        .filter(|name| name != "." && name != "..")
        .collect()
}

impl Running {
    /// One round: the maps follow the disk and the mount table, the heartbeat is read and its
    /// verdict written. Run each second and after each request.
    pub(crate) fn tick(&mut self) -> Result<Option<Change>, String> {
        let table = std::fs::read("/proc/self/mountinfo").unwrap_or_default();
        self.guard
            .set_vault_devs(&vault_devices(&parse_mountinfo(&table)))?;
        let mut shards = HashSet::new();
        // Names are read from the store; each shards folder is then opened beneath the store
        // with no link followed, so only what the daemon's user really keeps there counts.
        for user in list(&self.store) {
            for vault in list_beneath(&self.store, Path::new(&user)) {
                let dir = Path::new(&user).join(vault).join("store/shards");
                if let Ok(key) = self.guard.learn_beneath(&self.store, &dir, self.daemon_uid) {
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

    /// Whether the heartbeat shows the guard whole and, if not, the reason.
    fn state(&self) -> (bool, String) {
        match self.monitor.reason() {
            None if self.monitor.is_full() => (true, String::new()),
            None => (false, "the guard has not been seen whole yet".to_owned()),
            Some(reason) => (false, reason.text()),
        }
    }

    /// `<unix seconds> full` or `<unix seconds> degraded <why>`, through a rename.
    fn write_status(&self) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let line = match self.state() {
            (true, _) => status::line(now, None),
            (false, why) => status::line(now, Some(&why)),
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

impl GuardQueries for Running {
    fn guard_status(&mut self) -> (bool, String) {
        self.state()
    }

    fn exec_record(&mut self, tgid: u32, start_ticks: u64) -> Result<Option<ExecRecord>, String> {
        self.guard.exec_record(tgid, start_ticks)
    }

    fn telemetry(&mut self) -> Result<Snapshot, String> {
        let tracker = self
            .telemetry
            .as_mut()
            .ok_or("the telemetry is not running")?;
        let read = self.guard.read_telemetry()?;
        Ok(tracker.tick(&read.events, &read.rates, read.drops, read.left_in_ring))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_guard_needs_the_daemons_executable_and_a_program_to_protect() {
        let exe = Path::new("/usr/lib/crypthix/crypthixd");
        let program = [PathBuf::from("/usr/bin/code")];
        assert_eq!(check_inputs(Some(exe), &program), Ok(()));
        let no_exe = check_inputs(None, &program).expect_err("no daemon");
        assert!(no_exe.contains("--daemon-exe"), "{no_exe}");
        let none = check_inputs(Some(exe), &[]).expect_err("no program");
        assert!(none.contains("--protect"), "{none}");
    }

    #[test]
    fn names_are_listed_beneath_the_store_and_never_through_a_link() {
        let root = std::env::temp_dir().join(format!("crypthix-list-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&root));
        std::fs::create_dir_all(root.join("1000/vault")).expect("folders");
        std::fs::create_dir_all(root.join("elsewhere/other")).expect("folders");
        std::os::unix::fs::symlink(root.join("elsewhere"), root.join("2000")).expect("link");
        let store = std::fs::File::open(&root).expect("opens");
        let mut users = list(&store);
        users.sort();
        assert_eq!(users, ["1000", "2000", "elsewhere"]);
        assert_eq!(list_beneath(&store, Path::new("1000")), ["vault"]);
        assert!(
            list_beneath(&store, Path::new("2000")).is_empty(),
            "a link lists nothing"
        );
        assert!(
            list_beneath(&store, Path::new("../x")).is_empty(),
            "nothing above the store"
        );
        drop(std::fs::remove_dir_all(&root));
    }
}
