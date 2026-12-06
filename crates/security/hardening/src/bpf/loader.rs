//! Loads, attaches, pins and watches the BPF programs (O4, M-28). Only the root helper calls
//! this: it holds the capability, the maps and the links, and nothing else in the daemon opens a
//! BPF object. Nothing else may write a map: the pin folder is root's, mode `0700`, on a bpffs.
//!
//! The helper keeps every descriptor open and pins every link and map, so the programs outlive a
//! crash of the helper; a replacement helper attaches new ones and takes the pins over. What the
//! pins cannot do is notice their own removal, which is what [`Guard::tick`] is for.
#![expect(
    unsafe_code,
    reason = "tgkill, which Rust's standard library and rustix leave out, is the probe of the task_kill hook"
)]

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use aya::maps::{Array, HashMap as BpfHash, Map};
use aya::programs::Lsm;
use aya::programs::links::{FdLink, PinnedLink};
use aya::{Btf, Ebpf, EbpfLoader};

use super::heartbeat::Observation;
use super::layout::{
    EXEC_RECORD_SIZE, ExecRecord, FileKey, HB_FILE_OPEN, HB_HELPER, HB_PTRACE, HB_TASK_ALLOC,
    HB_TASK_KILL, MAP_NAMES, PROGRAM_NAMES,
};
use super::object::GUARD;

/// Where the pins go.
pub const PIN_DIR: &str = "/sys/fs/bpf/crypthix";
/// Nanoseconds in one `USER_HZ` tick of `/proc/<pid>/stat`.
const NS_PER_TICK: u64 = 10_000_000;
/// `BPF_FS_MAGIC`.
const BPF_FS_MAGIC: i64 = 0xcafe_4a11;

/// The hook each program attaches to, in the order of [`PROGRAM_NAMES`].
const HOOKS: [&str; 8] = [
    "file_open",
    "ptrace_access_check",
    "ptrace_traceme",
    "bprm_check_security",
    "bprm_committed_creds",
    "task_alloc",
    "sb_umount",
    "task_kill",
];

/// What the helper tells the programs when it loads them.
#[derive(Clone, Debug)]
pub struct LoadConfig {
    /// Where to pin; [`PIN_DIR`] unless a test says otherwise.
    pub pin_dir: PathBuf,
    /// The user the daemon's processes run as.
    pub daemon_uid: u32,
    /// The helper's own thread group: the one that may unmount a vault, and whose calls are the
    /// heartbeat's probes.
    pub helper_tgid: u32,
}

/// One attached program.
struct Attached {
    name: &'static str,
    program_id: u32,
    path: PathBuf,
    /// Keeps the link's descriptor open.
    _link: PinnedLink,
}

/// The loaded guard.
pub struct Guard {
    ebpf: Ebpf,
    attached: Vec<Attached>,
    pin_dir: PathBuf,
}

fn text<E: std::fmt::Display>(what: &str) -> impl FnOnce(E) -> String + '_ {
    move |error| format!("{what}: {error}")
}

/// Whether `dir` is a real folder of root's (or of this process's user) with mode `0700`, on a
/// bpffs.
fn check_pin_dir(dir: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(dir).map_err(text("the pin folder"))?;
    if !meta.is_dir() || meta.mode() & 0o7777 != 0o700 {
        return Err("the pin folder is not a real folder with mode 0700".to_owned());
    }
    if meta.uid() != rustix::process::geteuid().as_raw() {
        return Err("the pin folder belongs to another user".to_owned());
    }
    let kind = rustix::fs::statfs(dir)
        .map_err(text("the pin folder"))?
        .f_type;
    #[expect(
        clippy::useless_conversion,
        reason = "f_type is 32 bits wide on a 32-bit target"
    )]
    let on_bpffs = i64::from(kind) == BPF_FS_MAGIC;
    if !on_bpffs {
        return Err("the pin folder is not on a bpf file system".to_owned());
    }
    Ok(())
}

fn now_ns() -> u64 {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    u64::try_from(now.tv_sec)
        .unwrap_or(0)
        .saturating_mul(1_000_000_000)
        .saturating_add(u64::try_from(now.tv_nsec).unwrap_or(0))
}

impl Guard {
    /// Loads the object, sets the configuration, attaches every program and pins the links and
    /// the maps.
    ///
    /// # Errors
    ///
    /// The reason, in a sentence: no BTF, a program the verifier refused, a hook the kernel
    /// lacks (BPF-LSM not active), a pin folder that is not root's.
    pub fn load(config: &LoadConfig) -> Result<Self, String> {
        let dir = &config.pin_dir;
        if !dir.exists() {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(dir)
                .map_err(text("cannot make the pin folder"))?;
        }
        check_pin_dir(dir)?;
        let btf = Btf::from_sys_fs().map_err(text("the kernel's BTF cannot be read"))?;
        let mut ebpf = EbpfLoader::new()
            .btf(&btf)
            .allow_unsupported_maps()
            .load(GUARD)
            .map_err(text("the BPF object does not load"))?;
        let mut cfg = [0_u8; 8];
        cfg[..4].copy_from_slice(&config.daemon_uid.to_ne_bytes());
        cfg[4..].copy_from_slice(&config.helper_tgid.to_ne_bytes());
        {
            let map = ebpf
                .map_mut("config")
                .ok_or("the object has no config map")?;
            let mut array: Array<_, [u8; 8]> = Array::try_from(map).map_err(text("config map"))?;
            array
                .set(0, &cfg, 0)
                .map_err(text("cannot set the configuration"))?;
        }
        let mut attached = Vec::new();
        for (name, hook) in PROGRAM_NAMES.iter().zip(HOOKS) {
            let program: &mut Lsm = ebpf
                .program_mut(name)
                .ok_or_else(|| format!("the object has no program {name}"))?
                .try_into()
                .map_err(text("not an LSM program"))?;
            program.load(hook, &btf).map_err(|e| {
                format!("cannot load {name} on {hook} (is bpf in the active LSM list?): {e}")
            })?;
            let program_id = program.info().map_err(text("program info"))?.id();
            let id = program
                .attach()
                .map_err(|e| format!("cannot attach {name}: {e}"))?;
            let link: FdLink = program.take_link(id).map_err(text("take link"))?.into();
            // The new link is live; now the old pin of the same name goes and the new one
            // takes its place, so a restart never leaves a moment with no guard.
            let path = dir.join(name);
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("cannot replace the pin of {name}: {e}")),
            }
            let pinned = link
                .pin(&path)
                .map_err(|e| format!("cannot pin {name}: {e}"))?;
            attached.push(Attached {
                name,
                program_id,
                path,
                _link: pinned,
            });
        }
        for name in MAP_NAMES {
            let path = dir.join(format!("map_{name}"));
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("cannot replace the pin of map {name}: {e}")),
            }
            ebpf.map(name)
                .ok_or_else(|| format!("the object has no map {name}"))?
                .pin(&path)
                .map_err(|e| format!("cannot pin map {name}: {e}"))?;
        }
        Ok(Self {
            ebpf,
            attached,
            pin_dir: dir.clone(),
        })
    }

    fn map(&mut self, name: &str) -> Result<&mut Map, String> {
        self.ebpf
            .map_mut(name)
            .ok_or_else(|| format!("the object has no map {name}"))
    }

    /// Makes the executables the guard knows exactly `wanted` (`KIND_*` for each).
    ///
    /// # Errors
    ///
    /// The system's reason.
    pub fn set_protected(&mut self, wanted: &HashMap<FileKey, u8>) -> Result<(), String> {
        let map = self.map("protected_exes")?;
        let mut hash: BpfHash<_, [u8; 16], u8> = BpfHash::try_from(map).map_err(text("map"))?;
        let want: HashMap<[u8; 16], u8> = wanted.iter().map(|(k, v)| (k.to_bytes(), *v)).collect();
        sync(&mut hash, &want)
    }

    /// Makes the daemon's control groups exactly `wanted`.
    ///
    /// # Errors
    ///
    /// The system's reason.
    pub fn set_daemon_cgroups(&mut self, wanted: &HashSet<u64>) -> Result<(), String> {
        let map = self.map("daemon_cgroups")?;
        let mut hash: BpfHash<_, u64, u8> = BpfHash::try_from(map).map_err(text("map"))?;
        let want: HashMap<u64, u8> = wanted.iter().map(|id| (*id, 1)).collect();
        sync(&mut hash, &want)
    }

    /// Makes the vaults' `shards` folders exactly `wanted`.
    ///
    /// # Errors
    ///
    /// The system's reason.
    pub fn set_shard_dirs(&mut self, wanted: &HashSet<FileKey>) -> Result<(), String> {
        let map = self.map("shard_dirs")?;
        let mut hash: BpfHash<_, [u8; 16], u8> = BpfHash::try_from(map).map_err(text("map"))?;
        let want: HashMap<[u8; 16], u8> = wanted.iter().map(|k| (k.to_bytes(), 1)).collect();
        sync(&mut hash, &want)
    }

    /// Makes the devices of the vault mounts exactly `wanted`.
    ///
    /// # Errors
    ///
    /// The system's reason.
    pub fn set_vault_devs(&mut self, wanted: &HashSet<u32>) -> Result<(), String> {
        let map = self.map("vault_devs")?;
        let mut hash: BpfHash<_, u32, u8> = BpfHash::try_from(map).map_err(text("map"))?;
        let want: HashMap<u32, u8> = wanted.iter().map(|dev| (*dev, 1)).collect();
        sync(&mut hash, &want)
    }

    /// The key the kernel gives the file or folder at `path`: the helper opens it while the
    /// `file_open` program is told to record the next open, so the key is the kernel's own view
    /// (the `st_dev` of a file on btrfs is not the superblock's device).
    ///
    /// # Errors
    ///
    /// The system's reason, or that the program did not run (it is not attached).
    pub fn learn(&mut self, path: &Path) -> Result<FileKey, String> {
        let armed = {
            let mut bytes = [0_u8; 16];
            bytes[..4].copy_from_slice(&1_u32.to_ne_bytes());
            bytes
        };
        let set = |guard: &mut Self, value: [u8; 16]| -> Result<(), String> {
            let map = guard.map("learned")?;
            let mut array: Array<_, [u8; 16]> = Array::try_from(map).map_err(text("map"))?;
            array.set(0, &value, 0).map_err(text("learned"))
        };
        set(self, armed)?;
        let opened = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path);
        let map = self.map("learned")?;
        let array: Array<_, [u8; 16]> = Array::try_from(map).map_err(text("map"))?;
        let seen = array.get(&0, 0).map_err(text("learned"))?;
        set(self, [0; 16])?;
        opened.map_err(|e| format!("cannot open {}: {e}", path.display()))?;
        if u32::from_ne_bytes([seen[0], seen[1], seen[2], seen[3]]) != 0 {
            return Err("the file_open program did not see the open".to_owned());
        }
        let dev = u32::from_ne_bytes([seen[4], seen[5], seen[6], seen[7]]);
        let mut ino = [0_u8; 8];
        ino.copy_from_slice(&seen[8..16]);
        Ok(FileKey {
            dev,
            ino: u64::from_ne_bytes(ino),
        })
    }

    /// The record the programs made of the newest `exec` of a protected program by the process
    /// `tgid` that started at `start_ticks` (field 22 of `/proc/<pid>/stat`, in clock ticks of
    /// 1/100 s: all a reader of `/proc` has) (M-20).
    ///
    /// # Errors
    ///
    /// The system's reason; `Ok(None)` for a process with no record.
    pub fn exec_record(
        &mut self,
        tgid: u32,
        start_ticks: u64,
    ) -> Result<Option<ExecRecord>, String> {
        let map = self.map("exec_records")?;
        let hash: BpfHash<_, [u8; 16], [u8; EXEC_RECORD_SIZE]> =
            BpfHash::try_from(map).map_err(text("map"))?;
        let mut newest: Option<ExecRecord> = None;
        for entry in &hash {
            let (key, bytes) = entry.map_err(text("exec records"))?;
            let key_tgid = u32::from_ne_bytes([key[0], key[1], key[2], key[3]]);
            let mut start = [0_u8; 8];
            start.copy_from_slice(&key[8..]);
            let key_ticks = u64::from_ne_bytes(start) / NS_PER_TICK;
            if key_tgid != tgid || key_ticks != start_ticks {
                continue;
            }
            let record = ExecRecord::from_bytes(&bytes);
            if newest.is_none_or(|older| older.at_ns < record.at_ns) {
                newest = Some(record);
            }
        }
        Ok(newest)
    }

    /// Takes every pin away and drops the descriptors: the programs go. A test uses it to leave
    /// the guest as it found it; the helper never does (the pins are what outlives it).
    pub fn unpin_all(self) {
        for attached in &self.attached {
            drop(fs::remove_file(&attached.path));
        }
        for name in MAP_NAMES {
            drop(fs::remove_file(self.pin_dir.join(format!("map_{name}"))));
        }
    }

    /// One heartbeat: stamps the helper's own time, makes the calls that the probed hooks see
    /// (an open, an attach-mode `/proc/<pid>/mem` open, a signal to itself, a new thread), reads
    /// the stamps they left and checks every link against its pin.
    ///
    /// # Errors
    ///
    /// The system's reason when a map cannot be read or written.
    pub fn tick(&mut self) -> Result<Observation, String> {
        let now = now_ns();
        self.stamp_helper(now)?;
        probe();
        let stamps = {
            let map = self.map("heartbeat")?;
            let array: Array<_, u64> = Array::try_from(map).map_err(text("map"))?;
            let mut out = [0_u64; 5];
            for (slot, value) in out.iter_mut().enumerate() {
                *value = array
                    .get(&u32::try_from(slot).unwrap_or(0), 0)
                    .map_err(text("heartbeat"))?;
            }
            out
        };
        let oldest = [HB_FILE_OPEN, HB_PTRACE, HB_TASK_ALLOC, HB_TASK_KILL]
            .iter()
            .filter_map(|slot| stamps[*slot as usize..=*slot as usize].first().copied())
            .min();
        let helper = stamps[HB_HELPER as usize];
        Ok(Observation {
            now_ns: now_ns(),
            helper_ns: (helper != 0).then_some(helper),
            guard_ns: oldest.filter(|stamp| *stamp != 0),
            detached: self.detached(),
        })
    }

    fn stamp_helper(&mut self, now: u64) -> Result<(), String> {
        let map = self.map("heartbeat")?;
        let mut array: Array<_, u64> = Array::try_from(map).map_err(text("map"))?;
        array.set(HB_HELPER, &now, 0).map_err(text("heartbeat"))
    }

    /// The programs whose pin is gone, or whose link no longer names the program loaded.
    fn detached(&self) -> Vec<String> {
        self.attached
            .iter()
            .filter(|a| {
                PinnedLink::from_pin(&a.path)
                    .ok()
                    .and_then(|pin| FdLink::from(pin).info().ok())
                    .is_none_or(|info| info.program_id() != a.program_id)
            })
            .map(|a| a.name.to_owned())
            .collect()
    }

    /// The folder the pins are in.
    #[must_use]
    pub fn pin_dir(&self) -> &Path {
        &self.pin_dir
    }
}

/// Makes `map` hold exactly `want`: inserts what is missing or different, removes the rest.
fn sync<T, K, V>(map: &mut BpfHash<T, K, V>, want: &HashMap<K, V>) -> Result<(), String>
where
    T: std::borrow::BorrowMut<aya::maps::MapData>,
    K: aya::Pod + std::hash::Hash + Eq + Copy,
    V: aya::Pod + PartialEq + Copy,
{
    let have: Vec<K> = map.keys().filter_map(Result::ok).collect();
    for key in have {
        if !want.contains_key(&key) {
            map.remove(&key).map_err(text("cannot remove an entry"))?;
        }
    }
    for (key, value) in want {
        if map.get(key, 0).ok() != Some(*value) {
            map.insert(key, value, 0)
                .map_err(text("cannot insert an entry"))?;
        }
    }
    Ok(())
}

/// The calls each probed hook sees, made by the helper's own thread group. Their results do not
/// matter: the stamp the program leaves is what is read.
fn probe() {
    // file_open.
    drop(File::open("/dev/null"));
    // ptrace_access_check (the kernel skips the hook for one's own process, so another's).
    drop(File::open("/proc/1/mem"));
    // task_kill: signal 0 to oneself checks permission and so reaches the hook.
    let pid = rustix::process::getpid().as_raw_nonzero().get();
    // SAFETY: `tgkill` with signal 0 sends nothing; its arguments are plain integers.
    unsafe {
        libc::syscall(libc::SYS_tgkill, i64::from(pid), i64::from(pid), 0_i64);
    }
    // task_alloc.
    if let Ok(thread) = std::thread::Builder::new().spawn(|| ()) {
        drop(thread.join());
    }
}

/// Whether the file at `path` is one the guard may be told to protect: a regular file that root
/// owns and no one else can write, found through no link (T-128): a user-owned file would let a
/// user choose which programs get the mark.
///
/// # Errors
///
/// The reason it is not.
pub fn check_program(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(text("the program"))?;
    if !meta.file_type().is_file() {
        return Err("the program is not a regular file (or is reached through a link)".to_owned());
    }
    if meta.uid() != 0 || meta.permissions().mode() & 0o022 != 0 {
        return Err("the program is not root's, or others can write it".to_owned());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn folder(name: &str, mode: u32) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("crypthix-pin-{name}-{}", std::process::id()));
        drop(fs::remove_dir_all(&dir));
        fs::create_dir(&dir).expect("makes");
        fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).expect("chmod");
        dir
    }

    /// The pin folder is the guard's lock: a folder others can open, or one on an ordinary disk
    /// (where a pin is only a file anyone with write access could replace), is refused.
    #[test]
    fn a_pin_folder_must_be_private_and_on_the_bpf_file_system() {
        let open = folder("open", 0o755);
        let why = check_pin_dir(&open).expect_err("mode 0755");
        assert!(why.contains("mode 0700"), "{why}");
        let private = folder("private", 0o700);
        let why = check_pin_dir(&private).expect_err("not bpffs");
        assert!(why.contains("bpf file system"), "{why}");
        let missing = check_pin_dir(&private.join("none")).expect_err("missing");
        assert_ne!(missing, "");
        drop(fs::remove_dir_all(open));
        drop(fs::remove_dir_all(private));
    }

    /// A program is protected only if root owns it and no one else can write it, and a link is
    /// no program (T-128).
    #[test]
    fn a_protected_program_must_be_root_owned_and_not_a_link() {
        let dir = folder("prog", 0o700);
        let mine = dir.join("mine");
        fs::write(&mine, b"x").expect("writes");
        if rustix::process::geteuid().as_raw() != 0 {
            assert!(check_program(&mine).is_err(), "a user's own file");
        }
        let link = dir.join("link");
        std::os::unix::fs::symlink("/bin/sh", &link).expect("links");
        assert!(check_program(&link).is_err(), "a link");
        assert!(check_program(&dir).is_err(), "a folder");
        drop(fs::remove_dir_all(dir));
    }
}
