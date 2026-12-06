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
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use rustix::fs::{Mode, OFlags, ResolveFlags};

use aya::maps::{Array, HashMap as BpfHash, Map, MapData, MapError, RingBuf};
use aya::programs::links::{FdLink, PinnedLink};
use aya::programs::{BtfTracePoint, Lsm};
use aya::{Btf, Ebpf, EbpfLoader};

use super::heartbeat::Observation;
use super::layout::{
    EXEC_RECORD_SIZE, ExecRecord, FileKey, HB_FILE_OPEN, HB_HELPER, HB_PTRACE, HB_TASK_ALLOC,
    HB_TASK_KILL, MAP_NAMES, PROGRAM_NAMES, TELE_PROGRAMS, TeleKind,
};
use super::object::GUARD;
use super::telemetry::{BadRecord, Event, MAX_EVENTS_PER_TICK, RATES_SIZE, Rate};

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

/// What one read of the telemetry found.
#[derive(Debug)]
pub struct TelemetryRead {
    /// The events taken from the ring, oldest first.
    pub events: Vec<Event>,
    /// The counts of the live processes.
    pub rates: Vec<Rate>,
    /// The events the ring buffer could not take and the records that were not events, since
    /// the programs were loaded.
    pub drops: u64,
    /// 1 when the read stopped at its cap, so more events may wait (the ring is not counted:
    /// taking an item consumes it), else 0.
    pub left_in_ring: u64,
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
    /// The telemetry's ring buffer, once [`Guard::start_telemetry`] has run.
    ring: Option<RingBuf<MapData>>,
    /// Ring records that were not events, since the programs were loaded.
    malformed: u64,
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
    let kind = rustix::fs::statfs(dir)
        .map_err(text("the pin folder"))?
        .f_type;
    #[expect(
        clippy::useless_conversion,
        reason = "f_type is 32 bits wide on a 32-bit target"
    )]
    let on_bpffs = i64::from(kind) == BPF_FS_MAGIC;
    match pin_dir_problem(
        meta.is_dir(),
        meta.mode(),
        meta.uid(),
        rustix::process::geteuid().as_raw(),
        on_bpffs,
    ) {
        Some(problem) => Err(problem.to_owned()),
        None => Ok(()),
    }
}

/// What is wrong with a pin folder, from the facts about it (the first problem found).
fn pin_dir_problem(
    is_dir: bool,
    mode: u32,
    owner: u32,
    me: u32,
    on_bpffs: bool,
) -> Option<&'static str> {
    if !is_dir || mode & 0o7777 != 0o700 {
        Some("the pin folder is not a real folder with mode 0700")
    } else if owner != me {
        Some("the pin folder belongs to another user")
    } else if !on_bpffs {
        Some("the pin folder is not on a bpf file system")
    } else {
        None
    }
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
            ring: None,
            malformed: 0,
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
        self.learn_with(|| open_nofollow(path), path)
            .map(|(key, _)| key)
    }

    /// [`Self::learn`] for a program the guard is told to protect: it must be a regular file of
    /// root's that others cannot write, checked on the very descriptor that is opened, and every
    /// folder above it must be root's and closed to group and others, so no one can put another
    /// file at that name between a check and the learning (T-128, T-193).
    ///
    /// # Errors
    ///
    /// The reason the program is not one the guard may protect, or the system's.
    pub fn learn_program(&mut self, path: &Path) -> Result<FileKey, String> {
        let (key, file) = self.learn_with(|| open_nofollow(path), path)?;
        let meta = file.metadata().map_err(text("the program"))?;
        if let Some(problem) = program_problem(meta.is_file(), meta.uid(), meta.mode()) {
            return Err(problem.to_owned());
        }
        for folder in path.ancestors().skip(1) {
            let meta = fs::metadata(folder).map_err(text("a folder above the program"))?;
            if let Some(problem) = parent_problem(meta.uid(), meta.mode()) {
                return Err(format!("{}: {problem}", folder.display()));
            }
        }
        Ok(key)
    }

    /// [`Self::learn`] for the `shards` folder at `relative` under `root` (the store): opened
    /// with no link followed at any step and nothing but a folder owned by `owner`, so a daemon
    /// that plants a link, a device or a folder of someone else's cannot make the helper
    /// register it (T-73, M-28).
    ///
    /// # Errors
    ///
    /// The reason the path is not such a folder, or the system's.
    pub fn learn_beneath(
        &mut self,
        root: &File,
        relative: &Path,
        owner: u32,
    ) -> Result<FileKey, String> {
        let open = || {
            rustix::fs::openat2(
                root,
                relative,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
            )
            .map(File::from)
            .map_err(std::io::Error::from)
        };
        let (key, file) = self.learn_with(open, relative)?;
        let meta = file.metadata().map_err(text("the shards folder"))?;
        if !meta.is_dir() || meta.uid() != owner {
            return Err("the shards folder is not a folder of the daemon's user".to_owned());
        }
        Ok(key)
    }

    fn learn_with(
        &mut self,
        open: impl FnOnce() -> std::io::Result<File>,
        shown: &Path,
    ) -> Result<(FileKey, File), String> {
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
        let opened = open();
        let map = self.map("learned")?;
        let array: Array<_, [u8; 16]> = Array::try_from(map).map_err(text("map"))?;
        let seen = array.get(&0, 0).map_err(text("learned"))?;
        set(self, [0; 16])?;
        let file = opened.map_err(|e| format!("cannot open {}: {e}", shown.display()))?;
        if u32::from_ne_bytes([seen[0], seen[1], seen[2], seen[3]]) != 0 {
            return Err("the file_open program did not see the open".to_owned());
        }
        let dev = u32::from_ne_bytes([seen[4], seen[5], seen[6], seen[7]]);
        let mut ino = [0_u8; 8];
        ino.copy_from_slice(&seen[8..16]);
        Ok((
            FileKey {
                dev,
                ino: u64::from_ne_bytes(ino),
            },
            file,
        ))
    }

    /// The record the programs made of the newest `exec` of a protected program by the process
    /// `tgid` that started at `start_ticks` (field 22 of `/proc/<pid>/stat`, in clock ticks of
    /// 1/100 s: all a reader of `/proc` has) (M-20). The daemon's own processes have their
    /// records in a map of their own, which no other user can fill; the newest record of the
    /// process in either map is the answer.
    ///
    /// # Errors
    ///
    /// The system's reason; `Ok(None)` for a process with no record.
    pub fn exec_record(
        &mut self,
        tgid: u32,
        start_ticks: u64,
    ) -> Result<Option<ExecRecord>, String> {
        let mut newest: Option<ExecRecord> = None;
        for name in ["daemon_records", "exec_records"] {
            let map = self.map(name)?;
            let hash: BpfHash<_, [u8; 16], [u8; EXEC_RECORD_SIZE]> =
                BpfHash::try_from(map).map_err(text("map"))?;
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
        }
        Ok(newest)
    }

    /// Loads and attaches the telemetry programs (O6, M-155). They only count and never refuse,
    /// are not pinned (they end with the helper, which is when their counts stop meaning
    /// anything) and are held by this value.
    ///
    /// # Errors
    ///
    /// The reason a program does not load or attach (no BTF, a tracepoint the kernel lacks).
    pub fn start_telemetry(&mut self) -> Result<(), String> {
        let btf = Btf::from_sys_fs().map_err(text("the kernel's BTF cannot be read"))?;
        for (name, kind, hook) in TELE_PROGRAMS {
            let program = self
                .ebpf
                .program_mut(name)
                .ok_or_else(|| format!("the object has no program {name}"))?;
            match kind {
                TeleKind::Lsm => {
                    let lsm: &mut Lsm = program.try_into().map_err(text("not an LSM program"))?;
                    lsm.load(hook, &btf)
                        .map_err(|e| format!("cannot load {name} on {hook}: {e}"))?;
                    lsm.attach()
                        .map_err(|e| format!("cannot attach {name}: {e}"))?;
                }
                TeleKind::Tracepoint => {
                    let tp: &mut BtfTracePoint = program
                        .try_into()
                        .map_err(text("not a tracepoint program"))?;
                    tp.load(hook, &btf)
                        .map_err(|e| format!("cannot load {name} on {hook}: {e}"))?;
                    tp.attach()
                        .map_err(|e| format!("cannot attach {name}: {e}"))?;
                }
            }
        }
        let map = self
            .ebpf
            .take_map("tele_ring")
            .ok_or("the object has no tele_ring")?;
        self.ring = Some(RingBuf::try_from(map).map_err(text("the ring buffer"))?);
        Ok(())
    }

    /// What the telemetry has now: at most [`MAX_EVENTS_PER_TICK`] events from the ring (the CPU
    /// bound of one read), the counts of the live processes and the number of events the ring
    /// could not take. Malformed records are skipped.
    ///
    /// # Errors
    ///
    /// The system's reason, or that the telemetry was not started.
    pub fn read_telemetry(&mut self) -> Result<TelemetryRead, String> {
        let rates = {
            let map = self.map("tele_rates")?;
            let hash: BpfHash<_, u32, [u8; RATES_SIZE]> =
                BpfHash::try_from(map).map_err(text("map"))?;
            let mut out = Vec::new();
            for entry in &hash {
                let (tgid, bytes) = entry.map_err(text("the rates"))?;
                if let Ok(rate) = Rate::parse(tgid, &bytes) {
                    out.push(rate);
                }
            }
            out
        };
        let drops = {
            let map = self.map("tele_drops")?;
            let array: Array<_, u64> = Array::try_from(map).map_err(text("map"))?;
            array.get(&0, 0).map_err(text("the drop counter"))?
        };
        // The rates are read before the ring, so an event the ring holds is never older than a
        // row of the table: the tracker takes the rows first and the events after them.
        let ring = self.ring.as_mut().ok_or("the telemetry is not started")?;
        let mut events = Vec::new();
        let mut read = 0_usize;
        // The cap is tested before the next item is taken: an item that is taken is consumed.
        while read < MAX_EVENTS_PER_TICK {
            let Some(item) = ring.next() else { break };
            read += 1;
            match Event::parse(&item) {
                Ok(event) => events.push(event),
                // A record that is not an event is one the model never saw: counted as lost.
                Err(BadRecord) => self.malformed += 1,
            }
        }
        let capped = read >= MAX_EVENTS_PER_TICK;
        Ok(TelemetryRead {
            events,
            rates,
            drops: drops.saturating_add(self.malformed),
            left_in_ring: u64::from(capped),
        })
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
            for (slot, value) in (0_u32..).zip(out.iter_mut()) {
                *value = array.get(&slot, 0).map_err(text("heartbeat"))?;
            }
            out
        };
        let oldest = [HB_FILE_OPEN, HB_PTRACE, HB_TASK_ALLOC, HB_TASK_KILL]
            .iter()
            .map(|slot| stamps[*slot as usize])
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
    let have: Vec<K> = map
        .keys()
        .collect::<Result<_, _>>()
        .map_err(text("cannot list the entries"))?;
    for key in have {
        if !want.contains_key(&key) {
            map.remove(&key).map_err(text("cannot remove an entry"))?;
        }
    }
    for (key, value) in want {
        let same = match map.get(key, 0) {
            Ok(have) => have == *value,
            Err(MapError::KeyNotFound) => false,
            Err(error) => return Err(format!("cannot read an entry: {error}")),
        };
        if !same {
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

fn open_nofollow(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
}

/// What is wrong with a file the guard would protect, from the facts about it.
fn program_problem(is_file: bool, owner: u32, mode: u32) -> Option<&'static str> {
    if !is_file {
        Some("the program is not a regular file (or is reached through a link)")
    } else if owner != 0 || mode & 0o022 != 0 {
        Some("the program is not root's, or others can write it")
    } else {
        None
    }
}

/// What is wrong with a folder above a protected program.
fn parent_problem(owner: u32, mode: u32) -> Option<&'static str> {
    (owner != 0 || mode & 0o022 != 0)
        .then_some("a folder above the program is not root's, or others can write it")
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

    /// The pin folder is the guard's lock: a folder others can open, one of another user, or one
    /// on an ordinary disk (where a pin is only a file anyone with write access could replace),
    /// is refused, and each reason is told as itself.
    #[test]
    fn a_pin_folder_must_be_private_and_on_the_bpf_file_system() {
        let open = folder("open", 0o755);
        let why = check_pin_dir(&open).expect_err("mode 0755");
        assert!(why.contains("mode 0700"), "{why}");
        let private = folder("private", 0o700);
        let why = check_pin_dir(&private).expect_err("not bpffs");
        assert!(why.contains("bpf file system"), "{why}");
        let missing = check_pin_dir(&private.join("none")).expect_err("missing");
        assert!(missing.starts_with("the pin folder: "), "{missing}");
        drop(fs::remove_dir_all(open));
        drop(fs::remove_dir_all(private));
    }

    #[test]
    fn each_fact_that_spoils_a_pin_folder_is_found_in_its_own_order() {
        assert_eq!(pin_dir_problem(true, 0o40_700, 0, 0, true), None);
        assert!(pin_dir_problem(false, 0o40_700, 0, 0, true).is_some_and(|p| p.contains("0700")));
        for mode in [0o40_750, 0o40_707, 0o40_770, 0o40_755, 0o40_600] {
            assert!(
                pin_dir_problem(true, mode, 0, 0, true).is_some_and(|p| p.contains("0700")),
                "{mode:o}"
            );
        }
        assert!(
            pin_dir_problem(true, 0o40_700, 1000, 0, true)
                .is_some_and(|p| p.contains("another user"))
        );
        assert!(
            pin_dir_problem(true, 0o40_700, 0, 0, false)
                .is_some_and(|p| p.contains("bpf file system"))
        );
    }

    /// A program is protected only if root owns it and no one else can write it, and a link is
    /// no program (T-128): the decision, from the facts, with the group-writable and
    /// world-writable root file that a user's own file test would never reach.
    #[test]
    fn a_protected_program_must_be_root_owned_and_closed_to_others() {
        assert_eq!(program_problem(true, 0, 0o100_755), None);
        assert_eq!(program_problem(true, 0, 0o100_644), None);
        assert!(program_problem(false, 0, 0o100_755).is_some_and(|p| p.contains("regular")));
        assert!(program_problem(true, 1000, 0o100_755).is_some_and(|p| p.contains("root's")));
        for mode in [0o100_775, 0o100_757, 0o100_777, 0o100_664, 0o100_646] {
            assert!(
                program_problem(true, 0, mode).is_some_and(|p| p.contains("root's")),
                "{mode:o}"
            );
        }
        assert!(parent_problem(0, 0o40_755).is_none());
        assert!(parent_problem(0, 0o40_775).is_some());
        assert!(parent_problem(0, 0o40_757).is_some());
        assert!(parent_problem(1000, 0o40_755).is_some());
    }

    /// The real file system gives the facts the same way: a link and a folder are no program.
    #[test]
    fn a_link_and_a_folder_are_no_program_on_the_real_file_system() {
        let dir = folder("prog", 0o700);
        let link = dir.join("link");
        std::os::unix::fs::symlink("/bin/sh", &link).expect("links");
        let meta = fs::symlink_metadata(&link).expect("meta");
        assert!(program_problem(meta.file_type().is_file(), meta.uid(), meta.mode()).is_some());
        let meta = fs::symlink_metadata(&dir).expect("meta");
        assert!(program_problem(meta.file_type().is_file(), meta.uid(), meta.mode()).is_some());
        let opened = open_nofollow(&link).expect_err("a link is not followed");
        assert_eq!(opened.raw_os_error(), Some(libc::ELOOP));
        drop(fs::remove_dir_all(dir));
    }
}
