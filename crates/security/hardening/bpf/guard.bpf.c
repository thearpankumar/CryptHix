/* The BPF-LSM guard (O4). One program for each hook; the rules are the ones of
 * src/bpf/policy.rs, which the unit tests run without a kernel. Every read of kernel memory goes
 * through bpf_probe_read_kernel on a CO-RE relocated address, so a missing task, a kernel thread
 * with no mm or a file without an inode reads as zero and never faults. A program that cannot
 * decide allows: the guard never locks a process out by accident (M-28), and a loss of the guard
 * shows in the heartbeat. Maps are written by the root helper only (the pins are root's). */
#include "guard.h"

char _license[] SEC("license") = "GPL";

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, struct file_key);
	__type(value, __u8);
} protected_exes SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u64);
	__type(value, __u8);
} daemon_cgroups SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct file_key);
	__type(value, __u8);
} shard_dirs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, __u8);
} vault_devs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct config);
} config SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, HB_SLOTS);
	__type(key, __u32);
	__type(value, __u64);
} heartbeat SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct exec_key);
	__type(value, struct exec_rec);
} exec_records SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct learned_key);
} learned SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u8);
} marks SEC(".maps");

#define CORE_READ(dst, src, field) \
	bpf_probe_read_kernel(&(dst), sizeof(dst), __builtin_preserve_access_index(&(src)->field))

static __attribute__((always_inline)) struct config *get_config(void)
{
	__u32 zero = 0;
	return bpf_map_lookup_elem(&config, &zero);
}

static __attribute__((always_inline)) void stamp(__u32 slot)
{
	__u64 now = bpf_ktime_get_ns();
	__u64 *at = bpf_map_lookup_elem(&heartbeat, &slot);
	if (at)
		*at = now;
}

static __attribute__((always_inline)) __u32 current_tgid(void)
{
	return (__u32)(bpf_get_current_pid_tgid() >> 32);
}

/* The key of an inode, as the kernel numbers it. False when there is no inode. */
static __attribute__((always_inline)) int inode_key(struct inode *inode, struct file_key *key)
{
	struct super_block *sb = 0;
	unsigned long ino = 0;
	if (!inode)
		return 0;
	CORE_READ(sb, inode, i_sb);
	CORE_READ(ino, inode, i_ino);
	key->dev = 0;
	key->pad = 0;
	key->ino = ino;
	if (sb)
		CORE_READ(key->dev, sb, s_dev);
	return 1;
}

static __attribute__((always_inline)) int file_key(struct file *file, struct file_key *key)
{
	struct inode *inode = 0;
	if (!file)
		return 0;
	CORE_READ(inode, file, f_inode);
	return inode_key(inode, key);
}

static __attribute__((always_inline)) int task_exe_key(struct task_struct *task,
						       struct file_key *key)
{
	struct mm_struct *mm = 0;
	struct file *exe = 0;
	if (!task)
		return 0;
	CORE_READ(mm, task, mm);
	if (!mm)
		return 0;
	CORE_READ(exe, mm, exe_file);
	return file_key(exe, key);
}

static __attribute__((always_inline)) __u64 task_cgroup(struct task_struct *task)
{
	struct css_set *cset = 0;
	struct cgroup *cgrp = 0;
	struct kernfs_node *kn = 0;
	__u64 id = 0;
	if (!task)
		return 0;
	CORE_READ(cset, task, cgroups);
	if (!cset)
		return 0;
	CORE_READ(cgrp, cset, dfl_cgrp);
	if (!cgrp)
		return 0;
	CORE_READ(kn, cgrp, kn);
	if (!kn)
		return 0;
	CORE_READ(id, kn, id);
	return id;
}

static __attribute__((always_inline)) int in_daemon_cgroup(struct task_struct *task)
{
	__u64 id = task_cgroup(task);
	return id && bpf_map_lookup_elem(&daemon_cgroups, &id);
}

/* The daemon's own process: its control group, or its executable's key with its user. */
static __attribute__((always_inline)) int is_daemon(struct task_struct *task, struct config *cfg)
{
	struct file_key key;
	__u8 *kind;
	if (in_daemon_cgroup(task))
		return 1;
	if ((__u32)bpf_get_current_uid_gid() != cfg->daemon_uid)
		return 0;
	if (!task_exe_key(task, &key))
		return 0;
	kind = bpf_map_lookup_elem(&protected_exes, &key);
	return kind && *kind == KIND_DAEMON;
}

/* What a task is protected as: its mark, else its executable, else the daemon's group. */
static __attribute__((always_inline)) __u8 task_kind(struct task_struct *task)
{
	struct file_key key;
	__u8 *mark;
	__u8 *kind;
	if (!task)
		return 0;
	mark = bpf_task_storage_get(&marks, task, 0, 0);
	if (mark && *mark)
		return *mark;
	if (task_exe_key(task, &key)) {
		kind = bpf_map_lookup_elem(&protected_exes, &key);
		if (kind && *kind)
			return *kind;
	}
	if (in_daemon_cgroup(task))
		return KIND_DAEMON;
	return 0;
}

/* file_open: only the daemon opens a shard or a pack. */
SEC("lsm/file_open")
int guard_file_open(unsigned long long *ctx)
{
	struct file *file = (struct file *)ctx[0];
	int ret = (int)ctx[1];
	struct config *cfg;
	struct inode *inode = 0;
	struct dentry *dentry = 0, *parent = 0, *grand = 0;
	struct inode *grand_inode = 0;
	unsigned short mode = 0;
	struct file_key key;
	struct task_struct *task;

	if (ret)
		return ret;
	cfg = get_config();
	if (!cfg)
		return 0;
	if (current_tgid() == cfg->helper_tgid) {
		__u32 zero = 0;
		struct learned_key *learn = bpf_map_lookup_elem(&learned, &zero);
		stamp(HB_FILE_OPEN);
		if (learn && learn->armed && file_key(file, &key)) {
			learn->dev = key.dev;
			learn->ino = key.ino;
			learn->armed = 0;
		}
	}
	CORE_READ(inode, file, f_inode);
	if (!inode)
		return 0;
	CORE_READ(mode, inode, i_mode);
	if ((mode & S_IFMT) != S_IFREG)
		return 0;
	CORE_READ(dentry, file, f_path.dentry);
	if (!dentry)
		return 0;
	CORE_READ(parent, dentry, d_parent);
	if (!parent)
		return 0;
	CORE_READ(grand, parent, d_parent);
	if (!grand)
		return 0;
	CORE_READ(grand_inode, grand, d_inode);
	if (!inode_key(grand_inode, &key))
		return 0;
	if (!bpf_map_lookup_elem(&shard_dirs, &key))
		return 0;
	task = bpf_get_current_task_btf();
	if (is_daemon(task, cfg))
		return 0;
	return -EPERM;
}

/* ptrace_access_check: nobody attaches to a protected process (ptrace, process_vm_readv and
 * process_vm_writev, pidfd_getfd, /proc/<pid>/mem). Reading /proc/<pid>/exe and environ is
 * another mode and stays open for the resolver and for ps. */
SEC("lsm/ptrace_access_check")
int guard_ptrace_access_check(unsigned long long *ctx)
{
	struct task_struct *child = (struct task_struct *)ctx[0];
	unsigned int mode = (unsigned int)ctx[1];
	int ret = (int)ctx[2];
	struct config *cfg;
	int tgid = 0;

	if (ret)
		return ret;
	cfg = get_config();
	if (!cfg)
		return 0;
	if (current_tgid() == cfg->helper_tgid)
		stamp(HB_PTRACE);
	if (!(mode & PTRACE_MODE_ATTACH))
		return 0;
	CORE_READ(tgid, child, tgid);
	if ((__u32)tgid == current_tgid())
		return 0;
	if (task_kind(child))
		return -EPERM;
	return 0;
}

/* ptrace_traceme: a protected process does not ask its parent to trace it. */
SEC("lsm/ptrace_traceme")
int guard_ptrace_traceme(unsigned long long *ctx)
{
	int ret = (int)ctx[1];
	if (ret)
		return ret;
	if (task_kind(bpf_get_current_task_btf()))
		return -EPERM;
	return 0;
}

/* bprm_check_security: a protected image does not start under a tracer (Yama level 1 lets a
 * process trace what it started itself). */
SEC("lsm/bprm_check_security")
int guard_bprm_check_security(unsigned long long *ctx)
{
	struct linux_binprm *bprm = (struct linux_binprm *)ctx[0];
	int ret = (int)ctx[1];
	struct task_struct *task;
	struct file *file = 0;
	struct file_key key;
	unsigned int traced = 0;

	if (ret)
		return ret;
	task = bpf_get_current_task_btf();
	CORE_READ(traced, task, ptrace);
	if (!traced)
		return 0;
	CORE_READ(file, bprm, file);
	if (!file_key(file, &key))
		return 0;
	if (bpf_map_lookup_elem(&protected_exes, &key))
		return -EPERM;
	return 0;
}

/* bprm_committed_creds: the task takes the mark of the image it now runs, and a protected image
 * leaves a record of its device and inode for the daemon to read through the helper (M-20). */
SEC("lsm/bprm_committed_creds")
int guard_bprm_committed_creds(unsigned long long *ctx)
{
	struct linux_binprm *bprm = (struct linux_binprm *)ctx[0];
	struct task_struct *task = bpf_get_current_task_btf();
	struct file *file = 0;
	struct file_key key;
	__u8 *kind;
	__u8 *mark;
	__u8 now = 0;

	CORE_READ(file, bprm, file);
	if (file_key(file, &key)) {
		kind = bpf_map_lookup_elem(&protected_exes, &key);
		if (kind)
			now = *kind;
	}
	mark = bpf_task_storage_get(&marks, task, 0, now ? 1 : 0);
	if (mark)
		*mark = now;
	if (now) {
		struct exec_key ek = {};
		struct exec_rec rec = {};
		ek.tgid = current_tgid();
		CORE_READ(ek.start_ns, task, start_boottime);
		rec.dev = key.dev;
		rec.ino = key.ino;
		rec.kind = now;
		rec.cgroup = task_cgroup(task);
		rec.uid = (__u32)bpf_get_current_uid_gid();
		rec.at_ns = bpf_ktime_get_ns();
		bpf_map_update_elem(&exec_records, &ek, &rec, 0);
	}
	return 0;
}

/* task_alloc: a new task keeps the mark of the one that made it, so a protected program that
 * forks or starts a thread without exec stays protected. */
SEC("lsm/task_alloc")
int guard_task_alloc(unsigned long long *ctx)
{
	struct task_struct *child = (struct task_struct *)ctx[0];
	int ret = (int)ctx[2];
	struct task_struct *parent;
	struct config *cfg;
	__u8 *mark;
	__u8 *theirs;

	if (ret)
		return ret;
	cfg = get_config();
	if (cfg && current_tgid() == cfg->helper_tgid)
		stamp(HB_TASK_ALLOC);
	parent = bpf_get_current_task_btf();
	mark = bpf_task_storage_get(&marks, parent, 0, 0);
	if (!mark || !*mark)
		return 0;
	theirs = bpf_task_storage_get(&marks, child, 0, 1);
	if (theirs)
		*theirs = *mark;
	return 0;
}

/* sb_umount: only the helper takes a vault mount down. */
SEC("lsm/sb_umount")
int guard_sb_umount(unsigned long long *ctx)
{
	struct vfsmount *mnt = (struct vfsmount *)ctx[0];
	int ret = (int)ctx[2];
	struct super_block *sb = 0;
	struct config *cfg;
	__u32 dev = 0;

	if (ret)
		return ret;
	cfg = get_config();
	if (!cfg)
		return 0;
	CORE_READ(sb, mnt, mnt_sb);
	if (!sb)
		return 0;
	CORE_READ(dev, sb, s_dev);
	if (!bpf_map_lookup_elem(&vault_devs, &dev))
		return 0;
	if (current_tgid() == cfg->helper_tgid)
		return 0;
	return -EPERM;
}

/* task_kill: a signal that dumps core is not sent to a protected process by one that is neither
 * the process itself nor one of its ancestors (M-22). Signals the kernel sends itself (a
 * terminal's Ctrl-\) do not come through here. */
SEC("lsm/task_kill")
int guard_task_kill(unsigned long long *ctx)
{
	struct task_struct *target = (struct task_struct *)ctx[0];
	int sig = (int)ctx[2];
	int ret = (int)ctx[4];
	struct config *cfg;
	struct task_struct *walk;
	__u32 me = current_tgid();
	int tgid = 0;
	int i;

	if (ret)
		return ret;
	cfg = get_config();
	if (cfg && me == cfg->helper_tgid)
		stamp(HB_TASK_KILL);
	if (sig < 3 || sig > 31 || !((1u << sig) & CORE_SIGNALS))
		return 0;
	if (!task_kind(target))
		return 0;
	CORE_READ(tgid, target, tgid);
	if ((__u32)tgid == me)
		return 0;
	walk = target;
#pragma unroll
	for (i = 0; i < MAX_PARENTS; i++) {
		struct task_struct *up = 0;
		CORE_READ(up, walk, real_parent);
		if (!up)
			break;
		CORE_READ(tgid, up, tgid);
		if ((__u32)tgid == me)
			return 0;
		walk = up;
	}
	return -EPERM;
}
