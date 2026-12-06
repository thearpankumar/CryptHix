/* The shared header of the BPF-LSM guard (O4): constants, the layout of keys and values, and the
 * few kernel types the programs read. The kernel types are declared with preserve_access_index,
 * so the loader relocates each field against the running kernel's BTF (CO-RE) and nothing here
 * depends on a kernel header. The constants must equal bpf/layout.rs; a test reads this file. */
#ifndef CRYPTHIX_GUARD_H
#define CRYPTHIX_GUARD_H

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef int __s32;

#define KIND_DAEMON 1
#define KIND_ALLOWED 2
#define PTRACE_MODE_ATTACH 0x02
/* Bit n set: signal n makes the kernel write a core dump (3 to 8, 11, 24, 25, 31). */
#define CORE_SIGNALS 0x830009f8

#define EPERM 1
#define S_IFMT 0170000
#define S_IFREG 0100000
#define MAX_PARENTS 16
/* Slots of the map that holds the daemon's own exec records (bpf/layout.rs). */
#define DAEMON_RECORD_SLOTS 256

/* Slots of the heartbeat map: the monotonic time at which each probed hook last ran for the
 * root helper's own call. */
#define HB_FILE_OPEN 0
#define HB_PTRACE 1
#define HB_TASK_ALLOC 2
#define HB_TASK_KILL 3
#define HB_HELPER 4
#define HB_SLOTS 5

/* A file as the kernel knows it: its device (s_dev) and inode. */
struct file_key {
	__u32 dev;
	__u32 pad;
	__u64 ino;
};

/* What the root helper tells the programs. */
struct config {
	__u32 daemon_uid;
	__u32 helper_tgid;
};

/* One exec of a protected program: written by the program, read through the helper. */
struct exec_key {
	__u32 tgid;
	__u32 pad;
	__u64 start_ns;
};

struct exec_rec {
	__u32 dev;
	__u32 kind;
	__u64 ino;
	__u64 cgroup;
	__u32 uid;
	__u32 pad;
	__u64 at_ns;
};

/* The helper arms this and opens a file: the open stores the file's key as the kernel sees it. */
struct learned_key {
	__u32 armed;
	__u32 dev;
	__u64 ino;
};

/* Telemetry (O6): the kinds of ring buffer event and the sizes of what the helper reads. They
 * must equal bpf/telemetry.rs; a test reads this file. */
#define TELE_EXEC 1
#define TELE_FORK 2
#define TELE_EXIT 3
#define TELE_RING_BYTES 262144
#define TELE_RATE_SLOTS 4096
#define BPF_NOEXIST 1

/* One record of the ring buffer (56 bytes): an exec, a fork of a new process, or an exit. The
 * counts are those of the image that ends. */
struct tele_event {
	__u32 kind;
	__u32 tgid;
	__u32 ptgid;
	__u32 pad0;
	__u64 start_ns;
	__u32 exe_dev;
	__u32 pad1;
	__u64 exe_ino;
	__u32 opens;
	__u32 renames;
	__u32 unlinks;
	__u32 pad2;
};

/* The counts of one live process, from the first thing it did under its program (48 bytes). */
struct tele_rates {
	__u32 ptgid;
	__u32 pad0;
	__u64 start_ns;
	__u32 exe_dev;
	__u32 pad1;
	__u64 exe_ino;
	__u32 opens;
	__u32 renames;
	__u32 unlinks;
	__u32 pad2;
};

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int(*name)[val]
#define __type(name, val) __typeof__(val) *name
#define BPF_MAP_TYPE_HASH 1
#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_LRU_HASH 9
#define BPF_MAP_TYPE_RINGBUF 27
#define BPF_MAP_TYPE_TASK_STORAGE 29
#define BPF_F_NO_PREALLOC 1

static void *(*const bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*const bpf_map_update_elem)(void *map, const void *key, const void *value,
					 __u64 flags) = (void *)2;
static long (*const bpf_map_delete_elem)(void *map, const void *key) = (void *)3;
static __u64 (*const bpf_ktime_get_ns)(void) = (void *)5;
static __u64 (*const bpf_ktime_get_boot_ns)(void) = (void *)125;
static void *(*const bpf_ringbuf_reserve)(void *ringbuf, __u64 size, __u64 flags) = (void *)131;
static void (*const bpf_ringbuf_submit)(void *data, __u64 flags) = (void *)132;
static __u64 (*const bpf_get_current_pid_tgid)(void) = (void *)14;
static __u64 (*const bpf_get_current_uid_gid)(void) = (void *)15;
static long (*const bpf_probe_read_kernel)(void *dst, __u32 size, const void *unsafe_ptr) =
	(void *)113;
static void *(*const bpf_task_storage_get)(void *map, void *task, void *value, __u64 flags) =
	(void *)156;
static void *(*const bpf_get_current_task_btf)(void) = (void *)158;

#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)
struct kernfs_node {
	__u64 id;
};
struct cgroup {
	struct kernfs_node *kn;
};
struct css_set {
	struct cgroup *dfl_cgrp;
};
struct super_block {
	__u32 s_dev;
};
struct inode {
	unsigned short i_mode;
	unsigned long i_ino;
	struct super_block *i_sb;
};
struct dentry {
	struct dentry *d_parent;
	struct inode *d_inode;
};
struct path {
	void *mnt;
	struct dentry *dentry;
};
struct file {
	struct inode *f_inode;
	struct path f_path;
};
struct mm_struct {
	struct file *exe_file;
};
struct task_struct {
	int tgid;
	int pid;
	unsigned int ptrace;
	struct mm_struct *mm;
	struct task_struct *real_parent;
	struct task_struct *group_leader;
	__u64 start_boottime;
	struct css_set *cgroups;
};
struct linux_binprm {
	struct file *file;
};
struct vfsmount {
	struct super_block *mnt_sb;
};
#pragma clang attribute pop

#endif
