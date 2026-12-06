# Benchmarks

Two kinds, as the test plan asks:

| What | Where | Run |
| --- | --- | --- |
| Engine level (no mount): a commit of 1, 10 and 100 files of 1 to 64 KiB, bytes stored and time, packing windows and compaction thresholds (OQ-15) | `crates/access/vault/benches/small_commits.rs` | `cargo bench -p crypthix-vault --bench small_commits` (prints its tables, exits 1 on a miss) |
| Mounted vault against plain disk (the gocryptfs comparison is not made) | `bench.py`, `workload.py`, in a virtual machine | `tests/bench/run-vm.sh tests/bench/bench.py --size small` (or `--size full`) |
| What one operation costs on the mounted vault and on plain disk (create, write, close, fsync, stat, readdir, open and read; medians) | `profile.py`, `ops.py`, in the same virtual machine | `tests/bench/run-vm.sh tests/bench/profile.py` |
| The decider's cache and the mount's group commit, on the host | `apps/crypthixd/benches/decider_cache.rs`, `crates/access/fs/benches/mount_group_commit.rs` | `cargo bench -p crypthixd --bench decider_cache`, `cargo bench -p crypthix-fs --bench mount_group_commit` (each exits 1 on a miss) |

## The virtual machine runner

Nothing that mounts, runs as root or needs other users runs on a development machine. `run-vm.sh` boots one throwaway guest with `vng` (virtme-ng) under QEMU with KVM: 1.5 GB of memory (2 GB did not boot with the host's kernel, and 1 GB is too little for the key derivation to reach its one second on an idle host), 4 CPUs, no network, no device passed through. The guest sees the host's file system as a copy-on-write copy, so nothing it writes reaches the host except the one output folder (`CRYPTHIX_VM_OUT`, default a new folder in `$TMPDIR`, outside the repository). The guest's exit status is the script's: a guest that does not report is a failure. One guest runs at a time, and it stops when the script ends or after `CRYPTHIX_VM_TIMEOUT` seconds.

Build first:

```bash
cargo build --release -p crypthix-cli -p crypthixd -p crypthix-helper
cargo build --release -p crypthixd --example seed_policy
```

`vmstack.py` brings the real stack up in the guest: the root helper, the daemon as its own user with `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH` (see below), a vault made with the real `crypthix init`, unlock, mount. Three things about the guest matter for what the numbers mean:

- **The programs the policy names are copies on a tmpfs** (`/usr/lib/cxdemo/bin`). The guest's root is a shared host file system, which the policy refuses to trust to say what a program is, so no rule matches a program that lives there.
- **The policy is written offline** by `apps/crypthixd/examples/seed_policy.rs` (it needs the passphrase and logs the change like any other). With the built-in defaults the mount refuses a lookup that the policy would ask about, so no program ever reaches a prompt (an open is the only call that waits).
- **The inspector has `CAP_DAC_READ_SEARCH` and `CAP_SYS_PTRACE`, as the deployed unit grants.** The kernel checks file permission before it asks about `ptrace`, and `/proc/<pid>/environ` is mode 0400 and the user's own, so without `CAP_DAC_READ_SEARCH` another user's environment cannot be read and every program looks launched in an unreadable way (R-81). The inspector is the only daemon process that holds either capability; it opens a caller's files for the decider.

## What `bench.py` measures

The same workload on plain disk (a folder on the guest's ext4 disk image, or on its tmpfs when no disk is attached) and on the mounted vault (its store in the same place): unpack a copy of the repository's sources made with `git archive HEAD` (`--size small` takes `crates/foundation/types` only; `--size full` the whole tree), stat and read every file, an **offline build** (a stand-in for a compiler: read each source file, compress it, write an object file, then one archive of them all; chosen because it needs no toolchain, network or registry and has the read-many, write-many shape of a build), sequential write and read of a file (`dd`), the same for a secret-class file (`big.env`: direct I/O, no page cache), and `git init`, `add`, `commit` and `status`. gocryptfs is not measured: the runner has no driver for it and the guest does not have it, so the run prints `gocryptfs: not measured (this runner has no driver for it, and it is not installed in the guest)` and the comparison is not counted as met.

The runner exits 1 when the target is missed: **a build at most 25 % slower than plain disk**. A full run (`--size full`) was measured on 2026-12-06 (see below).

## What the numbers were and are (small size, one guest, 2026-12-06)

Before the speed item (every close a root, every call resolved from `/proc` and the programs hashed again), and after it (closed files committed as one root, resolved callers and the decider's answers cached; threat model M-105 to M-109, R-88):

| Operation (median over 20 files) | Plain disk (ms) | Vault before (ms) | Vault after (ms) |
| --- | --- | --- | --- |
| create | 0.004 | 37.05 | 1.36 |
| write | 0.002 | 7.53 | 0.66 |
| close | 0.001 | 12.38 | 0.06 |
| fsync | 0.001 | 13.20 | 13.12 |
| stat | 0.002 | 24.04 | 0.33 |
| readdir | 0.009 | 163.81 | 2.34 |
| open and read | 0.007 | 45.06 | 1.73 |

The offline build went from about 2,160 times plain disk to about 47 times (0.31 s against 0.0066 s); **the target of at most 25 % slower is still missed**, and the run exits 1. A decision is about 7 ms in the guest before, from reading `/proc` and hashing every executable of the chain that is not on a trusted file system for every call; after, a repeated one costs 18 microseconds at the median on the host (target 50), and a hundred small creates make two roots against a hundred (target 2). An `fsync` still costs one root (13 ms here), which is why `git add`, which syncs each object it writes, stays slow (about 320 times). The full-size run is below. No host-side profile of the decider or the commit was taken before the change: the profile is these in-guest medians (`profile.py`), and the host figures above are of the code after it. The group commit's bounds (a second plus the time of a commit, 64 MiB, 4,096 files, at most 4,096 files in one root) and the resolver's (128 processes, 1,024 callers) are in threat model M-108 and M-109; the grouped mount's `fsync`, `fsyncdir`, window and unmount commits are checked in a kernel by `cargo test -p crypthix-fs --test kernel_mount -- --ignored` in the guest (run on 2026-12-06: ok).

## Checks that need no virtual machine

`python3 tests/bench/test_report.py` checks that the benchmark exits 1 and says `target MISSED` over the 25 % target, that it says gocryptfs is not measured, that the guest guard refuses a machine that is not a `vng` guest, that the demo exits 1 when a check failed and that the log summary counts the programs denied on one path. `cargo xtask ci side` runs it.

`smoke.py` brings the stack up in the guest, runs `status` and takes it down: `tests/bench/run-vm.sh tests/bench/smoke.py` checks that the runner works.

## The disk image and the full-size run (2026-12-06)

`run-vm.sh` also attaches one sparse image file (`CRYPTHIX_VM_DISK_MB`, default 8,192) to the guest as a virtio block device. The image is made in a private folder (`mktemp -d`, mode 0700) under `CRYPTHIX_VM_DISK_DIR` (default `$TMPDIR` or `/tmp`), which must be on a disk: the script refuses a tmpfs, since the image would then live in the host's memory (on a machine whose `/tmp` is a tmpfs, set `CRYPTHIX_VM_DISK_DIR` to a folder on a disk). QEMU gets it as a raw drive. The guest checks that it is a virtme-ng guest, root, that the device is `/dev/vda` and still empty, and only then formats it (ext4) and mounts it under `/run/cxdisk`; `vmstack.work_dir` puts the store and the work folders there, so a full-size run no longer has to fit the guest's 725 MiB `/dev/shm`. It is not a host disk passed through and nothing is mounted on the host; the folder with the image is deleted when the run ends. `run_tests.py` runs an ignored test binary (for example the `crypthixd` `vm_` tests) as root in the same kind of guest and gives it `CRYPTHIX_VM_DIR` on the disk; `mount_io.py` runs the `mount_io` bench against a mounted vault. `CRYPTHIX_VM_STEP_TIMEOUT` (default 1,500 s) is the limit of one workload step.

The end run's EIO at full size was the guest's tmpfs filling up: on the disk image the same run ends with no error. A commit that fails still answers EIO.

The 116 times is a cost of the product and not of the set-up (threat model R-107): the binaries are release builds, plain disk and store share the image, the vault moves only 64 to 75 MiB/s where the image is not the limit, and the steps that cost most are the ones that make a root for each file or object (`tar`'s `chmod` and `utimens`, `git`'s syncs, W49).

Full size (1,080 files, 14.5 MiB of sources, 128 MiB sequential; plain disk and store on the same ext4 image): the build took 21.86 s on the mounted vault against 0.19 s, **116.48 times; the target of 1.25 is missed**. Extract 192 times, `stat` 280, read 369, `git add` 495, `git commit` 1,553, `git status` 1,043; sequential write 64.3 MiB/s and read 66.6 MiB/s through the mount; a secret-class file costs the same as an ordinary one (1.00). gocryptfs is not measured. `mount_io`: write 168 MiB/s against the engine's 574 (0.29), read 45 against 314 (0.14), target 0.5: **missed**.
