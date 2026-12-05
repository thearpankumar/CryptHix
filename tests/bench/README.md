# Benchmarks

Two kinds, as the test plan asks:

| What | Where | Run |
| --- | --- | --- |
| Engine level (no mount): a commit of 1, 10 and 100 files of 1 to 64 KiB, bytes stored and time, packing windows and compaction thresholds (OQ-15) | `crates/access/vault/benches/small_commits.rs` | `cargo bench -p crypthix-vault --bench small_commits` (prints its tables, exits 1 on a miss) |
| Mounted vault against plain disk (the gocryptfs comparison is not made) | `bench.py`, `workload.py`, in a virtual machine | `tests/bench/run-vm.sh tests/bench/bench.py --size small` (or `--size full`) |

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
- **The decider has `CAP_DAC_READ_SEARCH` in the guest.** The kernel checks file permission before it asks about `ptrace`, and `/proc/<pid>/environ` is mode 0400 and the user's own, so a decider with only `CAP_SYS_PTRACE` (what `deploy/crypthixd.service` grants) cannot read another user's environment and sees every program as launched in an unreadable way. The deployed unit has not changed; this is recorded in the threat model.

## What `bench.py` measures

The same workload on plain disk (a folder on the guest's tmpfs, so the baseline is memory speed) and on the mounted vault (its store on the same tmpfs): unpack a copy of the repository's sources made with `git archive HEAD` (`--size small` takes `crates/foundation/types` only; `--size full` the whole tree), stat and read every file, an **offline build** (a stand-in for a compiler: read each source file, compress it, write an object file, then one archive of them all; chosen because it needs no toolchain, network or registry and has the read-many, write-many shape of a build), sequential write and read of a file (`dd`), the same for a secret-class file (`big.env`: direct I/O, no page cache), and `git init`, `add`, `commit` and `status`. gocryptfs is not measured: the runner has no driver for it and the guest does not have it, so the run prints `gocryptfs: not measured (this runner has no driver for it, and it is not installed in the guest)` and the comparison is not counted as met.

The runner exits 1 when the target is missed: **a build at most 25 % slower than plain disk**. A full run (`--size full`) is measured at phase end; its numbers are in the threat model and the backlog only when it has been done.

## Checks that need no virtual machine

`python3 tests/bench/test_report.py` checks that the benchmark exits 1 and says `target MISSED` over the 25 % target, that it says gocryptfs is not measured, that the guest guard refuses a machine that is not a `vng` guest, that the demo exits 1 when a check failed and that the log summary counts the programs denied on one path. `cargo xtask ci side` runs it.

`smoke.py` brings the stack up in the guest, runs `status` and takes it down: `tests/bench/run-vm.sh tests/bench/smoke.py` checks that the runner works.
