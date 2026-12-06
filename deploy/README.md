# Deploy

Packaging, systemd unit, release signing and the confidential-VM template.

## The daemon

| File | What it does |
| --- | --- |
| `crypthixd.service` | The one service of the machine. Runs `crypthixd` as the system user `crypthix` with `LimitMEMLOCK=` (the daemon does not raise its own limit: that would need a second capability), `SystemCallFilter=` that names `memfd_secret` (in no systemd group), no new privileges, `CAP_SYS_PTRACE` as its only capability (the decider process alone keeps it, to read the caller's identity from `/proc` in Degraded mode; the mount process and the key holder hold none), `ProtectSystem=strict` and a private state folder. |
| `crypthix-helper.service` | The root helper of the mount: runs `crypthix-helper` as root with `CAP_SYS_ADMIN`, `CAP_CHOWN` and `CAP_DAC_READ_SEARCH` only (the last so that it can look at the 0700 store and a user's mount point), no new privileges, a system-call filter, `AF_UNIX` only and `/dev/fuse` as its one device. It sets none of `ProtectSystem`, `ProtectHome`, `PrivateTmp`, `PrivateDevices` or the other settings that give a service a mount namespace of its own, because a mount made inside one is not seen by the user's programs. Its socket is `/run/crypthix-helper/helper.sock`, owned by the daemon's user, mode `0600`; the helper refuses to start when the socket's folder, or any folder above it, is a link or can be written by anyone but root. |
| `org.crypthix.admin.policy` | The polkit action `org.crypthix.admin`, which the daemon's decider checks with `pkcheck` for the key holder when a user shows presence by `crypthix approve --polkit <id> always` (the user's own authentication, `auth_self`). Install it with `install -m 0644 org.crypthix.admin.policy /usr/share/polkit-1/actions/`. Without polkit, the passphrase is the other way to show presence. |
| `crypthix.sysusers` | The user and group `crypthix`, with no login and `/var/lib/crypthix` as its home. |
| `crypthix.tmpfiles` | `/var/lib/crypthix`, mode `0700`, owned by `crypthix`. |

Install with `install -m 0644 crypthixd.service /etc/systemd/system/`, `install -m 0644 crypthix.sysusers /usr/lib/sysusers.d/crypthix.conf`, `install -m 0644 crypthix.tmpfiles /usr/lib/tmpfiles.d/crypthix.conf`, then `systemd-sysusers`, `systemd-tmpfiles --create` and `systemctl enable --now crypthixd`. For the mount also `install -m 0644 crypthix-helper.service /etc/systemd/system/` and `systemctl enable --now crypthix-helper`; a mount serves only what the user's policy (`config/policy.toml` in the vault folder) allows, and with no policy file the built-in defaults refuse every path below the mount's root (secret paths are denied, the rest would be asked about and prompts do not exist yet).

Each human's vault lives in `/var/lib/crypthix/<uid>/<vault id>/`, a folder owned by `crypthix` with mode `0700` at every level; the daemon refuses a folder with another owner or mode. A vault is made, for now, by running `crypthix --store /var/lib/crypthix/<uid> init` as the `crypthix` user (for example `sudo -u crypthix`); the daemon does not make vaults. The human then runs `crypthix unlock`, and every command goes through the daemon's socket (`/run/crypthix/api.sock`) until `crypthix lock`.

The daemon starts only on a kernel that has `memfd_secret` enabled (Linux 6.5 or later, or `secretmem.enable=y` on the kernel command line) and a high enough `LimitMEMLOCK=`; it says which is missing and what to do, and no setting lowers the requirement.

Prompts: a program that asks for a file the policy does not decide waits up to 30 seconds for an answer (and then gets `EACCES`); `crypthix prompts` lists what waits and `crypthix approve <id> once|always|deny` answers, from a terminal, as the user who owns the mount, with the installed `crypthix` program only (a file of that name that only root can change; the program that asked, its parents and any program of its process tree that the answer shares are refused). An `always` answer writes a rule into `config/policy.toml` of that user's vault and is a signed entry of the genome log; the daemon uses that file only while the log names its hash, so a file edited by hand is ignored and the built-in defaults apply (the daemon prints a notice that says so). The polkit path has been exercised with a mock only: it has not been run against a real polkit service, the decider starts `pkcheck` for the key holder on a thread of its own with a 60-second limit, no capability and an empty environment (the key holder starts no process, M-56), and the unit's sandbox has not been checked against `pkcheck` reaching the system bus.

## The BPF-LSM guard (O4)

The shipped helper unit does not turn the guard on (W70). To use it, build the helper with `cargo build --release -p crypthix-helper --features bpf-lsm` (clang is needed at build time), mount bpffs at `/sys/fs/bpf` (systemd does), allow `bpf` in the unit's `SystemCallFilter=`, add `CAP_BPF` and `CAP_PERFMON` and start the helper with `--bpf-guard --daemon-exe /usr/lib/crypthix/crypthixd --protect /usr/bin/program ...` (root-owned programs in root-owned folders, not writable by others; the helper refuses `--bpf-guard` without `--daemon-exe` and at least one `--protect`, and `--protect` without `--bpf-guard`). A package upgrade of the daemon gives it a new inode: restart the helper after it, or the guard refuses the daemon its shards (W72). The kernel must list `bpf` in `/sys/kernel/security/lsm`. The helper writes `guard.status` next to its socket each second; `crypthix status` asks the helper first (it answers only the daemon's user and executable, over the socket) and reads that file only when the helper does not answer, and says `full` only while the guard is whole and `degraded` with the reason otherwise. The key holder asks every 10 seconds; the change from whole to lost writes one `GuardAlert` entry to the log (at most one a minute) and the daemon keeps serving in Degraded mode. With the guard on, the helper also runs the telemetry (O6): counts of opens, renames and removals of each process and its exec, fork and exit events, held in a ring of 256 KiB that counts what it drops; the daemon joins them to each program's score by its executable's file and never by a name. A kernel without BTF or the tracepoints leaves the guard on and the telemetry off, and the helper says so on its standard error. The cost of the telemetry (target: at most 5% added to a build) is measured at phase end with `cargo bench -p crypthix-hardening --features bpf-lsm --bench telemetry_overhead`, in a virtual machine only.

## The TPM and the sleep wipe

**A TPM slot.** `crypthixd` opens a TPM only when it is started with `--tpm-device <TCTI>` (for example `--tpm-device device:/dev/tpmrm0`) and was built with the `tpm-device` feature, which links libtss2 on Linux. The shipped unit has `PrivateDevices=yes`, so the daemon sees no `/dev/tpmrm0`; to use a real chip, add a drop-in (`systemctl edit crypthixd`) that allows the device and names it:

```ini
[Service]
PrivateDevices=no
DeviceAllow=/dev/tpmrm0 rw
DevicePolicy=closed
SupplementaryGroups=tss
ExecStart=
ExecStart=/usr/bin/crypthixd --store-root /var/lib/crypthix --socket /run/crypthix/api.sock --tpm-device device:/dev/tpmrm0
```

Only the key holder is given the name and opens the chip (before its sandbox is set), and no Landlock rule is needed for it. Without `--tpm-device`, `crypthix tpm enrol` says no TPM is available, `crypthix tpm remove` still works, and `crypthix unlock` asks for the passphrase. Never point a test at the machine's own TPM; the tests use a software TPM.

**The wipe on sleep.** The key holder, the one process that holds keys, listens to systemd-logind on the system bus (`/run/dbus/system_bus_socket`) and takes a delay lock for sleep. Before the machine sleeps it gives up every open vault, unmaps the key memory and then releases the lock; after the resume the vault needs `crypthix unlock`. Connecting to the bus is a Unix socket, which the process may already make: the unit and the sandbox are unchanged. The delay is bounded by logind's `InhibitDelayMaxSec` (5 seconds by default). `crypthix status` shows whether the listener runs; without a system bus it says the keys are not wiped on sleep. A screen lock of a user's session (logind's `Lock` signal or `LockedHint`) gives up that user's vault the same way; a desktop that tells logind nothing is not covered, so run `crypthix lock` there. `crypthix status` reads `sleep_wipe` as words, `wipes=N arenas_kept=N listener=...`.
