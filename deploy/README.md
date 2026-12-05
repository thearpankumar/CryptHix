# Deploy

Packaging, systemd unit, release signing and the confidential-VM template.

## The daemon

| File | What it does |
| --- | --- |
| `crypthixd.service` | The one service of the machine. Runs `crypthixd` as the system user `crypthix` with `LimitMEMLOCK=` (the daemon does not raise its own limit: that would need a second capability), `SystemCallFilter=` that names `memfd_secret` (in no systemd group), no new privileges, `CAP_SYS_PTRACE` as its only capability (the decider process alone keeps it, to read the caller's identity from `/proc` in Degraded mode; the mount process and the key holder hold none), `ProtectSystem=strict` and a private state folder. |
| `crypthix-helper.service` | The root helper of the mount: runs `crypthix-helper` as root with `CAP_SYS_ADMIN`, `CAP_CHOWN` and `CAP_DAC_READ_SEARCH` only (the last so that it can look at the 0700 store and a user's mount point), no new privileges, a system-call filter, `AF_UNIX` only and `/dev/fuse` as its one device. It sets none of `ProtectSystem`, `ProtectHome`, `PrivateTmp`, `PrivateDevices` or the other settings that give a service a mount namespace of its own, because a mount made inside one is not seen by the user's programs. Its socket is `/run/crypthix-helper/helper.sock`, owned by the daemon's user, mode `0600`; the helper refuses to start when the socket's folder, or any folder above it, is a link or can be written by anyone but root. |
| `crypthix.sysusers` | The user and group `crypthix`, with no login and `/var/lib/crypthix` as its home. |
| `crypthix.tmpfiles` | `/var/lib/crypthix`, mode `0700`, owned by `crypthix`. |

Install with `install -m 0644 crypthixd.service /etc/systemd/system/`, `install -m 0644 crypthix.sysusers /usr/lib/sysusers.d/crypthix.conf`, `install -m 0644 crypthix.tmpfiles /usr/lib/tmpfiles.d/crypthix.conf`, then `systemd-sysusers`, `systemd-tmpfiles --create` and `systemctl enable --now crypthixd`. For the mount also `install -m 0644 crypthix-helper.service /etc/systemd/system/` and `systemctl enable --now crypthix-helper`; a mount serves only what the user's policy (`config/policy.toml` in the vault folder) allows, and with no policy file the built-in defaults refuse every path below the mount's root (secret paths are denied, the rest would be asked about and prompts do not exist yet).

Each human's vault lives in `/var/lib/crypthix/<uid>/<vault id>/`, a folder owned by `crypthix` with mode `0700` at every level; the daemon refuses a folder with another owner or mode. A vault is made, for now, by running `crypthix --store /var/lib/crypthix/<uid> init` as the `crypthix` user (for example `sudo -u crypthix`); the daemon does not make vaults. The human then runs `crypthix unlock`, and every command goes through the daemon's socket (`/run/crypthix/api.sock`) until `crypthix lock`.

The daemon starts only on a kernel that has `memfd_secret` enabled (Linux 6.5 or later, or `secretmem.enable=y` on the kernel command line) and a high enough `LimitMEMLOCK=`; it says which is missing and what to do, and no setting lowers the requirement.
