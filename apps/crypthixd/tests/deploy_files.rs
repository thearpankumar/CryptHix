//! The files under `deploy/` say what the threat model decided: one shared system user, one
//! capability, secret memory allowed through the system-call filter, a memory lock limit, no new
//! privileges and protected paths (OQ-7, OQ-18, M-15, T-31).
#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};

fn deploy(name: &str) -> String {
    let path: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../deploy")
        .join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The values of `key` in the unit, one per assignment (an empty assignment resets).
fn values(unit: &str, key: &str) -> Vec<String> {
    unit.lines()
        .filter_map(|l| l.trim().strip_prefix(&format!("{key}=")))
        .map(str::to_owned)
        .collect()
}

#[test]
fn the_unit_runs_one_service_as_the_shared_user_with_one_capability() {
    let unit = deploy("crypthixd.service");
    assert_eq!(values(&unit, "User"), ["crypthix"]);
    assert_eq!(values(&unit, "Group"), ["crypthix"]);
    // The notifier is the one process with sockets to the network (M4); the helper's unit keeps
    // AF_UNIX only.
    assert_eq!(
        values(&unit, "RestrictAddressFamilies"),
        ["AF_UNIX AF_INET AF_INET6"]
    );
    // OQ-7, R-81, R-160: the daemon holds CAP_SYS_PTRACE and CAP_DAC_READ_SEARCH and no other
    // capability, and only the inspector keeps them.
    assert_eq!(
        values(&unit, "CapabilityBoundingSet"),
        ["CAP_SYS_PTRACE CAP_DAC_READ_SEARCH"]
    );
    assert_eq!(
        values(&unit, "AmbientCapabilities"),
        ["CAP_SYS_PTRACE CAP_DAC_READ_SEARCH"]
    );
    assert_eq!(values(&unit, "NoNewPrivileges"), ["yes"]);
    assert!(
        !unit.contains("DynamicUser=yes"),
        "the user must be the one named user"
    );
}

#[test]
fn the_unit_sets_the_memory_lock_limit_and_allows_secret_memory_through_the_filter() {
    let unit = deploy("crypthixd.service");
    let limit = values(&unit, "LimitMEMLOCK");
    assert_eq!(limit.len(), 1);
    assert!(
        limit[0].ends_with('M') || limit[0].ends_with('G'),
        "{limit:?}"
    );
    assert_eq!(values(&unit, "LimitCORE"), ["0"]);
    // The most connections of a few descriptors each must not sit at the default soft limit of
    // 1024.
    let files: u64 = values(&unit, "LimitNOFILE")[0].parse().expect("a number");
    let most = u64::try_from(crypthixd::front::MAX_CONNECTIONS).expect("fits");
    assert!(files >= 4 * most + 256, "{files}");
    let filter = values(&unit, "SystemCallFilter").join(" ");
    for needed in ["memfd_secret", "@memlock", "pidfd_open", "@system-service"] {
        assert!(
            filter.contains(needed),
            "SystemCallFilter lacks {needed}: {filter}"
        );
    }
    assert!(!filter.contains('~') || filter.contains("~@"), "{filter}");
    assert_eq!(values(&unit, "SystemCallArchitectures"), ["native"]);
}

#[test]
fn the_unit_protects_the_system_and_gives_the_daemon_only_its_own_folders() {
    let unit = deploy("crypthixd.service");
    assert_eq!(values(&unit, "ProtectSystem"), ["strict"]);
    assert_eq!(values(&unit, "ProtectHome"), ["yes"]);
    assert_eq!(values(&unit, "PrivateTmp"), ["yes"]);
    assert_eq!(values(&unit, "StateDirectory"), ["crypthix"]);
    assert_eq!(values(&unit, "StateDirectoryMode"), ["0700"]);
    assert_eq!(values(&unit, "RuntimeDirectory"), ["crypthix"]);
    assert_eq!(values(&unit, "UMask"), ["0077"]);
    for line in [
        "ProtectKernelTunables",
        "ProtectKernelModules",
        "ProtectControlGroups",
        "LockPersonality",
        "RestrictRealtime",
    ] {
        assert_eq!(values(&unit, line), ["yes"], "{line}");
    }
    let exec = values(&unit, "ExecStart");
    assert_eq!(exec.len(), 1);
    assert!(
        exec[0].contains("--store-root /var/lib/crypthix")
            && exec[0].contains("--socket /run/crypthix/api.sock"),
        "{exec:?}"
    );
    assert!(
        !values(&unit, "ReadWritePaths")
            .iter()
            .any(|p| p.contains("/home") || p == "/"),
        "no writable home or root"
    );
}

#[test]
fn the_user_and_the_folders_are_made_by_the_sysusers_and_tmpfiles_files() {
    let sysusers = deploy("crypthix.sysusers");
    let line = sysusers
        .lines()
        .find(|l| l.starts_with("u "))
        .expect("a user line");
    assert!(
        line.contains(" crypthix ")
            && line.contains("/var/lib/crypthix")
            && line.trim_end().ends_with('-'),
        "{line}"
    );
    assert!(
        sysusers.lines().any(|l| l.starts_with("g crypthix")),
        "the group"
    );
    let tmpfiles = deploy("crypthix.tmpfiles");
    let folder = tmpfiles
        .lines()
        .find(|l| l.starts_with("d /var/lib/crypthix "))
        .expect("the store root");
    assert!(folder.contains(" 0700 crypthix crypthix"), "{folder}");
}

#[test]
fn the_helper_unit_is_root_with_the_mount_capability_and_no_file_system_sandbox() {
    let unit = deploy("crypthix-helper.service");
    assert_eq!(values(&unit, "User"), ["root"]);
    // Mounting needs CAP_SYS_ADMIN; giving its socket to the daemon's user needs CAP_CHOWN;
    // looking at the store (0700, the daemon's) and at a user's mount point needs
    // CAP_DAC_READ_SEARCH, since root without it is an ordinary owner; nothing else (M-21: the
    // helper is as small as possible).
    assert_eq!(
        values(&unit, "CapabilityBoundingSet"),
        ["CAP_SYS_ADMIN CAP_CHOWN CAP_DAC_READ_SEARCH"]
    );
    // The executable check would need CAP_SYS_PTRACE and cannot tell the front from the key
    // holder, so it is not asked for (M-57).
    assert!(
        !values(&unit, "ExecStart")
            .join(" ")
            .contains("--daemon-exe")
    );
    assert_eq!(values(&unit, "NoNewPrivileges"), ["yes"]);
    assert_eq!(values(&unit, "RestrictAddressFamilies"), ["AF_UNIX"]);
    assert_eq!(values(&unit, "MemoryDenyWriteExecute"), ["yes"]);
    assert_eq!(values(&unit, "LimitCORE"), ["0"]);
    assert_eq!(values(&unit, "DevicePolicy"), ["closed"]);
    assert_eq!(values(&unit, "DeviceAllow"), ["/dev/fuse rw"]);
    // A private mount namespace would hide the mounts the helper makes from the machine: none of
    // the settings that make one is used (ProtectSystem, ProtectHome, PrivateTmp, PrivateDevices,
    // ReadOnlyPaths, ProtectKernelTunables, ProtectControlGroups).
    for key in [
        "ProtectSystem",
        "ProtectHome",
        "PrivateTmp",
        "PrivateDevices",
        "ReadOnlyPaths",
        "ProtectKernelTunables",
        "ProtectKernelModules",
        "ProtectKernelLogs",
        "ProtectControlGroups",
        "PrivateMounts",
        "MountFlags",
    ] {
        assert!(values(&unit, key).is_empty(), "{key} would hide the mounts");
    }
    // The socket the unit makes is where the daemon looks for it, in a folder of its own that
    // the daemon's restarts do not remove.
    let exec = values(&unit, "ExecStart").join(" ");
    assert!(exec.contains(crypthixd::holder::HELPER_SOCKET), "{exec}");
    assert!(exec.contains("--store /var/lib/crypthix"), "{exec}");
    assert_eq!(values(&unit, "RuntimeDirectory"), ["crypthix-helper"]);
    assert!(crypthixd::holder::HELPER_SOCKET.starts_with("/run/crypthix-helper/"));
    let filter = values(&unit, "SystemCallFilter").join(" ");
    assert!(
        filter.contains("@mount") && filter.contains("@system-service"),
        "{filter}"
    );
}
