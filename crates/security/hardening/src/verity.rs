//! fs-verity and IMA evidence about an executable (O5, M-3, M-20).
//!
//! Everything here reads through a descriptor the caller already holds, never through a path
//! again: a path can name another file by the time it is read. The digest the kernel measures
//! is not something a user can write; the `security.ima` attribute is written only with
//! `CAP_SYS_ADMIN`, and a bare digest in it proves nothing, so only a signature counts and only
//! where the kernel appraises (see [`Ima`]).

#![expect(
    unsafe_code,
    reason = "FS_IOC_MEASURE_VERITY and fgetxattr take pointers"
)]

use std::os::fd::{AsRawFd, BorrowedFd};

/// `_IOWR('f', 134, struct fsverity_digest)`: the structure's fixed part is 4 bytes.
pub const FS_IOC_MEASURE_VERITY: u32 = 0xC004_6686;

/// The hash algorithms of fs-verity this code reads (`FS_VERITY_HASH_ALG_*`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Algorithm {
    /// SHA-256, 32 bytes.
    Sha256,
    /// SHA-512, 64 bytes.
    Sha512,
}

impl Algorithm {
    /// The digest's length in bytes.
    #[must_use]
    pub const fn len(self) -> usize {
        match self {
            Algorithm::Sha256 => 32,
            Algorithm::Sha512 => 64,
        }
    }

    /// Always false: a digest has bytes.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        false
    }
}

/// The digest of a verity file, as the kernel measured it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Digest {
    /// The algorithm.
    pub algorithm: Algorithm,
    /// The digest, of the algorithm's length.
    pub bytes: Vec<u8>,
}

/// What a file's verity state is.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum VerityState {
    /// Verity is enabled and this is its digest.
    Enabled(Digest),
    /// The file system supports verity and this file has none (`ENODATA`).
    NotEnabled,
    /// The file system or the kernel has no verity (`ENOTTY`, `EOPNOTSUPP`).
    Unsupported,
}

impl VerityState {
    /// Whether the file is verity-protected.
    #[must_use]
    pub fn protected(&self) -> bool {
        matches!(self, VerityState::Enabled(_))
    }
}

/// Reads the structure `FS_IOC_MEASURE_VERITY` fills: `u16` algorithm, `u16` digest size (both
/// in the machine's byte order), then the digest. A size that does not match the algorithm, an
/// algorithm this code does not know or bytes that run short are refused.
///
/// # Errors
///
/// What is wrong with the structure.
pub fn decode_digest(buffer: &[u8]) -> Result<Digest, String> {
    let header: [u8; 4] = buffer
        .get(..4)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or("the verity digest is shorter than its header")?;
    let algorithm = match u16::from_ne_bytes([header[0], header[1]]) {
        1 => Algorithm::Sha256,
        2 => Algorithm::Sha512,
        other => return Err(format!("unknown verity hash algorithm {other}")),
    };
    let size = usize::from(u16::from_ne_bytes([header[2], header[3]]));
    if size != algorithm.len() {
        return Err(format!("a {algorithm:?} digest of {size} bytes"));
    }
    let bytes = buffer
        .get(4..4 + size)
        .ok_or("the verity digest is shorter than its size")?;
    Ok(Digest {
        algorithm,
        bytes: bytes.to_vec(),
    })
}

/// What an error of the measure call means: the file is not verity (`ENODATA`) or the system
/// has none (`ENOTTY`, `EOPNOTSUPP`); anything else is an error, never "not protected".
///
/// # Errors
///
/// The error text of any other errno.
pub fn classify_errno(errno: i32) -> Result<VerityState, String> {
    match errno {
        libc::ENODATA => Ok(VerityState::NotEnabled),
        libc::ENOTTY | libc::EOPNOTSUPP => Ok(VerityState::Unsupported),
        other => Err(format!(
            "FS_IOC_MEASURE_VERITY failed: {}",
            std::io::Error::from_raw_os_error(other)
        )),
    }
}

/// Measures the file `fd` names.
///
/// # Errors
///
/// An error that is not "no verity here", or a digest the kernel returned that does not decode.
pub fn measure(fd: BorrowedFd<'_>) -> Result<VerityState, String> {
    // The fixed part, then room for the longest digest (SHA-512).
    let mut buffer = [0_u8; 4 + 64];
    buffer[2..4].copy_from_slice(&64_u16.to_ne_bytes());
    // SAFETY: `buffer` is live for the call and holds the structure the request reads and fills:
    // its `digest_size` field says the 64 bytes that follow the header are ours.
    let rc = unsafe {
        libc::ioctl(
            fd.as_raw_fd(),
            libc::c_ulong::from(FS_IOC_MEASURE_VERITY),
            buffer.as_mut_ptr(),
        )
    };
    if rc != 0 {
        let errno = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        return classify_errno(errno);
    }
    decode_digest(&buffer).map(VerityState::Enabled)
}

/// What the `security.ima` attribute of a file holds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum ImaXattr {
    /// A bare digest (`IMA_XATTR_DIGEST`, `IMA_XATTR_DIGEST_NG`): proves nothing, since whoever
    /// can write the attribute can write the digest to match a changed file.
    Digest,
    /// A signature (`EVM_IMA_XATTR_DIGSIG`, `EVM_XATTR_PORTABLE_DIGSIG`, `IMA_VERITY_DIGSIG`).
    Signature,
    /// Anything else, with its type byte, or an empty value (type 0).
    Other(u8),
}

/// Reads the type byte of a `security.ima` value.
#[must_use]
pub fn parse_ima_xattr(value: &[u8]) -> ImaXattr {
    // The values of `enum evm_ima_xattr_type` in the kernel's `integrity.h`.
    match value.first().copied().unwrap_or(0) {
        0x01 | 0x04 => ImaXattr::Digest,
        0x03 | 0x05 | 0x06 => ImaXattr::Signature,
        other => ImaXattr::Other(other),
    }
}

/// Reads the `security.ima` attribute of the file `fd` names: `None` where there is none or the
/// file system keeps no attributes.
///
/// # Errors
///
/// An error that is not "no attribute here".
pub fn read_ima_xattr(fd: BorrowedFd<'_>) -> Result<Option<ImaXattr>, String> {
    let mut value = [0_u8; 2048];
    // SAFETY: the name is a C string and `value` is a live buffer of the length given.
    let length = unsafe {
        libc::fgetxattr(
            fd.as_raw_fd(),
            c"security.ima".as_ptr(),
            value.as_mut_ptr().cast(),
            value.len(),
        )
    };
    if length < 0 {
        let errno = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        return match errno {
            libc::ENODATA | libc::EOPNOTSUPP => Ok(None),
            other => Err(format!(
                "cannot read security.ima: {}",
                std::io::Error::from_raw_os_error(other)
            )),
        };
    }
    let length = usize::try_from(length).map_err(|_| "a negative attribute length".to_owned())?;
    Ok(Some(parse_ima_xattr(
        value.get(..length).unwrap_or_default(),
    )))
}

/// What the kernel's IMA does.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ima {
    /// Whether `ima` is in the active LSM list.
    pub active: bool,
    /// Whether appraisal is enforced: `Some(true)`, `Some(false)`, or `None` where it cannot be
    /// told (the policy is readable by root only).
    pub appraising: Option<bool>,
}

/// What IMA does, from the LSM list, the policy (`/sys/kernel/security/ima/policy`, root only,
/// so usually unread) and the kernel's command line.
#[must_use]
pub fn ima_state(lsm_list: &str, policy: Option<&str>, cmdline: &str) -> Ima {
    let active = lsm_list.trim().split(',').any(|name| name == "ima");
    let value_of = |name: &str| {
        cmdline
            .split_whitespace()
            .filter_map(|word| word.strip_prefix(name)?.strip_prefix('='))
            .next_back()
    };
    let mode = value_of("ima_appraise");
    // `off`, `log` and `fix` never refuse a file, whatever the policy says.
    if matches!(mode, Some("off" | "log" | "fix")) {
        return Ima {
            active,
            appraising: Some(false),
        };
    }
    // Without the policy (root reads it) nothing is known: the builtin names on the command line
    // cover root-owned files (`appraise_tcb`) or kexec, modules and firmware (`secure_boot`),
    // never every program.
    let appraising = policy.and_then(appraises_programs);
    Ima { active, appraising }
}

/// What a readable policy says of programs: `Some(true)` for a rule that appraises every program
/// when it runs, `None` where a rule might (it has a condition a file could fail, or names a
/// function other than `BPRM_CHECK`) and nothing broader does, `Some(false)` with no appraise
/// rule at all.
fn appraises_programs(text: &str) -> Option<bool> {
    // Conditions that limit a rule to some files or callers.
    const CONDITIONS: [&str; 15] = [
        "fowner=",
        "fgroup=",
        "uid=",
        "euid=",
        "gid=",
        "egid=",
        "fsuuid=",
        "fsname=",
        "fsmagic=",
        "obj_user=",
        "obj_role=",
        "obj_type=",
        "subj_user=",
        "subj_role=",
        "subj_type=",
    ];
    let mut narrow = false;
    for line in text.lines() {
        let mut words = line.split_whitespace();
        if words.next() != Some("appraise") {
            continue;
        }
        let words: Vec<&str> = words.collect();
        let function = words.iter().find_map(|w| w.strip_prefix("func="));
        let covers = function.is_none_or(|f| f.split('|').any(|name| name == "BPRM_CHECK"));
        let limited = words
            .iter()
            .any(|w| CONDITIONS.iter().any(|c| w.starts_with(c)));
        if covers && !limited {
            return Some(true);
        }
        narrow = true;
    }
    if narrow { None } else { Some(false) }
}

/// What IMA does on this system, read from `/sys/kernel/security/lsm`, the policy where this user
/// can read it and `/proc/cmdline`. A file that cannot be read counts as empty.
#[must_use]
pub fn system_ima() -> Ima {
    let read = |path: &str| std::fs::read_to_string(path).ok();
    ima_state(
        &read("/sys/kernel/security/lsm").unwrap_or_default(),
        read("/sys/kernel/security/ima/policy").as_deref(),
        &read("/proc/cmdline").unwrap_or_default(),
    )
}

/// Whether a file is IMA-appraised as far as a program can tell: it carries a signature and the
/// kernel is known to enforce appraisal. A digest, an unknown attribute, a kernel that only
/// measures or logs, one that cannot be asked, and an inactive IMA are all "no".
#[must_use]
pub fn appraised(xattr: Option<ImaXattr>, ima: &Ima) -> bool {
    xattr == Some(ImaXattr::Signature) && ima.active && ima.appraising == Some(true)
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;

    use super::*;

    fn digest_struct(algorithm: u16, size: u16, digest: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&algorithm.to_ne_bytes());
        out.extend_from_slice(&size.to_ne_bytes());
        out.extend_from_slice(digest);
        out
    }

    #[test]
    fn a_digest_decodes_only_with_a_known_algorithm_and_its_exact_size() {
        let sha256 = decode_digest(&digest_struct(1, 32, &[7; 32])).expect("sha256");
        assert_eq!(sha256.algorithm, Algorithm::Sha256);
        assert_eq!(sha256.bytes, vec![7; 32]);
        let sha512 = decode_digest(&digest_struct(2, 64, &[9; 64])).expect("sha512");
        assert_eq!(sha512.algorithm, Algorithm::Sha512);
        // A longer buffer than the size says: the rest is ignored.
        assert_eq!(
            decode_digest(&digest_struct(1, 32, &[7; 40]))
                .expect("ok")
                .bytes
                .len(),
            32
        );
        for (name, bad) in [
            ("empty", Vec::new()),
            ("header only", digest_struct(1, 32, &[])),
            ("short body", digest_struct(1, 32, &[0; 31])),
            (
                "size does not match the algorithm",
                digest_struct(1, 64, &[0; 64]),
            ),
            ("sha512 with 32", digest_struct(2, 32, &[0; 32])),
            ("zero size", digest_struct(1, 0, &[])),
            ("unknown algorithm", digest_struct(3, 32, &[0; 32])),
            ("algorithm zero", digest_struct(0, 32, &[0; 32])),
            ("three bytes", vec![1, 0, 32]),
        ] {
            assert!(decode_digest(&bad).is_err(), "{name} was accepted");
        }
    }

    #[test]
    fn only_the_two_documented_errors_mean_not_protected() {
        assert_eq!(classify_errno(libc::ENODATA), Ok(VerityState::NotEnabled));
        assert_eq!(classify_errno(libc::ENOTTY), Ok(VerityState::Unsupported));
        assert_eq!(
            classify_errno(libc::EOPNOTSUPP),
            Ok(VerityState::Unsupported)
        );
        for other in [
            libc::EOVERFLOW,
            libc::EFAULT,
            libc::EBADF,
            libc::EIO,
            libc::EPERM,
            libc::EACCES,
        ] {
            assert!(
                classify_errno(other).is_err(),
                "errno {other} was read as a state"
            );
        }
        assert!(!VerityState::NotEnabled.protected());
        assert!(!VerityState::Unsupported.protected());
    }

    #[test]
    fn an_ordinary_file_is_not_verity_protected_and_never_an_error() {
        let file = std::fs::File::open("/proc/self/exe").expect("opens");
        let state = measure(file.as_fd()).expect("an ordinary file is a state, not an error");
        assert!(!state.protected(), "{state:?}");
        // A descriptor that is not a file on a verity file system.
        let null = std::fs::File::open("/dev/null").expect("opens");
        assert!(!measure(null.as_fd()).expect("a state").protected());
    }

    #[test]
    fn the_ima_attribute_counts_a_signature_and_never_a_bare_digest() {
        assert_eq!(parse_ima_xattr(&[0x03, 1, 2, 3]), ImaXattr::Signature);
        assert_eq!(parse_ima_xattr(&[0x05, 1]), ImaXattr::Signature);
        assert_eq!(parse_ima_xattr(&[0x06, 1]), ImaXattr::Signature);
        assert_eq!(parse_ima_xattr(&[0x01; 21]), ImaXattr::Digest);
        assert_eq!(parse_ima_xattr(&[0x04, 4, 0xaa]), ImaXattr::Digest);
        assert_eq!(parse_ima_xattr(&[0x02, 1]), ImaXattr::Other(2));
        assert_eq!(parse_ima_xattr(&[0x07]), ImaXattr::Other(7));
        assert_eq!(parse_ima_xattr(&[]), ImaXattr::Other(0));
    }

    #[test]
    fn a_file_without_the_attribute_reads_as_none() {
        let file = std::fs::File::open("/proc/self/exe").expect("opens");
        assert_eq!(
            read_ima_xattr(file.as_fd()).expect("none, not an error"),
            None
        );
    }

    #[test]
    fn ima_state_needs_the_lsm_and_a_policy_or_command_line_that_enforces_appraisal() {
        let on =
            |policy: Option<&str>, cmdline: &str| ima_state("lockdown,ima,evm", policy, cmdline);
        assert!(!ima_state("lockdown,yama", None, "").active);
        assert!(on(None, "").active);
        assert_eq!(
            on(
                Some("measure func=BPRM_CHECK\nappraise func=BPRM_CHECK appraise_type=imasig\n"),
                ""
            )
            .appraising,
            Some(true)
        );
        assert_eq!(
            on(
                Some("measure func=BPRM_CHECK\ndont_appraise fsmagic=0x9fa0\n"),
                ""
            )
            .appraising,
            Some(false)
        );
        assert_eq!(on(Some(""), "").appraising, Some(false));
        // An appraise rule with the kernel told to only log or fix is not enforcement.
        for mode in ["off", "log", "fix"] {
            let line = format!("quiet ima_appraise={mode}");
            assert_eq!(
                on(Some("appraise func=BPRM_CHECK\n"), &line).appraising,
                Some(false),
                "{mode}"
            );
        }
        // No readable policy: the command line never says that executables are appraised. The
        // builtin `appraise_tcb` covers root-owned files only and `secure_boot` covers kexec
        // images, modules, firmware and the policy, not programs (F-113).
        for cmdline in [
            "ima_appraise=enforce ima_policy=appraise_tcb",
            "ima_appraise=enforce ima_policy=secure_boot",
            "ima_appraise=enforce ima_policy=appraise_tcb|secure_boot",
            "ima_appraise=enforce",
            "ima_policy=appraise_tcb",
        ] {
            assert_eq!(on(None, cmdline).appraising, None, "{cmdline}");
        }
        assert_eq!(
            on(None, "ima_policy=appraise_tcb ima_appraise=log").appraising,
            Some(false)
        );
    }

    /// A readable policy counts only a rule that appraises every program when it runs: no
    /// condition the file could fail (owner, user, file system) and a function that covers
    /// `execve` (none named, or `BPRM_CHECK`). Anything narrower is "cannot tell".
    #[test]
    fn a_policy_rule_with_a_condition_or_another_function_is_not_appraisal_of_programs() {
        let on = |policy: &str| ima_state("ima", Some(policy), "").appraising;
        assert_eq!(
            on("appraise
"),
            Some(true),
            "no function means every one"
        );
        assert_eq!(
            on("appraise func=BPRM_CHECK
"),
            Some(true)
        );
        assert_eq!(
            on("appraise func=BPRM_CHECK appraise_type=imasig|modsig
"),
            Some(true)
        );
        for narrow in [
            "appraise func=MODULE_CHECK
",
            "appraise func=FIRMWARE_CHECK
appraise func=KEXEC_KERNEL_CHECK
",
            "appraise func=BPRM_CHECK fowner=0
",
            "appraise fowner=0
",
            "appraise func=BPRM_CHECK uid=1000
",
            "appraise func=BPRM_CHECK euid=0
",
            "appraise func=BPRM_CHECK fsuuid=0123
",
            "appraise func=BPRM_CHECK fsname=ext4
",
            "appraise func=BPRM_CHECK fgroup=0
",
        ] {
            assert_eq!(on(narrow), None, "{narrow:?}");
        }
        // A broad rule among narrow ones decides; a `dont_appraise` is not an appraise.
        assert_eq!(
            on("appraise func=MODULE_CHECK
appraise func=BPRM_CHECK
"),
            Some(true)
        );
        assert_eq!(
            on("dont_appraise fsmagic=0x9fa0
"),
            Some(false)
        );
        assert_eq!(
            on("# appraise
measure func=BPRM_CHECK
"),
            Some(false)
        );
    }

    #[test]
    fn appraised_needs_a_signature_and_an_enforcing_kernel() {
        let enforcing = Ima {
            active: true,
            appraising: Some(true),
        };
        assert!(appraised(Some(ImaXattr::Signature), &enforcing));
        assert!(
            !appraised(Some(ImaXattr::Digest), &enforcing),
            "a bare digest"
        );
        assert!(!appraised(Some(ImaXattr::Other(2)), &enforcing));
        assert!(!appraised(None, &enforcing));
        for ima in [
            Ima {
                active: true,
                appraising: Some(false),
            },
            Ima {
                active: true,
                appraising: None,
            },
            Ima {
                active: false,
                appraising: Some(true),
            },
        ] {
            assert!(!appraised(Some(ImaXattr::Signature), &ima), "{ima:?}");
        }
    }

    /// `_IOW('f', 133, struct fsverity_enable_arg)`.
    const FS_IOC_ENABLE_VERITY: libc::c_ulong = 0x4080_6685;

    /// Enables verity on a file of its own, on the file system `CRYPTHIX_VERITY_DIR` names (an
    /// ext4 or btrfs mounted with the verity feature, in the virtual machine at phase end).
    #[test]
    #[ignore = "slow: run at phase end; needs a verity file system"]
    fn a_file_with_verity_enabled_measures_to_its_digest_and_a_copy_does_not() {
        use std::io::Write;
        let dir = std::env::var("CRYPTHIX_VERITY_DIR")
            .expect("CRYPTHIX_VERITY_DIR names a verity file system");
        let path =
            std::path::Path::new(&dir).join(format!("crypthix-verity-{}", std::process::id()));
        let copy = path.with_extension("copy");
        {
            let mut file = std::fs::File::create(&path).expect("creates");
            file.write_all(&[5_u8; 10_000]).expect("writes");
            file.sync_all().expect("syncs");
        }
        // 128 bytes: version 1, SHA-256 (1), block size 4096, no salt, no signature.
        let mut arg = [0_u8; 128];
        arg[0..4].copy_from_slice(&1_u32.to_ne_bytes());
        arg[4..8].copy_from_slice(&1_u32.to_ne_bytes());
        arg[8..12].copy_from_slice(&4096_u32.to_ne_bytes());
        let file = std::fs::File::open(&path).expect("opens read-only");
        // SAFETY: `arg` is the structure the request reads, live for the call.
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_ENABLE_VERITY, arg.as_ptr()) };
        assert_eq!(
            rc,
            0,
            "enabling verity: {}",
            std::io::Error::last_os_error()
        );
        let VerityState::Enabled(digest) = measure(file.as_fd()).expect("measures") else {
            panic!("a verity file measured as not protected");
        };
        assert_eq!(
            (digest.algorithm, digest.bytes.len()),
            (Algorithm::Sha256, 32)
        );
        // The same bytes in a new file are not verity: the property belongs to the file.
        std::fs::copy(&path, &copy).expect("copies");
        let copied = std::fs::File::open(&copy).expect("opens");
        assert_eq!(
            measure(copied.as_fd()).expect("a state"),
            VerityState::NotEnabled
        );
        // A verity file cannot be written.
        assert!(std::fs::OpenOptions::new().write(true).open(&path).is_err());
        let _ = std::fs::remove_file(&copy);
        let _ = std::fs::remove_file(&path);
    }
}
