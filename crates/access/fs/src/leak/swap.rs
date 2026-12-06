//! Swap: is what the kernel pages out written to an encrypted device (M-27, T-107)?
//!
//! `/proc/swaps` names each swap area. A device-mapper device says what it is in
//! `/sys/block/dm-N/dm/uuid`: `cryptsetup` writes `CRYPT-<type>-[<uuid>-]<name>`. Only that
//! prefix counts as encrypted. A device with no such uuid is [`Protection::Unknown`], never
//! encrypted, so a check that cannot tell says so.

use std::path::{Path, PathBuf};

use super::{Category, Finding, read_text};

/// What `/proc/swaps` says a swap area is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum AreaKind {
    /// A block device.
    Partition,
    /// A file.
    File,
}

/// One line of `/proc/swaps`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SwapArea {
    /// The device or file.
    pub path: PathBuf,
    /// Which of the two.
    pub kind: AreaKind,
    /// The size in KiB.
    pub size_kib: u64,
}

/// Whether the pages in a swap area can be read from the disk.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Protection {
    /// Under a `dm-crypt` device.
    Encrypted,
    /// On a disk with no encryption under it.
    Plain,
    /// The check could not tell.
    Unknown,
    /// In memory (zram): not on a disk.
    Memory,
}

/// The finding for each swap area that is not encrypted, read from `proc/swaps` under `root`.
#[must_use]
pub fn findings(root: &Path) -> Vec<Finding> {
    let Some(text) = read_text(&root.join("proc/swaps")) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for area in parse_swaps(&text) {
        // A swap file is looked at under `root`, as the swap table and `sys` are.
        let on_disk = root.join(area.path.strip_prefix("/").unwrap_or(&area.path));
        let device = std::fs::metadata(on_disk).ok().map(|meta| {
            use std::os::unix::fs::MetadataExt;
            (rustix::fs::major(meta.dev()), rustix::fs::minor(meta.dev()))
        });
        let detail = match protection(root, &area, device) {
            Protection::Encrypted | Protection::Memory => continue,
            Protection::Plain => format!("not encrypted, {} KiB", area.size_kib),
            Protection::Unknown => format!(
                "could not tell whether it is encrypted, {} KiB",
                area.size_kib
            ),
        };
        found.push(Finding {
            category: Category::Swap,
            subject: format!("swap area {}", area.path.display()),
            detail,
            fix: "Put swap on an encrypted device (a dm-crypt swap with a random key at boot, \
                  `swap` in crypttab) or turn it off with `swapoff`; pages of a protected file \
                  can reach the disk through it."
                .to_owned(),
        });
    }
    found
}

/// The deepest stack of devices the walk follows.
const MAX_DEPTH: usize = 8;

/// The most swap areas read: the kernel has fewer than 32.
pub const MAX_SWAP_AREAS: usize = 32;

/// The lines of `/proc/swaps` that parse, the first [`MAX_SWAP_AREAS`] of them.
#[must_use]
pub fn parse_swaps(text: &str) -> Vec<SwapArea> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let path = fields.next()?;
            let kind = match fields.next()? {
                "partition" => AreaKind::Partition,
                "file" => AreaKind::File,
                _ => return None,
            };
            let size_kib = fields.next()?.parse().ok()?;
            Some(SwapArea {
                path: PathBuf::from(path),
                kind,
                size_kib,
            })
        })
        .take(MAX_SWAP_AREAS)
        .collect()
}

/// What protects the pages of `area`, looking in the tree at `root` (`/` on a real machine).
/// `file_device` is the major and minor of the file system a swap file lies on.
#[must_use]
pub fn protection(root: &Path, area: &SwapArea, file_device: Option<(u32, u32)>) -> Protection {
    let name = match area.kind {
        AreaKind::Partition => device_name(root, &area.path),
        AreaKind::File => file_device.and_then(|(major, minor)| {
            let link = root.join(format!("sys/dev/block/{major}:{minor}"));
            std::fs::canonicalize(&link)
                .ok()
                .or_else(|| std::fs::read_link(&link).ok())
                .and_then(|target| target.file_name().map(|n| n.to_string_lossy().into_owned()))
        }),
    };
    match name {
        Some(name) => of_device(root, &name, 0),
        None => Protection::Unknown,
    }
}

/// The kernel's name of the block device a path under `/dev` stands for.
fn device_name(root: &Path, path: &Path) -> Option<String> {
    let name = path.file_name()?.to_string_lossy().into_owned();
    if path.parent().is_some_and(|dir| dir.ends_with("mapper")) {
        let relative = path.strip_prefix("/").unwrap_or(path);
        let target = std::fs::read_link(root.join(relative)).ok()?;
        return Some(target.file_name()?.to_string_lossy().into_owned());
    }
    Some(name)
}

fn of_device(root: &Path, name: &str, depth: usize) -> Protection {
    if depth > MAX_DEPTH || name.contains('/') {
        return Protection::Unknown;
    }
    if name.starts_with("zram") {
        return Protection::Memory;
    }
    if name.starts_with("loop") || name.starts_with("nbd") {
        return Protection::Unknown;
    }
    if !name.starts_with("dm-") {
        // A disk or a partition of one: nothing between the pages and the platter.
        return Protection::Plain;
    }
    let device = root.join("sys/block").join(name);
    let Ok(uuid) = std::fs::read_to_string(device.join("dm/uuid")) else {
        return Protection::Unknown;
    };
    let uuid = uuid.trim();
    if uuid.starts_with("CRYPT-TEMP-") {
        return Protection::Unknown;
    }
    if uuid.starts_with("CRYPT-") {
        return Protection::Encrypted;
    }
    if !uuid.starts_with("LVM-") {
        return Protection::Unknown;
    }
    // A logical volume is as protected as the weakest device under it.
    let Ok(slaves) = std::fs::read_dir(device.join("slaves")) else {
        return Protection::Unknown;
    };
    let mut result = Protection::Encrypted;
    let mut any = false;
    for slave in slaves.flatten().take(32) {
        any = true;
        match of_device(root, &slave.file_name().to_string_lossy(), depth + 1) {
            Protection::Encrypted => {}
            Protection::Plain => return Protection::Plain,
            _ => result = Protection::Unknown,
        }
    }
    if any { result } else { Protection::Unknown }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::leak::test_tree::Tree;

    const SWAPS: &str = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n\
        /dev/dm-1                               partition\t8388604\t\t0\t\t-2\n\
        /swapfile                               file\t\t2097148\t\t0\t\t-3\n\
        /dev/zram0                              partition\t4194300\t\t0\t\t100\n";

    #[test]
    fn the_swap_table_is_read_and_a_bad_line_is_skipped() {
        let found = parse_swaps(SWAPS);
        assert_eq!(found.len(), 3);
        assert_eq!(found[0].path, Path::new("/dev/dm-1"));
        assert_eq!(found[0].kind, AreaKind::Partition);
        assert_eq!(found[0].size_kib, 8_388_604);
        assert_eq!(found[1].kind, AreaKind::File);
        let broken =
            format!("{SWAPS}garbage\n/dev/x oops 1 0 0\n/dev/y partition notanumber 0 0\n");
        assert_eq!(parse_swaps(&broken).len(), 3);
        assert_eq!(parse_swaps("").len(), 0);
        // Exactly the most areas are read, and one more is left out.
        let line = "/dev/sdb1 partition 1 0 -2\n";
        assert_eq!(
            parse_swaps(&line.repeat(MAX_SWAP_AREAS)).len(),
            MAX_SWAP_AREAS
        );
        assert_eq!(
            parse_swaps(&line.repeat(MAX_SWAP_AREAS + 1)).len(),
            MAX_SWAP_AREAS
        );
    }

    #[test]
    fn a_swap_file_is_looked_at_under_the_root_and_not_on_this_machine() {
        let tree = Tree::new("swapfile");
        tree.text(
            "proc/swaps",
            "Filename Type Size Used Priority\n/swapfile file 5 0 -2\n",
        );
        // The file is not under the fake root, so its device is unknown, whatever this machine has.
        let found = findings(&tree.0);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].detail.contains("could not tell"),
            "{}",
            found[0].detail
        );
    }

    fn partition(path: &str) -> SwapArea {
        SwapArea {
            path: PathBuf::from(path),
            kind: AreaKind::Partition,
            size_kib: 1,
        }
    }

    #[test]
    fn only_a_crypt_device_mapper_uuid_counts_as_encrypted() {
        let tree = Tree::new("uuid");
        tree.dm("dm-1", Some("CRYPT-LUKS2-0123-swap"), &["sda2"]);
        tree.dm("dm-2", Some("CRYPT-PLAIN-cryptswap"), &["sda3"]);
        tree.dm("dm-3", Some("CRYPT-TEMP-x"), &[]);
        tree.dm("dm-4", Some("LVM-abc"), &["sda4"]);
        tree.dm("dm-5", None, &[]);
        tree.dm("dm-6", Some("crypt-lower"), &[]);
        let at = |name: &str| protection(&tree.0, &partition(&format!("/dev/{name}")), None);
        assert_eq!(at("dm-1"), Protection::Encrypted);
        assert_eq!(at("dm-2"), Protection::Encrypted);
        assert_eq!(
            at("dm-3"),
            Protection::Unknown,
            "a temporary device is not a settled one"
        );
        assert_eq!(
            at("dm-5"),
            Protection::Unknown,
            "no uuid: never called encrypted"
        );
        assert_eq!(at("dm-6"), Protection::Unknown);
        assert_eq!(
            at("dm-9"),
            Protection::Unknown,
            "a device the tree does not show"
        );
        // A logical volume is as encrypted as what it lies on.
        assert_eq!(at("dm-4"), Protection::Plain);
    }

    #[test]
    fn a_volume_over_a_crypt_device_is_encrypted_and_a_mixed_one_is_not() {
        let tree = Tree::new("stack");
        tree.dm("dm-0", Some("CRYPT-LUKS2-aa-root"), &["nvme0n1p3"]);
        tree.dm("dm-1", Some("LVM-vg-swap"), &["dm-0"]);
        tree.dm("dm-2", Some("LVM-vg-mixed"), &["dm-0", "sdb1"]);
        tree.dm("dm-3", Some("LVM-loop"), &["dm-3"]);
        let at = |name: &str| protection(&tree.0, &partition(&format!("/dev/{name}")), None);
        assert_eq!(at("dm-1"), Protection::Encrypted);
        assert_eq!(at("dm-2"), Protection::Plain);
        assert_eq!(
            at("dm-3"),
            Protection::Unknown,
            "a loop in the tree stops the walk"
        );
    }

    #[test]
    fn a_mapper_name_a_plain_partition_zram_and_a_swap_file_are_told_apart() {
        let tree = Tree::new("names");
        tree.dm("dm-1", Some("CRYPT-LUKS2-aa-swap"), &["sda2"]);
        fs::create_dir_all(tree.0.join("dev/mapper")).expect("mapper");
        std::os::unix::fs::symlink("../dm-1", tree.0.join("dev/mapper/cryptswap")).expect("link");
        let area = |path: &str| partition(path);
        assert_eq!(
            protection(&tree.0, &area("/dev/mapper/cryptswap"), None),
            Protection::Encrypted
        );
        assert_eq!(
            protection(&tree.0, &area("/dev/mapper/gone"), None),
            Protection::Unknown
        );
        assert_eq!(
            protection(&tree.0, &area("/dev/sda2"), None),
            Protection::Plain
        );
        assert_eq!(
            protection(&tree.0, &area("/dev/nvme0n1p2"), None),
            Protection::Plain
        );
        assert_eq!(
            protection(&tree.0, &area("/dev/zram0"), None),
            Protection::Memory
        );
        assert_eq!(
            protection(&tree.0, &area("/dev/loop3"), None),
            Protection::Unknown
        );
        let file = SwapArea {
            path: PathBuf::from("/swapfile"),
            kind: AreaKind::File,
            size_kib: 1,
        };
        // The file lies on the file system of device 254:1, which is dm-1.
        fs::create_dir_all(tree.0.join("sys/dev/block")).expect("devblock");
        std::os::unix::fs::symlink("../../block/dm-1", tree.0.join("sys/dev/block/254:1"))
            .expect("link");
        std::os::unix::fs::symlink("../../block/sda", tree.0.join("sys/dev/block/8:0"))
            .expect("link");
        assert_eq!(
            protection(&tree.0, &file, Some((254, 1))),
            Protection::Encrypted
        );
        assert_eq!(protection(&tree.0, &file, Some((8, 0))), Protection::Plain);
        assert_eq!(
            protection(&tree.0, &file, Some((1, 1))),
            Protection::Unknown
        );
        assert_eq!(protection(&tree.0, &file, None), Protection::Unknown);
    }
}
