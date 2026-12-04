//! Where a caller lives: in the daemon's namespaces or in others (M-3, OQ-3, T-10, T-63, T-66).

use crate::identity::FileId;

/// The mount, PID and user namespaces of a process, as the device and inode of the links in
/// `/proc/<pid>/ns/`. Two processes share a namespace exactly when these are equal; the text of
/// the link is not compared.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NamespaceIds {
    /// The mount namespace.
    pub mnt: FileId,
    /// The PID namespace.
    pub pid: FileId,
    /// The user namespace.
    pub user: FileId,
}

/// Whether a caller is in the daemon's own namespaces.
///
/// A caller in another mount, PID or user namespace shows an executable path from a file system
/// the caller may have built (`unshare -Urm` and a bind mount, a container image), so a path
/// or even a device and inode proves nothing about the program on the host. It never matches a
/// host program's rule, and secret classes are denied (OQ-3, decided 2026-12-04: no container
/// profiles in format 0).
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Placement {
    /// Every namespace is the daemon's.
    Host,
    /// A namespace differs, or one could not be read.
    Foreign,
}

impl Placement {
    /// The placement of a caller whose namespaces are `caller` (`None` when a link could not be
    /// read) and which has `pid_depth` PIDs (the `NSpid` line of `status`), against the daemon's
    /// `own`.
    #[must_use]
    pub fn of(own: &NamespaceIds, caller: Option<&NamespaceIds>, pid_depth: u32) -> Self {
        match caller {
            Some(caller) if caller == own && pid_depth == 1 => Placement::Host,
            _ => Placement::Foreign,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(mnt: u64, pid: u64, user: u64) -> NamespaceIds {
        let id = |ino| FileId { dev: 4, ino };
        NamespaceIds {
            mnt: id(mnt),
            pid: id(pid),
            user: id(user),
        }
    }

    #[test]
    fn only_equal_namespaces_and_one_pid_are_host() {
        let own = ids(1, 2, 3);
        assert_eq!(Placement::of(&own, Some(&ids(1, 2, 3)), 1), Placement::Host);
        for caller in [ids(9, 2, 3), ids(1, 9, 3), ids(1, 2, 9)] {
            assert_eq!(
                Placement::of(&own, Some(&caller), 1),
                Placement::Foreign,
                "{caller:?}"
            );
        }
    }

    #[test]
    fn an_unreadable_link_or_a_nested_pid_namespace_is_foreign() {
        let own = ids(1, 2, 3);
        assert_eq!(Placement::of(&own, None, 1), Placement::Foreign);
        assert_eq!(Placement::of(&own, Some(&own), 2), Placement::Foreign);
        assert_eq!(Placement::of(&own, Some(&own), 0), Placement::Foreign);
    }

    #[test]
    fn the_device_counts_too() {
        let own = ids(1, 2, 3);
        let mut other = own;
        other.mnt.dev = 5;
        assert_eq!(Placement::of(&own, Some(&other), 1), Placement::Foreign);
    }
}
