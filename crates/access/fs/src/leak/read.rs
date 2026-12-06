//! Reading a user's text file without hanging or filling memory (A9, T-189).

use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use rustix::fs::OFlags;

/// The most bytes read of one file.
pub const MAX_TEXT: u64 = 1 << 20;

/// The first [`MAX_TEXT`] bytes of the regular file at `path`, as text. A file that is not
/// regular (a FIFO, a device, a folder) or cannot be opened is `None`: it is opened without
/// blocking and looked at through the descriptor, so a FIFO at `~/.vimrc` never hangs the
/// command. A link is followed, since dotfiles are often links into a repository.
#[must_use]
pub fn read_text(path: &Path) -> Option<String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(i32::try_from(OFlags::NONBLOCK.bits()).ok()?)
        .open(path)
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_TEXT).read_to_end(&mut bytes).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::leak::test_tree::Tree;

    #[test]
    fn a_text_file_is_read_to_its_bound_and_a_file_that_is_not_regular_is_not_read() {
        let tree = Tree::new("read");
        tree.text("a.txt", "set noswapfile\n");
        assert_eq!(
            read_text(&tree.0.join("a.txt")).as_deref(),
            Some("set noswapfile\n")
        );
        let limit = usize::try_from(MAX_TEXT).expect("fits");
        tree.file("exact", limit);
        tree.file("over", limit + 1);
        assert_eq!(
            read_text(&tree.0.join("exact")).map(|t| t.len()),
            Some(limit)
        );
        assert_eq!(
            read_text(&tree.0.join("over")).map(|t| t.len()),
            Some(limit)
        );
        assert_eq!(read_text(&tree.0.join("missing")), None);
        assert_eq!(read_text(&tree.0), None, "a folder");
        let fifo = tree.0.join("fifo");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .expect("fifo");
        assert_eq!(
            read_text(&fifo),
            None,
            "a FIFO is skipped and never waited for"
        );
        std::os::unix::fs::symlink(tree.0.join("a.txt"), tree.0.join("link")).expect("link");
        assert!(read_text(&tree.0.join("link")).is_some());
        fs::remove_file(&fifo).expect("remove");
    }
}
