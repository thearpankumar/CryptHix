//! Reading the `[[agent]]` tables `crypthix agent add` proposes (U1, A14).
//!
//! The file is the user's own and is the one thing the editor's extension writes; so it is read
//! as an untrusted file: opened without following a link and without waiting for a FIFO,
//! examined through the open descriptor, and bounded to what one API message holds. The daemon
//! checks the text again; this is what the user is shown before presence is asked.

use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crypthix_api::request::MAX_PATH;

use crate::error::CliError;

/// The most lines a proposal may have: what a person reads on one screen. A file of blank lines
/// would scroll the real change out of sight before the passphrase is asked for.
pub const MAX_LINES: usize = 60;

/// Whether `c` can hide or reorder what a person reads: a control character other than a line
/// feed or a tab, or one of the Unicode format characters that make no mark (zero-width and
/// joiners, the Arabic letter mark, the bidirectional overrides and isolates, the byte order
/// mark, the soft hyphen) or a line or paragraph separator.
fn hides(c: char) -> bool {
    (c.is_control() && c != '\n' && c != '\t')
        || matches!(
            c,
            '\u{ad}'
                | '\u{61c}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{feff}'
        )
}

/// Reads the proposal at `path`.
///
/// # Errors
///
/// [`CliError::Usage`] for a file that is not a regular file of the user's own, is empty, is over
/// [`MAX_PATH`] bytes (one message), is not UTF-8 or holds a control character other than a line
/// feed or a tab (a terminal would act on it when it is shown).
pub fn read_proposal(path: &Path) -> Result<String, CliError> {
    let refuse = |why: &str| CliError::Usage(format!("the proposal is refused: {why}"));
    // No link at the last name and no wait for a writer of a FIFO (T-119).
    let mut file = crate::secrets_import::open_plain(path, rustix::fs::OFlags::RDONLY)
        .map_err(|e| CliError::failed("the proposal", &std::io::Error::from(e).kind()))?;
    let meta = file
        .metadata()
        .map_err(|e| CliError::failed("the proposal", &e.kind()))?;
    if !meta.is_file() {
        return Err(refuse("not a regular file"));
    }
    if meta.uid() != rustix::process::geteuid().as_raw() {
        return Err(refuse("not a file of yours"));
    }
    // One byte more than a message holds tells a file that is too large from one that fits.
    let mut bytes = Vec::new();
    (&mut file)
        .take(MAX_PATH as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| CliError::failed("the proposal", &e.kind()))?;
    if bytes.len() > MAX_PATH {
        return Err(refuse("more than one message holds"));
    }
    let text = String::from_utf8(bytes).map_err(|_| refuse("not text"))?;
    if text.trim().is_empty() {
        return Err(refuse("empty"));
    }
    if text.chars().any(hides) {
        return Err(refuse("a control or invisible character"));
    }
    if text.lines().count() > MAX_LINES {
        return Err(refuse("more lines than one screen shows"));
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    const GOOD: &str = "[[agent]]\nname = \"mine\"\nmatch_ancestor = [\"mine\"]\n";

    fn dir(name: &str) -> std::path::PathBuf {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("the workspace root");
        let dir = root.join(format!(
            "target/tmp-tests/agent-add-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        dir
    }

    #[test]
    fn a_plain_file_of_the_users_is_read_whole() {
        let dir = dir("ok");
        let file = dir.join("p.toml");
        std::fs::write(&file, GOOD).expect("write");
        assert_eq!(read_proposal(&file).expect("read"), GOOD);
        std::fs::write(&file, "a\tb\n").expect("write");
        assert!(read_proposal(&file).is_ok(), "tabs and line feeds are text");
    }

    #[test]
    fn characters_that_hide_or_reorder_text_and_too_many_lines_are_refused() {
        // T-11: what is shown before presence must be what is sent.
        let dir = dir("hidden");
        let file = dir.join("p.toml");
        for c in [
            '\u{202e}', '\u{202a}', '\u{2066}', '\u{2069}', '\u{200b}', '\u{200d}', '\u{200f}',
            '\u{2060}', '\u{feff}', '\u{61c}', '\u{ad}', '\u{2028}', '\u{2029}', '\u{85}',
        ] {
            std::fs::write(&file, format!("{GOOD}# a{c}b\n")).expect("write");
            assert!(read_proposal(&file).is_err(), "{c:?}");
        }
        // Letters of other scripts, and a joiner-free emoji, are text.
        std::fs::write(&file, format!("{GOOD}# é ü 日本 \u{1f512}\n")).expect("write");
        assert!(read_proposal(&file).is_ok());
        let lines = |n: usize| format!("{}{}", GOOD, "#\n".repeat(n - GOOD.lines().count()));
        std::fs::write(&file, lines(MAX_LINES)).expect("write");
        assert!(read_proposal(&file).is_ok(), "exactly the most lines");
        std::fs::write(&file, lines(MAX_LINES + 1)).expect("write");
        assert!(read_proposal(&file).is_err(), "one line more");
    }

    #[test]
    fn the_size_limit_is_exact() {
        let dir = dir("size");
        let file = dir.join("p.toml");
        std::fs::write(&file, format!("#{}", "a".repeat(MAX_PATH - 1))).expect("write");
        assert!(read_proposal(&file).is_ok(), "exactly one message");
        std::fs::write(&file, format!("#{}", "a".repeat(MAX_PATH))).expect("write");
        assert!(read_proposal(&file).is_err(), "one byte more");
    }

    #[test]
    fn a_link_a_fifo_a_folder_a_missing_empty_binary_or_control_file_is_refused() {
        let dir = dir("bad");
        let real = dir.join("real.toml");
        std::fs::write(&real, GOOD).expect("write");
        let link = dir.join("link.toml");
        symlink(&real, &link).expect("link");
        assert!(read_proposal(&link).is_err(), "a link");
        let fifo = dir.join("fifo");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .expect("fifo");
        assert!(
            read_proposal(&fifo).is_err(),
            "a FIFO, without waiting for a writer"
        );
        assert!(read_proposal(&dir).is_err(), "a folder");
        assert!(read_proposal(&dir.join("missing")).is_err());
        for (name, bytes) in [
            ("empty", &b""[..]),
            ("binary", &[0xff, 0xfe][..]),
            ("escape", b"[[agent]]\x1b[2J\n"),
            ("carriage", b"[[agent]]\r\n"),
            ("nul", b"[[agent]]\0\n"),
        ] {
            let file = dir.join(name);
            std::fs::write(&file, bytes).expect("write");
            assert!(read_proposal(&file).is_err(), "{name}");
        }
    }
}
