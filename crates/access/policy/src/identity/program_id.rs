//! What names a program: the executable's file and its content (M-3).

use std::fmt;

use crypthix_crypto::hash::Hash32;

/// The device and inode of a file: which file, whatever path reaches it.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct FileId {
    /// The device (`st_dev`).
    pub dev: u64,
    /// The inode (`st_ino`).
    pub ino: u64,
}

impl FileId {
    /// A file by device and inode.
    #[must_use]
    pub const fn new(dev: u64, ino: u64) -> Self {
        Self { dev, ino }
    }
}

/// The BLAKE3 hash of an executable's bytes under the `File` label.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExeHash([u8; 32]);

impl ExeHash {
    /// Wraps a hash.
    #[must_use]
    pub fn from_hash(hash: &Hash32) -> Self {
        Self(*hash.as_bytes())
    }

    /// Wraps the raw bytes of a hash.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Reads the 64 lower-case hex characters of a pinned hash.
    #[must_use]
    pub fn from_hex(text: &str) -> Option<Self> {
        let digits = text.as_bytes();
        if digits.len() != 64 {
            return None;
        }
        let mut bytes = [0u8; 32];
        for (index, slot) in bytes.iter_mut().enumerate() {
            let high = nibble(*digits.get(index * 2)?)?;
            let low = nibble(*digits.get(index * 2 + 1)?)?;
            *slot = (high << 4) | low;
        }
        Some(Self(bytes))
    }

    /// The raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

fn nibble(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

impl fmt::Debug for ExeHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in &self.0[..4] {
            write!(f, "{byte:02x}")?;
        }
        f.write_str("..")
    }
}

/// A program as policy sees it: the executable's file and the hash of what it holds. A name,
/// `argv[0]` or a path alone is never an identity (M-3, T-04).
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct ProgramId {
    /// The executable's file.
    pub file: FileId,
    /// The hash of the executable's content.
    pub hash: ExeHash,
}

impl ProgramId {
    /// A program by its file and content hash.
    #[must_use]
    pub const fn new(file: FileId, hash: ExeHash) -> Self {
        Self { file, hash }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trips_lower_case_only() {
        let text = "00ff".repeat(16);
        let hash = ExeHash::from_hex(&text).expect("64 hex digits");
        assert_eq!(hash.as_bytes()[..2], [0x00, 0xff]);
        for bad in [
            "00FF".repeat(16),
            "00ff".repeat(15),
            "00ff".repeat(17),
            "zz".repeat(32),
            String::new(),
        ] {
            assert_eq!(ExeHash::from_hex(&bad), None, "{bad}");
        }
    }

    #[test]
    fn the_debug_form_shows_a_prefix_only() {
        let hash = ExeHash::from_hex(&"ab".repeat(32)).expect("hex");
        assert_eq!(format!("{hash:?}"), "abababab..");
    }
}
