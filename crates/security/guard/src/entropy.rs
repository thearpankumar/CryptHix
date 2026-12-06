//! What a written block looks like: its entropy and whether a file's first bytes changed from a
//! known format to high-entropy data (A7, T-48).
//!
//! The analysis is local, in blocks of 4 KiB, so a program that encrypts only some blocks of a
//! file (intermittent encryption) still shows its high-entropy blocks. Entropy alone cannot tell
//! encryption from compression: compressed writers get an exception (A16), and base64 output
//! (about 6 bits a byte) stays under the line, which the threat model states (R-98).

/// The size of the blocks a write is cut into.
pub const BLOCK: usize = 4096;
/// The smallest block that is judged; a shorter tail is too small for an entropy estimate.
pub const MIN_BLOCK: usize = 512;
/// The entropy, in thousandths of a bit a byte after the small-sample correction, from which a
/// block counts as high-entropy: random and compressed data are at 8,000, text at 4,000 to 5,500.
pub const HIGH_ENTROPY_MILLI: u32 = 7_400;
/// How many bytes of a file's head are compared for a format change.
pub const HEAD: usize = 16;

/// The blocks of a write and how many of them are high-entropy.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct BlockStats {
    /// The blocks judged.
    pub blocks: u32,
    /// Those at or above [`HIGH_ENTROPY_MILLI`].
    pub high: u32,
}

/// The Shannon entropy of `block` in thousandths of a bit a byte, with the Miller-Madow
/// correction for the bias of a small sample.
#[must_use]
pub fn entropy_milli(block: &[u8]) -> u32 {
    if block.is_empty() {
        return 0;
    }
    let mut counts = [0_u32; 256];
    for byte in block {
        counts[usize::from(*byte)] += 1;
    }
    let n = f64::from(u32::try_from(block.len()).unwrap_or(u32::MAX));
    let mut seen = 0_u32;
    let mut bits = 0.0_f64;
    for count in counts.iter().filter(|c| **c > 0) {
        seen += 1;
        let p = f64::from(*count) / n;
        bits -= p * p.log2();
    }
    // Miller-Madow: the plug-in estimate is low by (k - 1) / (2 n ln 2) bits for k symbols seen.
    bits += f64::from(seen - 1) / (2.0 * n * std::f64::consts::LN_2);
    // The estimate is clamped to 0 to 8 bits, so the cast neither loses a sign nor wraps.
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "clamped to 0..=8000"
    )]
    let milli = (bits.clamp(0.0, 8.0) * 1000.0).round() as u32;
    milli
}

/// Cuts `data` into blocks of [`BLOCK`] bytes and counts the high-entropy ones. A tail under
/// [`MIN_BLOCK`] bytes is not judged, unless it is all there is.
#[must_use]
pub fn summarise(data: &[u8]) -> BlockStats {
    let mut stats = BlockStats::default();
    for block in data.chunks(BLOCK) {
        if block.len() < MIN_BLOCK && data.len() > block.len() {
            continue;
        }
        stats.blocks = stats.blocks.saturating_add(1);
        if entropy_milli(block) >= HIGH_ENTROPY_MILLI {
            stats.high = stats.high.saturating_add(1);
        }
    }
    stats
}

/// The code [`format_code`] gives to text.
pub const FORMAT_TEXT: u8 = 255;

/// What a file's first bytes are, as one small code so that the bytes themselves need not be
/// kept: 0 for nothing the guard knows, 1 to 16 for a signature of a common file type, and
/// [`FORMAT_TEXT`] for text.
#[must_use]
pub fn format_code(head: &[u8]) -> u8 {
    if head.is_empty() {
        return 0;
    }
    let head = &head[..head.len().min(HEAD)];
    if let Some(at) = SIGNATURES.iter().position(|sig| head.starts_with(sig)) {
        return u8::try_from(at + 1).unwrap_or(0);
    }
    if is_text(head) { FORMAT_TEXT } else { 0 }
}

/// Whether `head` starts like a format the guard knows: a signature of a common file type, or
/// text.
#[must_use]
pub fn known_format(head: &[u8]) -> bool {
    format_code(head) != 0
}

/// Signatures of common file types (their first bytes).
const SIGNATURES: [&[u8]; 16] = [
    b"\x89PNG",
    b"\xff\xd8\xff",
    b"%PDF",
    b"PK\x03\x04",
    b"\x1f\x8b",
    b"\x7fELF",
    b"SQLite format 3\0",
    b"GIF8",
    b"RIFF",
    b"OggS",
    b"ID3",
    b"BZh",
    b"\xfd7zXZ\0",
    b"7z\xbc\xaf",
    b"(\xb5/\xfd",
    b"\xd0\xcf\x11\xe0",
];

/// Whether every byte is printable ASCII or common white space, which a UTF-8 text starts as.
fn is_text(head: &[u8]) -> bool {
    head.iter()
        .all(|b| matches!(*b, b'\t' | b'\n' | b'\r' | 0x20..=0x7e))
}

/// Whether an overwrite changed a file's first bytes from a known format to something else that
/// is high-entropy: `old_format` is the [`format_code`] of the first bytes before, `new_head`
/// the first bytes after and `new_first` the first block written.
#[must_use]
pub fn magic_changed(old_format: u8, new_head: &[u8], new_first: &[u8]) -> bool {
    if old_format == 0 || entropy_milli(new_first) < HIGH_ENTROPY_MILLI {
        return false;
    }
    // Still a known format that starts alike: a rewrite, not an encryption.
    let kept = usize::from(old_format)
        .checked_sub(1)
        .and_then(|at| SIGNATURES.get(at))
        .is_some_and(|sig| new_head.starts_with(sig));
    let text_to_text = old_format == FORMAT_TEXT && known_format(new_head);
    !(kept || text_to_text)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A deterministic stream that looks random (xorshift64*), so the tests need no RNG.
    fn noise(len: usize, mut x: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            out.extend_from_slice(&x.wrapping_mul(0x2545_f491_4f6c_dd1d).to_le_bytes());
        }
        out.truncate(len);
        out
    }

    fn text(len: usize) -> Vec<u8> {
        b"fn main() { println!(\"hello, world\"); } // some source text\n"
            .iter()
            .copied()
            .cycle()
            .take(len)
            .collect()
    }

    #[test]
    fn noise_is_high_and_text_and_zeros_are_low_at_every_size() {
        for len in [MIN_BLOCK, 1000, BLOCK] {
            assert!(
                entropy_milli(&noise(len, 7)) >= HIGH_ENTROPY_MILLI,
                "noise {len}"
            );
            assert!(entropy_milli(&text(len)) < HIGH_ENTROPY_MILLI, "text {len}");
            assert!(entropy_milli(&vec![0; len]) < 100, "zeros {len}");
        }
        assert_eq!(entropy_milli(&[]), 0);
    }

    #[test]
    fn base64_like_output_stays_under_the_line() {
        // Six bits a byte: the known blind spot (T-48), pinned so a change to it is deliberate.
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let data: Vec<u8> = noise(BLOCK, 3)
            .iter()
            .map(|b| alphabet[usize::from(*b) % 64])
            .collect();
        assert!(entropy_milli(&data) < HIGH_ENTROPY_MILLI);
    }

    #[test]
    fn blocks_are_counted_and_an_intermittent_encryptor_still_shows() {
        assert_eq!(summarise(&[]), BlockStats::default());
        assert_eq!(
            summarise(&noise(BLOCK, 1)),
            BlockStats { blocks: 1, high: 1 }
        );
        let mut file = text(8 * BLOCK);
        for n in (0..8).step_by(4) {
            file[n * BLOCK..(n + 1) * BLOCK].copy_from_slice(&noise(BLOCK, n as u64 + 9));
        }
        assert_eq!(summarise(&file), BlockStats { blocks: 8, high: 2 });
    }

    #[test]
    fn a_short_tail_is_judged_only_when_it_is_all_there_is() {
        let mut data = noise(BLOCK, 2);
        data.extend_from_slice(&noise(MIN_BLOCK - 1, 5));
        assert_eq!(
            summarise(&data),
            BlockStats { blocks: 1, high: 1 },
            "tail under the minimum"
        );
        assert_eq!(
            summarise(&noise(MIN_BLOCK - 1, 5)).blocks,
            1,
            "all there is"
        );
        let mut exact = noise(BLOCK, 2);
        exact.extend_from_slice(&noise(MIN_BLOCK, 5));
        assert_eq!(summarise(&exact).blocks, 2, "a tail at the minimum counts");
    }

    #[test]
    fn known_formats_are_signatures_or_text() {
        for head in [
            &b"\x89PNG\r\n\x1a\n...."[..],
            b"\xff\xd8\xff\xe0\x00\x10JFIF",
            b"%PDF-1.7\n",
            b"PK\x03\x04\x14\x00",
            b"\x1f\x8b\x08\x00",
            b"\x7fELF\x02\x01",
            b"SQLite format 3\0",
            b"#!/bin/sh\n",
            b"plain text here",
        ] {
            assert!(known_format(head), "{head:?}");
        }
        assert!(!known_format(&noise(HEAD, 4)));
        assert!(!known_format(&[]));
    }

    #[test]
    fn a_format_code_names_a_signature_text_or_nothing_and_each_signature_has_its_own() {
        assert_eq!(format_code(b""), 0);
        assert_eq!(format_code(&noise(HEAD, 4)), 0);
        assert_eq!(format_code(b"plain text here"), FORMAT_TEXT);
        let mut seen: Vec<u8> = SIGNATURES
            .iter()
            .map(|sig| {
                let mut head = sig.to_vec();
                head.extend_from_slice(&[0x80; HEAD]);
                format_code(&head)
            })
            .collect();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), SIGNATURES.len(), "{seen:?}");
        assert!(seen.iter().all(|c| (1..=16).contains(c)));
    }

    #[test]
    fn a_format_that_became_noise_is_a_change_and_nothing_else_is() {
        let old = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3";
        let block = noise(BLOCK, 11);
        let code = format_code(old);
        assert!(magic_changed(code, &block[..HEAD], &block), "pdf to noise");
        assert!(
            magic_changed(format_code(&text(HEAD)), &block[..HEAD], &block),
            "text to noise"
        );
        // The same format again, even with high-entropy content after it.
        let mut same = b"%PDF-1.7\n".to_vec();
        same.extend_from_slice(&noise(BLOCK, 12));
        assert!(!magic_changed(code, &same[..HEAD], &same));
        // A new file (no old head) or an old head that was not a format.
        assert!(!magic_changed(format_code(&[]), &block[..HEAD], &block));
        assert!(!magic_changed(
            format_code(&noise(HEAD, 13)),
            &block[..HEAD],
            &block
        ));
        // A known format replaced by low-entropy data is not an encryption.
        assert!(!magic_changed(code, &text(HEAD), &text(BLOCK)));
    }
}
