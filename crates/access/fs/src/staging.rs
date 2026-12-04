//! What a writer has changed in a file and not yet committed, held in protected memory.
//!
//! A file is the vault's version (the *base*) with changes laid over it. The changes are whole
//! blocks of plaintext in [`SecretBuf`]s (never a growing `Vec`, never a file on disk), made
//! when a write first touches a block from the base's bytes. Truncating down lowers how much
//! of the base shows, so cut-off bytes never come back when the file grows again. A commit
//! reads the whole content once through [`Staging::reader`].

use std::collections::BTreeMap;
use std::io;

use crypthix_crypto::secure_mem::SecretBuf;

use crate::errno::Errno;

/// The default size of a block.
pub const BLOCK: usize = 1 << 20;

/// Where the bytes under the changes come from: the vault's version of the file.
pub trait Base {
    /// Fills the start of `out` with the base's bytes at `offset` and returns how many it
    /// gave; fewer than asked only at the end of the base.
    ///
    /// # Errors
    ///
    /// The vault could not answer.
    fn read_at(&self, offset: u64, out: &mut [u8]) -> Result<usize, Errno>;
}

/// The changes of one file.
pub struct Staging {
    block: usize,
    len: u64,
    /// How much of the base shows: its length, lowered by a truncation.
    base_visible: u64,
    blocks: BTreeMap<u64, SecretBuf>,
}

impl Staging {
    /// A file with no base: empty, with changes laid over nothing.
    #[must_use]
    pub fn empty(block: usize) -> Self {
        Self::over(block, 0)
    }

    /// Changes over a base of `base_len` bytes; the file starts as the base is.
    #[must_use]
    pub fn over(block: usize, base_len: u64) -> Self {
        Self {
            block,
            len: base_len,
            base_visible: base_len,
            blocks: BTreeMap::new(),
        }
    }

    /// The file's length now.
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.len
    }

    /// Whether the file is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The bytes held, which is what counts against the budget.
    #[must_use]
    pub fn held_bytes(&self) -> u64 {
        (self.blocks.len() as u64) * (self.block as u64)
    }

    /// How many bytes of new blocks a write of `len` bytes at `offset` would need.
    #[must_use]
    pub fn needed(&self, offset: u64, len: usize) -> u64 {
        let Some(range) = self.block_range(offset, len) else {
            return 0;
        };
        let missing = range
            .filter(|index| !self.blocks.contains_key(index))
            .count();
        (missing as u64).saturating_mul(self.block as u64)
    }

    /// The numbers of the blocks `len` bytes at `offset` touch; `None` for no bytes.
    fn block_range(&self, offset: u64, len: usize) -> Option<std::ops::RangeInclusive<u64>> {
        let last = offset
            .checked_add(u64::try_from(len).ok()?)?
            .checked_sub(1)?;
        let block = self.block as u64;
        Some(offset / block..=last / block)
    }

    /// The block `index` as the base shows it, with zeros after the base's end.
    fn load(&self, base: &dyn Base, index: u64) -> Result<SecretBuf, Errno> {
        let mut buf = SecretBuf::try_zeroed(self.block).map_err(|_| Errno::ENOMEM)?;
        let start = index * self.block as u64;
        if start < self.base_visible {
            let want = usize::try_from((self.base_visible - start).min(self.block as u64))
                .unwrap_or(self.block);
            let got = base.read_at(start, &mut buf.as_mut_slice()[..want])?;
            // A base that answers short has lost bytes it promised: never zeros for them.
            if got != want {
                return Err(Errno::EIO);
            }
        }
        Ok(buf)
    }

    /// Copies the file's bytes at `position` into `out`, up to its length. A block that is not
    /// held shows the base's bytes while `base` is given and below `base_visible`, else zeros.
    fn copy_out(
        &self,
        base: Option<&dyn Base>,
        position: u64,
        out: &mut [u8],
    ) -> Result<usize, Errno> {
        if position >= self.len {
            return Ok(0);
        }
        let total =
            usize::try_from((self.len - position).min(out.len() as u64)).unwrap_or(out.len());
        let block = self.block as u64;
        let mut done = 0;
        while done < total {
            let at = position + done as u64;
            let (index, inside) = (at / block, usize::try_from(at % block).unwrap_or(0));
            let take = (self.block - inside).min(total - done);
            let part = &mut out[done..done + take];
            if let Some(held) = self.blocks.get(&index) {
                part.copy_from_slice(&held.as_slice()[inside..inside + take]);
            } else {
                part.fill(0);
                if let Some(base) = base.filter(|_| at < self.base_visible) {
                    let want = usize::try_from(self.base_visible - at)
                        .unwrap_or(take)
                        .min(take);
                    if base.read_at(at, &mut part[..want])? != want {
                        return Err(Errno::EIO);
                    }
                }
            }
            done += take;
        }
        Ok(total)
    }

    /// Reads from the file as it is now, up to its length; returns the bytes given.
    ///
    /// # Errors
    ///
    /// The base could not answer.
    pub fn read(&self, base: &dyn Base, offset: u64, out: &mut [u8]) -> Result<usize, Errno> {
        self.copy_out(Some(base), offset, out)
    }

    /// Writes `data` at `offset`, growing the file if it ends later. Nothing changes when it
    /// fails. `allowance` is how many bytes of new blocks may be made.
    ///
    /// # Errors
    ///
    /// [`Errno::ENOSPC`] when the blocks it needs pass `allowance`, or the base's error.
    pub fn write(
        &mut self,
        base: &dyn Base,
        offset: u64,
        data: &[u8],
        allowance: u64,
    ) -> Result<(), Errno> {
        let Some(range) = self.block_range(offset, data.len()) else {
            return Ok(());
        };
        let end = offset.checked_add(data.len() as u64).ok_or(Errno::EINVAL)?;
        if self.needed(offset, data.len()) > allowance {
            return Err(Errno::ENOSPC);
        }
        // Every new block is loaded before any is kept, so a failure leaves the staging as it was.
        let mut fresh = Vec::new();
        for index in range {
            if !self.blocks.contains_key(&index) {
                fresh.push((index, self.load(base, index)?));
            }
        }
        self.blocks.extend(fresh);
        let block = self.block as u64;
        let mut done = 0;
        while done < data.len() {
            let at = offset + done as u64;
            let (index, inside) = (at / block, usize::try_from(at % block).unwrap_or(0));
            let take = (self.block - inside).min(data.len() - done);
            let held = self.blocks.get_mut(&index).ok_or(Errno::EIO)?;
            held.as_mut_slice()[inside..inside + take].copy_from_slice(&data[done..done + take]);
            done += take;
        }
        self.len = self.len.max(end);
        Ok(())
    }

    /// Sets the length: cut-off bytes are gone, and the bytes a longer file gains are zeros.
    pub fn truncate(&mut self, len: u64) {
        if len < self.len {
            self.base_visible = self.base_visible.min(len);
            let block = self.block as u64;
            self.blocks.retain(|index, _| index * block < len);
            if let Some(held) = self.blocks.get_mut(&(len / block)) {
                let inside = usize::try_from(len % block).unwrap_or(0);
                held.as_mut_slice()[inside..].fill(0);
            }
        }
        self.len = len;
    }

    /// Loads every block of the base that shows, so that the file no longer needs the base.
    ///
    /// # Errors
    ///
    /// [`Errno::ENOSPC`] when the blocks pass `allowance`, or the base's error.
    pub fn materialize(&mut self, base: &dyn Base, allowance: u64) -> Result<(), Errno> {
        let count = self.base_visible.div_ceil(self.block as u64);
        let missing: Vec<u64> = (0..count)
            .filter(|i| !self.blocks.contains_key(i))
            .collect();
        if (missing.len() as u64).saturating_mul(self.block as u64) > allowance {
            return Err(Errno::ENOSPC);
        }
        let mut fresh = Vec::with_capacity(missing.len());
        for index in missing {
            fresh.push((index, self.load(base, index)?));
        }
        self.blocks.extend(fresh);
        self.base_visible = 0;
        Ok(())
    }

    /// The whole content as a stream, for a commit. Call [`materialize`](Self::materialize)
    /// first: bytes of the base that were never loaded read as zeros here.
    #[must_use]
    pub fn reader(&self) -> StagedReader<'_> {
        StagedReader {
            staging: self,
            position: 0,
        }
    }
}

/// The content of a [`Staging`] as a stream.
pub struct StagedReader<'a> {
    staging: &'a Staging,
    position: u64,
}

impl io::Read for StagedReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = self
            .staging
            .copy_out(None, self.position, out)
            .map_err(|_| io::Error::other("staged content"))?;
        self.position += n as u64;
        Ok(n)
    }
}

#[cfg(test)]
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "test patterns are made of truncated counters"
)]
mod tests {
    use std::io::Read;

    use super::*;

    const B: usize = 4096;
    const PLENTY: u64 = 1 << 40;

    struct Mem(Vec<u8>);

    impl Base for Mem {
        fn read_at(&self, offset: u64, out: &mut [u8]) -> Result<usize, Errno> {
            let start = usize::try_from(offset)
                .unwrap_or(usize::MAX)
                .min(self.0.len());
            let n = out.len().min(self.0.len() - start);
            out[..n].copy_from_slice(&self.0[start..start + n]);
            Ok(n)
        }
    }

    fn pattern(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    fn whole(staging: &Staging, base: &Mem) -> Vec<u8> {
        let mut out = vec![0u8; usize::try_from(staging.len()).unwrap()];
        let n = staging.read(base, 0, &mut out).expect("reads");
        assert_eq!(n, out.len());
        out
    }

    #[test]
    fn a_new_file_takes_writes_and_reads_them_back() {
        let base = Mem(Vec::new());
        let mut s = Staging::empty(B);
        assert!(s.is_empty());
        s.write(&base, 0, b"abcde", PLENTY).expect("writes");
        s.write(&base, 3, b"XY world", PLENTY).expect("writes");
        assert_eq!(whole(&s, &base), b"abcXY world");
        assert_eq!(s.len(), 11);
        let mut out = [0u8; 4];
        assert_eq!(s.read(&base, 9, &mut out), Ok(2), "only up to the length");
        assert_eq!(s.read(&base, 11, &mut out), Ok(0));
        assert_eq!(s.read(&base, 99, &mut out), Ok(0));
    }

    #[test]
    fn a_write_over_a_base_changes_only_what_it_covers() {
        let content = pattern(3 * B + 100, 1);
        let base = Mem(content.clone());
        let mut s = Staging::over(B, content.len() as u64);
        assert_eq!(
            s.held_bytes(),
            0,
            "nothing is loaded until a write needs it"
        );
        s.write(&base, (B + 10) as u64, b"XYZ", PLENTY)
            .expect("writes");
        let mut want = content.clone();
        want[B + 10..B + 13].copy_from_slice(b"XYZ");
        assert_eq!(whole(&s, &base), want);
        assert_eq!(s.held_bytes(), B as u64, "one block was loaded");
        // A write across a block edge touches both blocks.
        s.write(&base, (2 * B - 1) as u64, b"ab", PLENTY)
            .expect("writes");
        want[2 * B - 1..=2 * B].copy_from_slice(b"ab");
        assert_eq!(whole(&s, &base), want);
        assert_eq!(s.held_bytes(), 2 * B as u64, "blocks 1 and 2");
    }

    #[test]
    fn a_gap_is_zeros_and_the_base_does_not_show_through_it() {
        let base = Mem(pattern(100, 5));
        let mut s = Staging::over(B, 100);
        s.write(&base, (2 * B) as u64, b"end", PLENTY)
            .expect("writes");
        let all = whole(&s, &base);
        assert_eq!(all.len(), 2 * B + 3);
        assert_eq!(&all[..100], &pattern(100, 5)[..]);
        assert!(all[100..2 * B].iter().all(|b| *b == 0));
        assert_eq!(&all[2 * B..], b"end");
    }

    #[test]
    fn cut_off_bytes_do_not_come_back_when_the_file_grows() {
        let content = pattern(2 * B + 50, 9);
        let base = Mem(content.clone());
        let mut s = Staging::over(B, content.len() as u64);
        s.truncate(10);
        assert_eq!(s.len(), 10);
        s.truncate((B + 20) as u64);
        let all = whole(&s, &base);
        assert_eq!(&all[..10], &content[..10]);
        assert!(
            all[10..].iter().all(|b| *b == 0),
            "zeros, not the old bytes"
        );
        // Also when the growth is a write far past the cut.
        let mut t = Staging::over(B, content.len() as u64);
        t.truncate(B as u64 + 5);
        t.write(&base, (3 * B) as u64, b"z", PLENTY)
            .expect("writes");
        let all = whole(&t, &base);
        assert_eq!(&all[..B + 5], &content[..B + 5]);
        assert!(all[B + 5..3 * B].iter().all(|b| *b == 0));
    }

    #[test]
    fn truncating_to_zero_and_writing_again_is_a_fresh_file() {
        let base = Mem(pattern(2 * B, 3));
        let mut s = Staging::over(B, 2 * B as u64);
        s.truncate(0);
        assert_eq!(s.held_bytes(), 0);
        s.write(&base, 0, b"new", PLENTY).expect("writes");
        assert_eq!(whole(&s, &base), b"new");
    }

    #[test]
    fn the_allowance_is_exact_and_a_refusal_changes_nothing() {
        let base = Mem(pattern(3 * B, 2));
        let mut s = Staging::over(B, 3 * B as u64);
        assert_eq!(s.needed((B - 1) as u64, 2), 2 * B as u64);
        assert_eq!(s.needed(0, 0), 0);
        let before = whole(&s, &base);
        assert_eq!(
            s.write(&base, (B - 1) as u64, b"ab", 2 * B as u64 - 1),
            Err(Errno::ENOSPC)
        );
        assert_eq!(whole(&s, &base), before);
        assert_eq!(s.held_bytes(), 0);
        assert_eq!(s.write(&base, (B - 1) as u64, b"ab", 2 * B as u64), Ok(()));
        // Blocks already held cost nothing more.
        assert_eq!(s.needed((B - 1) as u64, 2), 0);
    }

    #[test]
    fn a_stream_of_the_content_after_materialising() {
        let content = pattern(5 * B + 7, 4);
        let base = Mem(content.clone());
        let mut s = Staging::over(B, content.len() as u64);
        s.write(&base, 100, b"patch", PLENTY).expect("writes");
        s.materialize(&base, PLENTY).expect("loads");
        let mut want = content.clone();
        want[100..105].copy_from_slice(b"patch");
        let mut got = Vec::new();
        s.reader().read_to_end(&mut got).expect("reads");
        assert_eq!(got, want);
        // A tiny read buffer gives the same bytes.
        let mut reader = s.reader();
        let mut got = Vec::new();
        let mut one = [0u8; 3];
        loop {
            let n = reader.read(&mut one).expect("reads");
            if n == 0 {
                break;
            }
            got.extend_from_slice(&one[..n]);
        }
        assert_eq!(got, want);
        // Materialising is bounded by the allowance too.
        let mut t = Staging::over(B, content.len() as u64);
        assert_eq!(t.materialize(&base, 5 * B as u64), Err(Errno::ENOSPC));
    }

    #[test]
    fn random_operations_agree_with_a_plain_vector() {
        // A small deterministic generator: the model is a Vec the same operations are run on.
        let mut state = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for round in 0..60 {
            let start = usize::try_from(next() % (3 * B as u64)).unwrap();
            let content = pattern(start, round as u8);
            let base = Mem(content.clone());
            let mut model = content;
            let mut s = Staging::over(B, model.len() as u64);
            for _ in 0..12 {
                match next() % 3 {
                    0 | 1 => {
                        let offset = usize::try_from(next() % (4 * B as u64)).unwrap();
                        let len = usize::try_from(next() % 700).unwrap();
                        let data = pattern(len, (next() % 256) as u8);
                        s.write(&base, offset as u64, &data, PLENTY)
                            .expect("writes");
                        if model.len() < offset + len {
                            model.resize(offset + len, 0);
                        }
                        model[offset..offset + len].copy_from_slice(&data);
                    }
                    _ => {
                        let len = usize::try_from(next() % (4 * B as u64)).unwrap();
                        s.truncate(len as u64);
                        model.resize(len, 0);
                    }
                }
                assert_eq!(whole(&s, &base), model, "round {round}");
            }
            s.materialize(&base, PLENTY).expect("loads");
            let mut got = Vec::new();
            s.reader().read_to_end(&mut got).expect("reads");
            assert_eq!(got, model, "round {round}, streamed");
        }
    }
}
