//! Reading a shard (FS-62 to FS-64).

use crypthix_crypto::cx_aead;
use crypthix_crypto::hash::{self, Hash32};
use crypthix_crypto::label::HashLabel;
use crypthix_types::format_error::FormatError;
use crypthix_types::preamble::Preamble;
use crypthix_types::registry::FileType;

use crate::error::ReadError;
use crate::pack::{MAX_SIZE_CLASS, MIN_SIZE_CLASS, PackKeys, VerifiedPack};
use crate::shard::build_shard::shard_header_aad;
use crate::shard::shard_header::ShardHeader;
use crate::shard::{SEALED_HEADER_LEN, ShardExpect};
use crate::spawn;

/// The size of a stripe from which the shard hash and the pack hash are worked out on two threads.
const CONCURRENT_HASH_FROM: usize = 1 << 20;

/// Checks `file` against `expect` and returns the pack it holds, as a [`VerifiedPack`]: the only
/// way to open a pack header or read a blob (FS-64, T-47).
///
/// The checks run in this order and the first failure is the error (FS-93): the file's hash
/// against its ID, before anything is decoded (`ShardHash`, FS-63); the preamble (its own
/// errors, `NameMismatch` for another file type); the sealed header (`Decrypt`, `Truncated`,
/// `ZeroValue`); the header's fields against FS-62 and the pack record (`Layout`); then
/// `pack_hash` over the pack (`ShardHash`, FS-64). Only k = 1 and m = 0 are read in Phase 1.
///
/// # Errors
///
/// [`ReadError::Format`] as above, or [`ReadError::Memory`] if protected memory cannot be
/// allocated for the header.
///
/// # Panics
///
/// On Linux, in a child forked without `exec` after `keys` was made.
pub fn open_shard<'file>(
    keys: &PackKeys,
    expect: &ShardExpect,
    file: &'file [u8],
) -> Result<VerifiedPack<'file>, ReadError> {
    let layout = FormatError::Layout;
    // The two hashes of a large shard run on two threads (a pack of 4 MiB takes about 3 ms to
    // hash twice): the pack's hash is worked out ahead from where the stripe lies in a file that
    // has the shape of a shard, and used below only for exactly that stripe. No check is
    // reordered: the shard ID is still compared first, the header and the layout next.
    let ahead = Preamble::parse(file)
        .ok()
        .and_then(|(_, body)| body.get(SEALED_HEADER_LEN..))
        .filter(|stripe| stripe.len() >= CONCURRENT_HASH_FROM);
    // Hash32 compares in constant time (FS-15); a shard ID is never all zero.
    let (id, ahead) = match ahead {
        Some(stripe) => std::thread::scope(|scope| {
            // A thread the system refuses (a process limit) is no error: the pack is then
            // hashed below, on this thread, with the same result.
            let pack = spawn::scoped(scope, || hash::hash(HashLabel::Pack, stripe)).ok();
            let id = hash::hash(HashLabel::ShardId, file);
            let hashed = pack.and_then(|pack| pack.join().ok());
            (id, hashed.map(|hashed| (stripe, hashed)))
        }),
        None => (hash::hash(HashLabel::ShardId, file), None),
    };
    let expected =
        Hash32::try_from_bytes(*expect.shard_id.as_bytes()).map_err(|_| FormatError::ShardHash)?;
    if id != expected {
        return Err(FormatError::ShardHash.into());
    }
    let (preamble, body) = Preamble::parse(file)?;
    if preamble.file_type() != FileType::Shard {
        return Err(FormatError::NameMismatch.into());
    }
    let (sealed, stripe) = body
        .split_at_checked(SEALED_HEADER_LEN)
        .ok_or(FormatError::Truncated)?;
    let aad = shard_header_aad(keys, &preamble, expect.shard_index);
    let plaintext = cx_aead::open(keys.shard_header_key(), &aad, sealed)?;
    let header = ShardHeader::parse(plaintext.as_slice())?;

    let (k, m) = (u16::from(header.k), u16::from(header.m));
    let pack_len = u64::from(header.pack_len);
    let size_class_ok = (MIN_SIZE_CLASS..=MAX_SIZE_CLASS).contains(&header.size_class);
    let stripe_len = pack_len
        .div_ceil(u64::from(header.k.max(1)))
        .next_multiple_of(64);
    let valid = k >= 1
        && k + m <= 255
        && u16::from(header.shard_index) < k + m
        && size_class_ok
        && pack_len == 1u64 << header.size_class
        && u64::from(header.stripe_len) == stripe_len
        && stripe.len() as u64 == stripe_len
        && header.pack_id == *keys.pack_id()
        && header.shard_index == expect.shard_index
        && (header.k, header.m, header.size_class) == (expect.k, expect.m, expect.size_class);
    // Erasure coding is P4: a P1 reader has no decoder for k > 1 or m > 0.
    if !valid || header.k != 1 || header.m != 0 {
        return Err(layout.into());
    }
    let pack = &stripe[..usize::try_from(pack_len).map_err(|_| layout)?];
    let pack_hash = match ahead {
        Some((stripe, hashed)) if stripe.len() == pack.len() => hashed,
        _ => hash::hash(HashLabel::Pack, pack),
    };
    if pack_hash != header.pack_hash || pack_hash != expect.pack_hash {
        return Err(FormatError::ShardHash.into());
    }
    Ok(VerifiedPack::new(pack, header.size_class))
}

#[cfg(test)]
mod tests {
    use crypthix_crypto::hash::{self, Hash32};
    use crypthix_crypto::label::HashLabel;
    use crypthix_types::id::{PackId, ShardId};

    use super::*;
    use crate::pack::test_support::keys;
    use crate::shard::build_shard::assemble_shard;
    use crate::shard::build_shard::tests::{expect_for, pack};
    use crate::shard::shard_header::ShardHeader;
    use crate::shard::{SEALED_HEADER_LEN, build_shard};

    fn err(error: FormatError) -> Result<(), ReadError> {
        Err(ReadError::Format(error))
    }

    /// What `open_shard` says, without the pack.
    fn run(keys: &PackKeys, expect: &ShardExpect, file: &[u8]) -> Result<(), ReadError> {
        open_shard(keys, expect, file).map(|_| ())
    }

    /// A pack from 1 MiB up is hashed on two threads; it opens, and every damage and every
    /// wrong expectation is the error it is for a small one.
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_large_shard_opens_and_is_refused_as_a_small_one_is() {
        let blob = vec![5u8; 700_000];
        let pack = crate::pack::build_pack(
            &keys(),
            crate::pack::PackKind::Data,
            &[(crate::pack::test_support::data_key(1), &blob)],
        )
        .expect("builds");
        assert!(pack.bytes().len() >= CONCURRENT_HASH_FROM);
        let shard = build_shard(&keys(), &pack).expect("builds");
        let expect = expect_for(shard.bytes(), &pack);
        let opened = open_shard(&keys(), &expect, shard.bytes()).expect("opens");
        assert_eq!(opened.as_bytes(), pack.bytes());
        let mut wrong = expect;
        wrong.pack_hash = hash::hash(HashLabel::Pack, b"another pack");
        assert_eq!(
            run(&keys(), &wrong, shard.bytes()),
            err(FormatError::ShardHash)
        );
        let mut bytes = shard.bytes().to_vec();
        let middle = bytes.len() / 2;
        bytes[middle] ^= 1;
        assert_eq!(run(&keys(), &expect, &bytes), err(FormatError::ShardHash));
        // A file that is a shard in shape but not in name: the shard ID decides first.
        let mut other = expect;
        other.shard_id = ShardId::try_from_bytes([9; 32]).expect("non-zero");
        assert_eq!(
            run(&keys(), &other, shard.bytes()),
            err(FormatError::ShardHash)
        );
    }

    /// A system that refuses the second thread is no failure: the pack is hashed on this thread,
    /// and a damaged one is still the error it is.
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_large_shard_opens_when_the_system_refuses_a_thread() {
        let blob = vec![5u8; 700_000];
        let pack = crate::pack::build_pack(
            &keys(),
            crate::pack::PackKind::Data,
            &[(crate::pack::test_support::data_key(1), &blob)],
        )
        .expect("builds");
        let shard = build_shard(&keys(), &pack).expect("builds");
        let expect = expect_for(shard.bytes(), &pack);
        crate::spawn::allow_only(0);
        let opened = open_shard(&keys(), &expect, shard.bytes());
        let mut bytes = shard.bytes().to_vec();
        let middle = bytes.len() / 2;
        bytes[middle] ^= 1;
        let damaged = run(&keys(), &expect, &bytes);
        crate::spawn::allow_all();
        assert_eq!(opened.expect("opens").as_bytes(), pack.bytes());
        assert_eq!(damaged, err(FormatError::ShardHash));
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_built_shard_opens_to_its_pack() {
        let pack = pack();
        let shard = build_shard(&keys(), &pack).expect("builds");
        let expect = expect_for(shard.bytes(), &pack);
        let opened = open_shard(&keys(), &expect, shard.bytes()).expect("opens");
        assert_eq!(opened.as_bytes(), pack.bytes());
        assert_eq!(opened.size_class(), pack.size_class());
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_shard_whose_hash_is_not_its_id_is_discarded_first() {
        let pack = pack();
        let shard = build_shard(&keys(), &pack).expect("builds");
        let expect = expect_for(shard.bytes(), &pack);
        let mut bytes = shard.bytes().to_vec();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        assert_eq!(run(&keys(), &expect, &bytes), err(FormatError::ShardHash));
        // Even garbage that would fail the preamble is a hash failure first.
        assert_eq!(run(&keys(), &expect, b"nope"), err(FormatError::ShardHash));
        let mut other = expect;
        other.shard_id = ShardId::try_from_bytes([9; 32]).expect("non-zero");
        assert_eq!(
            run(&keys(), &other, shard.bytes()),
            err(FormatError::ShardHash)
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_wrong_pack_hash_is_a_shard_hash_error() {
        let pack = pack();
        let shard = build_shard(&keys(), &pack).expect("builds");
        let mut expect = expect_for(shard.bytes(), &pack);
        expect.pack_hash = Hash32::try_from_bytes([1; 32]).expect("non-zero");
        assert_eq!(
            run(&keys(), &expect, shard.bytes()),
            err(FormatError::ShardHash)
        );
    }

    /// A shard with `edit` applied to a valid header, with its own hash as the ID.
    fn crafted(edit: impl Fn(&mut ShardHeader), shorten: usize) -> (Vec<u8>, ShardExpect) {
        let pack = pack();
        let mut header = ShardHeader {
            pack_id: *keys().pack_id(),
            shard_index: 0,
            k: 1,
            m: 0,
            size_class: pack.size_class(),
            pack_len: u32::try_from(pack.bytes().len()).expect("fits"),
            stripe_len: u32::try_from(pack.bytes().len()).expect("fits"),
            pack_hash: hash::hash(HashLabel::Pack, pack.bytes()),
        };
        edit(&mut header);
        let mut stripe = pack.bytes().to_vec();
        stripe.truncate(stripe.len() - shorten);
        let body_len = u32::try_from(SEALED_HEADER_LEN + stripe.len()).expect("fits");
        let bytes =
            assemble_shard(&keys(), 0, &header.to_bytes(), body_len, &stripe).expect("assembles");
        let expect = expect_for(&bytes, &pack);
        (bytes, expect)
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn crafted_valid_shard_opens() {
        let (bytes, expect) = crafted(|_| (), 0);
        assert!(open_shard(&keys(), &expect, &bytes).is_ok());
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn layout_rules_of_fs_62() {
        type Edit = Box<dyn Fn(&mut ShardHeader)>;
        let cases: Vec<(&str, Edit)> = vec![
            ("k zero", Box::new(|h| h.k = 0)),
            (
                "k + m over 255",
                Box::new(|h| {
                    h.k = 200;
                    h.m = 56;
                }),
            ),
            ("index not below k + m", Box::new(|h| h.shard_index = 1)),
            ("size class low", Box::new(|h| h.size_class = 17)),
            ("size class high", Box::new(|h| h.size_class = 25)),
            (
                "size class not the record's",
                Box::new(|h| h.size_class += 1),
            ),
            ("pack_len not 2^class", Box::new(|h| h.pack_len += 1)),
            ("stripe_len wrong", Box::new(|h| h.stripe_len -= 64)),
            ("m not the record's", Box::new(|h| h.m = 1)),
            (
                "pack id not the record's",
                Box::new(|h| {
                    h.pack_id = PackId::try_from_bytes([8; 16]).expect("non-zero");
                }),
            ),
        ];
        for (name, edit) in cases {
            let (bytes, expect) = crafted(edit, 0);
            assert_eq!(
                run(&keys(), &expect, &bytes),
                err(FormatError::Layout),
                "{name}"
            );
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn reserved_bytes_must_be_zero() {
        let pack = pack();
        let mut header = ShardHeader {
            pack_id: *keys().pack_id(),
            shard_index: 0,
            k: 1,
            m: 0,
            size_class: pack.size_class(),
            pack_len: u32::try_from(pack.bytes().len()).expect("fits"),
            stripe_len: u32::try_from(pack.bytes().len()).expect("fits"),
            pack_hash: hash::hash(HashLabel::Pack, pack.bytes()),
        }
        .to_bytes();
        header[95] = 1;
        let body_len = u32::try_from(SEALED_HEADER_LEN + pack.bytes().len()).expect("fits");
        let bytes = assemble_shard(&keys(), 0, &header, body_len, pack.bytes()).expect("assembles");
        let expect = expect_for(&bytes, &pack);
        assert_eq!(run(&keys(), &expect, &bytes), err(FormatError::Layout));
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn body_length_must_be_header_plus_stripe() {
        // A stripe one block short: body_len follows the file, stripe_len in the header does not.
        let (bytes, expect) = crafted(|_| (), 64);
        assert_eq!(run(&keys(), &expect, &bytes), err(FormatError::Layout));
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn wrong_keys_or_a_changed_header_do_not_open() {
        use crypthix_crypto::key::KdfKey;
        use crypthix_types::id::VaultId;
        let pack = pack();
        let shard = build_shard(&keys(), &pack).expect("builds");
        let expect = expect_for(shard.bytes(), &pack);
        let other = PackKeys::derive(
            &KdfKey::from_bytes([7; 32]).expect("non-zero"),
            VaultId::try_from_bytes([1; 16]).expect("non-zero"),
            PackId::try_from_bytes([2; 16]).expect("non-zero"),
        )
        .expect("derives");
        assert_eq!(
            run(&other, &expect, shard.bytes()),
            err(FormatError::Decrypt)
        );
        // A changed header byte also changes the shard's hash, so give it its own ID.
        let mut bytes = shard.bytes().to_vec();
        bytes[30] ^= 1;
        let expect = expect_for(&bytes, &pack);
        assert_eq!(run(&keys(), &expect, &bytes), err(FormatError::Decrypt));
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_bad_preamble_is_its_own_error() {
        let pack = pack();
        let shard = build_shard(&keys(), &pack).expect("builds");
        let mut bytes = shard.bytes().to_vec();
        bytes[0] = 0;
        let expect = expect_for(&bytes, &pack);
        assert_eq!(run(&keys(), &expect, &bytes), err(FormatError::Magic));
        // A pack file's type is not a shard's.
        let mut bytes = shard.bytes().to_vec();
        bytes[12] = FileType::EpochKey.code();
        let expect = expect_for(&bytes, &pack);
        assert_eq!(
            run(&keys(), &expect, &bytes),
            err(FormatError::NameMismatch)
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn only_k_one_m_zero_is_read_in_phase_1() {
        let (bytes, mut expect) = crafted(
            |h| {
                h.k = 2;
                h.stripe_len /= 2;
            },
            0,
        );
        expect.k = 2;
        assert_eq!(run(&keys(), &expect, &bytes), err(FormatError::Layout));
        // Parity shards (m > 0) are not read either, though the header and the record agree.
        let (bytes, mut expect) = crafted(|h| h.m = 1, 0);
        expect.m = 1;
        assert_eq!(run(&keys(), &expect, &bytes), err(FormatError::Layout));
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn the_headers_pack_hash_must_be_the_packs_even_when_the_record_agrees() {
        // The record holds the true hash, the sealed header another: both must match.
        let other = Hash32::try_from_bytes([1; 32]).expect("non-zero");
        let (bytes, expect) = crafted(|h| h.pack_hash = other, 0);
        assert_eq!(run(&keys(), &expect, &bytes), err(FormatError::ShardHash));
        // And the reverse: the header is right and the record is not.
        let (bytes, mut expect) = crafted(|_| (), 0);
        expect.pack_hash = other;
        assert_eq!(run(&keys(), &expect, &bytes), err(FormatError::ShardHash));
    }
}
