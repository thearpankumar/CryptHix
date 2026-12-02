//! The queue job file of format spec section 16 and the checks of FS-86.

use crypthix_crypto::hash::Hash32;
use crypthix_crypto::key::MacKey;
use crypthix_crypto::mac::Mac;
use crypthix_types::cbor::{Decoder, Document, Encoder, ItemKind, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{Epoch, JobSeq, SenderId, VaultId};
use crypthix_types::preamble::Preamble;
use crypthix_types::registry::FileType;

use crate::job::{Job, JobKind};

/// The vault and recipient a job must be addressed to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Audience {
    /// The vault.
    pub vault: VaultId,
    /// The receiving component.
    pub recipient: SenderId,
}

/// `MAC(K_queue, preamble[0..16] ‖ canonical CBOR of keys -1 to -7)` (FS-86).
fn job_mac(key: &MacKey, context: &[u8; 16], covered: &[u8]) -> Hash32 {
    Mac::new(key).update(context).update(covered).finalize()
}

/// The job file: preamble, the map of keys -1 to -8 (FS-86).
///
/// # Errors
///
/// `Limit` for a body over the cap of the type (FS-07) or a document over the CBOR limits,
/// `Schema` for a payload that is not a map.
pub fn seal_job(job: &Job, key: &MacKey) -> Result<Vec<u8>, FormatError> {
    let payload = Document::parse(&job.payload, &Limits::FORMAT_0)?;
    if payload.root().kind()? != ItemKind::Map {
        return Err(FormatError::Schema);
    }
    let mut covered = Encoder::new();
    covered.map(|map| {
        map.entry(-1, |e| {
            e.bytes(job.sender.as_bytes());
            Ok(())
        })?;
        map.entry(-2, |e| {
            e.uint(job.seq.get());
            Ok(())
        })?;
        map.entry(-3, |e| {
            e.array(|a| {
                a.uint(job.issued_at);
                a.uint(job.expires_at);
                Ok(())
            })
        })?;
        map.entry(-4, |e| {
            e.map(|audience| {
                audience.entry(-1, |e| {
                    e.bytes(job.vault.as_bytes());
                    Ok(())
                })?;
                audience.entry(-2, |e| {
                    e.bytes(job.recipient.as_bytes());
                    Ok(())
                })
            })
        })?;
        map.entry(-5, |e| {
            e.uint(u64::from(job.epoch.get()));
            Ok(())
        })?;
        map.entry(-6, |e| {
            e.uint(u64::from(job.kind.code()));
            Ok(())
        })?;
        map.raw_entry(-7, payload.root().raw());
        Ok(())
    })?;
    let covered = covered.finish(&Limits::FORMAT_0)?;
    // The preamble's body length is not under the MAC, but the context is the same for every
    // length, so it is made with a placeholder first.
    let context = Preamble::new(FileType::QueueJob, 0)?.context();
    let mac = job_mac(key, &context, &covered);
    // The body is the covered map with the MAC added as key -8, which sorts last of all.
    let mut body = covered;
    // The map head of seven entries (0xa7) becomes the head of eight; key -8 is 0x27 and its
    // 32-byte string 0x58 0x20.
    debug_assert_eq!(body.first(), Some(&0xa7));
    body[0] = 0xa8;
    body.extend_from_slice(&[0x27, 0x58, 0x20]);
    body.extend_from_slice(mac.as_bytes());
    let body_len = u32::try_from(body.len()).map_err(|_| FormatError::Limit)?;
    let mut file = Preamble::new(FileType::QueueJob, body_len)?
        .to_bytes()
        .to_vec();
    file.extend_from_slice(&body);
    Ok(file)
}

fn id_of<const N: usize>(item: Decoder<'_>) -> Result<[u8; N], FormatError> {
    item.bytes_exact::<N>()
}

/// Reads a job file: the preamble in the order of FS-07, the CBOR document, the MAC (`Signature`,
/// before any field is read), then the fields. Nothing in the job is used before its MAC holds.
///
/// # Errors
///
/// The [`FormatError`] of the first failing check.
pub fn open_job(file: &[u8], key: &MacKey) -> Result<Job, FormatError> {
    let (preamble, body) = Preamble::parse(file)?;
    if preamble.file_type() != FileType::QueueJob {
        return Err(FormatError::NameMismatch);
    }
    let document = Document::parse(body, &Limits::FORMAT_0)?;
    let mut fields = document.root().map()?;
    // The MAC is checked over the keys that are there, before any key is required: a file with
    // a field missing, or no MAC, or one of the wrong size, is `Signature` and not `Schema`
    // (FS-86, FS-93). A job that lacks a field and has a valid MAC over the rest is `Schema`.
    let mut items = Vec::with_capacity(7);
    for number in (-7..=-1).rev() {
        if let Some(item) = fields.optional(number)? {
            items.push((number, item));
        }
    }
    let mac = fields
        .optional(-8)?
        .and_then(|item| id_of::<32>(item).ok())
        .and_then(|bytes| Hash32::try_from_bytes(bytes).ok());
    let mut covered = Encoder::new();
    covered.map(|map| {
        for (number, item) in &items {
            map.raw_entry(*number, item.raw());
        }
        Ok(())
    })?;
    let covered = covered.finish(&Limits::FORMAT_0)?;
    let expected = job_mac(key, &preamble.context(), &covered);
    if mac.as_ref() != Some(&expected) {
        return Err(FormatError::Signature);
    }
    let item = |number: i32| {
        items
            .iter()
            .find(|(n, _)| *n == number)
            .map(|(_, item)| *item)
            .ok_or(FormatError::Schema)
    };
    let sender = SenderId::try_from_bytes(id_of(item(-1)?)?)?;
    let seq = JobSeq::try_new(item(-2)?.uint()?)?;
    let mut window = item(-3)?.array()?;
    let (Some(issued), Some(expires), None) = (window.next(), window.next(), window.next()) else {
        return Err(FormatError::Schema);
    };
    let (issued_at, expires_at) = (issued?.uint()?, expires?.uint()?);
    if issued_at >= expires_at {
        return Err(FormatError::Schema);
    }
    let mut audience = item(-4)?.map()?;
    let vault = VaultId::try_from_bytes(id_of(audience.required(-1)?)?)?;
    let recipient = SenderId::try_from_bytes(id_of(audience.required(-2)?)?)?;
    audience.finish()?;
    let epoch = Epoch::try_new(u32::try_from(item(-5)?.uint()?).map_err(|_| FormatError::Schema)?)?;
    let kind = JobKind::try_from_code(item(-6)?.uint()?)?;
    let payload = item(-7)?;
    if payload.kind()? != ItemKind::Map {
        return Err(FormatError::Schema);
    }
    // Unknown critical keys are refused; unknown non-critical keys, the reserved `sig` of
    // key 1 included, are ignored (FS-20). They are not under the MAC and nothing uses them.
    fields.finish()?;
    Ok(Job::new(
        (sender, seq),
        (issued_at, expires_at),
        (vault, recipient),
        (epoch, kind),
        payload.raw().as_bytes().to_vec(),
    ))
}

/// Opens a job and decides whether a receiver acts on it (FS-86): the MAC (`Signature`), the
/// audience (`Audience`), the expiry at `now` (`Expired`), then the replay window (`Replay`: a
/// sequence number at or below `last`, the highest this sender had accepted). The first failure
/// is the error. The window moves only for a job that passes all of them, so a job with a bad
/// MAC never moves it (RFC 4303 section 3.4.3).
///
/// # Errors
///
/// The [`FormatError`] of the first failing check.
pub fn accept_job(
    file: &[u8],
    key: &MacKey,
    audience: &Audience,
    now: u64,
    last: Option<JobSeq>,
) -> Result<Job, FormatError> {
    let job = open_job(file, key)?;
    if job.vault != audience.vault || job.recipient != audience.recipient {
        return Err(FormatError::Audience);
    }
    if now >= job.expires_at {
        return Err(FormatError::Expired);
    }
    if last.is_some_and(|last| job.seq <= last) {
        return Err(FormatError::Replay);
    }
    Ok(job)
}

/// Checks that a file's name carries the sender and sequence number inside it (FS-92).
///
/// # Errors
///
/// [`FormatError::NameMismatch`].
pub fn check_name(job: &Job, sender: &SenderId, seq: JobSeq) -> Result<(), FormatError> {
    if job.sender == *sender && job.seq == seq {
        Ok(())
    } else {
        Err(FormatError::NameMismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::job::JobKind;
    use crypthix_crypto::mac::Mac;
    use crypthix_types::id::Epoch;
    use crypthix_types::preamble::Preamble;
    use crypthix_types::registry::FileType;

    fn key() -> MacKey {
        MacKey::from_bytes([0x51; 32]).expect("non-zero")
    }

    fn id(byte: u8) -> SenderId {
        SenderId::try_from_bytes([byte; 16]).expect("non-zero")
    }

    fn audience() -> Audience {
        Audience {
            vault: VaultId::try_from_bytes([1; 16]).expect("non-zero"),
            recipient: id(3),
        }
    }

    fn job(seq: u64) -> Job {
        Job::new(
            (id(2), JobSeq::try_new(seq).expect("seq")),
            (1_000, 2_000),
            (audience().vault, audience().recipient),
            (Epoch::try_new(4).expect("epoch"), JobKind::Scrub),
            vec![0xa1, 0x01, 0x02],
        )
    }

    // Hand-written CBOR for the tests of bad shapes.
    fn head(major: u8, n: u64) -> Vec<u8> {
        let m = major << 5;
        match n {
            0..=23 => vec![m | u8::try_from(n).expect("small")],
            24..=255 => vec![m | 0x18, u8::try_from(n).expect("byte")],
            256..=0xffff => [
                &[m | 0x19][..],
                &u16::try_from(n).expect("two").to_be_bytes(),
            ]
            .concat(),
            0x1_0000..=0xffff_ffff => [
                &[m | 0x1a][..],
                &u32::try_from(n).expect("four").to_be_bytes(),
            ]
            .concat(),
            _ => [&[m | 0x1b][..], &n.to_be_bytes()].concat(),
        }
    }
    fn uint(n: u64) -> Vec<u8> {
        head(0, n)
    }
    fn bstr(b: &[u8]) -> Vec<u8> {
        [head(2, b.len() as u64), b.to_vec()].concat()
    }
    fn map(entries: &[(i64, Vec<u8>)]) -> Vec<u8> {
        let mut keyed: Vec<(Vec<u8>, &Vec<u8>)> = entries
            .iter()
            .map(|(k, v)| {
                let key = if *k >= 0 {
                    uint(k.unsigned_abs())
                } else {
                    head(1, k.unsigned_abs() - 1)
                };
                (key, v)
            })
            .collect();
        keyed.sort();
        let mut out = head(5, keyed.len() as u64);
        for (k, v) in keyed {
            out.extend_from_slice(&k);
            out.extend_from_slice(v);
        }
        out
    }

    fn good_fields() -> Vec<(i64, Vec<u8>)> {
        vec![
            (-1, bstr(&[2; 16])),
            (-2, uint(5)),
            (-3, [head(4, 2), uint(1_000), uint(2_000)].concat()),
            (-4, map(&[(-1, bstr(&[1; 16])), (-2, bstr(&[3; 16]))])),
            (-5, uint(4)),
            (-6, uint(3)),
            (-7, map(&[(1, uint(2))])),
        ]
    }

    /// A job file from `fields` (keys -1 to -7, MAC over exactly those) and `extra` entries
    /// outside the MAC.
    fn file_of(fields: &[(i64, Vec<u8>)], extra: &[(i64, Vec<u8>)], typ: FileType) -> Vec<u8> {
        let context = Preamble::new(typ, 0).expect("cap").context();
        let mac = Mac::new(&key())
            .update(&context)
            .update(&map(fields))
            .finalize();
        let mut all = fields.to_vec();
        all.push((-8, bstr(mac.as_bytes())));
        all.extend_from_slice(extra);
        let body = map(&all);
        let mut file = Preamble::new(typ, u32::try_from(body.len()).expect("small"))
            .expect("cap")
            .to_bytes()
            .to_vec();
        file.extend_from_slice(&body);
        file
    }

    fn replaced(key: i64, value: &[u8]) -> Vec<(i64, Vec<u8>)> {
        let mut fields = good_fields();
        for field in &mut fields {
            if field.0 == key {
                field.1 = value.to_owned();
            }
        }
        fields
    }

    #[test]
    fn a_sealed_job_opens_to_itself_and_matches_the_hand_built_file() {
        let sealed = seal_job(&job(5), &key()).expect("seals");
        assert_eq!(open_job(&sealed, &key()), Ok(job(5)));
        assert_eq!(
            sealed,
            file_of(&good_fields(), &[], FileType::QueueJob),
            "the writer and the hand-built file differ"
        );
    }

    #[test]
    fn every_changed_bit_is_refused_or_opens_to_another_job() {
        let sealed = seal_job(&job(5), &key()).expect("seals");
        for bit in 0..sealed.len() * 8 {
            let mut changed = sealed.clone();
            changed[bit / 8] ^= 1 << (bit % 8);
            assert_ne!(
                open_job(&changed, &key()),
                Ok(job(5)),
                "bit {bit} changed and the job still opened to itself"
            );
        }
    }

    #[test]
    fn the_mac_covers_the_preamble_and_each_field() {
        // A MAC is not valid for another key.
        let sealed = seal_job(&job(5), &key()).expect("seals");
        let other = MacKey::from_bytes([0x52; 32]).expect("key");
        assert_eq!(open_job(&sealed, &other), Err(FormatError::Signature));
        // A field changed after the MAC was made.
        for (field, value) in [
            (-1, bstr(&[9; 16])),
            (-2, uint(6)),
            (-3, [head(4, 2), uint(1_000), uint(2_001)].concat()),
            (-4, map(&[(-1, bstr(&[1; 16])), (-2, bstr(&[4; 16]))])),
            (-5, uint(5)),
            (-6, uint(4)),
            (-7, map(&[(1, uint(3))])),
        ] {
            let mut forged = replaced(field, &value);
            let mut entries = forged.clone();
            let genuine = file_of(&good_fields(), &[], FileType::QueueJob);
            let mac = &genuine[genuine.len() - 32..];
            entries.push((-8, bstr(mac)));
            forged.clear();
            let body = map(&entries);
            let mut file = Preamble::new(FileType::QueueJob, u32::try_from(body.len()).unwrap())
                .unwrap()
                .to_bytes()
                .to_vec();
            file.extend_from_slice(&body);
            assert_eq!(
                open_job(&file, &key()),
                Err(FormatError::Signature),
                "field {field} is not under the MAC"
            );
        }
    }

    #[test]
    fn the_check_order_of_fs_86() {
        let file = seal_job(&job(5), &key()).expect("seals");
        let a = audience();
        let last = JobSeq::try_new(5).ok();
        assert_eq!(accept_job(&file, &key(), &a, 1_500, None), Ok(job(5)));
        assert_eq!(
            accept_job(&file, &key(), &a, 1_500, last),
            Err(FormatError::Replay),
            "equal to the last"
        );
        assert_eq!(
            accept_job(&file, &key(), &a, 1_500, JobSeq::try_new(4).ok()),
            Ok(job(5))
        );
        assert_eq!(
            accept_job(&file, &key(), &a, 2_000, None),
            Err(FormatError::Expired),
            "expires_at is the first instant it is expired"
        );
        assert_eq!(
            accept_job(&file, &key(), &a, 1_999, None).map(|_| ()),
            Ok(())
        );
        // Expired and replayed: Expired comes first. Another vault and expired: Audience first.
        assert_eq!(
            accept_job(&file, &key(), &a, 5_000, last),
            Err(FormatError::Expired)
        );
        let other_vault = Audience {
            vault: VaultId::try_from_bytes([9; 16]).expect("id"),
            ..a
        };
        let other_recipient = Audience {
            recipient: id(9),
            ..a
        };
        for other in [other_vault, other_recipient] {
            assert_eq!(
                accept_job(&file, &key(), &other, 5_000, last),
                Err(FormatError::Audience)
            );
        }
        // A bad MAC beats every later check.
        let wrong = MacKey::from_bytes([0x52; 32]).expect("key");
        assert_eq!(
            accept_job(&file, &wrong, &other_vault, 5_000, last),
            Err(FormatError::Signature)
        );
    }

    #[test]
    fn schema_errors_come_after_the_mac() {
        let ok =
            |fields: &[(i64, Vec<u8>)]| open_job(&file_of(fields, &[], FileType::QueueJob), &key());
        assert_eq!(
            ok(&replaced(-6, &uint(9))),
            Err(FormatError::Schema),
            "kind 9"
        );
        assert_eq!(
            ok(&replaced(-6, &uint(0))),
            Err(FormatError::Schema),
            "kind 0"
        );
        assert_eq!(
            ok(&replaced(-7, &bstr(&[1]))),
            Err(FormatError::Schema),
            "payload not a map"
        );
        assert_eq!(
            ok(&replaced(-2, &uint(0))),
            Err(FormatError::ZeroValue),
            "seq 0"
        );
        assert_eq!(
            ok(&replaced(-5, &uint(0))),
            Err(FormatError::ZeroValue),
            "epoch 0"
        );
        assert_eq!(
            ok(&replaced(-5, &uint(1 << 32))),
            Err(FormatError::Schema),
            "epoch over 32 bits"
        );
        assert_eq!(
            ok(&replaced(-1, &bstr(&[0; 16]))),
            Err(FormatError::ZeroValue),
            "sender 0"
        );
        assert_eq!(
            ok(&replaced(-1, &bstr(&[1; 15]))),
            Err(FormatError::Schema),
            "short sender"
        );
        for window in [(1_000, 1_000), (2_000, 1_000)] {
            let value = [head(4, 2), uint(window.0), uint(window.1)].concat();
            assert_eq!(
                ok(&replaced(-3, &value)),
                Err(FormatError::Schema),
                "{window:?}"
            );
        }
        let mut missing = good_fields();
        missing.retain(|(k, _)| *k != -5);
        assert_eq!(ok(&missing), Err(FormatError::Schema), "a field missing");
        // A bad MAC wins over a bad field.
        let mut bad = file_of(&replaced(-6, &uint(9)), &[], FileType::QueueJob);
        let at = bad.len() - 1;
        bad[at] ^= 1;
        assert_eq!(open_job(&bad, &key()), Err(FormatError::Signature));
    }

    #[test]
    fn unknown_keys_follow_fs_20() {
        let with = |extra: &[(i64, Vec<u8>)]| {
            open_job(&file_of(&good_fields(), extra, FileType::QueueJob), &key())
        };
        assert_eq!(with(&[(-9, uint(1))]), Err(FormatError::UnknownCritical));
        assert_eq!(
            with(&[(7, uint(1))]),
            Ok(job(5)),
            "unknown non-critical ignored"
        );
        assert_eq!(
            with(&[(1, bstr(&[0; 64]))]),
            Ok(job(5)),
            "the reserved sig key is ignored in format 0 and checks nothing"
        );
    }

    #[test]
    fn preamble_and_type_errors() {
        let sealed = seal_job(&job(5), &key()).expect("seals");
        assert_eq!(open_job(&sealed[..10], &key()), Err(FormatError::Truncated));
        let mut bad = sealed.clone();
        bad[0] ^= 1;
        assert_eq!(open_job(&bad, &key()), Err(FormatError::Magic));
        let mut trailing = sealed.clone();
        trailing.push(0);
        assert_eq!(open_job(&trailing, &key()), Err(FormatError::TrailingBytes));
        // Another file type is not a job.
        let other = file_of(&good_fields(), &[], FileType::DeviceState);
        assert_eq!(open_job(&other, &key()), Err(FormatError::NameMismatch));
        // A body that is not canonical CBOR (a map head with the wrong key order).
        let mut body = vec![0xa2, 0x20, 0x00, 0x01, 0x00];
        let mut file = Preamble::new(FileType::QueueJob, 5)
            .unwrap()
            .to_bytes()
            .to_vec();
        file.append(&mut body);
        assert_eq!(open_job(&file, &key()), Err(FormatError::NonCanonical));
    }

    #[test]
    fn the_name_must_carry_the_sender_and_sequence() {
        let j = job(5);
        let seq = |n| JobSeq::try_new(n).expect("seq");
        assert_eq!(check_name(&j, &id(2), seq(5)), Ok(()));
        assert_eq!(
            check_name(&j, &id(2), seq(6)),
            Err(FormatError::NameMismatch)
        );
        assert_eq!(
            check_name(&j, &id(7), seq(5)),
            Err(FormatError::NameMismatch)
        );
    }

    #[test]
    fn a_body_over_the_cap_is_refused_on_sealing() {
        let mut big = job(5);
        big.payload = [vec![0xa1, 0x01, 0x5a, 0, 0x10, 0, 0], vec![0; 1 << 20]].concat();
        assert_eq!(seal_job(&big, &key()), Err(FormatError::Limit));
        // A payload that is not a map is refused too.
        let mut bad = job(5);
        bad.payload = vec![0x01];
        assert_eq!(seal_job(&bad, &key()), Err(FormatError::Schema));
    }

    /// The job whose payload is `{1: n zero bytes}`, with `n` of at least 65,536 (a four-byte
    /// length), made so that its file is `file_len` bytes.
    fn job_of_file_len(file_len: usize) -> Job {
        let payload = |n: usize| {
            [
                vec![0xa1, 0x01, 0x5a],
                u32::try_from(n).expect("small").to_be_bytes().to_vec(),
                vec![0; n],
            ]
            .concat()
        };
        let mut probe = job(5);
        probe.payload = payload(100_000);
        let probe_len = seal_job(&probe, &key()).expect("seals").len();
        let mut sized = job(5);
        sized.payload = payload(100_000 + file_len - probe_len);
        sized
    }

    #[test]
    fn a_body_of_exactly_the_cap_opens_and_one_byte_more_does_not() {
        // FS-07: 1,048,576 bytes after the preamble is the most a job file may have.
        let at_cap = job_of_file_len(Preamble::LEN + (1 << 20));
        let sealed = seal_job(&at_cap, &key()).expect("seals");
        assert_eq!(sealed.len(), Preamble::LEN + (1 << 20));
        assert_eq!(open_job(&sealed, &key()), Ok(at_cap));
        let over = job_of_file_len(Preamble::LEN + (1 << 20) + 1);
        assert_eq!(seal_job(&over, &key()), Err(FormatError::Limit));
    }

    #[test]
    fn a_mac_that_is_missing_or_cannot_be_one_is_a_signature_error_not_a_schema_error() {
        // FS-86, FS-93: the MAC is checked before the fields, so a file without it, or with
        // one of 31 or 33 bytes or of another type, or with a field missing and no valid MAC
        // over the rest, is `Signature`; a missing field under a valid MAC is `Schema`.
        let open = |fields: &[(i64, Vec<u8>)], mac: Option<Vec<u8>>| {
            let mut all = fields.to_vec();
            all.extend(mac.map(|mac| (-8, mac)));
            let body = map(&all);
            let mut file = Preamble::new(
                FileType::QueueJob,
                u32::try_from(body.len()).expect("small"),
            )
            .expect("cap")
            .to_bytes()
            .to_vec();
            file.extend_from_slice(&body);
            open_job(&file, &key())
        };
        let mut missing = good_fields();
        missing.retain(|(k, _)| *k != -5);
        for mac in [
            None,
            Some(bstr(&[7; 31])),
            Some(bstr(&[7; 33])),
            Some(bstr(&[7; 32])),
            Some(uint(7)),
        ] {
            assert_eq!(
                open(&good_fields(), mac.clone()),
                Err(FormatError::Signature)
            );
            assert_eq!(open(&missing, mac), Err(FormatError::Signature));
        }
        assert_eq!(
            open_job(&file_of(&missing, &[], FileType::QueueJob), &key()),
            Err(FormatError::Schema)
        );
    }
}
