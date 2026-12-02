//! The names of files in a queue folder (format spec section 18).

use crypthix_types::id::{JobSeq, SenderId};

/// What a queue file is, by its extension.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Stage {
    /// `.chx`: queued.
    Queued,
    /// `.taken`: handed out, not acknowledged.
    Taken,
    /// `.done`: acknowledged; the newest of a sender is kept as its replay mark.
    Done,
    /// `.tmp`: a job being written.
    Temp,
}

/// A parsed name.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Name {
    /// A canonical name.
    Job(SenderId, JobSeq, Stage),
    /// A name of the right shape that is not canonical (uppercase hex, a leading zero).
    NonCanonical,
    /// Not a queue file name.
    Other,
}

/// The name of a job's file in a stage: `<sender hex>-<sequence>.<extension>`.
#[must_use]
pub fn file_name(sender: &SenderId, seq: JobSeq, stage: Stage) -> String {
    let extension = match stage {
        Stage::Queued => "chx",
        Stage::Taken => "taken",
        Stage::Done => "done",
        Stage::Temp => "tmp",
    };
    format!("{sender}-{seq}.{extension}")
}

/// Reads a name: a canonical one is `<sender hex, 32 lowercase digits>-<sequence, decimal without
/// leading zeros>.<extension>`; one with that shape (32 hex digits of either case, then decimal
/// digits) that is not canonical is told from names that are no queue file (FS-92).
#[must_use]
pub fn parse(name: &str) -> Name {
    let Some((stem, extension)) = name.rsplit_once('.') else {
        return Name::Other;
    };
    let stage = match extension {
        "chx" => Stage::Queued,
        "taken" => Stage::Taken,
        "done" => Stage::Done,
        "tmp" => Stage::Temp,
        _ => return Name::Other,
    };
    let Some((hex, digits)) = stem.split_once('-') else {
        return Name::Other;
    };
    let shaped = hex.len() == 32
        && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
        && !digits.is_empty()
        && digits.bytes().all(|byte| byte.is_ascii_digit());
    if !shaped {
        return Name::Other;
    }
    match (hex.parse::<SenderId>(), digits.parse::<JobSeq>()) {
        (Ok(sender), Ok(seq)) => Name::Job(sender, seq, stage),
        _ => Name::NonCanonical,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sender() -> SenderId {
        SenderId::try_from_bytes([0xab; 16]).expect("non-zero")
    }

    fn seq(n: u64) -> JobSeq {
        JobSeq::try_new(n).expect("seq")
    }

    #[test]
    fn names_round_trip_in_every_stage() {
        for (stage, ext) in [
            (Stage::Queued, "chx"),
            (Stage::Taken, "taken"),
            (Stage::Done, "done"),
            (Stage::Temp, "tmp"),
        ] {
            let name = file_name(&sender(), seq(42), stage);
            assert_eq!(name, format!("{}-42.{ext}", "ab".repeat(16)));
            assert_eq!(parse(&name), Name::Job(sender(), seq(42), stage));
        }
        let largest = file_name(&sender(), seq(u64::MAX), Stage::Queued);
        assert_eq!(
            parse(&largest),
            Name::Job(sender(), seq(u64::MAX), Stage::Queued)
        );
    }

    #[test]
    fn a_name_of_the_right_shape_that_is_not_canonical_is_told_from_other_names() {
        let hex = "ab".repeat(16);
        for name in [
            format!("{}-1.chx", "AB".repeat(16)),
            format!("{hex}-01.chx"),
            format!("{hex}-0.chx"),
            format!("{}-1.chx", "00".repeat(16)),
            format!("{hex}-18446744073709551616.chx"),
        ] {
            assert_eq!(parse(&name), Name::NonCanonical, "{name}");
        }
        for name in [
            "lock".to_owned(),
            "notes.txt".to_owned(),
            format!("{hex}-1.chx.bak"),
            format!("{hex}-1"),
            format!("{}-1.chx", "ab".repeat(15)),
            format!("{hex}1.chx"),
            format!("{hex}-1.CHX"),
            format!("{hex}-.chx"),
            format!("{hex}-+1.chx"),
            String::new(),
        ] {
            assert_eq!(parse(&name), Name::Other, "{name:?}");
        }
    }
}
