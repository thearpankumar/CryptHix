//! A leaf entry of the path index (FS-73).

use std::borrow::Cow;
use std::fmt;

use crypthix_types::cbor::{
    Decoder, Document, Encoder, Limits, MapReader, OwnedRawItem, SAFE_TO_COPY_MAX,
};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::ObjectId;

use crate::blob::{MetaKind, ObjectClass};
use crate::index::{FileEntry, IndexPath, SymlinkTarget, validate_path};
use crate::table::ManifestRef;
use crate::tree::TreeEntry;

/// Most bytes of unknown keys one entry may carry (format spec FS-20, 10.5): the sum, over the
/// kept keys (0 to 4,095), of the encoded key and the encoded value. The same on read and on
/// write.
pub const MAX_UNKNOWN_BYTES: usize = 1024;

/// What an entry stands for.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum EntryKind {
    /// A file: kind 1.
    File(FileEntry),
    /// A directory: kind 2, explicit so an empty one survives.
    Directory,
    /// A symbolic link: kind 3, whose target is stored data only.
    Symlink(SymlinkTarget),
}

/// `{-1 path, -2 kind, -3 object_id, -4 object_version, -5 manifest_ref, -6 class,
/// -7 symlink_target}`: the leaf of the path index, which is sorted by the bytes of `path`.
/// The fields of the other kinds are absent, never null (FS-10). Its `Debug` leaves the path
/// and the target out.
///
/// An unknown non-critical key from 0 to 4,095 (and a GREASE key in that range) is kept as the
/// bytes it came with and written back, since a writer that rewrites an entry without
/// understanding such a key must copy it unchanged (FS-20). A key of 4,096 or more is dropped
/// when the entry is read, as FS-20 says a rewrite does.
#[derive(Clone, PartialEq, Eq)]
pub struct IndexEntry {
    path: IndexPath,
    kind: EntryKind,
    unknown: Vec<(i32, OwnedRawItem)>,
}

impl fmt::Debug for IndexEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IndexEntry")
            .field("path", &self.path)
            .field("kind", &self.kind)
            .field("unknown_keys", &self.unknown.len())
            .finish()
    }
}

impl IndexEntry {
    /// An entry for a file.
    #[must_use]
    pub const fn file(path: IndexPath, file: FileEntry) -> Self {
        Self {
            path,
            kind: EntryKind::File(file),
            unknown: Vec::new(),
        }
    }

    /// An entry for a directory.
    #[must_use]
    pub const fn directory(path: IndexPath) -> Self {
        Self {
            path,
            kind: EntryKind::Directory,
            unknown: Vec::new(),
        }
    }

    /// An entry for a symbolic link.
    #[must_use]
    pub const fn symlink(path: IndexPath, target: SymlinkTarget) -> Self {
        Self {
            path,
            kind: EntryKind::Symlink(target),
            unknown: Vec::new(),
        }
    }

    /// The path.
    #[must_use]
    pub const fn path(&self) -> &IndexPath {
        &self.path
    }

    /// What the entry stands for.
    #[must_use]
    pub const fn kind(&self) -> &EntryKind {
        &self.kind
    }

    /// The entry without the unknown keys it kept: what a writer that re-seals tree nodes for a
    /// rotation or a compaction writes (FS-90: the safe-to-copy rule of FS-20 applies to signed
    /// structures only, and a re-seal drops unknown keys from the nodes it moves).
    #[must_use]
    pub fn without_unknown(mut self) -> Self {
        self.unknown.clear();
        self
    }

    /// Writes the map.
    ///
    /// # Errors
    ///
    /// [`FormatError::Limit`] if it nests deeper than format 0 allows or its unknown keys take
    /// more than [`MAX_UNKNOWN_BYTES`].
    pub fn write_map(&self, encoder: &mut Encoder) -> Result<(), FormatError> {
        let kept = self
            .unknown
            .iter()
            .map(|(key, item)| (*key, item.as_raw().as_bytes().len()));
        if unknown_len(kept) > MAX_UNKNOWN_BYTES {
            return Err(FormatError::Limit);
        }
        encoder.map(|map| {
            for (key, item) in &self.unknown {
                map.raw_entry(*key, item.as_raw());
            }
            map.entry(-1, |e| {
                e.bytes(self.path.as_bytes());
                Ok(())
            })?;
            let kind = match self.kind {
                EntryKind::File(_) => 1,
                EntryKind::Directory => 2,
                EntryKind::Symlink(_) => 3,
            };
            map.entry(-2, |e| {
                e.uint(kind);
                Ok(())
            })?;
            match &self.kind {
                EntryKind::File(file) => {
                    map.entry(-3, |e| {
                        e.bytes(file.object_id.as_bytes());
                        Ok(())
                    })?;
                    map.entry(-4, |e| {
                        e.uint(file.object_version);
                        Ok(())
                    })?;
                    map.entry(-5, |e| file.manifest_ref.write(e))?;
                    map.entry(-6, |e| {
                        e.uint(file.class.code());
                        Ok(())
                    })
                }
                EntryKind::Directory => Ok(()),
                EntryKind::Symlink(target) => map.entry(-7, |e| {
                    e.bytes(target.as_bytes());
                    Ok(())
                }),
            }
        })
    }

    /// Reads the map. The first key in key order that breaks a rule decides the error
    /// (FS-93): a path that breaks FS-71 is `Path`; a kind outside 1 to 3, a field the kind
    /// does not have, a field it needs but lacks, a wrong type, size or range is `Schema`; an
    /// all-zero object ID or an `object_version` of 0 is `ZeroValue` (FS-03, FS-04); an unknown
    /// critical key is `UnknownCritical`, and an unknown non-critical or GREASE key is ignored
    /// (FS-20).
    ///
    /// # Errors
    ///
    /// As above.
    pub fn read_map(item: Decoder<'_>) -> Result<Self, FormatError> {
        let mut map = item.map()?;
        // The unknown keys that are kept (0 to 4,095) sort before every known key, so their
        // cap is the first rule an entry can break (FS-93).
        let kept = map
            .iter()
            .filter(|(key, _)| (0..=SAFE_TO_COPY_MAX).contains(key))
            .map(|(key, value)| (key, value.raw().as_bytes().len()));
        if unknown_len(kept) > MAX_UNKNOWN_BYTES {
            return Err(FormatError::Limit);
        }
        let path = IndexPath::try_new(map.required(-1)?.bytes()?)?;
        let kind = match map.required(-2)?.uint()? {
            1 => 1,
            2 => 2,
            3 => 3,
            _ => return Err(FormatError::Schema),
        };
        // Each of -3 to -7 is in key order: present exactly where the kind has it.
        let object_id = field(&mut map, -3, kind == 1, |d| {
            ObjectId::try_from_bytes(d.bytes_exact()?)
        })?;
        let object_version = field(&mut map, -4, kind == 1, |d| match d.uint()? {
            0 => Err(FormatError::ZeroValue),
            version => Ok(version),
        })?;
        let manifest_ref = field(&mut map, -5, kind == 1, ManifestRef::read)?;
        let class = field(&mut map, -6, kind == 1, |d| {
            ObjectClass::from_code(d.uint()?)
        })?;
        let target = field(&mut map, -7, kind == 3, |d| {
            SymlinkTarget::try_new(d.bytes()?)
        })?;
        let mut unknown = map.finish()?;
        unknown.retain_safe_to_copy();
        let unknown = unknown
            .iter()
            .map(|(key, item)| (key, item.to_owned_item()))
            .collect();
        let kind = match (object_id, object_version, manifest_ref, class, target) {
            (Some(object_id), Some(object_version), Some(manifest_ref), Some(class), None) => {
                EntryKind::File(FileEntry::new(
                    object_id,
                    object_version,
                    manifest_ref,
                    class,
                )?)
            }
            (None, None, None, None, Some(target)) => EntryKind::Symlink(target),
            (None, None, None, None, None) => EntryKind::Directory,
            _ => return Err(FormatError::Schema),
        };
        Ok(Self {
            path,
            kind,
            unknown,
        })
    }

    /// The entry in a document of its own.
    ///
    /// # Errors
    ///
    /// Any error of [`Document::parse`] or [`IndexEntry::read_map`].
    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        Self::read_map(Document::parse(bytes, &Limits::FORMAT_0)?.root())
    }
}

/// The bytes the unknown keys `(key, value length)` take: each key as a CBOR unsigned integer
/// (1 byte up to 23, 2 up to 255, 3 above) and its encoded value.
fn unknown_len(entries: impl Iterator<Item = (i32, usize)>) -> usize {
    entries.fold(0usize, |total, (key, value)| {
        let head = match key {
            0..=23 => 1,
            24..=255 => 2,
            _ => 3,
        };
        total.saturating_add(head).saturating_add(value)
    })
}

/// The value of key `key`: required if `wanted`, and a `Schema` error if present when not.
fn field<'a, T>(
    map: &mut MapReader<'a>,
    key: i32,
    wanted: bool,
    read: impl FnOnce(Decoder<'a>) -> Result<T, FormatError>,
) -> Result<Option<T>, FormatError> {
    match (map.optional(key)?, wanted) {
        (Some(value), true) => read(value).map(Some),
        (None, false) => Ok(None),
        _ => Err(FormatError::Schema),
    }
}

#[cfg(test)]
impl IndexEntry {
    /// Test seam (`write::rotate_faults`): this entry with an unknown key `key` (0 to 4,095)
    /// holding the byte string of `len` bytes `0xAB`, as a reader keeps one it does not know.
    pub(crate) fn with_unknown_key(mut self, key: i32, len: usize) -> Self {
        let mut bytes = vec![0x58, u8::try_from(len).expect("under 256")];
        bytes.extend(std::iter::repeat_n(0xAB, len));
        let document = Document::parse(&bytes, &Limits::FORMAT_0).expect("a byte string");
        let item = document.root().raw().to_owned_item();
        self.unknown.push((key, item));
        self
    }

    /// Test seam (`tree::fault`): this entry under another path.
    pub(crate) fn at_path(&self, path: IndexPath) -> Self {
        Self {
            path,
            kind: self.kind.clone(),
            unknown: self.unknown.clone(),
        }
    }

    /// Test seam (`tree::fault`): this entry's path with `other`'s content.
    pub(crate) fn with_content_of(&self, other: &Self) -> Self {
        Self {
            path: self.path.clone(),
            kind: other.kind.clone(),
            unknown: other.unknown.clone(),
        }
    }
}

impl TreeEntry for IndexEntry {
    const KIND: MetaKind = MetaKind::Index;

    #[cfg(test)]
    fn alter_kept(entries: &mut [Self]) {
        crate::tree::fault::alter_kept(entries);
    }

    fn key(&self) -> Cow<'_, [u8]> {
        Cow::Borrowed(self.path.as_bytes())
    }

    fn check_child_key(key: &[u8]) -> Result<(), FormatError> {
        validate_path(key)
    }

    fn write(&self, encoder: &mut Encoder) -> Result<(), FormatError> {
        self.write_map(encoder)
    }

    fn read(item: Decoder<'_>) -> Result<Self, FormatError> {
        Self::read_map(item)
    }
}

#[cfg(test)]
mod tests {
    use crypthix_crypto::hash::Hash32;
    use crypthix_types::id::{BlobId, DekId, ObjectId};

    use super::*;
    use crate::blob::ObjectClass;
    use crate::table::ManifestRef;
    use crate::table::test_support::{array, bstr, map, uint, with, without};

    type Fields = Vec<(i64, Vec<u8>)>;

    fn path(text: &str) -> IndexPath {
        IndexPath::try_new(text.as_bytes()).expect("valid path")
    }

    fn manifest_ref() -> ManifestRef {
        ManifestRef::new(
            BlobId::try_from_bytes([4; 32]).expect("non-zero"),
            Hash32::try_from_bytes([5; 32]).expect("non-zero"),
            DekId::try_from_bytes([6; 16]).expect("non-zero"),
        )
    }

    fn file_entry() -> FileEntry {
        FileEntry::new(
            ObjectId::try_from_bytes([3; 16]).expect("non-zero"),
            2,
            manifest_ref(),
            ObjectClass::Secret,
        )
        .expect("valid")
    }

    fn manifest_ref_cbor() -> Vec<u8> {
        map(&[
            (-1, bstr(&[4; 32])),
            (-2, bstr(&[5; 32])),
            (-3, bstr(&[6; 16])),
        ])
    }

    fn file_fields() -> Fields {
        vec![
            (-1, bstr(b"docs/plan.txt")),
            (-2, uint(1)),
            (-3, bstr(&[3; 16])),
            (-4, uint(2)),
            (-5, manifest_ref_cbor()),
            (-6, uint(1)),
        ]
    }

    fn dir_fields() -> Fields {
        vec![(-1, bstr(b"docs")), (-2, uint(2))]
    }

    fn link_fields() -> Fields {
        vec![
            (-1, bstr(b"docs/link")),
            (-2, uint(3)),
            (-7, bstr(b"../target")),
        ]
    }

    fn decode(fields: &Fields) -> Result<IndexEntry, FormatError> {
        IndexEntry::decode(&map(fields))
    }

    fn encoded(entry: &IndexEntry) -> Vec<u8> {
        let mut encoder = Encoder::new();
        entry.write_map(&mut encoder).expect("writes");
        encoder.finish(&Limits::FORMAT_0).expect("one item")
    }

    #[test]
    fn the_three_kinds_read_and_write_as_the_table_says() {
        let file = IndexEntry::file(path("docs/plan.txt"), file_entry());
        let directory = IndexEntry::directory(path("docs"));
        let link = IndexEntry::symlink(
            path("docs/link"),
            SymlinkTarget::try_new(b"../target").expect("kept"),
        );
        for (fields, expected) in [
            (file_fields(), file),
            (dir_fields(), directory),
            (link_fields(), link),
        ] {
            assert_eq!(decode(&fields).as_ref(), Ok(&expected));
            assert_eq!(
                encoded(&expected),
                map(&fields),
                "writes the bytes it reads"
            );
        }
    }

    #[test]
    fn a_file_needs_each_of_its_fields_and_no_other() {
        for key in -6..=-1 {
            assert_eq!(
                decode(&without(&file_fields(), key)),
                Err(FormatError::Schema),
                "{key}"
            );
        }
        assert_eq!(
            decode(&with(&file_fields(), -7, bstr(b"x"))),
            Err(FormatError::Schema),
            "a file with a target"
        );
        for key in -6..=-3 {
            let other = [
                (-3, bstr(&[3; 16])),
                (-4, uint(1)),
                (-5, manifest_ref_cbor()),
                (-6, uint(0)),
            ];
            let extra = other
                .iter()
                .find(|field| field.0 == key)
                .expect("listed")
                .clone();
            assert_eq!(
                decode(&with(&dir_fields(), key, extra.1.clone())),
                Err(FormatError::Schema),
                "a directory with field {key}"
            );
            assert_eq!(
                decode(&with(&link_fields(), key, extra.1)),
                Err(FormatError::Schema),
                "a symlink with field {key}"
            );
        }
        assert_eq!(
            decode(&with(&dir_fields(), -7, bstr(b"x"))),
            Err(FormatError::Schema)
        );
        assert_eq!(
            decode(&without(&link_fields(), -7)),
            Err(FormatError::Schema)
        );
    }

    #[test]
    fn sizes_ranges_and_types_are_checked() {
        let bad = |key: i64, value: Vec<u8>| decode(&with(&file_fields(), key, value));
        for kind in [0, 4, 255] {
            assert_eq!(
                decode(&with(&dir_fields(), -2, uint(kind))),
                Err(FormatError::Schema)
            );
        }
        assert_eq!(bad(-3, bstr(&[3; 15])), Err(FormatError::Schema));
        assert_eq!(bad(-3, bstr(&[3; 17])), Err(FormatError::Schema));
        assert_eq!(bad(-3, bstr(&[0; 16])), Err(FormatError::ZeroValue));
        assert_eq!(bad(-4, uint(0)), Err(FormatError::ZeroValue));
        assert_eq!(bad(-4, bstr(b"1")), Err(FormatError::Schema));
        assert_eq!(bad(-4, uint(u64::MAX)).map(|_| ()), Ok(()));
        assert_eq!(bad(-5, bstr(&[0; 87])), Err(FormatError::Schema));
        assert_eq!(bad(-6, uint(2)), Err(FormatError::Schema));
        assert_eq!(bad(-6, bstr(b"\0")), Err(FormatError::Schema));
        // A path is a byte string, never text (FS-10).
        assert_eq!(
            bad(-1, [vec![0x65], b"a.txt".to_vec()].concat()),
            Err(FormatError::Schema)
        );
        let target = |len: usize| decode(&with(&link_fields(), -7, bstr(&vec![b'a'; len])));
        assert_eq!(target(4096).map(|_| ()), Ok(()));
        assert_eq!(target(4097), Err(FormatError::Schema));
        assert_eq!(
            target(0).map(|_| ()),
            Ok(()),
            "an empty target is data, not a rule"
        );
    }

    #[test]
    fn the_path_rules_hold_on_read_at_their_limits() {
        let at = |path: &[u8]| decode(&with(&dir_fields(), -1, bstr(path)));
        assert_eq!(at(&[b'a'; 255]).map(|_| ()), Ok(()));
        assert_eq!(at(&[b'a'; 256]), Err(FormatError::Path));
        for bad in [&b""[..], b"/", b"a/", b"/a", b"a//b", b".", b"a/..", b"a\0"] {
            assert_eq!(at(bad), Err(FormatError::Path), "{bad:?}");
        }
        let mut longest = vec![b'a'; 255].repeat(1);
        for _ in 0..15 {
            longest.push(b'/');
            longest.extend_from_slice(&[b'a'; 255]);
        }
        longest.truncate(4096);
        assert_eq!(at(&longest).map(|_| ()), Ok(()));
        longest.push(b'a');
        assert_eq!(at(&longest), Err(FormatError::Path));
    }

    #[test]
    fn the_first_failing_key_decides() {
        // A bad path (key -1) comes before a bad kind (-2), which comes before a bad object.
        let both = with(&with(&file_fields(), -1, bstr(b"a//b")), -2, uint(9));
        assert_eq!(decode(&both), Err(FormatError::Path));
        let kind_and_id = with(&with(&file_fields(), -2, uint(9)), -3, bstr(&[0; 16]));
        assert_eq!(decode(&kind_and_id), Err(FormatError::Schema));
        let id_and_version = with(&with(&file_fields(), -3, bstr(&[0; 16])), -6, uint(7));
        assert_eq!(decode(&id_and_version), Err(FormatError::ZeroValue));
    }

    #[test]
    fn unknown_keys_follow_fs_20() {
        for (key, expected) in [
            (0, Ok(())),
            (1, Ok(())),
            (4095, Ok(())),
            (4096, Ok(())),
            (0x0a0a, Ok(())),
            (-0x0a0a, Ok(())),
            (-8, Err(FormatError::UnknownCritical)),
            (-100, Err(FormatError::UnknownCritical)),
        ] {
            let result = decode(&with(&file_fields(), key, uint(1))).map(|_| ());
            assert_eq!(result, expected, "key {key}");
        }
    }

    #[test]
    fn a_rewrite_copies_the_keys_below_4096_and_drops_the_others() {
        // FS-20: 0 to 4,095 are copied unchanged, 4,096 and above are dropped.
        for (key, kept) in [
            (0, true),
            (5, true),
            (4095, true),
            (0x0a0a, true),
            (4096, false),
        ] {
            let fields = with(&file_fields(), key, bstr(b"unknown"));
            let entry = decode(&fields).expect("reads");
            let again = encoded(&entry);
            if kept {
                assert_eq!(again, map(&fields), "key {key} is copied");
            } else {
                assert_eq!(again, map(&file_fields()), "key {key} is dropped");
            }
            assert_eq!(decode(&fields), Ok(entry), "one value");
        }
        let entry = decode(&with(&dir_fields(), 5, bstr(b"SECRET"))).expect("reads");
        assert!(!format!("{entry:?}").contains("SECRET"));
    }

    /// An unknown key 1 with a byte string, so that the key and value take `total` bytes.
    fn unknown_of(total: usize) -> (i64, Vec<u8>) {
        let head = |n: usize| {
            if n < 24 {
                1
            } else if n < 256 {
                2
            } else {
                3
            }
        };
        let n = (2..total)
            .rev()
            .find(|n| 1 + n + head(*n) == total)
            .expect("a size");
        (1, bstr(&vec![0xAB; n]))
    }

    #[test]
    fn the_unknown_keys_of_an_entry_are_capped_at_the_exact_value() {
        for fields in [file_fields(), dir_fields(), link_fields()] {
            let (key, value) = unknown_of(MAX_UNKNOWN_BYTES);
            let at = with(&fields, key, value);
            let entry = decode(&at).expect("1,024 bytes of unknown keys are read");
            assert_eq!(encoded(&entry), map(&at), "and written back as they came");
            let (key, value) = unknown_of(MAX_UNKNOWN_BYTES + 1);
            assert_eq!(
                decode(&with(&fields, key, value)).map(|_| ()),
                Err(FormatError::Limit),
                "one byte more is Limit"
            );
        }
    }

    #[test]
    fn a_writer_refuses_unknown_keys_over_the_cap() {
        // Only a reader fills `unknown` and it refuses more than the cap, so the write-side
        // check is reached only by building the state by hand.
        let (key, value) = unknown_of(MAX_UNKNOWN_BYTES);
        let mut entry = decode(&with(&file_fields(), key, value)).expect("at the cap");
        let (_, extra) = entry.unknown[0].clone();
        entry.unknown.push((2, extra));
        let mut encoder = Encoder::new();
        assert_eq!(entry.write_map(&mut encoder), Err(FormatError::Limit));
    }

    #[test]
    fn the_cap_counts_every_kept_key_and_its_whole_value() {
        // Many small keys: 0 to 23 take 2 bytes each, 24 to 255 three, 256 up four.
        let mut fields = file_fields();
        let mut total = 0;
        for key in [0i64, 23, 24, 255, 256, 4095] {
            fields = with(&fields, key, uint(1));
            total += if key < 24 {
                2
            } else if key < 256 {
                3
            } else {
                4
            };
        }
        assert!(total < MAX_UNKNOWN_BYTES);
        assert!(decode(&fields).is_ok());
        // A nested value counts whole.
        let nested = array(&[bstr(&[1; 600]), bstr(&[2; 600])]);
        assert_eq!(
            decode(&with(&file_fields(), 7, nested)).map(|_| ()),
            Err(FormatError::Limit)
        );
        // Keys that are dropped on rewrite (4,096 and above, negative GREASE) do not count.
        let big = bstr(&[3; 5000]);
        for key in [4096, 0x1a1a, -0x0a0a] {
            let entry = decode(&with(&file_fields(), key, big.clone())).expect("reads");
            assert_eq!(encoded(&entry), map(&file_fields()), "key {key} is dropped");
        }
    }

    #[test]
    fn the_cap_comes_before_the_path_in_key_order() {
        // Unknown keys 0 to 4,095 sort before the known (negative) keys, so a path error does
        // not hide a cap error (FS-93).
        let (key, value) = unknown_of(MAX_UNKNOWN_BYTES + 1);
        let both = with(&with(&file_fields(), -1, bstr(b"a//b")), key, value);
        assert_eq!(decode(&both).map(|_| ()), Err(FormatError::Limit));
    }

    #[test]
    fn a_writer_refuses_what_a_reader_rejects() {
        let version_zero = FileEntry::new(
            ObjectId::try_from_bytes([3; 16]).expect("non-zero"),
            0,
            manifest_ref(),
            ObjectClass::Ordinary,
        );
        assert_eq!(version_zero, Err(FormatError::ZeroValue));
    }

    #[test]
    fn debug_never_shows_a_path_or_a_target() {
        let link = IndexEntry::symlink(
            path("SECRET-dir/SECRET-link"),
            SymlinkTarget::try_new(b"SECRET-target").expect("kept"),
        );
        let file = IndexEntry::file(path("SECRET-file"), file_entry());
        for entry in [link, file] {
            for text in [format!("{entry:?}"), format!("{entry:#?}")] {
                assert!(!text.contains("SECRET"), "{text}");
            }
        }
    }
}
