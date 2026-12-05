//! Why a blob, pack, shard or manifest was not written.

use std::error::Error;
use std::fmt;
use std::io;

use crypthix_crypto::cx_aead::SealError;
use crypthix_crypto::key::KeyError;
use crypthix_crypto::random::RandomError;
use crypthix_crypto::secure_mem::MemError;
use crypthix_types::backend::BackendError;
use crypthix_types::format_error::FormatError;

use crate::chunk::StreamError;
use crate::compress::CompressError;
use crate::error::ReadError;

/// Nothing was written: no protected memory, no randomness, a failed seal or compression, or
/// input that breaks a format rule. It is the error of sealing chunks and meta blobs, of
/// building packs and shards and of sealing manifests, and a writer refuses what the matching
/// reader would reject.
///
/// A zstd failure is always reported here, never answered by storing the chunk uncompressed,
/// so a broken compressor cannot change what is written behind the caller's back.
///
/// The failure of a [`KeyError`], as from [`ChunkKeys::derive`](crate::blob::ChunkKeys::derive),
/// converts with `?`: its `Random`, `Memory` and `Format` kinds to the same kinds here, anything
/// else to [`WriteError::Key`].
#[non_exhaustive]
#[must_use]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum WriteError {
    /// No protected memory for a plaintext buffer, a key or a signature input (O1).
    Memory(MemError),
    /// The kernel could not supply randomness for a blob ID, a pack's random fill or a seal's
    /// nonce (FS-01).
    Random(RandomError),
    /// The CX-AEAD seal of a blob, a pack header, a shard header or a manifest failed.
    Seal(SealError),
    /// zstd itself failed (FS-53): it refused a parameter, failed to compress, or is not the
    /// libzstd version FS-53 pins. Running out of protected memory for its context or workspace
    /// is [`Memory`](WriteError::Memory), never this. Named like
    /// [`ReadError::Zstd`](crate::error::ReadError::Zstd).
    Zstd(CompressError),
    /// The input breaks a format rule, with the error a reader would give: `Limit` for a chunk
    /// or payload over 1 MiB or a pack, shard or manifest over its size limit, `ZeroValue` for an
    /// all-zero ID, `Schema` for a `loc_key` or a manifest field that does not fit, `Layout` for a
    /// blob shorter than a seal, and `Binding`, `Rollback` and `ChunkList` for a manifest that
    /// names another object, breaks the version chain or has the wrong lengths.
    Format(FormatError),
    /// A key could not be derived for a reason none of `Random`, `Memory` and `Format` names.
    Key(KeyError),
    /// An [`ObjectSealer`](crate::blob::ObjectSealer) was given a chunk that is not the next
    /// chunk of an object of its shape, a chunk identified by another sealer, or a chunk with a
    /// random blob ID to reuse; or it was finished before the object's last chunk. Nothing was
    /// sealed and the sealer did not move on. Any blob it sealed before a failed `finish` must
    /// not be stored.
    Sequence,
    /// The backend failed or refused a write or a read-back read.
    Backend(BackendError),
    /// A read-back after the writes did not give back what was written: the bytes the store
    /// returns do not rebuild the source (FS-88, M-45). Nothing was committed.
    ReadBack,
    /// The source of the file's bytes could not be read, or the chunker already failed.
    Input(io::ErrorKind),
    /// The records a commit meant to add to the pack table break a rule of FS-58: a pack
    /// sequence number that does not follow every one already listed, or a pack listed twice.
    /// A bug of the writer, not tampering with what it read (`Binding` is for that); nothing
    /// was committed. The error says which rule: `Merkle` for a sequence number that does not
    /// follow, `Binding` for a pack listed twice.
    PackTable(FormatError),
    /// The commit would reference a blob that lies in a pack the root lists as a
    /// garbage-collection candidate and cannot store it again: a rename keeps the manifest of a
    /// file (FS-91: a writer that reuses such a blob must first remove the candidate, or store it
    /// again). Nothing was written; the candidate is the marker's to remove, or the file is put
    /// again instead of renamed.
    Candidate,
    /// The commit has more changes than [`WriterLimits::max_changes`](crate::write::WriterLimits):
    /// what it holds in memory grows with its changes (and the folders it makes for their
    /// paths; the entries a removal or rename of a directory covers are streamed from the base
    /// and not held), so it is refused before anything is stored when the changes given are too
    /// many, and as the change is applied when the folders made are. Split it into commits, each
    /// of at most that many changes (a commit is atomic, so the writer never splits one itself).
    TooManyChanges,
    /// The pack table would list more packs than a reader accepts
    /// ([`MAX_PACK_RECORDS`](crate::table::MAX_PACK_RECORDS)): the vault holds as many packs as
    /// one root can name. Splitting the commit does not help; the vault needs compaction.
    PackTableFull,
    /// A put would make a version this commit already made, or continue one it made: a commit
    /// makes each `(object_id, object_version)` at most once, whatever paths lead to it, and a
    /// path whose file this commit made is not put again (FS-96 rule 7, FS-68). Nothing was
    /// sealed or written. A caller that wants the last content sends one put.
    AlreadyMade,
    /// The commit's active epoch is not the active epoch of the root it builds on, or a rotation
    /// was asked for an epoch that does not follow the root's: a commit never mixes epochs in
    /// one root. After a rotation landed, a writer that still holds the old epoch gets this and
    /// retries with the new root and the new epoch; nothing was written (FS-90).
    EpochMismatch,
    /// The genome log refused or could not store the entries of the commit, or returned a head
    /// that is not beyond the base root's (FS-85). Everything the commit wrote stays
    /// unreferenced and the old root is current. The log's own error is the caller's: it made
    /// the [`CommitLog`](crate::write::CommitLog) and knows why it refused.
    Log,
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            WriteError::Memory(_) => "no protected memory to write the data",
            WriteError::Random(_) => "no randomness for an ID, a nonce or a pack's fill",
            WriteError::Seal(_) => "the data could not be sealed",
            WriteError::Zstd(_) => "zstd failed",
            WriteError::Format(_) => "the input breaks a format rule",
            WriteError::Key(_) => "a key could not be derived",
            WriteError::Sequence => "the chunks sealed are not those of the object, in order",
            WriteError::Backend(_) => "the backend failed",
            WriteError::ReadBack => "the read-back did not match what was written",
            WriteError::Input(_) => "the source of the file could not be read",
            WriteError::PackTable(_) => "the pack records to add break a rule of the pack table",
            WriteError::Candidate => "a blob to keep lies in a pack the root lists as a candidate",
            WriteError::TooManyChanges => "the commit has more changes than the limit: split it",
            WriteError::PackTableFull => {
                "the pack table would hold more packs than a reader accepts"
            }
            WriteError::AlreadyMade => "the commit already made this version of the object",
            WriteError::EpochMismatch => {
                "the active epoch is not the one of the root the commit builds on"
            }
            WriteError::Log => "the genome log could not take the entries of the commit",
        })
    }
}

impl Error for WriteError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            WriteError::Memory(error) => Some(error),
            WriteError::Random(error) => Some(error),
            WriteError::Seal(error) => Some(error),
            WriteError::Zstd(error) => Some(error),
            WriteError::Format(error) | WriteError::PackTable(error) => Some(error),
            WriteError::Key(error) => Some(error),
            WriteError::Backend(error) => Some(error),
            WriteError::Sequence
            | WriteError::ReadBack
            | WriteError::Input(_)
            | WriteError::Candidate
            | WriteError::TooManyChanges
            | WriteError::PackTableFull
            | WriteError::AlreadyMade
            | WriteError::Log
            | WriteError::EpochMismatch => None,
        }
    }
}

impl From<BackendError> for WriteError {
    fn from(error: BackendError) -> Self {
        WriteError::Backend(error)
    }
}

/// A failure of a read-back keeps its kind: a missing file stays a missing file, a failed check
/// stays that check, so a commit that aborts tells corruption from absence.
impl From<ReadError> for WriteError {
    fn from(error: ReadError) -> Self {
        match error {
            ReadError::Format(error) => WriteError::Format(error),
            ReadError::Memory(error) => WriteError::Memory(error),
            ReadError::Zstd(error) => WriteError::Zstd(error),
            ReadError::Key(error) => WriteError::Key(error),
            ReadError::NotFound => WriteError::Backend(BackendError::NotFound),
            ReadError::Backend(error) => WriteError::Backend(error),
        }
    }
}

impl From<StreamError> for WriteError {
    fn from(error: StreamError) -> Self {
        match error {
            StreamError::Io(error) => WriteError::Input(error.kind()),
            StreamError::Memory(error) => WriteError::Memory(error),
            _ => WriteError::Input(io::ErrorKind::Other),
        }
    }
}

impl From<MemError> for WriteError {
    fn from(error: MemError) -> Self {
        WriteError::Memory(error)
    }
}

impl From<RandomError> for WriteError {
    fn from(error: RandomError) -> Self {
        WriteError::Random(error)
    }
}

impl From<SealError> for WriteError {
    fn from(error: SealError) -> Self {
        WriteError::Seal(error)
    }
}

impl From<CompressError> for WriteError {
    fn from(error: CompressError) -> Self {
        WriteError::Zstd(error)
    }
}

impl From<FormatError> for WriteError {
    fn from(error: FormatError) -> Self {
        WriteError::Format(error)
    }
}

impl From<KeyError> for WriteError {
    fn from(error: KeyError) -> Self {
        match error {
            KeyError::Random(error) => WriteError::Random(error),
            KeyError::Memory(error) => WriteError::Memory(error),
            KeyError::Format(error) => WriteError::Format(error),
            KeyError::Backend(error) => WriteError::Backend(error),
            other => WriteError::Key(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_names_the_kind_and_source_is_the_cause() {
        let key = KeyError::Random(RandomError);
        let cases: [(WriteError, &dyn Error); 6] = [
            (MemError::MapFailed.into(), &MemError::MapFailed),
            (RandomError.into(), &RandomError),
            (SealError::TooLong.into(), &SealError::TooLong),
            (CompressError::Zstd("x").into(), &CompressError::Zstd("x")),
            (FormatError::Limit.into(), &FormatError::Limit),
            (WriteError::Key(key), &key),
        ];
        let mut messages = Vec::new();
        for (error, cause) in cases {
            let source = error.source().expect("every variant wraps its cause");
            assert_eq!(source.to_string(), cause.to_string());
            messages.push(error.to_string());
        }
        assert_eq!(WriteError::Sequence.source().map(ToString::to_string), None);
        messages.push(WriteError::Sequence.to_string());
        messages.sort();
        messages.dedup();
        assert_eq!(messages.len(), 7, "two kinds share a message");
    }

    #[test]
    fn a_backend_failure_and_a_read_back_mismatch_are_their_own_kinds() {
        let backend = WriteError::from(BackendError::Unavailable);
        assert_eq!(backend, WriteError::Backend(BackendError::Unavailable));
        assert_eq!(
            backend.source().map(ToString::to_string),
            Some(BackendError::Unavailable.to_string())
        );
        assert_eq!(WriteError::ReadBack.source().map(ToString::to_string), None);
        assert_ne!(backend.to_string(), WriteError::ReadBack.to_string());
        assert_ne!(
            WriteError::ReadBack,
            WriteError::Format(FormatError::Binding)
        );
    }

    #[test]
    fn a_key_error_keeps_its_kind() {
        assert_eq!(
            WriteError::from(KeyError::Random(RandomError)),
            WriteError::Random(RandomError)
        );
        assert_eq!(
            WriteError::from(KeyError::Memory(MemError::MapFailed)),
            WriteError::Memory(MemError::MapFailed)
        );
        assert_eq!(
            WriteError::from(KeyError::Format(FormatError::ZeroValue)),
            WriteError::Format(FormatError::ZeroValue)
        );
    }
}
