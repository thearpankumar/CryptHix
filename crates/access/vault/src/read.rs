//! Reading from an opened vault: one file, and the complete verified walk.
//!
//! The command line's `get` and `verify` and the daemon's key holder both call these, so a
//! change to a check, a limit or an error mapping reaches both.

use std::io::Write;

use crypthix_core::index::EntryKind;
use crypthix_core::manifest::ManifestSigner;
use crypthix_core::read::{ParallelStop, TreeRoots, VaultReader, WalkLimits, referenced_shards};
use crypthix_core::table::PackCache;
use crypthix_types::backend::{Backend, ReadMode};

use crate::error::VaultError;
use crate::session::Opened;

/// The bytes of verified packs a read keeps while it reads one file.
const GET_CACHE_BYTES: usize = 64 << 20;

/// The text of the refusal of a root rotation.
pub const ROOT_ROTATION_REFUSAL: &str = "a root rotation (a copy into a new vault with every blob sealed again) needs E8's re-encryption and is not offered yet; `crypthix rotate` rotates the epoch key (KEK) only";

/// The manifest signers of the certificates the vault's device set names.
///
/// # Errors
///
/// [`VaultError::Damage`] for a certificate that does not give a signer.
pub fn signers_of(opened: &Opened) -> Result<Vec<ManifestSigner<'_>>, VaultError> {
    opened
        .ctx
        .certificates
        .iter()
        .map(|c| {
            c.manifest_signer(&opened.ctx.vault_id)
                .map_err(|e| VaultError::damage("manifest signer", &e))
        })
        .collect()
}

/// Writes the plaintext of `path` to `sink`, every chunk after its checks and the plaintext MAC
/// last, and returns its length. Chunks are opened on several threads and handed over in order,
/// at most twice the threads in flight, so the memory is bounded. The sink holds bytes that no
/// check has passed yet until this returns `Ok`: a caller that keeps the sink removes it on an
/// error.
///
/// # Errors
///
/// [`VaultError`]: no such file, damage, or a failed write.
pub fn read_file(
    backend: &dyn Backend,
    opened: &Opened,
    path: &str,
    sink: &mut (impl Write + Send),
) -> Result<u64, VaultError> {
    // Verified packs are kept (ciphertext only, bounded) so a pack is fetched once for all the
    // chunks it holds, not once for each chunk.
    let cache = PackCache::new(GET_CACHE_BYTES);
    let reader = VaultReader::open(
        backend,
        &opened.ctx.ring,
        TreeRoots::from(&opened.root),
        ReadMode::Cached,
        Some(&cache),
    )
    .map_err(|e| VaultError::damage("opening the trees", &e))?;
    let entry = reader
        .entry(path.as_bytes())
        .map_err(|e| VaultError::damage("index lookup", &e))?
        .ok_or_else(|| VaultError::NotFound("NotFound: no such file in the vault".to_owned()))?;
    let EntryKind::File(file) = entry.kind() else {
        return Err(VaultError::Failed("that path is not a file".to_owned()));
    };
    let signers = signers_of(opened)?;
    let read = reader
        .open_file(file, &signers)
        .map_err(|e| VaultError::damage("opening the file", &e))?;
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get().min(8));
    let complete = read
        .read_ahead(threads, 2 * threads, |bytes| sink.write_all(bytes))
        .map_err(|stop| match stop {
            ParallelStop::Read(e) => VaultError::damage("reading a chunk", &e),
            ParallelStop::Sink(e) => VaultError::failed("writing the file", &e.kind()),
            _ => VaultError::Failed("the read stopped".to_owned()),
        })?;
    Ok(complete.plaintext_len)
}

/// The complete verified walk: every node of the index, key table and location tree, the pack
/// table and every manifest and chunk reference. Returns a one-line summary.
///
/// # Errors
///
/// [`VaultError::Damage`] with the exact error.
pub fn verify_all(backend: &dyn Backend, opened: &Opened) -> Result<String, VaultError> {
    let reader = VaultReader::open(
        backend,
        &opened.ctx.ring,
        TreeRoots::from(&opened.root),
        ReadMode::Uncached,
        None,
    )
    .map_err(|e| VaultError::damage("opening the trees", &e))?;
    let counts = reader
        .verify_trees()
        .map_err(|e| VaultError::damage("tree walk", &e))?;
    let signers = signers_of(opened)?;
    let shards = referenced_shards(
        backend,
        &opened.ctx.ring,
        &opened.root,
        &signers,
        WalkLimits::DEFAULT,
    )
    .map_err(|e| VaultError::damage("verified walk", &e))?;
    Ok(format!(
        "verified root {}: {} index entries, {} keys, {} locations, {} shards referenced",
        opened.root.root_seq().get(),
        counts.index,
        counts.key_table,
        counts.location,
        shards.len()
    ))
}
