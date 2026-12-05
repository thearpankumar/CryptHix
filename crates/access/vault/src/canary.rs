//! Placing the canaries in a vault and finding them again (A6, A-14).

use std::io::Cursor;

use crypthix_guard::CanaryRegistry;
use crypthix_guard::canary::{CanaryKind, FileSample, plan};
use crypthix_log::{CanarySet, Draft, KIND_GUARD_ALERT};

use crate::error::VaultError;
use crate::fs::{FsChange, FsKind};
use crate::held::HeldVault;

/// What a placement did.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Placed {
    /// The hashes of the canaries' paths the vault holds now, sorted; empty when it has none.
    pub hashes: Vec<[u8; 32]>,
    /// The root that holds them, or the current root when nothing was placed.
    pub root_seq: u64,
    /// Whether this call put them there.
    pub placed: bool,
}

impl Placed {
    /// How many canaries the vault holds now.
    #[must_use]
    pub fn count(&self) -> usize {
        self.hashes.len()
    }
}

/// How many real files the vault needs before canaries are planned from it. With fewer, the
/// sample is too thin to imitate (the decoys would be the only files with their sizes and times),
/// so placement waits for the user's own files (T-23, M-23).
pub const MIN_REAL_FILES: usize = 8;

/// The most entries a walk of the vault looks at to learn what its files look like.
const SAMPLE_LIMIT: usize = 20_000;
/// The most children asked for at once.
const PAGE: usize = 1024;

/// The state of one walk of the tree for samples.
#[derive(Default)]
struct Walk {
    out: Vec<FileSample>,
    dirs: Vec<Vec<u8>>,
    seen: usize,
}

impl HeldVault {
    /// What the vault's real files look like, from a bounded walk of the tree.
    fn samples(&self, now: u64) -> Vec<FileSample> {
        let mut walk = Walk {
            dirs: vec![Vec::new()],
            ..Walk::default()
        };
        while let Some(dir) = walk.dirs.pop() {
            self.sample_dir(&dir, now, &mut walk);
            if walk.seen >= SAMPLE_LIMIT {
                break;
            }
        }
        walk.out
    }

    fn sample_dir(&self, dir: &[u8], now: u64, walk: &mut Walk) {
        let Walk { out, dirs, seen } = walk;
        let mut after: Option<Vec<u8>> = None;
        while let Ok(page) = self.fs_children(dir, after.as_deref(), PAGE) {
            let Some(last) = page.last() else { break };
            after = Some(last.name.clone());
            for child in &page {
                *seen += 1;
                let path = if dir.is_empty() {
                    child.name.clone()
                } else {
                    [dir, b"/", child.name.as_slice()].concat()
                };
                match child.kind {
                    FsKind::Dir => dirs.push(path),
                    FsKind::File => {
                        if let Ok(Some(stat)) = self.fs_stat(&path) {
                            out.push(FileSample {
                                dir: dir.to_vec(),
                                size: stat.size,
                                mtime: stat.mtime_ns.map_or(now, |ns| ns / 1_000_000_000),
                                mode: u32::from(stat.mode.unwrap_or(0o644)),
                            });
                        }
                    }
                    FsKind::Symlink => {}
                }
            }
            if *seen >= SAMPLE_LIMIT || page.len() < PAGE {
                break;
            }
        }
    }

    /// Puts the canaries in the vault, once: the plan comes from the canary seed and the shape of
    /// the vault's real files, the files and the record that names them (by path hash) land in
    /// one commit, and a vault that already has a set is left as it is. A vault with fewer than
    /// [`MIN_REAL_FILES`] real files gets none yet: the call is made again later. The canaries
    /// are written below the policy, as the vault owner's own files (the mount's decider judges
    /// the programs that read them, not the placement).
    ///
    /// # Errors
    ///
    /// [`VaultError`] as a commit.
    pub fn place_canaries(&mut self, now: u64) -> Result<Placed, VaultError> {
        if let Some(set) = self.latest_canaries()?
            && !set.hashes.is_empty()
        {
            return Ok(Placed {
                hashes: set.hashes,
                root_seq: self.summary().root_seq,
                placed: false,
            });
        }
        let samples = self.samples(now);
        let nothing = |vault: &Self| Placed {
            hashes: Vec::new(),
            root_seq: vault.summary().root_seq,
            placed: false,
        };
        if samples.len() < MIN_REAL_FILES {
            return Ok(nothing(self));
        }
        let plan = {
            let taken = |path: &[u8]| matches!(self.fs_stat(path), Ok(Some(_)) | Err(_));
            plan(&self.opened.ctx.canary_seed, &samples, now, &taken)
        };
        if plan.is_empty() {
            return Ok(nothing(self));
        }
        let mut registry = CanaryRegistry::new();
        for canary in &plan {
            registry.insert(&canary.path, canary.kind);
        }
        let set = CanarySet {
            hashes: registry.hashes(),
        };
        let hashes = set.hashes.clone();
        let mut changes: Vec<FsChange<'_>> = Vec::new();
        let mut made: Vec<Vec<u8>> = Vec::new();
        for canary in &plan {
            let mut dir = Vec::new();
            for part in parent_of(&canary.path)
                .split(|b| *b == b'/')
                .filter(|p| !p.is_empty())
            {
                if !dir.is_empty() {
                    dir.push(b'/');
                }
                dir.extend_from_slice(part);
                if !made.contains(&dir) && !matches!(self.fs_stat(&dir), Ok(Some(_))) {
                    made.push(dir.clone());
                    changes.push(FsChange::Mkdir(dir.clone()));
                }
            }
            changes.push(FsChange::Put {
                path: canary.path.clone(),
                secret: !matches!(canary.kind, CanaryKind::Document),
                mode: u16::try_from(canary.mode).unwrap_or(0o600),
                mtime_ns: canary
                    .mtime
                    .saturating_mul(1_000_000_000)
                    .saturating_add(u64::from(canary.mtime_nanos)),
                source: Box::new(Cursor::new(canary.content.clone())),
            });
        }
        let entry = Draft {
            kind: KIND_GUARD_ALERT,
            details: set
                .encode()
                .map_err(|e| VaultError::failed("canary set", &e))?,
        };
        let root_seq = self.fs_commit_logged(changes, now, vec![entry])?;
        Ok(Placed {
            hashes,
            root_seq,
            placed: true,
        })
    }

    /// The newest set of canaries the log names, if any.
    ///
    /// # Errors
    ///
    /// [`VaultError`] for damage to the log.
    pub fn latest_canaries(&self) -> Result<Option<CanarySet>, VaultError> {
        self.check_current()?;
        crate::log::latest_canaries(&self.backend, &self.opened)
    }
}

/// The folder part of a path, without the last name.
fn parent_of(path: &[u8]) -> &[u8] {
    path.iter()
        .rposition(|b| *b == b'/')
        .map_or(&[][..], |at| &path[..at])
}
