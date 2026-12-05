//! Placing the canaries in a vault and finding them again (A6, A-14).

use std::io::Cursor;

use crypthix_guard::CanaryRegistry;
use crypthix_guard::canary::{CanaryKind, FileSample, plan};
use crypthix_log::{CanarySet, Draft, KIND_GUARD_ALERT};

use crate::error::VaultError;
use crate::fs::{FsChange, FsKind};
use crate::held::HeldVault;

/// What a placement did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Placed {
    /// How many canaries the vault holds now.
    pub count: usize,
    /// The root that holds them, or the current root when nothing was placed.
    pub root_seq: u64,
    /// Whether this call put them there.
    pub placed: bool,
}

/// The most entries a walk of the vault looks at to learn what its files look like.
const SAMPLE_LIMIT: usize = 20_000;
/// The most children asked for at once.
const PAGE: usize = 1024;

impl HeldVault {
    /// What the vault's real files look like, from a bounded walk of the tree.
    fn samples(&self, now: u64) -> Vec<FileSample> {
        let mut out = Vec::new();
        let mut dirs: Vec<Vec<u8>> = vec![Vec::new()];
        let mut seen = 0_usize;
        while let Some(dir) = dirs.pop() {
            self.sample_dir(&dir, now, (&mut out, &mut dirs), &mut seen);
            if seen >= SAMPLE_LIMIT {
                break;
            }
        }
        out
    }

    fn sample_dir(
        &self,
        dir: &[u8],
        now: u64,
        (out, dirs): (&mut Vec<FileSample>, &mut Vec<Vec<u8>>),
        seen: &mut usize,
    ) {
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
    /// one commit, and a vault that already has a set is left as it is.
    ///
    /// # Errors
    ///
    /// [`VaultError`] as a commit.
    pub fn place_canaries(&mut self, now: u64) -> Result<Placed, VaultError> {
        if let Some(set) = self.latest_canaries()?
            && !set.hashes.is_empty()
        {
            return Ok(Placed {
                count: set.hashes.len(),
                root_seq: self.summary().root_seq,
                placed: false,
            });
        }
        let samples = self.samples(now);
        let plan = {
            let taken = |path: &[u8]| matches!(self.fs_stat(path), Ok(Some(_)) | Err(_));
            plan(&self.opened.ctx.canary_seed, &samples, now, &taken)
        };
        if plan.is_empty() {
            return Ok(Placed {
                count: 0,
                root_seq: self.summary().root_seq,
                placed: false,
            });
        }
        let mut registry = CanaryRegistry::new();
        for canary in &plan {
            registry.insert(&canary.path, canary.kind);
        }
        let set = CanarySet {
            hashes: registry.hashes(),
        };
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
                mtime_ns: canary.mtime.saturating_mul(1_000_000_000),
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
            count: plan.len(),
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
