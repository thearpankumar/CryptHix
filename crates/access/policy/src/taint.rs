//! Agent-write taint (M-24): which projects hold changes an agent tree made that nobody has
//! reviewed, so that the first secret read there is asked about.
//!
//! A project is the first `depth` directories of a path (`projects/app` for
//! `projects/app/src/main.rs` at depth 2). It is named by the tagged hashes of its directory
//! prefixes, so a record of the set holds no path (FS-84) and still tells a path inside a project
//! from one above it: two projects are *related* when one chain is a prefix of the other, which
//! errs towards asking (a write in `app/src` taints a secret read in `app`, and a file written at
//! the top of the vault taints everything).

use std::mem;

use crypthix_log::{MAX_TAINT_DEPTH, MAX_TAINT_PROJECTS, TaintSet};

use crate::denylog::tagged_hash;
use crate::rules::NormalPath;

/// The depth projects have unless a policy says otherwise.
pub const DEFAULT_PROJECT_DEPTH: usize = 2;
/// The most changed files listed for one project (the prompt shows them).
pub const MAX_LISTED_FILES: usize = 64;
/// The longest path kept in a list, in bytes; a longer one is counted and not kept.
pub const MAX_LISTED_PATH: usize = 1024;

/// The tags of the directory prefixes of a path, shortest first, at most `depth` of them.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ProjectKey(Vec<[u8; 32]>);

impl ProjectKey {
    /// The project of `path`: its directories (the last component is the file) up to `depth`.
    #[must_use]
    pub fn of(path: &NormalPath, depth: usize) -> Self {
        let folded = path.folded();
        let parts: Vec<&[u8]> = folded.split(|byte| *byte == b'/').collect();
        let dirs = parts
            .len()
            .saturating_sub(1)
            .min(depth.min(MAX_TAINT_DEPTH));
        let mut tags = Vec::with_capacity(dirs);
        let mut end = 0_usize;
        for part in parts.iter().take(dirs) {
            end += part.len() + usize::from(end != 0 || !tags.is_empty());
            tags.push(tagged_hash(
                "project",
                folded.get(..end).unwrap_or_default(),
            ));
        }
        Self(tags)
    }

    /// A key from the chain a record holds.
    #[must_use]
    pub fn from_tags(tags: Vec<[u8; 32]>) -> Self {
        Self(tags)
    }

    /// The chain.
    #[must_use]
    pub fn tags(&self) -> &[[u8; 32]] {
        &self.0
    }

    /// Whether one key is a prefix of the other (or they are equal): the root key, with no tags,
    /// is related to every key.
    #[must_use]
    pub fn related(&self, other: &Self) -> bool {
        let shared = self.0.len().min(other.0.len());
        self.0.get(..shared) == other.0.get(..shared)
    }
}

/// What marking a write did.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Marked {
    /// The project was tainted already; at most the file list changed.
    Already,
    /// The set of tainted projects changed: the caller must record it.
    NewProject,
}

/// The files an agent changed in the projects related to a path, for the prompt.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Changed {
    /// The files listed, at most [`MAX_LISTED_FILES`] for each project.
    pub files: Vec<Vec<u8>>,
    /// How many changed files the lists do not hold.
    pub more: u64,
    /// Whether the book knows of changes it has no list for (it was restored from a record, or
    /// the set collapsed to the whole vault).
    pub unlisted: bool,
}

/// Remembers `file` in a list of at most [`MAX_LISTED_FILES`]; a file that is not kept is counted.
fn keep(files: &mut Vec<Vec<u8>>, more: &mut u64, file: &[u8]) {
    if files.iter().any(|known| known == file) {
        return;
    }
    if file.len() <= MAX_LISTED_PATH && files.len() < MAX_LISTED_FILES {
        files.push(file.to_vec());
    } else {
        *more = more.saturating_add(1);
    }
}

struct Tainted {
    key: ProjectKey,
    files: Vec<Vec<u8>>,
    more: u64,
    unlisted: bool,
}

/// The projects with unreviewed agent changes.
pub struct TaintBook {
    depth: usize,
    all: bool,
    all_files: Vec<Vec<u8>>,
    all_more: u64,
    projects: Vec<Tainted>,
}

impl TaintBook {
    /// An empty book; `depth` is cut to [`MAX_TAINT_DEPTH`].
    #[must_use]
    pub fn new(depth: usize) -> Self {
        Self {
            depth: depth.min(MAX_TAINT_DEPTH),
            all: false,
            all_files: Vec::new(),
            all_more: 0,
            projects: Vec::new(),
        }
    }

    /// The book a record describes: the projects without their file lists.
    #[must_use]
    pub fn from_set(depth: usize, set: &TaintSet) -> Self {
        let mut book = Self::new(depth);
        book.all = set.all;
        book.projects = set
            .projects
            .iter()
            .map(|chain| Tainted {
                key: ProjectKey::from_tags(chain.clone()),
                files: Vec::new(),
                more: 0,
                unlisted: true,
            })
            .collect();
        book
    }

    /// The set to record.
    #[must_use]
    pub fn set(&self) -> TaintSet {
        TaintSet {
            all: self.all,
            projects: self
                .projects
                .iter()
                .map(|p| p.key.tags().to_vec())
                .collect(),
        }
    }

    /// Whether any project is tainted.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        !self.all && self.projects.is_empty()
    }

    /// Marks the project of `path` as holding an agent's change to it.
    pub fn mark(&mut self, path: &NormalPath) -> Marked {
        let file = path.as_bytes();
        if self.all {
            keep(&mut self.all_files, &mut self.all_more, file);
            return Marked::Already;
        }
        self.insert(&ProjectKey::of(path, self.depth), Some(file), false)
    }

    /// Adds what a record of the log holds to the book, without dropping anything the book
    /// holds that the log does not (an unwritten mark must survive a restore, M-24). The
    /// projects of the record have no file lists.
    pub fn merge(&mut self, set: &TaintSet) {
        if set.all && !self.all {
            let held = mem::take(&mut self.projects);
            self.collapse(held);
        }
        if self.all {
            return;
        }
        for chain in &set.projects {
            let key = ProjectKey::from_tags(chain.clone());
            if self.insert(&key, None, true) == Marked::NewProject && self.all {
                return;
            }
        }
    }

    /// Whether the book names every project and the whole vault of `set` and no more: what the
    /// log holds is all there is.
    #[must_use]
    pub fn is_held_by(&self, set: &TaintSet) -> bool {
        let mut mine = self.set();
        let mut theirs = set.clone();
        mine.projects.sort_unstable();
        theirs.projects.sort_unstable();
        mine == theirs
    }

    fn insert(&mut self, key: &ProjectKey, file: Option<&[u8]>, unlisted: bool) -> Marked {
        let covering = self
            .projects
            .iter_mut()
            .find(|p| p.key.tags().len() <= key.tags().len() && p.key.related(key));
        if let Some(project) = covering {
            if let Some(file) = file {
                keep(&mut project.files, &mut project.more, file);
            }
            project.unlisted |= unlisted;
            return Marked::Already;
        }
        // The new project is broader than the ones it covers: they join it.
        let mut merged = Tainted {
            key: key.clone(),
            files: Vec::new(),
            more: 0,
            unlisted,
        };
        let mut kept = Vec::with_capacity(self.projects.len());
        for project in self.projects.drain(..) {
            if key.related(&project.key) {
                merged.unlisted |= project.unlisted;
                merged.more = merged.more.saturating_add(project.more);
                for old in project.files {
                    keep(&mut merged.files, &mut merged.more, &old);
                }
            } else {
                kept.push(project);
            }
        }
        if let Some(file) = file {
            keep(&mut merged.files, &mut merged.more, file);
        }
        kept.push(merged);
        if kept.len() > MAX_TAINT_PROJECTS {
            // More places than a record can name: the whole vault is tainted.
            self.collapse(kept);
        } else {
            self.projects = kept;
        }
        Marked::NewProject
    }

    /// The whole vault is tainted; the files of `projects` stay in its list.
    fn collapse(&mut self, projects: Vec<Tainted>) {
        self.all = true;
        for project in projects {
            self.all_more = self.all_more.saturating_add(project.more);
            for old in project.files {
                keep(&mut self.all_files, &mut self.all_more, &old);
            }
        }
    }

    /// Whether a secret read at `path` meets unreviewed agent changes.
    #[must_use]
    pub fn is_tainted(&self, path: &NormalPath) -> bool {
        if self.all {
            return true;
        }
        if self.projects.is_empty() {
            return false;
        }
        let key = ProjectKey::of(path, self.depth);
        self.projects.iter().any(|p| p.key.related(&key))
    }

    /// The changed files of the projects related to `path`.
    #[must_use]
    pub fn changed(&self, path: &NormalPath) -> Changed {
        let key = ProjectKey::of(path, self.depth);
        let mut out = Changed::default();
        let mut add = |files: &[Vec<u8>], more: u64, unlisted: bool| {
            out.unlisted |= unlisted;
            out.more = out.more.saturating_add(more);
            for file in files {
                if out.files.len() < MAX_LISTED_FILES {
                    out.files.push(file.clone());
                } else {
                    out.more = out.more.saturating_add(1);
                }
            }
        };
        if self.all {
            add(&self.all_files, self.all_more, true);
        }
        for project in self.projects.iter().filter(|p| p.key.related(&key)) {
            add(&project.files, project.more, project.unlisted);
        }
        out
    }

    /// Forgets every taint: the user reviewed the changes.
    pub fn clear(&mut self) {
        self.all = false;
        self.all_files.clear();
        self.all_more = 0;
        self.projects.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(text: &str) -> NormalPath {
        NormalPath::parse(text.as_bytes()).expect("path")
    }

    fn book() -> TaintBook {
        TaintBook::new(2)
    }

    #[test]
    fn a_project_is_the_first_directories_of_a_path() {
        let a = ProjectKey::of(&path("projects/app/src/main.rs"), 2);
        let b = ProjectKey::of(&path("projects/app/.env"), 2);
        let c = ProjectKey::of(&path("projects/other/.env"), 2);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.tags().len(), 2);
        assert_eq!(
            ProjectKey::of(&path("projects/app/src/x"), 1).tags().len(),
            1
        );
        assert_eq!(
            ProjectKey::of(&path("a.rs"), 2).tags().len(),
            0,
            "a file at the top"
        );
        assert_eq!(ProjectKey::of(&path("p/a.rs"), 2).tags().len(), 1);
        assert_eq!(ProjectKey::of(&path("p/q/r/s/t.rs"), 0).tags().len(), 0);
        // Case is folded the way the policy folds it.
        assert_eq!(a, ProjectKey::of(&path("Projects/App/x"), 2));
    }

    #[test]
    fn two_keys_are_related_when_one_is_a_prefix_of_the_other() {
        let key = |text: &str| ProjectKey::of(&path(text), 4);
        let root = key("x.rs");
        let app = key("projects/app/x");
        let src = key("projects/app/src/x");
        let other = key("projects/other/x");
        assert!(app.related(&src) && src.related(&app));
        assert!(app.related(&app));
        assert!(root.related(&app) && app.related(&root));
        assert!(!app.related(&other) && !other.related(&src));
    }

    #[test]
    fn a_secret_in_a_project_is_tainted_after_an_agent_write_there_only() {
        let mut book = book();
        assert!(book.is_clean());
        assert!(!book.is_tainted(&path("projects/app/.env")));
        assert_eq!(
            book.mark(&path("projects/app/src/main.rs")),
            Marked::NewProject
        );
        assert!(!book.is_clean());
        assert!(book.is_tainted(&path("projects/app/.env")));
        assert!(book.is_tainted(&path("projects/app/sub/deeper/.env")));
        assert!(!book.is_tainted(&path("projects/other/.env")));
        assert_eq!(book.mark(&path("projects/app/src/lib.rs")), Marked::Already);
        // A secret at the top of the vault is related to every project.
        assert!(book.is_tainted(&path(".env")));
    }

    #[test]
    fn the_prompt_lists_the_files_with_a_bound() {
        let mut book = book();
        for n in 0..(MAX_LISTED_FILES + 5) {
            let _ = book.mark(&path(&format!("p/app/f{n}.rs")));
        }
        let _ = book.mark(&path("p/app/f0.rs"));
        let changed = book.changed(&path("p/app/.env"));
        assert_eq!(changed.files.len(), MAX_LISTED_FILES);
        assert_eq!(changed.more, 5);
        assert!(!changed.unlisted);
        assert_eq!(changed.files[0], b"p/app/f0.rs");
        assert_eq!(book.changed(&path("p/other/.env")), Changed::default());
        let long = format!("p/app/{}f", format!("{}/", "a".repeat(200)).repeat(6));
        assert!(long.len() > MAX_LISTED_PATH);
        let mut fresh = TaintBook::new(2);
        let _ = fresh.mark(&path(&long));
        let changed = fresh.changed(&path("p/app/.env"));
        assert_eq!((changed.files.len(), changed.more), (0, 1));
    }

    #[test]
    fn the_set_round_trips_and_a_restored_book_knows_it_has_no_list() {
        let mut book = book();
        let _ = book.mark(&path("a/x/f.rs"));
        let _ = book.mark(&path("b/y/f.rs"));
        let set = book.set();
        assert_eq!((set.all, set.projects.len()), (false, 2));
        let restored = TaintBook::from_set(2, &set);
        assert!(restored.is_tainted(&path("a/x/.env")));
        assert!(!restored.is_tainted(&path("c/z/.env")));
        let changed = restored.changed(&path("a/x/.env"));
        assert_eq!((changed.files.len(), changed.unlisted), (0, true));
        assert_eq!(restored.set(), set);
    }

    #[test]
    fn a_broader_project_swallows_the_narrower_ones_and_too_many_collapse_to_all() {
        let mut book = TaintBook::new(2);
        assert_eq!(book.mark(&path("p/a/f")), Marked::NewProject);
        assert_eq!(book.mark(&path("p/b/f")), Marked::NewProject);
        assert_eq!(book.set().projects.len(), 2);
        // A file directly in `p` is the project `p`, which covers both.
        assert_eq!(book.mark(&path("p/f")), Marked::NewProject);
        assert_eq!(book.set().projects.len(), 1);
        assert_eq!(book.mark(&path("p/c/f")), Marked::Already, "covered by p");
        let mut many = TaintBook::new(1);
        for n in 0..MAX_TAINT_PROJECTS {
            assert_eq!(many.mark(&path(&format!("d{n}/f"))), Marked::NewProject);
        }
        assert!(!many.set().all);
        assert_eq!(many.mark(&path("one-more/f")), Marked::NewProject);
        let set = many.set();
        assert!(set.all && set.projects.is_empty());
        assert!(many.is_tainted(&path("anywhere/at/all/.env")));
        assert_eq!(many.mark(&path("x/f")), Marked::Already);
        assert!(many.changed(&path("q/.env")).unlisted);
    }

    #[test]
    fn a_review_clears_everything() {
        let mut book = TaintBook::new(2);
        let _ = book.mark(&path("a/b/f"));
        book.clear();
        assert!(book.is_clean());
        assert!(!book.is_tainted(&path("a/b/.env")));
        assert_eq!(book.set(), TaintSet::default());
        assert_eq!(
            book.mark(&path("a/b/f")),
            Marked::NewProject,
            "a later write taints again"
        );
    }

    #[test]
    fn merging_a_record_keeps_what_the_book_holds_and_the_record_does_not() {
        let mut logged = book();
        let _ = logged.mark(&path("a/x/f.rs"));
        let record = logged.set();
        // The book wrote in `b/y` since the record was made.
        let mut live = book();
        let _ = live.mark(&path("a/x/f.rs"));
        let _ = live.mark(&path("b/y/g.rs"));
        let before = live.changed(&path("b/y/.env"));
        live.merge(&record);
        assert!(
            live.is_tainted(&path("b/y/.env")),
            "the unwritten mark stays"
        );
        assert!(live.is_tainted(&path("a/x/.env")));
        assert_eq!(live.changed(&path("b/y/.env")), before, "its list stays");
        assert!(!live.is_held_by(&record), "the log lacks the new project");
        // A book that holds nothing takes the record whole, with no list.
        let mut fresh = book();
        fresh.merge(&record);
        assert!(fresh.is_held_by(&record));
        assert!(fresh.changed(&path("a/x/.env")).unlisted);
        // The same record twice changes nothing.
        let again = fresh.set();
        fresh.merge(&record);
        assert_eq!(fresh.set(), again);
        // A record of the whole vault makes the book the whole vault.
        let mut small = book();
        let _ = small.mark(&path("q/r/f"));
        small.merge(&TaintSet {
            all: true,
            projects: Vec::new(),
        });
        assert!(small.is_tainted(&path("z/z/.env")));
        assert!(small.set().all);
    }
}
