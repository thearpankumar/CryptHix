//! Where copies of protected files leak outside the vault, and what to do about each (A9, M-27).
//!
//! Everything here runs in the process of the user who asks (the command line) or in the
//! decider (a fixed set of questions about the machine, never about the user's home); nothing
//! here holds a key, reads the vault or opens a protected path. Each function takes the root of
//! the tree it inspects, so a test builds a small fake `/sys` and `/proc` and needs no device.
//!
//! A [`Finding`] names a place and a fix. It never carries a name or a byte of what the places
//! hold, and never a path inside a vault: a place that is counted (a `/tmp` with swap files in
//! it) is counted, not listed.

pub mod caches;
mod finding;
mod read;
mod scan;
pub mod stores;
pub mod swap;
#[cfg(test)]
mod test_tree;

pub use finding::{Category, Finding};
pub use read::{MAX_TEXT, read_text};
pub use scan::{Scan, inside, scan};
