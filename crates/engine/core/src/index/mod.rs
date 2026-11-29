//! The path index (format spec 12).
//!
//! Only the path rules of FS-71 are here so far; the index tree, the entries of FS-73 and the
//! root's commitment to them come with the rest of the encrypt pipeline.

mod path;

pub use path::{MAX_COMPONENT_LEN, MAX_PATH_LEN, validate_path};
