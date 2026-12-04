//! The per-program policy engine (A2): rules by program and path.

mod normal_path;
mod path_error;
mod pattern;

pub use normal_path::{MAX_SEGMENTS, NormalPath};
pub use path_error::PathError;
pub use pattern::{MAX_PATTERN_LEN, MAX_PATTERN_SEGMENTS, Pattern};
