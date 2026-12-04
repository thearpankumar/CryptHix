//! The per-program policy engine (A2): rules by program and path.

mod class;
mod decide;
mod decision;
mod defaults;
mod normal_path;
mod path_error;
mod pattern;
mod pattern_index;
mod policy;
mod policy_error;
mod program_ref;

pub use class::PathClass;
pub use decision::{Decision, Operation, Reason, Verdict};
pub use normal_path::{MAX_SEGMENTS, NormalPath};
pub use path_error::PathError;
pub use pattern::{MAX_PATTERN_LEN, MAX_PATTERN_SEGMENTS, Pattern};
pub use pattern_index::PatternIndex;
pub use policy::{MAX_POLICY_BYTES, MAX_PROGRAMS, MAX_PROGRAMS_PER_LIST, MAX_RULES, Policy};
pub use policy_error::PolicyError;
pub use program_ref::{ProgramKind, ProgramRef, launch_is_untrusted};
