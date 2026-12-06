//! The CryptHix test-vector generator (format spec section 20).
//!
//! It writes every `crypthix/v0/tv-*.json` file byte for byte, builds the input bytes by hand
//! rather than through `crypthix-types`, so the vectors stay independent of the decoder they
//! test, and lists every vector input as a fuzz seed. TV-04 and TV-05 draw their inputs from the
//! seeded `test-rng` stream of `crypthix-crypto` (FS-94) and compute their outputs with this
//! crate's own reading of format spec section 7 ([`cx`]), never with `crypthix-crypto`'s
//! primitives, so the two implementations check each other.

mod cbor;
mod cdc;
mod check;
mod cx;
mod inner;
mod json;
mod keyfiles;
mod labels;
mod padme;
mod pre;
mod root_seeds;
mod seed;
mod split;
mod test_case;
mod tv02;
mod tv03;
mod tv04;
mod tv05;
mod tv06;
mod tv07;
mod tv08;
mod tv09;
mod tv10;
mod tv10_candidates;
mod tv10_split;
mod tv11;
mod tv12;
mod tv13;
mod tv14;
mod tv15;
mod tv16;
mod tv17;
mod tv18;
mod tv19;
mod tv20;
mod tv20_file;
mod tv20_vault;
mod tv21;
mod tv21_index;
mod tv21_split;
mod tv22;
mod tv23;
mod tv24;
mod tv25;
mod tv26;
mod vector_set;
mod zstd_frame;

pub use check::{Mismatch, Problem, check};
pub use json::Json;
pub use seed::{Seed, SeedTarget, seeds};
pub use vector_set::{VectorSet, sets};
