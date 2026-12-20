//! antibluff-core: shared domain types for the scan pipeline.
//!
//! `models.rs` remains the crate-root re-export shim so every existing
//! `antibluff_core::X` path keeps working; the definitions live in `models/`.

mod artifact_files;
mod ecosystem;
mod enums;
mod finding;
mod report;
mod scoring;
mod target;

pub use artifact_files::*;
pub use ecosystem::*;
pub use enums::*;
pub use finding::*;
pub use report::*;
pub use scoring::*;
pub use target::*;

#[cfg(test)]
mod report_tests;
#[cfg(test)]
mod scoring_tests;
