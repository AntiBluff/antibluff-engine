//! Package name/version inference and version ordering across ecosystems.

mod infer;
mod ordering;

pub(crate) use infer::infer_package_name_and_version;
#[cfg(test)]
pub(crate) use ordering::{compare_versions, is_prerelease};
pub(crate) use ordering::{established_cutoff, established_release, previous_release};
