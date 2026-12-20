//! Registry provenance and release-diff analysis.
//!
//! `provenance.rs` remains the module-root re-export shim.

//! Registry provenance signals.
//!
//! Everything here is derived from registry metadata recorded by `antibluff-fetch`
//! (`artifact.metadata`) and from a diff against the release published immediately before the
//! scanned one. None of it inspects package *content* for malice; it answers the questions a
//! reviewer asks after a static hit: "is this package brand new?", "who published it?", "did
//! this behaviour exist in the previous release, or did it just appear?".
//!
//! Local targets (directories, archives) carry no registry metadata and produce no findings.

mod registry;
mod release_diff;

pub use registry::{analyze_registry_provenance, is_provenance_attested};
pub use release_diff::{
    analyze_release_diff, deescalate_established_placeholders,
    deescalate_verified_year_old_release, hook_command_has_inline_payload,
    recheck_behavioural_corroboration, release_diff_can_change_report, suppress_long_standing,
    LONG_STANDING_MARK, UNCHANGED_CREDENTIAL_MARK,
};

#[cfg(test)]
mod tests;
