//! Cross-ecosystem trusted-provider verification.
//!
//! Catalog types, manifest verification, and the two de-escalation layers live in
//! sibling modules; this file remains the module-root re-export shim.

const EMBEDDED_NPM_CATALOG: &str = include_str!("../rules/trusted_providers/npm.json");
const EMBEDDED_PYPI_CATALOG: &str = include_str!("../rules/trusted_providers/pypi.json");
const EMBEDDED_BROWSER_EXT_CATALOG: &str =
    include_str!("../rules/trusted_providers/browser_extensions.json");
const EMBEDDED_IDE_EXT_CATALOG: &str =
    include_str!("../rules/trusted_providers/ide_extensions.json");
const EMBEDDED_BREW_SKILLS_CATALOG: &str =
    include_str!("../rules/trusted_providers/homebrew_and_skills.json");

mod catalogs;
mod layers;
mod verify;

#[cfg(test)]
mod tests;

pub use catalogs::{global_catalogs, UnifiedTrustedCatalogs, VerifiedProviderMatch};
pub use layers::{
    deescalate_trusted_provider_binary_findings, has_hard_compromise_invariant,
    has_hard_compromise_invariant_in_findings, has_provenance_takeover_signal,
    reconcile_trusted_provider_mid_provenance, reconcile_trusted_provider_post_binary,
    reconcile_trusted_provider_post_provenance, restore_trusted_provider_findings,
    verify_trusted_provider_findings, PostBinaryTrustedProviderOutcome,
    PostProvenanceTrustedProviderOutcome, TrustedProviderDeescalation,
};
pub(crate) use verify::{extract_http_urls, verify_artifact_provenance};
