//! Evidence classification, hard-compromise invariants, and the score/verdict rules.

mod context;
mod evidence;
mod verdict;

use serde::{Deserialize, Serialize};

pub use context::{evidence_class_in_context, is_manifest_path};
pub use evidence::{
    evidence_class, is_hard_invariant, is_native_binary_finding, is_probably_native_binary_path,
};

/// Independent class of evidence a finding contributes. A `MALICIOUS_OR_CRITICAL` verdict
/// requires either a hard invariant or corroboration from at least two distinct classes, so a
/// single heuristic firing repeatedly (e.g. the same co-occurrence pattern in 13 files) can
/// never flip a package to malicious on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceClass {
    /// Known vulnerability advisory (CVE/GHSA) or static zero-day vulnerability candidate; not malware evidence
    Vulnerability,
    /// `MAL-*` malicious package advisory
    MaliciousAdvisory,
    /// Deterministic hard compromise indicator (reverse shell, miner, decoded command payload, trojan-source, stego, zero-width spoofing)
    HardInvariant,
    /// Install-time / import-time execution (lifecycle hooks, `.pth`, top-level side effects)
    InstallHook,
    /// Packing, encoding, or obfuscation
    Obfuscation,
    /// Credential/environment/session data reaching a network sink
    CredentialExfiltration,
    /// Decoded payload / network / staging reaching an execution sink, C2 pipelines, persistence
    CodeExecution,
    /// Native binary capability or string indicators
    BinaryCapability,
    /// Manifest / dependency graph anomalies (phantom deps, hollow packages, identity mismatch, broken entrypoints)
    ManifestAnomaly,
    /// Dangerous browser-extension permission, or an Obsidian / Figma plugin manifest capability
    /// (`MANIFEST-EXT-*`, `MANIFEST-OBSIDIAN-*`, `MANIFEST-FIGMA-*`)
    ExtensionPermission,
    /// LLM semantic auditor confirmed malicious behavior
    LlmVerified,
    /// Registry provenance: brand-new package, publisher not among previous maintainers, install
    /// hook or strong indicator introduced since the previous release
    Provenance,
    Other,
}
