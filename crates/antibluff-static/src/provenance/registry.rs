//! Registry provenance: publisher changes, package age, hook introduction.
//!
//! Everything here is derived from registry metadata recorded by `antibluff-fetch`
//! (`artifact.metadata`). Local targets carry no registry metadata and produce no findings.

mod checks;

use super::release_diff::is_strong;
use antibluff_core::{
    evidence_class, Confidence, DetectionEngine, EvidenceClass, ExtractedArtifact, Finding,
    Severity, ThreatCategory,
};
use chrono::{DateTime, Utc};
use serde_json::Value;
use std::collections::BTreeSet;

/// A package whose first release is younger than this is "brand new".
pub(super) const NEW_PACKAGE_MAX_AGE_DAYS: i64 = 7;
/// Lifecycle scripts that run on the *consumer's* machine when the package is installed from the
/// registry. `prepare`/`prepack` only run in the maintainer's checkout and are not install hooks.
pub(super) const INSTALL_HOOKS: &[&str] = &["preinstall", "install", "postinstall"];
/// Suppression of long-standing capability findings requires the previous release carrying the
/// same finding to be at least this old and the package to have at least this many releases.
pub(super) const ESTABLISHED_PREVIOUS_MIN_AGE_DAYS: i64 = 30;
pub(super) const ESTABLISHED_MIN_VERSIONS: u64 = 3;
/// A package name that has been on the registry this long, with [`ESTABLISHED_MIN_VERSIONS`]
/// releases, is not a throwaway placeholder registered for a squat.
pub(super) const ESTABLISHED_NAME_MIN_AGE_DAYS: i64 = 180;
/// A package name this old is treated as established even with one or two releases.
pub const LONG_STANDING_NAME_MIN_AGE_DAYS: i64 = 730;

pub(super) fn parse_ts(v: Option<&Value>) -> Option<DateTime<Utc>> {
    v.and_then(|v| v.as_str())
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc))
}

pub(super) fn str_set(v: Option<&Value>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Some(arr) = v.and_then(|v| v.as_array()) else {
        return out;
    };
    for item in arr {
        let name = item
            .get("name")
            .and_then(|n| n.as_str())
            .or_else(|| item.as_str());
        if let Some(n) = name {
            out.insert(n.to_ascii_lowercase());
        }
    }
    out
}

pub fn is_provenance_attested(artifact: &ExtractedArtifact) -> bool {
    artifact
        .metadata
        .get("provenance_attested")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

pub(super) fn provenance_finding(
    rule_id: &str,
    title: &str,
    description: String,
    severity: Severity,
    confidence: Confidence,
    evidence: Option<String>,
) -> Finding {
    Finding {
        rule_id: rule_id.to_string(),
        title: title.to_string(),
        description,
        severity,
        confidence,
        category: ThreatCategory::SupplyChainProvenance,
        engine: DetectionEngine::ManifestAudit,
        file_path: None,
        file_kind: None,
        start_line: None,
        end_line: None,
        evidence_snippet: evidence,
        cve_ids: vec![],
        cwe_ids: vec!["CWE-1357".to_string()],
        remediation: Some(
            "Verify the release on the registry: publisher account, publish date, source repository and attestation before installing."
                .to_string(),
        ),
    }
}

/// Signals available from registry metadata alone (no previous-release download needed).
///
/// `current_findings` are the content findings already produced for this release; provenance
/// context that is only meaningful *next to* a behavioural indicator (a publisher change) is
/// emitted at a strong tier only when such an indicator exists.
pub fn analyze_registry_provenance(
    artifact: &ExtractedArtifact,
    current_findings: &[Finding],
    now: DateTime<Utc>,
) -> Vec<Finding> {
    let mut out = Vec::new();
    if artifact.metadata.is_empty() {
        return out;
    }
    let attested = is_provenance_attested(artifact);
    let has_strong_behavioural = current_findings.iter().any(|f| {
        is_strong(f)
            && !matches!(
                evidence_class(f),
                EvidenceClass::Provenance | EvidenceClass::Vulnerability | EvidenceClass::Other
            )
    });

    checks::check_new_package(artifact, now, &mut out);
    checks::check_publisher_change(artifact, attested, has_strong_behavioural, &mut out);
    checks::check_hook_introduced(artifact, attested, has_strong_behavioural, &mut out);

    out
}
