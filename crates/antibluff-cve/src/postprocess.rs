use antibluff_core::{Confidence, DetectionEngine, Ecosystem, Finding, Severity, ThreatCategory};

#[must_use]
pub(crate) fn osv_incomplete_finding(description: &str) -> Finding {
    Finding {
        rule_id: "OSV-SCAN-INCOMPLETE-001".to_string(),
        title: "OSV advisory lookup was incomplete (network or service error)".to_string(),
        description: description.to_string(),
        severity: Severity::Low,
        confidence: Confidence::Low,
        category: ThreatCategory::KnownCve,
        engine: DetectionEngine::OsvCve,
        file_path: None,
        file_kind: None,
        start_line: None,
        end_line: None,
        evidence_snippet: None,
        cve_ids: Vec::new(),
        cwe_ids: Vec::new(),
        remediation: Some(
            "Re-scan with network access to api.osv.dev to complete the advisory check."
                .to_string(),
        ),
    }
}

/// Downgrade a MAL advisory against a manifest-DECLARED dependency of an ecosystem whose installer
/// never resolves declared dependencies to Medium context; bundled libraries and installing
/// ecosystems stay at full strength.
pub(crate) fn downgrade_declared_dep_mal_for_non_installing_ecosystems(
    findings: &mut [Finding],
    ecosystem: Ecosystem,
) {
    if installer_installs_declared_dependencies(ecosystem) {
        return;
    }
    for f in findings.iter_mut() {
        if f.category == ThreatCategory::MaliciousAdvisory
            && f.file_path.as_deref() == Some("manifest/dependencies")
            && f.severity > Severity::Medium
        {
            f.severity = Severity::Medium;
            f.confidence = Confidence::Medium;
            f.description.push_str(
                " Downgraded to context: this ecosystem's installer does not resolve declared dependencies, so this package is referenced but never executed by installing the scanned artifact.",
            );
        }
    }
}

/// Whether the ecosystem's installer resolves and installs manifest-declared dependencies
/// on the consumer's machine. `LocalPath` stays conservative (full strength).
fn installer_installs_declared_dependencies(ecosystem: Ecosystem) -> bool {
    matches!(
        ecosystem,
        Ecosystem::Npm
            | Ecosystem::PyPi
            | Ecosystem::InsomniaPlugin
            | Ecosystem::Homebrew
            | Ecosystem::ComfyUi
            | Ecosystem::LocalPath
    )
}

/// Deduplicate OSV advisories (`GHSA-*`, `PYSEC-*`, `CVE-*`) that refer to the same underlying vulnerability
/// on the same package by merging any findings that share an alias in `cve_ids` (keeping the highest severity).
#[must_use]
pub(crate) fn deduplicate_osv_alias_findings(findings: Vec<Finding>) -> Vec<Finding> {
    let mut merged: Vec<Finding> = Vec::with_capacity(findings.len());

    for f in findings {
        let pkg_scope = f
            .evidence_snippet
            .as_deref()
            .and_then(|s| s.split(',').next())
            .unwrap_or("");

        if let Some(existing) = merged.iter_mut().find(|m| {
            let m_pkg_scope = m
                .evidence_snippet
                .as_deref()
                .and_then(|s| s.split(',').next())
                .unwrap_or("");
            m_pkg_scope == pkg_scope
                && !f.cve_ids.is_empty()
                && f.cve_ids.iter().any(|id| m.cve_ids.contains(id))
        }) {
            if f.severity > existing.severity {
                existing.severity = f.severity;
            }
            if f.category == ThreatCategory::MaliciousAdvisory {
                existing.category = ThreatCategory::MaliciousAdvisory;
            }
            for id in f.cve_ids {
                if !existing.cve_ids.contains(&id) {
                    existing.cve_ids.push(id);
                }
            }
            for cwe in f.cwe_ids {
                if !existing.cwe_ids.contains(&cwe) {
                    existing.cwe_ids.push(cwe);
                }
            }
        } else {
            merged.push(f);
        }
    }

    merged
}
