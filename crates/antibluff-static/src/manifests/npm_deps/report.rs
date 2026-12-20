//! Reporting for npm install anomalies (`analyze_npm_install_anomalies`).

use super::super::ManifestAnalysisOutput;
use super::anomalies::npm_install_anomalies;
use antibluff_core::{
    Confidence, DetectionEngine, ExtractedArtifact, Finding, Severity, ThreatCategory,
};

/// Report the install anomalies that are strong enough to act on.
///
/// - An install hook that runs a script the package does not contain (or an empty one), with
///   nothing in the command to tolerate the failure: HIGH. What the hook runs cannot be
///   reviewed, and an honest package in this state fails to install. With a `||` fallback the
///   finding is MEDIUM: a development-only hook that is a no-op for consumers looks like that.
/// - A git or URL dependency that the previous release did not have: HIGH. A release of an
///   existing package that starts pulling code from outside the registry is how an install-time
///   payload is attached without touching the package's own files, and a commit pin does not
///   help: it names whatever commit the publisher chose, in any fork of the repository.
///
/// A remote dependency with no earlier release to compare with is left to
/// `MANIFEST-NPM-URLDEP-001` and to the audit stage.
pub fn analyze_npm_install_anomalies(artifact: &ExtractedArtifact) -> ManifestAnalysisOutput {
    let mut out = ManifestAnalysisOutput::default();
    for anomaly in npm_install_anomalies(artifact) {
        let (rule_id, title, description, severity, confidence, remediation) = match anomaly.kind {
            "dependency_outside_registry" => {
                let Some(previous) = &anomaly.introduced_since else {
                    continue;
                };
                (
                    "MANIFEST-NPM-URLDEP-001",
                    "Git or URL Dependency Introduced in This Release".to_string(),
                    format!(
                        "Package '{}' now installs a dependency from outside the registry ({}); release {} did not. The code that runs at install time is whatever that location serves, including its own install scripts, and it is not part of this archive.",
                        artifact.resolved_name, anomaly.detail, previous
                    ),
                    Severity::High,
                    Confidence::High,
                    "Do not install this release until the new dependency and the commit or URL it points at have been reviewed.",
                )
            }
            kind => {
                let state = if kind == "install_hook_target_empty" {
                    "is empty"
                } else {
                    "is not in the package"
                };
                let (severity, confidence) = if anomaly.tolerant {
                    (Severity::Medium, Confidence::Medium)
                } else {
                    (Severity::High, Confidence::High)
                };
                (
                    "MANIFEST-NPM-HOOK-TARGET-001",
                    if kind == "install_hook_target_empty" {
                        "Install Hook Runs an Empty Script".to_string()
                    } else {
                        "Install Hook Runs a Script the Package Does Not Ship".to_string()
                    },
                    format!(
                        "Package '{}' runs `{}` at install time, but the script it names {}. What the hook does cannot be reviewed from this archive.{}",
                        artifact.resolved_name,
                        anomaly.detail,
                        state,
                        if anomaly.tolerant {
                            " The command tolerates the failure, as a development-only hook does."
                        } else {
                            ""
                        }
                    ),
                    severity,
                    confidence,
                    "Install with `--ignore-scripts`, or find out where the script the hook names comes from.",
                )
            }
        };
        out.findings.push(Finding {
            rule_id: rule_id.to_string(),
            title,
            description,
            severity,
            confidence,
            category: ThreatCategory::InstallHookExecution,
            engine: DetectionEngine::ManifestAudit,
            file_path: Some(anomaly.manifest_path),
            file_kind: None,
            start_line: Some(1),
            end_line: Some(1),
            evidence_snippet: Some(anomaly.detail),
            cve_ids: vec![],
            cwe_ids: vec!["CWE-829".to_string()],
            remediation: Some(remediation.to_string()),
        });
    }
    out
}
