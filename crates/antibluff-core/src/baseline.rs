//! CI baseline loading and finding suppression.
//!
//! Loads finding fingerprints from prior JSON `ScanReport` files (single report or array)
//! or SARIF 2.1.0 documents (`partialFingerprints`), and marks matching findings as
//! suppressed on a `ScanReport` so CI gates (`--fail-on`) evaluate only newly introduced
//! findings.

use crate::models::{
    compute_finding_fingerprint, Finding, RiskVerdict, ScanReport, SuppressedFinding,
};
use crate::sarif::{primary_location_hash, SARIF_BASELINE_FINGERPRINT_KEY};
use anyhow::{anyhow, Context, Result};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// Suppression reason recorded on `SuppressedFinding` entries matched by a CI baseline.
pub const BASELINE_SUPPRESSION_REASON: &str = "baseline";

/// Summary of applying a [`Baseline`] to a [`ScanReport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BaselineDiffSummary {
    pub total_findings: usize,
    pub suppressed_findings: usize,
    pub new_findings: usize,
    pub effective_risk_score: u32,
    pub effective_verdict: RiskVerdict,
}

/// Set of known finding fingerprints loaded from a prior JSON or SARIF scan report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Baseline {
    fingerprints: BTreeSet<String>,
    sarif_location_hashes: BTreeSet<String>,
}

impl Baseline {
    /// Load a baseline from a JSON `ScanReport` (single object or array) or SARIF 2.1.0 file.
    pub fn from_path(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read baseline file {}", path.display()))?;
        Self::parse(&raw)
            .with_context(|| format!("failed to parse baseline file {}", path.display()))
    }

    /// Parse a baseline from JSON text (single `ScanReport`, `Vec<ScanReport>`, or SARIF 2.1.0).
    pub fn parse(raw: &str) -> Result<Self> {
        let value: Value = serde_json::from_str(raw).context("baseline is not valid JSON")?;
        Self::from_json_value(&value)
    }

    /// Build a baseline directly from in-memory scan reports.
    #[must_use]
    pub fn from_reports(reports: &[ScanReport]) -> Self {
        let mut baseline = Self::default();
        for report in reports {
            baseline.insert_report(report);
        }
        baseline
    }

    /// Total number of distinct fingerprints loaded into this baseline.
    #[must_use]
    pub fn len(&self) -> usize {
        self.fingerprints.len() + self.sarif_location_hashes.len()
    }

    /// Returns `true` when no fingerprints were loaded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.fingerprints.is_empty() && self.sarif_location_hashes.is_empty()
    }

    /// Returns `true` if `finding` matches any entry in this baseline.
    #[must_use]
    pub fn matches(&self, finding: &Finding, resolved_name: &str) -> bool {
        let fp = finding.fingerprint();
        if self.fingerprints.contains(&fp) {
            return true;
        }
        if !self.sarif_location_hashes.is_empty() {
            let loc_hash = primary_location_hash(finding, resolved_name);
            if self.sarif_location_hashes.contains(&loc_hash) {
                return true;
            }
        }
        false
    }

    /// Apply this baseline to `report`, populating `report.suppressions` for all matching
    /// findings and returning the effective post-baseline summary.
    pub fn apply(&self, report: &mut ScanReport) -> BaselineDiffSummary {
        let resolved_name = report.resolved_name.clone();
        let mut suppressions = Vec::new();
        for finding in &report.findings {
            if self.matches(finding, &resolved_name) {
                suppressions.push(SuppressedFinding {
                    fingerprint: finding.fingerprint(),
                    rule_id: finding.rule_id.clone(),
                    file_path: finding.file_path.clone(),
                    title: finding.title.clone(),
                    reason: BASELINE_SUPPRESSION_REASON.to_string(),
                });
            }
        }
        report.suppressions = suppressions;

        let total_findings = report.findings.len();
        let suppressed_findings = report.suppressions.len();
        let new_findings = total_findings.saturating_sub(suppressed_findings);
        let (effective_risk_score, effective_verdict) = report.effective_score_and_verdict();

        BaselineDiffSummary {
            total_findings,
            suppressed_findings,
            new_findings,
            effective_risk_score,
            effective_verdict,
        }
    }

    fn insert_report(&mut self, report: &ScanReport) {
        for finding in &report.findings {
            self.fingerprints.insert(finding.fingerprint());
        }
        for suppressed in &report.suppressions {
            if !suppressed.fingerprint.trim().is_empty() {
                self.fingerprints
                    .insert(suppressed.fingerprint.trim().to_string());
            }
        }
    }

    fn from_json_value(value: &Value) -> Result<Self> {
        if let Some(arr) = value.as_array() {
            let reports: Vec<ScanReport> = serde_json::from_value(Value::Array(arr.clone()))
                .context("expected JSON array of ScanReport objects")?;
            return Ok(Self::from_reports(&reports));
        }

        if let Some(obj) = value.as_object() {
            if obj.get("runs").and_then(Value::as_array).is_some() {
                return Self::from_sarif_value(value);
            }
            if obj.contains_key("findings") {
                let report: ScanReport = serde_json::from_value(value.clone())
                    .context("expected JSON ScanReport object")?;
                return Ok(Self::from_reports(std::slice::from_ref(&report)));
            }
        }

        Err(anyhow!(
            "unrecognized baseline format: expected an AntiBluff JSON ScanReport, array of ScanReports, or SARIF 2.1.0 document"
        ))
    }

    fn from_sarif_value(value: &Value) -> Result<Self> {
        let runs = value
            .get("runs")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("SARIF baseline missing runs array"))?;

        let mut baseline = Self::default();
        for run in runs {
            let Some(results) = run.get("results").and_then(Value::as_array) else {
                continue;
            };
            for result in results {
                let partial = result.get("partialFingerprints").and_then(Value::as_object);
                let mut found_baseline_fp = false;

                if let Some(fps) = partial {
                    if let Some(fp) = fps
                        .get(SARIF_BASELINE_FINGERPRINT_KEY)
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        baseline.fingerprints.insert(fp.to_string());
                        found_baseline_fp = true;
                    }
                    if let Some(loc_hash) = fps
                        .get("primaryLocationLineHash")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        baseline.sarif_location_hashes.insert(loc_hash.to_string());
                    }
                }

                // For older SARIF documents that predate `antibluffBaselineFingerprint`,
                // reconstruct the line-independent fingerprint when ruleId and snippet are present.
                if !found_baseline_fp {
                    if let Some(rule_id) = result.get("ruleId").and_then(Value::as_str) {
                        let phys = result
                            .get("locations")
                            .and_then(Value::as_array)
                            .and_then(|locs| locs.first())
                            .and_then(|loc| loc.get("physicalLocation"));
                        let uri = phys
                            .and_then(|p| p.get("artifactLocation"))
                            .and_then(|a| a.get("uri"))
                            .and_then(Value::as_str);
                        let snippet = phys
                            .and_then(|p| p.get("region"))
                            .and_then(|r| r.get("snippet"))
                            .and_then(|s| s.get("text"))
                            .and_then(Value::as_str);
                        if let Some(snippet_text) = snippet.filter(|s| !s.trim().is_empty()) {
                            baseline.fingerprints.insert(compute_finding_fingerprint(
                                rule_id,
                                uri,
                                Some(snippet_text),
                                "",
                            ));
                        }
                    }
                }
            }
        }

        Ok(baseline)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Confidence, DetectionEngine, Severity, TargetSpec, ThreatCategory};
    use crate::sarif::to_sarif;
    use chrono::Utc;
    use std::collections::BTreeMap;

    fn make_finding(
        rule_id: &str,
        severity: Severity,
        file_path: Option<&str>,
        start_line: Option<usize>,
        snippet: Option<&str>,
    ) -> Finding {
        Finding {
            rule_id: rule_id.to_string(),
            title: format!("Title for {rule_id}"),
            description: "Description".to_string(),
            severity,
            confidence: Confidence::High,
            category: ThreatCategory::InstallHookExecution,
            engine: DetectionEngine::AstTaint,
            file_path: file_path.map(ToString::to_string),
            file_kind: None,
            start_line,
            end_line: start_line,
            evidence_snippet: snippet.map(ToString::to_string),
            cve_ids: Vec::new(),
            cwe_ids: vec!["CWE-78".to_string()],
            remediation: None,
        }
    }

    fn make_report(name: &str, findings: Vec<Finding>) -> ScanReport {
        let (risk_score, verdict) = ScanReport::compute_score_and_verdict(&findings);
        ScanReport {
            scanned_at: Utc::now(),
            target: TargetSpec::parse(&format!("npm:{name}@1.0.0")).unwrap(),
            resolved_name: name.to_string(),
            resolved_version: "1.0.0".to_string(),
            archive_sha256: "deadbeef".to_string(),
            files_scanned: 4,
            risk_score,
            verdict,
            findings,
            binaries: Vec::new(),
            suspicious_slices_analyzed: 0,
            llm_auditor_used: false,
            llm_provider: None,
            engine_version: "0.1.0-test".to_string(),
            cache_hit: false,
            timings: BTreeMap::new(),
            cve_targets: Vec::new(),
            trusted_provider: None,
            usage: None,
            suppressions: Vec::new(),
        }
    }

    #[test]
    fn fingerprint_is_deterministic_and_normalizes_paths_whitespace_and_lines() {
        let f1 = make_finding(
            "AST-TAINT-RCE-001",
            Severity::High,
            Some("./scripts\\install.js"),
            Some(10),
            Some("  execSync(  cmd )\n"),
        );
        let f2 = make_finding(
            "AST-TAINT-RCE-001",
            Severity::High,
            Some("scripts/install.js"),
            Some(42),
            Some("execSync( cmd )"),
        );
        let f3 = make_finding(
            "AST-TAINT-RCE-001",
            Severity::High,
            Some("scripts/other.js"),
            Some(10),
            Some("execSync( cmd )"),
        );

        assert_eq!(f1.fingerprint().len(), 32);
        assert_eq!(
            f1.fingerprint(),
            f2.fingerprint(),
            "line shifts, path slashes, and snippet whitespace must not change fingerprint"
        );
        assert_ne!(
            f1.fingerprint(),
            f3.fingerprint(),
            "different file paths must produce different fingerprints"
        );

        // Numbered multi-line snippets remain stable when line numbers shift.
        let numbered_a = make_finding(
            "AST-TAINT-RCE-001",
            Severity::High,
            Some("install.js"),
            Some(12),
            Some("  11 | const cmd = getCmd();\n  12 | execSync(cmd);\n"),
        );
        let numbered_b = make_finding(
            "AST-TAINT-RCE-001",
            Severity::High,
            Some("install.js"),
            Some(42),
            Some("  41 | const cmd = getCmd();\n  42 | execSync(cmd);\n"),
        );
        assert_eq!(numbered_a.fingerprint(), numbered_b.fingerprint());
    }

    #[test]
    fn baseline_loads_single_and_array_json_reports_and_suppresses_known_findings() {
        let old_finding = make_finding(
            "MANIFEST-NPM-HOOK-001",
            Severity::Medium,
            Some("package.json"),
            Some(5),
            Some("\"postinstall\": \"node build.js\""),
        );
        let new_finding = make_finding(
            "AST-TAINT-RCE-001",
            Severity::Critical,
            Some("install.js"),
            Some(12),
            Some("execSync(payload)"),
        );

        let base_report = make_report("demo", vec![old_finding.clone()]);
        let single_json = serde_json::to_string(&base_report).unwrap();
        let array_json = serde_json::to_string(&vec![base_report]).unwrap();

        let b_single = Baseline::parse(&single_json).unwrap();
        let b_array = Baseline::parse(&array_json).unwrap();
        assert_eq!(b_single, b_array);
        assert_eq!(b_single.len(), 1);

        // Report with only the baselined finding (shifted line number) becomes CLEAN effectively.
        let mut shifted_old = old_finding.clone();
        shifted_old.start_line = Some(25);
        let mut unchanged = make_report("demo", vec![shifted_old]);
        let summary_clean = b_single.apply(&mut unchanged);
        assert_eq!(summary_clean.suppressed_findings, 1);
        assert_eq!(summary_clean.new_findings, 0);
        assert_eq!(summary_clean.effective_verdict, RiskVerdict::Clean);
        assert_eq!(summary_clean.effective_risk_score, 0);
        assert_eq!(unchanged.suppressions.len(), 1);
        assert_eq!(
            unchanged.suppressions[0].reason,
            BASELINE_SUPPRESSION_REASON
        );

        // Report with baselined finding + new critical finding gates on the new finding only.
        let mut with_new = make_report("demo", vec![old_finding, new_finding]);
        let summary_new = b_single.apply(&mut with_new);
        assert_eq!(summary_new.total_findings, 2);
        assert_eq!(summary_new.suppressed_findings, 1);
        assert_eq!(summary_new.new_findings, 1);
        assert_eq!(summary_new.effective_verdict, RiskVerdict::Suspicious);
    }

    #[test]
    fn baseline_loads_sarif_partial_fingerprints_including_legacy_sarif() {
        let f1 = make_finding(
            "AST-TAINT-RCE-001",
            Severity::High,
            Some("scripts/install.js"),
            Some(14),
            Some("execSync(payload)"),
        );
        let report = make_report("demo", vec![f1.clone()]);
        let sarif_doc = to_sarif(&report);
        let baseline = Baseline::parse(&serde_json::to_string(&sarif_doc).unwrap()).unwrap();

        let mut shifted = f1.clone();
        shifted.start_line = Some(88);
        assert!(
            baseline.matches(&shifted, "demo"),
            "SARIF antibluffBaselineFingerprint matches even after line shifts"
        );

        // Simulate a legacy SARIF file without `antibluffBaselineFingerprint`.
        let mut legacy = sarif_doc.clone();
        legacy["runs"][0]["results"][0]["partialFingerprints"]
            .as_object_mut()
            .unwrap()
            .remove(SARIF_BASELINE_FINGERPRINT_KEY);
        let legacy_baseline = Baseline::parse(&serde_json::to_string(&legacy).unwrap()).unwrap();
        assert!(legacy_baseline.matches(&f1, "demo"));
        assert!(legacy_baseline.matches(&shifted, "demo"));
    }

    #[test]
    fn baseline_rejects_unrecognized_json() {
        assert!(Baseline::parse("{}").is_err());
        assert!(Baseline::parse("not json").is_err());
    }
}
