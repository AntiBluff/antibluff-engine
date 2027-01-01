use crate::models::{Confidence, DetectionEngine, Finding, ScanReport, Severity, ThreatCategory};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};

/// Official SARIF v2.1.0 JSON schema URI accepted by OASIS validators and GitHub Code Scanning.
pub const SARIF_SCHEMA_URI: &str = "https://json.schemastore.org/sarif-2.1.0.json";
pub const SARIF_VERSION: &str = "2.1.0";
/// Key inside SARIF `result.partialFingerprints` storing AntiBluff's line-independent baseline hash.
pub const SARIF_BASELINE_FINGERPRINT_KEY: &str = "antibluffBaselineFingerprint";
const TOOL_INFORMATION_URI: &str = "https://github.com/AntiBluff/antibluff-engine";

struct RuleAggregate {
    id: String,
    title: String,
    description: String,
    category: ThreatCategory,
    engine: DetectionEngine,
    max_severity: Severity,
    max_confidence: Confidence,
    cwe_ids: BTreeSet<String>,
    remediation: Option<String>,
}

/// Convert a single `ScanReport` into a SARIF v2.1.0 JSON document suitable for
/// GitHub Code Scanning and CI security pipelines.
pub fn to_sarif(report: &ScanReport) -> Value {
    to_sarif_runs(std::slice::from_ref(report))
}

/// Convert one or more `ScanReport`s into a SARIF v2.1.0 JSON document containing
/// one `run` per scanned target.
pub fn to_sarif_runs(reports: &[ScanReport]) -> Value {
    let runs: Vec<Value> = reports.iter().map(build_run).collect();
    json!({
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": runs
    })
}

fn build_run(report: &ScanReport) -> Value {
    let mut rule_index_by_id: HashMap<String, usize> = HashMap::new();
    let mut rule_aggregates: Vec<RuleAggregate> = Vec::new();

    for finding in &report.findings {
        if let Some(&idx) = rule_index_by_id.get(&finding.rule_id) {
            let agg = &mut rule_aggregates[idx];
            if finding.severity > agg.max_severity {
                agg.max_severity = finding.severity;
            }
            if finding.confidence > agg.max_confidence {
                agg.max_confidence = finding.confidence;
            }
            for cwe in &finding.cwe_ids {
                if !cwe.trim().is_empty() {
                    agg.cwe_ids.insert(cwe.trim().to_string());
                }
            }
            if agg.remediation.is_none() {
                agg.remediation = finding
                    .remediation
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string);
            }
        } else {
            let idx = rule_aggregates.len();
            rule_index_by_id.insert(finding.rule_id.clone(), idx);
            let cwe_ids: BTreeSet<String> = finding
                .cwe_ids
                .iter()
                .map(|c| c.trim().to_string())
                .filter(|c| !c.is_empty())
                .collect();
            rule_aggregates.push(RuleAggregate {
                id: finding.rule_id.clone(),
                title: finding.title.clone(),
                description: finding.description.clone(),
                category: finding.category,
                engine: finding.engine,
                max_severity: finding.severity,
                max_confidence: finding.confidence,
                cwe_ids,
                remediation: finding
                    .remediation
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string),
            });
        }
    }

    let suppressed_fingerprints: HashSet<&str> = report
        .suppressions
        .iter()
        .map(|s| s.fingerprint.as_str())
        .collect();

    let rules: Vec<Value> = rule_aggregates.iter().map(build_rule).collect();
    let results: Vec<Value> = report
        .findings
        .iter()
        .map(|finding| {
            let rule_index = rule_index_by_id[&finding.rule_id];
            let is_suppressed = suppressed_fingerprints.contains(finding.fingerprint().as_str());
            build_result(report, finding, rule_index, is_suppressed)
        })
        .collect();

    let mut run_properties = Map::new();
    run_properties.insert(
        "target".to_string(),
        json!({
            "ecosystem": report.target.ecosystem.to_string(),
            "name": report.resolved_name,
            "version": report.resolved_version,
            "archive_sha256": report.archive_sha256,
        }),
    );
    run_properties.insert("risk_score".to_string(), json!(report.risk_score));
    run_properties.insert("verdict".to_string(), json!(report.verdict.to_string()));
    run_properties.insert("files_scanned".to_string(), json!(report.files_scanned));
    run_properties.insert(
        "llm_auditor_used".to_string(),
        json!(report.llm_auditor_used),
    );
    if let Some(ref provider) = report.llm_provider {
        run_properties.insert("llm_provider".to_string(), json!(provider));
    }
    if !report.engine_version.is_empty() {
        run_properties.insert("engine_version".to_string(), json!(report.engine_version));
    }
    if !report.suppressions.is_empty() {
        let (effective_score, effective_verdict) = report.effective_score_and_verdict();
        let suppressed_count = report.suppressions.len();
        let new_count = report.findings.len().saturating_sub(suppressed_count);
        run_properties.insert("suppressed_findings".to_string(), json!(suppressed_count));
        run_properties.insert("new_findings".to_string(), json!(new_count));
        run_properties.insert("effective_risk_score".to_string(), json!(effective_score));
        run_properties.insert(
            "effective_verdict".to_string(),
            json!(effective_verdict.to_string()),
        );
    }

    let automation_id = format!(
        "antibluff/{}/{}@{}",
        report.target.ecosystem, report.resolved_name, report.resolved_version
    );

    json!({
        "tool": {
            "driver": {
                "name": "antibluff",
                "version": env!("CARGO_PKG_VERSION"),
                "informationUri": TOOL_INFORMATION_URI,
                "rules": rules
            }
        },
        "automationDetails": {
            "id": automation_id
        },
        "invocations": [{
            "executionSuccessful": true,
            "endTimeUtc": report.scanned_at.to_rfc3339()
        }],
        "results": results,
        "properties": Value::Object(run_properties)
    })
}

fn build_rule(rule: &RuleAggregate) -> Value {
    let mut tags = vec!["security".to_string(), rule.category.to_string()];
    for cwe in &rule.cwe_ids {
        if let Some(tag) = normalize_cwe_tag(cwe) {
            if !tags.contains(&tag) {
                tags.push(tag);
            }
        }
    }

    let help_text = match &rule.remediation {
        Some(rem) => format!("{}\n\nRemediation: {}", rule.description, rem),
        None => rule.description.clone(),
    };
    let help_markdown = match &rule.remediation {
        Some(rem) => format!("{}\n\n**Remediation:** {}", rule.description, rem),
        None => rule.description.clone(),
    };

    json!({
        "id": rule.id,
        "shortDescription": {
            "text": rule.title
        },
        "fullDescription": {
            "text": rule.description
        },
        "help": {
            "text": help_text,
            "markdown": help_markdown
        },
        "defaultConfiguration": {
            "level": rule.max_severity.sarif_level()
        },
        "properties": {
            "category": rule.category.to_string(),
            "engine": rule.engine.to_string(),
            "severity": rule.max_severity.to_string(),
            "security-severity": rule.max_severity.sarif_security_severity(),
            "precision": rule.max_confidence.sarif_precision(),
            "tags": tags
        }
    })
}

fn build_result(
    report: &ScanReport,
    finding: &Finding,
    rule_index: usize,
    is_suppressed: bool,
) -> Value {
    let artifact_uri = normalize_artifact_uri(finding.file_path.as_deref(), &report.resolved_name);

    let snippet_text = finding
        .evidence_snippet
        .as_deref()
        .filter(|s| !s.trim().is_empty());

    let mut physical_location = Map::new();
    physical_location.insert(
        "artifactLocation".to_string(),
        json!({ "uri": artifact_uri }),
    );

    let fingerprint_line = finding.start_line.map(|l| l.max(1));
    if finding.start_line.is_some() || snippet_text.is_some() {
        let start_line = finding.start_line.unwrap_or(1).max(1);
        let end_line = finding.end_line.unwrap_or(start_line).max(start_line);
        let mut region = Map::new();
        region.insert("startLine".to_string(), json!(start_line));
        region.insert("endLine".to_string(), json!(end_line));
        if let Some(snippet) = snippet_text {
            region.insert("snippet".to_string(), json!({ "text": snippet }));
        }
        physical_location.insert("region".to_string(), Value::Object(region));
    }

    let fingerprint = compute_primary_location_hash(
        &finding.rule_id,
        &artifact_uri,
        fingerprint_line,
        snippet_text.unwrap_or(&finding.title),
    );
    let baseline_fingerprint = finding.fingerprint();

    let mut props = Map::new();
    props.insert(
        "confidence".to_string(),
        json!(finding.confidence.to_string()),
    );
    props.insert("severity".to_string(), json!(finding.severity.to_string()));
    props.insert("category".to_string(), json!(finding.category.to_string()));
    props.insert("engine".to_string(), json!(finding.engine.to_string()));
    props.insert("cve_ids".to_string(), json!(finding.cve_ids));
    props.insert("cwe_ids".to_string(), json!(finding.cwe_ids));
    if let Some(ref remediation) = finding.remediation {
        props.insert("remediation".to_string(), json!(remediation));
    }
    if let Some(file_kind) = finding.file_kind {
        props.insert("file_kind".to_string(), json!(file_kind));
    }

    let mut result = Map::new();
    result.insert("ruleId".to_string(), json!(finding.rule_id));
    result.insert("ruleIndex".to_string(), json!(rule_index));
    result.insert("level".to_string(), json!(finding.severity.sarif_level()));
    result.insert(
        "message".to_string(),
        json!({
            "text": format!(
                "[{} / {}] {}: {}",
                finding.engine,
                finding.category,
                finding.title,
                finding.description
            )
        }),
    );
    result.insert(
        "locations".to_string(),
        json!([{
            "physicalLocation": Value::Object(physical_location)
        }]),
    );
    result.insert(
        "partialFingerprints".to_string(),
        json!({
            "primaryLocationLineHash": fingerprint,
            SARIF_BASELINE_FINGERPRINT_KEY: baseline_fingerprint
        }),
    );
    if is_suppressed {
        result.insert(
            "suppressions".to_string(),
            json!([{
                "kind": "external",
                "status": "accepted",
                "justification": "Matched CI baseline"
            }]),
        );
    }
    result.insert("properties".to_string(), Value::Object(props));
    Value::Object(result)
}

pub(crate) fn primary_location_hash(finding: &Finding, resolved_name: &str) -> String {
    let artifact_uri = normalize_artifact_uri(finding.file_path.as_deref(), resolved_name);
    let snippet_text = finding
        .evidence_snippet
        .as_deref()
        .filter(|s| !s.trim().is_empty());
    let fingerprint_line = finding.start_line.map(|l| l.max(1));
    compute_primary_location_hash(
        &finding.rule_id,
        &artifact_uri,
        fingerprint_line,
        snippet_text.unwrap_or(&finding.title),
    )
}

fn normalize_artifact_uri(file_path: Option<&str>, fallback: &str) -> String {
    let raw = file_path
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback);
    let normalized = raw.replace('\\', "/");
    let trimmed = normalized.trim_start_matches("./").trim_start_matches('/');
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

fn normalize_cwe_tag(cwe: &str) -> Option<String> {
    let trimmed = cwe.trim();
    let digits = trimmed
        .strip_prefix("CWE-")
        .or_else(|| trimmed.strip_prefix("cwe-"))
        .unwrap_or(trimmed);
    if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
        Some(format!("external/cwe/cwe-{digits}"))
    } else {
        None
    }
}

fn compute_primary_location_hash(
    rule_id: &str,
    artifact_uri: &str,
    start_line: Option<usize>,
    content: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(rule_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(artifact_uri.as_bytes());
    hasher.update(b"\0");
    if let Some(line) = start_line {
        hasher.update(line.to_string().as_bytes());
    }
    hasher.update(b"\0");
    hasher.update(content.trim().as_bytes());
    let digest = hex::encode(hasher.finalize());
    digest[..32].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{RiskVerdict, TargetSpec};
    use chrono::Utc;
    use std::collections::BTreeMap;

    fn sample_report(name: &str, verdict: RiskVerdict, findings: Vec<Finding>) -> ScanReport {
        ScanReport {
            scanned_at: Utc::now(),
            target: TargetSpec::parse(&format!("npm:{name}@1.0.0")).unwrap(),
            resolved_name: name.to_string(),
            resolved_version: "1.0.0".to_string(),
            archive_sha256: "deadbeef".to_string(),
            files_scanned: 12,
            risk_score: match verdict {
                RiskVerdict::Clean => 0,
                RiskVerdict::LowRisk => 18,
                RiskVerdict::Suspicious => 55,
                RiskVerdict::MaliciousOrCritical => 95,
            },
            verdict,
            findings,
            binaries: Vec::new(),
            suspicious_slices_analyzed: 1,
            llm_auditor_used: true,
            llm_provider: Some("jev:tev1".to_string()),
            engine_version: "0.1.0-test".to_string(),
            cache_hit: false,
            timings: BTreeMap::new(),
            cve_targets: Vec::new(),
            trusted_provider: None,
            usage: None,
            suppressions: Vec::new(),
        }
    }

    fn sample_finding(rule_id: &str, severity: Severity, file_path: Option<&str>) -> Finding {
        Finding {
            rule_id: rule_id.to_string(),
            title: "Command execution via child_process".to_string(),
            description: "Package executes a shell command with dynamic input.".to_string(),
            severity,
            confidence: Confidence::High,
            category: ThreatCategory::InstallHookExecution,
            engine: DetectionEngine::AstTaint,
            file_path: file_path.map(ToString::to_string),
            file_kind: None,
            start_line: Some(14),
            end_line: Some(16),
            evidence_snippet: Some("execSync(payload)".to_string()),
            cve_ids: Vec::new(),
            cwe_ids: vec!["CWE-78".to_string()],
            remediation: Some("Remove dynamic shell execution from install hooks.".to_string()),
        }
    }

    #[test]
    fn sarif_document_has_valid_2_1_0_structure_and_github_fields() {
        let f1 = sample_finding(
            "AST-TAINT-RCE-001",
            Severity::Medium,
            Some("./scripts\\install.js"),
        );
        let mut f2 = sample_finding("AST-TAINT-RCE-001", Severity::Critical, Some("index.js"));
        f2.cwe_ids = vec!["CWE-78".to_string(), "CWE-94".to_string()];
        f2.start_line = None;
        f2.end_line = None;
        f2.evidence_snippet = None;

        let report = sample_report("evil-pkg", RiskVerdict::MaliciousOrCritical, vec![f1, f2]);
        let doc = to_sarif(&report);

        assert_eq!(doc["$schema"], SARIF_SCHEMA_URI);
        assert_eq!(doc["version"], "2.1.0");

        let runs = doc["runs"].as_array().expect("runs array");
        assert_eq!(runs.len(), 1);
        let run = &runs[0];

        let driver = &run["tool"]["driver"];
        assert_eq!(driver["name"], "antibluff");
        assert_eq!(driver["informationUri"], TOOL_INFORMATION_URI);

        // Deduplicated rule keeps highest severity and merged CWE tags.
        let rules = driver["rules"].as_array().expect("rules array");
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0]["id"], "AST-TAINT-RCE-001");
        assert_eq!(rules[0]["defaultConfiguration"]["level"], "error");
        assert_eq!(rules[0]["properties"]["security-severity"], "9.5");
        assert_eq!(rules[0]["properties"]["precision"], "high");
        let tags: Vec<&str> = rules[0]["properties"]["tags"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(tags.contains(&"security"));
        assert!(tags.contains(&"external/cwe/cwe-78"));
        assert!(tags.contains(&"external/cwe/cwe-94"));
        assert!(rules[0]["help"]["markdown"]
            .as_str()
            .unwrap()
            .contains("**Remediation:**"));

        // Results carry ruleIndex, normalized URI, region omission when absent, and fingerprints.
        let results = run["results"].as_array().expect("results array");
        assert_eq!(results.len(), 2);
        assert_eq!(results[0]["ruleIndex"], 0);
        assert_eq!(results[0]["level"], "warning");
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "scripts/install.js"
        );
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["region"]["startLine"],
            14
        );
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["region"]["snippet"]["text"],
            "execSync(payload)"
        );
        let fp0 = results[0]["partialFingerprints"]["primaryLocationLineHash"]
            .as_str()
            .expect("fingerprint");
        assert_eq!(fp0.len(), 32);

        // Second finding has no line and no snippet: region is omitted rather than emitting empty snippet.
        assert!(results[1]["locations"][0]["physicalLocation"]
            .get("region")
            .is_none());
        assert_eq!(results[1]["level"], "error");
        assert_ne!(
            fp0,
            results[1]["partialFingerprints"]["primaryLocationLineHash"]
                .as_str()
                .unwrap()
        );

        assert_eq!(
            run["automationDetails"]["id"],
            "antibluff/npm/evil-pkg@1.0.0"
        );
        assert_eq!(run["invocations"][0]["executionSuccessful"], true);
        assert_eq!(run["properties"]["verdict"], "MALICIOUS_OR_CRITICAL");
        assert_eq!(run["properties"]["risk_score"], 95);
    }

    #[test]
    fn sarif_runs_emits_one_run_per_report_and_handles_empty_slice() {
        let empty = to_sarif_runs(&[]);
        assert_eq!(empty["version"], "2.1.0");
        assert_eq!(empty["runs"].as_array().unwrap().len(), 0);

        let r1 = sample_report("pkg-a", RiskVerdict::Clean, vec![]);
        let r2 = sample_report(
            "pkg-b",
            RiskVerdict::Suspicious,
            vec![sample_finding(
                "AST-TAINT-RCE-001",
                Severity::High,
                Some("b.js"),
            )],
        );
        let doc = to_sarif_runs(&[r1, r2]);
        let runs = doc["runs"].as_array().unwrap();
        assert_eq!(runs.len(), 2);
        assert_eq!(
            runs[0]["automationDetails"]["id"],
            "antibluff/npm/pkg-a@1.0.0"
        );
        assert_eq!(runs[0]["results"].as_array().unwrap().len(), 0);
        assert_eq!(
            runs[1]["automationDetails"]["id"],
            "antibluff/npm/pkg-b@1.0.0"
        );
        assert_eq!(runs[1]["results"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn sarif_records_baseline_suppressions_and_fingerprints() {
        let f1 = sample_finding("AST-TAINT-RCE-001", Severity::High, Some("install.js"));
        let f2 = sample_finding(
            "MANIFEST-NPM-HOOK-001",
            Severity::Medium,
            Some("package.json"),
        );
        let base = sample_report("pkg-c", RiskVerdict::Suspicious, vec![f1.clone()]);
        let baseline = crate::Baseline::from_reports(&[base]);

        let mut current = sample_report("pkg-c", RiskVerdict::MaliciousOrCritical, vec![f1, f2]);
        baseline.apply(&mut current);

        let doc = to_sarif(&current);
        let run = &doc["runs"][0];
        let results = run["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);

        // First finding matched the baseline and carries SARIF 2.1.0 suppressions.
        assert_eq!(
            results[0]["partialFingerprints"][SARIF_BASELINE_FINGERPRINT_KEY]
                .as_str()
                .unwrap()
                .len(),
            32
        );
        let supp = results[0]["suppressions"].as_array().expect("suppressions");
        assert_eq!(supp.len(), 1);
        assert_eq!(supp[0]["kind"], "external");
        assert_eq!(supp[0]["status"], "accepted");

        // Second finding is new and has no suppressions array.
        assert!(results[1].get("suppressions").is_none());
        assert_eq!(run["properties"]["suppressed_findings"], 1);
        assert_eq!(run["properties"]["new_findings"], 1);
        assert_eq!(run["properties"]["effective_verdict"], "LOW_RISK");
    }
}
