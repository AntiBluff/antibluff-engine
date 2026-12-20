use crate::models::ScanReport;
use serde_json::{json, Value};

/// Convert a `ScanReport` into a SARIF v2.1.0 JSON document suitable for GitHub Code Scanning
/// and enterprise security pipelines.
pub fn to_sarif(report: &ScanReport) -> Value {
    let mut rules = Vec::new();
    let mut seen_rules = std::collections::HashSet::new();
    let mut results = Vec::new();

    for finding in &report.findings {
        if seen_rules.insert(finding.rule_id.clone()) {
            rules.push(json!({
                "id": finding.rule_id,
                "name": finding.title,
                "shortDescription": {
                    "text": finding.title
                },
                "fullDescription": {
                    "text": finding.description
                },
                "properties": {
                    "category": finding.category.to_string(),
                    "engine": finding.engine.to_string(),
                    "severity": finding.severity.to_string()
                }
            }));
        }

        let artifact_uri = finding
            .file_path
            .clone()
            .unwrap_or_else(|| report.resolved_name.clone());
        let start_line = finding.start_line.unwrap_or(1).max(1);
        let end_line = finding.end_line.unwrap_or(start_line).max(start_line);

        results.push(json!({
            "ruleId": finding.rule_id,
            "level": finding.severity.sarif_level(),
            "message": {
                "text": format!(
                    "[{} / {}] {}: {}",
                    finding.engine,
                    finding.category,
                    finding.title,
                    finding.description
                )
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": artifact_uri
                    },
                    "region": {
                        "startLine": start_line,
                        "endLine": end_line,
                        "snippet": {
                            "text": finding.evidence_snippet.clone().unwrap_or_default()
                        }
                    }
                }
            }],
            "properties": {
                "confidence": finding.confidence.to_string(),
                "cve_ids": finding.cve_ids,
                "cwe_ids": finding.cwe_ids,
                "remediation": finding.remediation
            }
        }));
    }

    json!({
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/Sarif-2.1.0/cs02/schemas/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "antibluff",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/antibluff-scanner/antibluff",
                    "rules": rules
                }
            },
            "results": results
        }]
    })
}
