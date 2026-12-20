//! Conversion from model-reported agent findings into calibrated `AGENT-AUDIT-*` findings.

use super::types::AgentReportedFinding;
use antibluff_core::{Confidence, DetectionEngine, Finding, Severity, ThreatCategory};
use std::fmt::Write;

/// The five behaviour classifications the `finish` contract allows, mapped the same
/// way the Jev decision maps them.
fn classification_category(classification: &str) -> ThreatCategory {
    match classification {
        "reverse_shell" => ThreatCategory::ReverseShell,
        "credential_exfiltration" => ThreatCategory::CredentialExfiltration,
        "backdoor_obfuscation" => ThreatCategory::BackdoorObfuscation,
        "persistence" => ThreatCategory::Persistence,
        _ => ThreatCategory::RemoteControlC2,
    }
}

fn classification_title(classification: &str) -> &'static str {
    match classification {
        "reverse_shell" => "Agentic audit: reverse shell",
        "credential_exfiltration" => "Agentic audit: credential exfiltration",
        "backdoor_obfuscation" => "Agentic audit: backdoor / obfuscated payload",
        "persistence" => "Agentic audit: persistence",
        _ => "Agentic audit: remote control / C2",
    }
}

fn parse_severity(word: &str) -> Severity {
    match word.trim().to_ascii_lowercase().as_str() {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" => Severity::Medium,
        "low" => Severity::Low,
        _ => Severity::High,
    }
}

fn parse_confidence(word: &str) -> Confidence {
    match word.trim().to_ascii_lowercase().as_str() {
        "high" => Confidence::High,
        "medium" => Confidence::Medium,
        "low" => Confidence::Low,
        _ => Confidence::High,
    }
}

fn is_shared_library_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".so")
        || lower.contains(".so.")
        || lower.ends_with(".pyd")
        || lower.ends_with(".dylib")
        || lower.ends_with(".node")
        || lower.ends_with(".dll")
}

fn format_finding_description(f: &AgentReportedFinding, summary: Option<&str>) -> String {
    let mut description = String::new();
    if let Some(text) = f
        .description
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        description.push_str(text);
    }
    if let Some(evidence) = f
        .evidence
        .as_deref()
        .map(str::trim)
        .filter(|e| !e.is_empty())
    {
        if !description.is_empty() {
            description.push(' ');
        }
        let _ = write!(description, "Evidence: {evidence}");
    }
    if let Some(summary) = summary.map(str::trim).filter(|s| !s.is_empty()) {
        if !description.is_empty() {
            description.push(' ');
        }
        let _ = write!(description, "Auditor summary: {summary}");
    }
    description
}

/// Convert the model's reported findings into `AGENT-AUDIT-*` findings with the
/// calibration caps the Jev findings carry.
pub(crate) fn build_agent_findings(
    reported: &[AgentReportedFinding],
    summary: Option<&str>,
) -> Vec<Finding> {
    reported
        .iter()
        .map(|f| build_single_finding(f, summary))
        .collect()
}

fn build_single_finding(f: &AgentReportedFinding, summary: Option<&str>) -> Finding {
    let classification = f
        .classification
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| "remote_control_c2".to_string());
    let file_path = f
        .file_path
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty());

    let mut severity = parse_severity(f.severity.as_deref().unwrap_or("high"))
        .clamp(Severity::High, Severity::Critical);
    let mut confidence = parse_confidence(f.confidence.as_deref().unwrap_or("high"))
        .clamp(Confidence::Medium, Confidence::High);
    let mut description = format_finding_description(f, summary);

    if file_path.is_some_and(is_shared_library_path) {
        severity = severity.min(Severity::Medium);
        confidence = confidence.min(Confidence::Medium);
        description.push_str(
            " The verdict was read from raw shared-library content, whose string tables name every linked runtime symbol; it is reported as context unless the binary triage itself found packer or RWX anomalies.",
        );
    } else if file_path.is_some_and(antibluff_core::is_manifest_path) {
        severity = severity.min(Severity::Medium);
        confidence = confidence.min(Confidence::Medium);
        description.push_str(
            " The verdict was read from a manifest excerpt (quoted configuration text, not executed code); it is reported as context unless behavioural evidence exists in the script it names.",
        );
    }

    Finding {
        rule_id: format!("AGENT-AUDIT-{}", classification.to_ascii_uppercase()),
        title: f
            .title
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| classification_title(&classification).to_string()),
        description,
        severity,
        confidence,
        category: classification_category(&classification),
        engine: DetectionEngine::LlmSemanticAuditor,
        file_path: file_path.map(str::to_string),
        file_kind: None,
        start_line: f.start_line,
        end_line: f.end_line,
        evidence_snippet: f.evidence.as_deref().map(|e| {
            e.lines()
                .take(12)
                .collect::<Vec<_>>()
                .join("\n")
                .chars()
                .take(1200)
                .collect()
        }),
        cve_ids: Vec::new(),
        cwe_ids: Vec::new(),
        remediation: Some(
            "Treat the package as compromised: remove it, rotate credentials it could \
             reach, and inspect the evidence lines cited by the agentic audit."
                .to_string(),
        ),
    }
}
