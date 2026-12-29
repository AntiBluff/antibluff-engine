//! Wire verdict types and conversion into `LLM-AUDIT-*` findings.

use super::{LlmAuditOutcome, SliceVerdictSummary};
use antibluff_core::{
    Confidence, DetectionEngine, Finding, Severity, SuspiciousSlice, ThreatCategory, TokenSpend,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct LlmBatchResponse {
    #[serde(default)]
    pub(crate) verdicts: Vec<LlmSliceVerdict>,
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct LlmSliceVerdict {
    #[serde(default)]
    pub(crate) slice_index: Option<usize>,
    /// `is_malicious` is what the prompt asks for; the older name is still accepted.
    #[serde(default, alias = "is_malicious")]
    pub(crate) is_malicious_or_vulnerable: bool,
    #[serde(default)]
    pub(crate) classification: String,
    #[serde(default)]
    pub(crate) severity: String,
    #[serde(default)]
    pub(crate) confidence: String,
    #[serde(default)]
    pub(crate) title: String,
    #[serde(default)]
    pub(crate) explanation: String,
    #[serde(default)]
    pub(crate) cwe_id: Option<String>,
    #[serde(default)]
    pub(crate) remediation: Option<String>,
}

/// Turn the auditor's per-slice verdicts into `LLM-AUDIT-*` findings plus the benign
/// verdict list the engine uses for vetoes.
pub(crate) fn verdicts_to_outcome(
    verdicts: Vec<LlmSliceVerdict>,
    slices: &[&SuspiciousSlice],
) -> LlmAuditOutcome {
    let mut findings = Vec::new();
    let mut slice_verdicts = Vec::new();
    for (pos, verdict) in verdicts.into_iter().enumerate() {
        let slice_idx = verdict.slice_index.unwrap_or(pos);
        let Some(slice) = slices.get(slice_idx).or_else(|| slices.first()).copied() else {
            continue;
        };

        let confidence = match verdict.confidence.to_ascii_uppercase().as_str() {
            "LOW" => Confidence::Low,
            "MEDIUM" => Confidence::Medium,
            _ => Confidence::High,
        };
        let is_malicious = verdict.is_malicious_or_vulnerable && verdict.classification != "benign";
        slice_verdicts.push(SliceVerdictSummary {
            slice_id: slice.id.clone(),
            slice_file_path: slice.file_path.clone(),
            is_malicious_or_vulnerable: is_malicious,
            classification: if is_malicious {
                verdict.classification.clone()
            } else {
                "benign".to_string()
            },
            confidence,
        });
        if !is_malicious {
            continue;
        }

        let category = match verdict.classification.as_str() {
            "remote_control_c2" => ThreatCategory::RemoteControlC2,
            "reverse_shell" => ThreatCategory::ReverseShell,
            "credential_exfiltration" => ThreatCategory::CredentialExfiltration,
            "backdoor_obfuscation" => ThreatCategory::BackdoorObfuscation,
            "persistence" => ThreatCategory::Persistence,
            "zero_day_vulnerability" => ThreatCategory::ZeroDayVulnerability,
            _ => ThreatCategory::RemoteControlC2,
        };

        // Honor the auditor's own severity/confidence. Zero-day vulnerabilities and
        // low-confidence verdicts should not masquerade as confirmed implants.
        let mut severity = match verdict.severity.to_ascii_uppercase().as_str() {
            "CRITICAL" => Severity::Critical,
            "HIGH" => Severity::High,
            "MEDIUM" => Severity::Medium,
            "LOW" => Severity::Low,
            _ => Severity::High,
        };
        // A manifest slice shows declared names, never behaviour. Cap manifest-only
        // verdicts to Medium so name-based suspicion acts as context, not a standalone block.
        let mut explanation = verdict.explanation;
        if antibluff_core::is_manifest_path(&slice.file_path) && severity > Severity::Medium {
            severity = Severity::Medium;
            explanation.push_str(
                " [Severity capped: the slice is a manifest, which declares names but shows no behaviour.]",
            );
        }

        findings.push(Finding {
            rule_id: format!("LLM-AUDIT-{}", verdict.classification.to_ascii_uppercase()),
            title: if verdict.title.is_empty() {
                format!("LLM Verified Threat in {}", slice.file_path)
            } else {
                verdict.title
            },
            description: explanation,
            severity,
            confidence,
            category,
            engine: DetectionEngine::LlmSemanticAuditor,
            file_path: Some(slice.file_path.clone()),
            file_kind: None,
            start_line: Some(slice.start_line),
            end_line: Some(slice.end_line),
            evidence_snippet: Some(slice.code.lines().take(10).collect::<Vec<_>>().join("\n")),
            cve_ids: vec![],
            cwe_ids: verdict.cwe_id.into_iter().collect(),
            remediation: verdict.remediation,
        });
    }

    LlmAuditOutcome {
        findings,
        slice_verdicts,
        completed: true,
        usage: TokenSpend::default(),
        last_error: None,
    }
}
