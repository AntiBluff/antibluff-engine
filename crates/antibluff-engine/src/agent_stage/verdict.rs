//! Referral gate, incomplete marker, uncertain corroboration, and model-finding context caps.

use super::clearing::is_heuristic_engine;
use antibluff_core::{
    Confidence, DetectionEngine, Ecosystem, ExtractedArtifact, Finding, Severity, ThreatCategory,
};
use antibluff_llm::{all_hosts_bind_to_declared, declared_vendor_url};

/// Appended to an agent finding on a vendored `node_modules/<dep>/…` file with no
/// strong static evidence on the same file.
const VENDORED_TREE_LOWERED_MARK: &str = " [agent: the file is part of a vendored node_modules tree inside the scanned artifact — the dependency is scanned as its own package; without static evidence in the same file this flag no longer counts as evidence]";

/// Appended to an agent credential-exfiltration finding whose every network
/// destination is the package's own declared repository/homepage domain.
const VENDOR_BOUND_CREDENTIAL_MARK: &str = " [agent: vendor-bound credential flow — every network host in the audited code belongs to the package's own declared repository/homepage domain; reported as context]";

/// The max-recall gate: any finding that is not a known-CVE advisory refers the
/// package to the agentic auditor. The `OSV-SCAN-INCOMPLETE-001` diagnostic carries
/// the `KnownCve` category and is therefore excluded automatically.
pub(crate) fn agent_referral(findings: &[Finding]) -> bool {
    findings
        .iter()
        .any(|f| f.category != ThreatCategory::KnownCve)
}

/// The non-scoring marker when the agentic loop did not reach a conclusion: it keeps
/// every static finding at full strength and explains why in the report.
pub(super) fn incomplete_marker(summary: &str) -> Finding {
    let mut description = String::from(
        "The agentic auditor could not reach a verdict for this package (it answered \
         `uncertain`, or the tool loop hit its budget or an API failure), so every \
         static finding stands at full strength. Re-run the scan — or raise \
         AGENT_MAX_ROUNDS / AGENT_MAX_TOOL_CALLS / AGENT_TOTAL_TIMEOUT_SECS — for a \
         model verdict.",
    );
    if !summary.trim().is_empty() {
        description.push_str(&format!(" Auditor note: {}", summary.trim()));
    }
    Finding {
        rule_id: "AGENT-AUDIT-INCOMPLETE-001".to_string(),
        title: "Agentic audit did not conclude (static findings stand)".to_string(),
        description,
        severity: Severity::Low,
        confidence: Confidence::Low,
        category: ThreatCategory::SupplyChainProvenance,
        engine: DetectionEngine::LlmSemanticAuditor,
        file_path: None,
        file_kind: None,
        start_line: None,
        end_line: None,
        evidence_snippet: None,
        cve_ids: Vec::new(),
        cwe_ids: Vec::new(),
        remediation: Some(
            "Re-scan this package with the agentic auditor enabled and a healthy endpoint."
                .to_string(),
        ),
    }
}

/// When the agentic auditor explicitly calls `finish` with `uncertain` on an unverified
/// package that already has `>= Medium` severity and `>= Medium` confidence structural,
/// taint, deobfuscation, YARA, or binary findings (and is not already blocking), emit a
/// corroborated finding so unresolved ambiguity backed by static signals is not silently
/// downgraded to `LOW_RISK`. Never fires on API errors/timeouts (`verdict == None`) or
/// verified trusted providers.
pub(super) fn corroborate_uncertain_verdict(
    all_findings: &[Finding],
    trusted_summary: Option<&str>,
    summary: &str,
) -> Option<Finding> {
    if trusted_summary.is_some() {
        return None;
    }
    let already_blocking = all_findings.iter().any(|f| {
        f.category != ThreatCategory::KnownCve
            && f.severity >= Severity::High
            && f.confidence >= Confidence::Medium
    });
    if already_blocking {
        return None;
    }
    let backing = all_findings.iter().find(|f| {
        f.category != ThreatCategory::KnownCve
            && f.severity >= Severity::Medium
            && f.confidence >= Confidence::Medium
            && is_heuristic_engine(f.engine)
            && !f.rule_id.starts_with("PROVENANCE-")
    })?;
    let mut description = format!(
        "The agentic auditor explicitly returned `uncertain` on an unverified package while \
         static finding `{}` ({}) remained unrefuted.",
        backing.rule_id, backing.title
    );
    if !summary.trim().is_empty() {
        description.push_str(&format!(" Auditor summary: {}", summary.trim()));
    }
    Some(Finding {
        rule_id: "AGENT-AUDIT-CORROBORATED".to_string(),
        title: "Agentic audit uncertain with corroborating static signal".to_string(),
        description,
        severity: Severity::High,
        confidence: Confidence::Medium,
        category: backing.category,
        engine: DetectionEngine::LlmSemanticAuditor,
        file_path: backing.file_path.clone(),
        file_kind: backing.file_kind,
        start_line: backing.start_line,
        end_line: backing.end_line,
        evidence_snippet: backing.evidence_snippet.clone(),
        cve_ids: Vec::new(),
        cwe_ids: vec!["CWE-506".to_string()],
        remediation: Some(
            "Review the static finding and the unresolved surfaces noted by the agentic auditor before installing."
                .to_string(),
        ),
    })
}

/// The model-finding context caps, mirroring the Jev stage's caps: a vendored
/// `node_modules/<dep>/…` file inside the scanned artifact drops to Low confidence
/// without static evidence on the same file; a credential-exfiltration verdict whose
/// every network destination binds to the package's own declared
/// repository/homepage apex caps to Medium/Medium context.
pub(super) fn apply_agent_context_caps(
    findings: &mut [Finding],
    ecosystem: Ecosystem,
    artifact: &ExtractedArtifact,
    static_findings: &[Finding],
) {
    let declared = declared_vendor_url(ecosystem, artifact);
    for finding in findings.iter_mut() {
        let Some(path) = finding.file_path.as_deref() else {
            continue;
        };
        if path.contains("node_modules/") {
            let has_static_evidence = static_findings.iter().any(|f| {
                f.file_path.as_deref() == Some(path)
                    && f.severity >= Severity::High
                    && f.confidence >= Confidence::Medium
            });
            if !has_static_evidence && finding.confidence > Confidence::Low {
                finding.confidence = Confidence::Low;
                finding.description.push_str(VENDORED_TREE_LOWERED_MARK);
            }
        }
        if finding.category == ThreatCategory::CredentialExfiltration {
            if let Some(declared) = declared.as_deref() {
                let audited_text = finding
                    .description
                    .split_once("Evidence: ")
                    .map(|(_, rest)| rest)
                    .unwrap_or(&finding.description);
                if all_hosts_bind_to_declared(declared, audited_text).unwrap_or(false) {
                    finding.severity = finding.severity.min(Severity::Medium);
                    finding.confidence = finding.confidence.min(Confidence::Medium);
                    if !finding.description.contains(VENDOR_BOUND_CREDENTIAL_MARK) {
                        finding.description.push_str(VENDOR_BOUND_CREDENTIAL_MARK);
                    }
                }
            }
        }
    }
}
