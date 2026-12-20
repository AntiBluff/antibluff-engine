//! Post-audit context caps and trusted-publisher lowering for model findings.

use super::{TRUSTED_FLAG_LOWERED_MARK, VENDORED_TREE_LOWERED_MARK, VENDOR_BOUND_CREDENTIAL_MARK};
use antibluff_core::{
    Confidence, DetectionEngine, Ecosystem, ExtractedArtifact, Finding, Severity, SuspiciousSlice,
    ThreatCategory,
};
use antibluff_llm::jev::AuditUnit;

/// Trusted Layer-2 for the model side: a Jev flag on a verified trusted publisher is
/// capability-dense first-party code until something static corroborates it. With no
/// strong static finding beside it, the flag is lowered (never deleted).
pub(super) fn apply_trusted_flag_lowering(
    findings: &mut [Finding],
    trusted_summary: Option<&str>,
    all_findings: &[Finding],
) {
    if trusted_summary.is_none() {
        return;
    }
    let strong_static = all_findings.iter().any(|f| {
        f.severity >= Severity::High
            && f.confidence >= Confidence::Medium
            && f.category != ThreatCategory::KnownCve
            && f.engine != DetectionEngine::LlmSemanticAuditor
            && !f.rule_id.starts_with("JEV-AUDIT")
    });
    if strong_static {
        return;
    }
    for f in findings {
        if f.rule_id.starts_with("JEV-AUDIT") && f.confidence > Confidence::Low {
            f.confidence = Confidence::Low;
            f.description.push_str(TRUSTED_FLAG_LOWERED_MARK);
        }
    }
}

/// Context caps applied to model findings (Jev and the generative auditor) once the stage
/// has assembled everything:
///
/// 1. **Vendored dependency trees** — a `node_modules/<dep>/…` file inside the scanned
///    artifact is a package of its own. Without a strong static finding in the same file,
///    a model flag on it is lowered to LOW confidence.
/// 2. **Vendor-bound credential flows** — a credential-exfiltration verdict whose every
///    network destination in the audited code is the package's own declared
///    repository/homepage domain is capped to Medium context.
pub(super) fn apply_model_finding_context_caps(
    findings: &mut [Finding],
    ecosystem: Ecosystem,
    artifact: &ExtractedArtifact,
    shown_slices: &[SuspiciousSlice],
    swept: &[AuditUnit],
    static_findings: &[Finding],
) {
    let declared = antibluff_llm::declared_vendor_url(ecosystem, artifact);
    for f in findings.iter_mut() {
        let is_model_finding = f.engine == DetectionEngine::LlmSemanticAuditor
            || f.rule_id.starts_with("JEV-AUDIT")
            || f.rule_id.starts_with("LLM-AUDIT");
        if !is_model_finding {
            continue;
        }
        let path = f.file_path.as_deref().unwrap_or_default();
        let is_vendored = path.contains("/node_modules/") || path.starts_with("node_modules/");
        if is_vendored {
            let has_strong_static_on_file = static_findings
                .iter()
                .any(|s| crate::jev_inputs::is_strong(s) && s.file_path.as_deref() == Some(path));
            if !has_strong_static_on_file && f.confidence > Confidence::Low {
                f.confidence = Confidence::Low;
                f.description.push_str(VENDORED_TREE_LOWERED_MARK);
                continue;
            }
        }
        if f.category == ThreatCategory::CredentialExfiltration {
            let Some(declared) = declared.as_deref() else {
                continue;
            };
            let mut code = String::new();
            for slice in shown_slices {
                if antibluff_llm::finding_linked_to_slice(f, slice) {
                    code.push_str(&slice.code);
                    code.push('\n');
                }
            }
            for unit in swept {
                if unit.file_path == path {
                    code.push_str(&unit.code);
                    code.push('\n');
                }
            }
            if !code.is_empty()
                && antibluff_llm::all_hosts_bind_to_declared(declared, &code) == Some(true)
            {
                f.severity = f.severity.min(Severity::Medium);
                f.confidence = f.confidence.min(Confidence::Medium);
                if !f.description.contains(VENDOR_BOUND_CREDENTIAL_MARK) {
                    f.description.push_str(VENDOR_BOUND_CREDENTIAL_MARK);
                }
            }
        }
    }
}
