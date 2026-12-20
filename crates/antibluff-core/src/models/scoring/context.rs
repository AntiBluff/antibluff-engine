//! Contextual evidence classification (cross-finding overlap and manifest checks).

use super::evidence::evidence_class;
use super::EvidenceClass;
use crate::models::{Confidence, DetectionEngine, Finding, ThreatCategory};

/// Whether a path names an ecosystem manifest rather than code.
#[must_use]
pub fn is_manifest_path(path: &str) -> bool {
    let name = path
        .split('#')
        .next()
        .unwrap_or(path)
        .rsplit('/')
        .next()
        .unwrap_or(path)
        .to_ascii_lowercase();
    matches!(
        name.as_str(),
        "package.json"
            | "manifest.json"
            | "pyproject.toml"
            | "setup.cfg"
            | "requirements.txt"
            | "gemfile"
            | "cargo.toml"
            | "composer.json"
            // Python distribution metadata: names and requirements, no behaviour.
            | "metadata"
            | "pkg-info"
    )
}

fn same_file_loose(a: &str, b: &str) -> bool {
    let na = a.trim_start_matches("./").trim_start_matches('/');
    let nb = b.trim_start_matches("./").trim_start_matches('/');
    na == nb || na.ends_with(nb) || nb.ends_with(na)
}

fn findings_overlap(a: &Finding, b: &Finding) -> bool {
    let (Some(fa), Some(fb)) = (a.file_path.as_deref(), b.file_path.as_deref()) else {
        return false;
    };
    if !same_file_loose(fa, fb) {
        return false;
    }
    match (a.start_line, a.end_line, b.start_line, b.end_line) {
        (Some(s1), Some(e1), Some(s2), Some(e2)) => s1 <= e2 && e1 >= s2,
        _ => true,
    }
}

/// Evidence class of a finding given every other finding in the report.
///
/// Static engines are classified by rule id alone. An LLM finding is only an *independent*
/// `LlmVerified` class when it is a genuine discovery: a High-confidence verdict on a code slice.
/// When it merely confirms a slice that already carries a static finding (same file, overlapping
/// lines) at Medium confidence, or when the slice is a manifest excerpt, it inherits the static
/// finding's class so the auditor restating a heuristic cannot count as corroboration.
#[must_use]
pub fn evidence_class_in_context(f: &Finding, all: &[Finding]) -> EvidenceClass {
    let is_llm =
        f.engine == DetectionEngine::LlmSemanticAuditor || f.rule_id.starts_with("LLM-AUDIT-");
    if !is_llm {
        let base = evidence_class(f);
        if f.engine == DetectionEngine::YaraSignature
            && f.file_kind.is_none()
            && base != EvidenceClass::BinaryCapability
            && f.file_path.as_deref().is_some_and(|p| {
                all.iter().any(|o| {
                    matches!(
                        o.engine,
                        DetectionEngine::GoblinBinary | DetectionEngine::GhidraDecompiler
                    ) && o.file_path.as_deref() == Some(p)
                })
            })
        {
            return EvidenceClass::BinaryCapability;
        }
        return base;
    }
    if f.category == ThreatCategory::ZeroDayVulnerability || f.category == ThreatCategory::KnownCve
    {
        return EvidenceClass::Vulnerability;
    }
    if f.file_path.as_deref().is_some_and(is_manifest_path) {
        return EvidenceClass::ManifestAnomaly;
    }
    if f.confidence >= Confidence::High {
        return EvidenceClass::LlmVerified;
    }
    let inherited = all
        .iter()
        .filter(|o| {
            o.engine != DetectionEngine::LlmSemanticAuditor
                && !o.rule_id.starts_with("LLM-AUDIT-")
                && o.engine != DetectionEngine::OsvCve
                && !std::ptr::eq(*o, f)
        })
        .filter(|o| findings_overlap(f, o))
        .map(evidence_class)
        .filter(|c| *c != EvidenceClass::Vulnerability && *c != EvidenceClass::Other)
        .min();
    inherited.unwrap_or(EvidenceClass::LlmVerified)
}
